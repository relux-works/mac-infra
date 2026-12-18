//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/mac-infra/internal/security/pflogwatch"
)

type stubBPF struct{}

func (stubBPF) BufferSize() int                   { return 4096 }
func (stubBPF) Read([]byte) (int, error)          { return 0, nil }
func (stubBPF) Stats() (pflogwatch.BPFStats, error) { return pflogwatch.BPFStats{}, nil }
func (stubBPF) Close() error                      { return nil }

func TestCLIFlagsValidationExitCodesAndErrors(t *testing.T) {
	// 1. version & help exit 0.
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mac-pflog-watch ") {
		t.Fatalf("version got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mac-pflog-watch run") {
		t.Fatalf("help got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. Deterministic exit-2 refusals on invalid args/flags/bounds.
	negCases := [][]string{
		{},
		{"replay"},
		{"unknown-cmd"},
		{"run", "extra-pos"},
		{"run", "--unknown-flag"},
		{"run", "--iface", "en0"},
		{"run", "--iface", "pflog00"},
		{"run", "--iface", "pflog16"},
		{"run", "--out-dir", "relative/dir"},
		{"run", "--out-dir", "/"},
		{"run", "--out-dir", "/private/tmp"},
		{"run", "--max-bytes", "1024"},
		{"run", "--max-bytes", "99999999"},
		{"run", "--tun-rate-per-sec", "0"},
		{"run", "--tun-rate-per-sec", "200", "--other-rate-per-sec", "400"},
		{"run", "--rate-per-sec", "50", "--tun-rate-per-sec", "20"},
		{"run", "--burst", "90", "--tun-burst", "60"},
		{"run", "--tun-burst", "100", "--other-burst", "200"},
		{"run", "--read-timeout", "10ms"},
		{"run", "--read-timeout", "2s"},
		{"run", "--health-interval", "500ms"},
		{"run", "--health-interval", "10m"},
	}
	for _, args := range negCases {
		out.Reset()
		errBuf.Reset()
		if code := run(args, &out, &errBuf); code != 2 {
			t.Fatalf("args=%v got exit=%d stderr=%q, want 2", args, code, errBuf.String())
		}
	}

	// 3. openBPF failure writes state="error" health snapshot and exits 1.
	dir := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	origOpenBPF := openBPF
	origRunLoop := runLoop
	t.Cleanup(func() {
		openBPF = origOpenBPF
		runLoop = origRunLoop
	})

	openBPF = func(string, time.Duration) (pflogwatch.BPFReader, error) {
		return nil, pflogwatch.NewError(pflogwatch.CodeBPFError, "permission denied on /dev/bpf0", errors.New("EACCES"))
	}
	errBuf.Reset()
	if code := run([]string{"run", "--out-dir", dir, "--group", ""}, &out, &errBuf); code != 1 {
		t.Fatalf("openBPF failure got code=%d stderr=%q, want 1", code, errBuf.String())
	}
	rawHealth, err := os.ReadFile(filepath.Join(dir, pflogwatch.HealthFileName))
	if err != nil {
		t.Fatalf("expected error health snapshot after openBPF failure: %v", err)
	}
	var h pflogwatch.HealthSnapshot
	if err := json.Unmarshal(rawHealth, &h); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if h.Schema != pflogwatch.SchemaPFHealthV1 || h.State != "error" || h.RunID == "" || !strings.Contains(h.LastError, "bpf_error") {
		t.Fatalf("error health snapshot mismatch: %+v", h)
	}

	// 4. Clean run with injected stubBPF & runLoop exits 0.
	openBPF = func(string, time.Duration) (pflogwatch.BPFReader, error) { return stubBPF{}, nil }
	runLoop = func(context.Context, pflogwatch.Config, pflogwatch.BPFReader, *pflogwatch.RotatingWriter, func() time.Time) error {
		return nil
	}
	errBuf.Reset()
	if code := run([]string{"run", "--out-dir", dir, "--group", ""}, &out, &errBuf); code != 0 {
		t.Fatalf("stub run got code=%d stderr=%q, want 0", code, errBuf.String())
	}
}

func TestLaunchDaemonPlistAndCutoverRollbackScripts(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	plistPath := filepath.Join(repoRoot, "agents", "skills", "mac-infra", "assets", "works.relux.mac-infra.pflog-watch.plist")
	rawPlist, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}
	text := string(rawPlist)
	if out, err := exec.Command("/usr/bin/plutil", "-lint", plistPath).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint failed: %v\n%s", err, out)
	}
	// Verify valid XML and critical security keys.
	var doc any
	if err := xml.Unmarshal(rawPlist, &doc); err != nil {
		t.Fatalf("xml.Unmarshal plist: %v", err)
	}
	for _, mustContain := range []string{
		"<string>works.relux.mac-infra.pflog-watch</string>",
		"<string>/Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch/mac-pflog-watch</string>",
		"<string>--out-dir</string>",
		"<string>/private/var/log</string>",
		"<string>--tun-rate-per-sec</string>",
		"<string>20</string>",
		"<string>--other-rate-per-sec</string>",
		"<string>40</string>",
		"<key>UserName</key>",
		"<string>root</string>",
		"<key>GroupName</key>",
		"<string>wheel</string>",
		"<key>Umask</key>",
		"<integer>23</integer>",
		"<key>ProcessType</key>",
		"<string>Standard</string>",
	} {
		if !strings.Contains(text, mustContain) {
			t.Fatalf("plist missing required snippet: %s", mustContain)
		}
	}
	for _, mustNotContain := range []string{"<key>StandardOutPath</key>", "<key>StandardErrorPath</key>", "<string>Background</string>"} {
		if strings.Contains(text, mustNotContain) {
			t.Fatalf("plist contains forbidden key/value: %s", mustNotContain)
		}
	}

	// Verify cutover & rollback scripts syntax + ancestor/ACL/codesign/pflog0 parity.
	for _, tc := range []struct {
		rel  string
		want []string
	}{
		{
			rel: filepath.Join("scripts", "pflog-watch-cutover.sh"),
			want: []string{
				`verify_trusted_dir "/"`,
				`verify_trusted_dir "/Library"`,
				`verify_trusted_dir "/Library/PrivilegedHelperTools" 1`,
				`verify_trusted_dir "/Library/LaunchDaemons"`,
				`verify_trusted_dir "$HELPER_PARENT"`,
				`verify_trusted_dir "$HELPER_DIR"`,
				`verify_trusted_file "$BIN_TMP"`,
				`verify_codesign "$BIN_TMP"`,
				`verify_trusted_file "$PLIST_TMP"`,
				`/sbin/ifconfig pflog0 create`,
				`/sbin/ifconfig pflog0 up`,
				`plutil -lint`,
			},
		},
		{
			rel: filepath.Join("scripts", "pflog-watch-rollback.sh"),
			want: []string{
				`verify_trusted_dir "/"`,
				`verify_trusted_dir "/Library"`,
				`verify_trusted_dir "/Library/PrivilegedHelperTools" 1`,
				`verify_trusted_dir "/Library/LaunchDaemons"`,
				`verify_trusted_dir "$HELPER_PARENT"`,
				`verify_trusted_dir "$HELPER_DIR"`,
				`verify_trusted_file "$BAK_BIN"`,
				`verify_codesign "$BAK_BIN"`,
				`verify_trusted_file "$BAK_PLIST"`,
				`plutil -lint "$BAK_PLIST"`,
				`--expected-bak-sha256`,
				`--expected-bak-plist-sha256`,
			},
		},
	} {
		full := filepath.Join(repoRoot, tc.rel)
		if out, err := exec.Command("/bin/bash", "-n", full).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", tc.rel, err, out)
		}
		b, err := os.ReadFile(full)
		if err != nil {
			t.Fatalf("read %s: %v", tc.rel, err)
		}
		s := string(b)
		for _, w := range tc.want {
			if !strings.Contains(s, w) {
				t.Fatalf("%s missing required security check: %s", tc.rel, w)
			}
		}
	}
}

func TestZeroExternalRuntimeSurface(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	dirs := []string{
		filepath.Join(repoRoot, "cmd", "mac-pflog-watch"),
		filepath.Join(repoRoot, "internal", "security", "pflogwatch"),
	}
	forbidden := []string{"sanctuary", "haligward", "os/exec", "tcpdump", "sh -c", "voxloom"}
	for _, d := range dirs {
		err := filepath.WalkDir(d, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return rErr
			}
			lower := strings.ToLower(string(raw))
			for _, bad := range forbidden {
				if strings.Contains(lower, bad) {
					t.Errorf("production file %s references forbidden runtime dependency %q", path, bad)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", d, err)
		}
	}
}
