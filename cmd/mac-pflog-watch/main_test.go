//go:build darwin

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

func (stubBPF) BufferSize() int                     { return 4096 }
func (stubBPF) Read([]byte) (int, error)            { return 0, nil }
func (stubBPF) Stats() (pflogwatch.BPFStats, error) { return pflogwatch.BPFStats{}, nil }
func (stubBPF) Close() error                        { return nil }

func sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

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
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs repoRoot: %v", err)
	}
	plistPath := filepath.Join(repoRoot, "agents", "skills", "mac-infra", "assets", "works.relux.mac-infra.pflog-watch.plist")
	rawPlist, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}
	text := string(rawPlist)
	if out, err := exec.Command("/usr/bin/plutil", "-lint", plistPath).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint failed: %v\n%s", err, out)
	}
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

	cutoverPath := filepath.Join(repoRoot, "scripts", "pflog-watch-cutover.sh")
	rollbackPath := filepath.Join(repoRoot, "scripts", "pflog-watch-rollback.sh")
	dummyHex := strings.Repeat("a", 64)
	badHex := strings.Repeat("b", 64)

	// 1. Static syntax, ancestor/ACL/codesign/pflog0 UP parity, repeat-backup preservation, and rollback ordering.
	for _, tc := range []struct {
		path string
		want []string
	}{
		{
			path: cutoverPath,
			want: []string{
				`verify_trusted_dir "/"`,
				`verify_trusted_dir "/Library"`,
				`verify_trusted_dir "/Library/PrivilegedHelperTools" 1`,
				`verify_trusted_dir "/Library/LaunchDaemons"`,
				`verify_trusted_dir "$HELPER_PARENT"`,
				`verify_trusted_dir "$HELPER_DIR"`,
				`verify_trusted_file "$CANONICAL_SCRIPT" "700" "$EXPECTED_SCRIPT_SHA"`,
				`verify_trusted_file "$BIN_TMP"`,
				`verify_codesign "$BIN_TMP"`,
				`verify_trusted_file "$PLIST_TMP"`,
				`PRESERVING_EXISTING_PRE_DIR187_BACKUP`,
				`ensure_pflog0_up`,
				`/sbin/ifconfig pflog0 create`,
				`/sbin/ifconfig pflog0 up`,
				`"<UP,"`,
				`plutil -lint`,
			},
		},
		{
			path: rollbackPath,
			want: []string{
				`verify_trusted_dir "/"`,
				`verify_trusted_dir "/Library"`,
				`verify_trusted_dir "/Library/PrivilegedHelperTools" 1`,
				`verify_trusted_dir "/Library/LaunchDaemons"`,
				`verify_trusted_dir "$HELPER_PARENT"`,
				`verify_trusted_dir "$HELPER_DIR"`,
				`verify_trusted_file "$CANONICAL_SCRIPT" "700" "$EXPECTED_SCRIPT_SHA"`,
				`verify_trusted_file "$BAK_BIN"`,
				`verify_codesign "$BAK_BIN"`,
				`verify_trusted_file "$BAK_PLIST"`,
				`plutil -lint "$BAK_PLIST"`,
				`ensure_pflog0_up`,
				`"<UP,"`,
				`--expected-bak-sha256`,
				`--expected-bak-plist-sha256`,
			},
		},
	} {
		if out, err := exec.Command("/bin/bash", "-n", tc.path).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", tc.path, err, out)
		}
		b, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		s := string(b)
		for _, w := range tc.want {
			if !strings.Contains(s, w) {
				t.Fatalf("%s missing required security check: %s", tc.path, w)
			}
		}
	}

	// Verify rollback validates backup binary, codesign, and plist STRICTLY BEFORE launchctl bootout!
	rbRaw, err := os.ReadFile(rollbackPath)
	if err != nil {
		t.Fatalf("read rollback: %v", err)
	}
	rbStr := string(rbRaw)
	restoreIdx := strings.Index(rbStr, `if [[ "$RESTORE_BAK" == "1" ]]; then`)
	if restoreIdx < 0 {
		t.Fatalf("rollback missing restore branch")
	}
	restoreBody := rbStr[restoreIdx:]
	bootoutIdx := strings.Index(restoreBody, `/bin/launchctl bootout`)
	for _, preCheck := range []string{
		`verify_trusted_file "$BAK_BIN"`,
		`verify_codesign "$BAK_BIN"`,
		`verify_trusted_file "$BAK_PLIST"`,
		`/usr/bin/plutil -lint "$BAK_PLIST"`,
	} {
		idx := strings.Index(restoreBody, preCheck)
		if idx < 0 || bootoutIdx < 0 || idx > bootoutIdx {
			t.Fatalf("rollback check %q (idx=%d) must occur BEFORE launchctl bootout (idx=%d)", preCheck, idx, bootoutIdx)
		}
	}

	// 2. Live negative provenance execution tests on BOTH cutover and rollback scripts (unprivileged):
	//    (a) missing --expected-script-sha256 -> exit 2
	//    (b) copy under /tmp -> refused with exit 2 ("refusing mutable temporary script path")
	//    (c) relative $0 path -> refused with exit 2 ("refusing non-canonical script path")
	//    (d) mismatched --expected-script-sha256 -> refused with exit 1 ("script SHA-256 mismatch")
	//    (e) matching SHA-256 as non-root -> refused with exit 1 ("must run as root")
	for _, tc := range []struct {
		name      string
		srcPath   string
		extraArgs []string
	}{
		{"cutover", cutoverPath, []string{"--binary", "/bin/ls", "--expected-sha256", dummyHex, "--plist", plistPath, "--expected-plist-sha256", dummyHex}},
		{"rollback", rollbackPath, nil},
	} {
		t.Run("provenance_"+tc.name, func(t *testing.T) {
			realSHA := sha256HexFile(t, tc.srcPath)

			// (a) Missing --expected-script-sha256 -> exit 2.
			cmd := exec.Command("/bin/bash", append([]string{tc.srcPath}, tc.extraArgs...)...)
			out, runErr := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("%s missing script sha got err=%v out=%s, want exit 2", tc.name, runErr, out)
			}

			// (b) Copy inside /tmp -> refused with exit 2.
			tmpDir, mkErr := os.MkdirTemp("/tmp", "pflog-prov-test-*")
			if mkErr != nil {
				t.Fatalf("mkdirtemp /tmp: %v", mkErr)
			}
			t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
			tmpCopy := filepath.Join(tmpDir, filepath.Base(tc.srcPath))
			raw, _ := os.ReadFile(tc.srcPath)
			if err := os.WriteFile(tmpCopy, raw, 0o700); err != nil {
				t.Fatalf("write tmp copy: %v", err)
			}
			argsTmp := append([]string{tmpCopy, "--expected-script-sha256", realSHA}, tc.extraArgs...)
			out, runErr = exec.Command("/bin/bash", argsTmp...).CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 || !strings.Contains(string(out), "refusing mutable temporary script path") {
				t.Fatalf("%s /tmp execution got err=%v out=%s, want exit 2 mutable tmp refusal", tc.name, runErr, out)
			}

			// (c) Relative $0 path -> refused with exit 2.
			relCmd := exec.Command("/bin/bash", append([]string{filepath.Join("scripts", filepath.Base(tc.srcPath)), "--expected-script-sha256", realSHA}, tc.extraArgs...)...)
			relCmd.Dir = repoRoot
			out, runErr = relCmd.CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 || !strings.Contains(string(out), "refusing non-canonical script path") {
				t.Fatalf("%s relative path got err=%v out=%s, want exit 2 non-canonical refusal", tc.name, runErr, out)
			}

			// Copy into t.TempDir() (/var/folders/... on macOS, outside /tmp) so bad-SHA and non-root checks
			// run identically even when the test repo itself is staged under /tmp on a build host.
			nonTmpCopy := filepath.Join(t.TempDir(), filepath.Base(tc.srcPath))
			if err := os.WriteFile(nonTmpCopy, raw, 0o700); err != nil {
				t.Fatalf("write non-tmp copy: %v", err)
			}

			// (d) Wrong --expected-script-sha256 -> refused with exit 1.
			wrongSHA := badHex
			if wrongSHA == realSHA {
				wrongSHA = strings.Repeat("c", 64)
			}
			argsBad := append([]string{nonTmpCopy, "--expected-script-sha256", wrongSHA}, tc.extraArgs...)
			out, runErr = exec.Command("/bin/bash", argsBad...).CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(string(out), "script SHA-256 mismatch") {
				t.Fatalf("%s bad sha got err=%v out=%s, want exit 1 SHA-256 mismatch", tc.name, runErr, out)
			}

			// (e) Valid absolute path + matching SHA-256 as non-root -> refused with exit 1 ("must run as root").
			if os.Geteuid() != 0 {
				argsOK := append([]string{nonTmpCopy, "--expected-script-sha256", realSHA}, tc.extraArgs...)
				out, runErr = exec.Command("/bin/bash", argsOK...).CombinedOutput()
				if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(string(out), "must run as root") {
					t.Fatalf("%s non-root got err=%v out=%s, want exit 1 root refusal", tc.name, runErr, out)
				}
			}
		})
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
