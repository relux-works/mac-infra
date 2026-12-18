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
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

func extractVerifierBlock(t *testing.T, scriptPath string) string {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	var lines []string
	inBlock := false
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.Contains(ln, "sudo /bin/bash -euo pipefail -c '") {
			inBlock = true
			continue
		}
		if inBlock {
			if strings.Contains(ln, "' _ /ABS/REPO/") {
				break
			}
			lines = append(lines, strings.TrimPrefix(ln, "#"))
		}
	}
	if len(lines) == 0 {
		t.Fatalf("failed to extract pre-elevation verifier block from %s", scriptPath)
	}
	return strings.Join(lines, "\n")
}

func TestCLIFlagsValidationExitCodesAndErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mac-pflog-watch ") {
		t.Fatalf("version got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mac-pflog-watch run") {
		t.Fatalf("help got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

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

	openBPF = func(string, time.Duration) (pflogwatch.BPFReader, error) { return stubBPF{}, nil }
	runLoop = func(context.Context, pflogwatch.Config, pflogwatch.BPFReader, *pflogwatch.RotatingWriter, func() time.Time) error {
		return nil
	}
	errBuf.Reset()
	if code := run([]string{"run", "--out-dir", dir, "--group", ""}, &out, &errBuf); code != 0 {
		t.Fatalf("stub run got code=%d stderr=%q, want 0", code, errBuf.String())
	}
}

func sandboxScript(t *testing.T, srcPath, dstPath, rootDir, stubBinDir string) string {
	t.Helper()
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read %s: %v", srcPath, err)
	}
	uid := strconv.Itoa(os.Geteuid())
	gid := strconv.Itoa(os.Getegid())

	s := string(raw)
	repls := []struct{ old, new string }{
		{`"/Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch"`, fmt.Sprintf(`"%s/Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch"`, rootDir)},
		{`"/Library/PrivilegedHelperTools/works.relux.mac-infra"`, fmt.Sprintf(`"%s/Library/PrivilegedHelperTools/works.relux.mac-infra"`, rootDir)},
		{`"/Library/LaunchDaemons/${LABEL}.plist"`, fmt.Sprintf(`"%s/Library/LaunchDaemons/${LABEL}.plist"`, rootDir)},
		{`"/Library/LaunchDaemons/.${LABEL}.plist.stage.XXXXXX"`, fmt.Sprintf(`"%s/Library/LaunchDaemons/.${LABEL}.plist.stage.XXXXXX"`, rootDir)},
		{`"/private/var/log"`, fmt.Sprintf(`"%s/private/var/log"`, rootDir)},
		{`verify_trusted_dir "/" 0`, fmt.Sprintf(`verify_trusted_dir "%s" 0`, rootDir)},
		{`verify_trusted_dir "/Library" 0`, fmt.Sprintf(`verify_trusted_dir "%s/Library" 0`, rootDir)},
		{`verify_trusted_dir "/Library/PrivilegedHelperTools" 1`, fmt.Sprintf(`verify_trusted_dir "%s/Library/PrivilegedHelperTools" 1`, rootDir)},
		{`verify_trusted_dir "/Library/LaunchDaemons" 0`, fmt.Sprintf(`verify_trusted_dir "%s/Library/LaunchDaemons" 0`, rootDir)},
		{`verify_trusted_dir "/private" 0`, fmt.Sprintf(`verify_trusted_dir "%s/private" 0`, rootDir)},
		{`verify_trusted_dir "/private/var" 0`, fmt.Sprintf(`verify_trusted_dir "%s/private/var" 0`, rootDir)},
		{`verify_trusted_dir "/private/var/log" 0`, fmt.Sprintf(`verify_trusted_dir "%s/private/var/log" 0`, rootDir)},
		{`[[ "$(/usr/bin/id -u)" -eq 0 ]]`, fmt.Sprintf(`[[ "$(/usr/bin/id -u)" -eq %s ]]`, uid)},
		{`[[ "$uid" == "0" && "$gid" == "0" ]]`, fmt.Sprintf(`[[ "$uid" == "%s" && "$gid" == "%s" ]]`, uid, gid)},
		{`[[ "$uid" == "0" && "$gid" == "0" && "$nlink" == "1" && "$mode" == "$want_mode" ]]`, fmt.Sprintf(`[[ "$uid" == "%s" && "$gid" == "%s" && "$nlink" == "1" && "$mode" == "$want_mode" ]]`, uid, gid)},
		{`/usr/sbin/chown root:wheel`, `/usr/bin/true`},
		{`/usr/bin/codesign`, filepath.Join(stubBinDir, "codesign")},
		{`/sbin/ifconfig`, filepath.Join(stubBinDir, "ifconfig")},
		{`/bin/launchctl`, filepath.Join(stubBinDir, "launchctl")},
	}
	for _, r := range repls {
		s = strings.ReplaceAll(s, r.old, r.new)
	}
	if err := os.WriteFile(dstPath, []byte(s), 0o700); err != nil {
		t.Fatalf("write sandbox script %s: %v", dstPath, err)
	}
	return sha256HexFile(t, dstPath)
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

	// 1. Static syntax, pinned #!/bin/bash + PATH, no direct sudo usage, ancestor checks,
	//    pre-bootout validation ordering, and standalone ensure_pflog0_up before launchctl bootstrap.
	for _, p := range []string{cutoverPath, rollbackPath} {
		if out, err := exec.Command("/bin/bash", "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", p, err, out)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		s := string(b)
		if !strings.HasPrefix(s, "#!/bin/bash\n") {
			t.Fatalf("%s must pin #!/bin/bash shebang (not /usr/bin/env bash)", p)
		}
		if !strings.Contains(s, `export PATH="/usr/sbin:/usr/bin:/sbin:/bin"`) {
			t.Fatalf("%s must pin system PATH", p)
		}
		if strings.Contains(s, `sudo ${CANONICAL_SCRIPT}`) {
			t.Fatalf("%s must NOT document direct sudo ${CANONICAL_SCRIPT} elevation", p)
		}
		for _, anc := range []string{
			`verify_trusted_dir "/" 0`,
			`verify_trusted_dir "/Library" 0`,
			`verify_trusted_dir "/Library/PrivilegedHelperTools" 1`,
			`verify_trusted_dir "/Library/LaunchDaemons" 0`,
			`verify_trusted_dir "$HELPER_PARENT" 0`,
			`verify_trusted_dir "$HELPER_DIR" 0`,
			`verify_trusted_file "$CANONICAL_SCRIPT" "700" "$EXPECTED_SCRIPT_SHA"`,
		} {
			if !strings.Contains(s, anc) {
				t.Fatalf("%s missing required ancestor/script verification: %s", p, anc)
			}
		}
		defIdx := strings.Index(s, "ensure_pflog0_up()")
		bootIdx := strings.Index(s, `/bin/launchctl bootstrap`)
		if defIdx < 0 || bootIdx < 0 {
			t.Fatalf("%s missing ensure_pflog0_up() or launchctl bootstrap", p)
		}
		afterDef := s[defIdx+len("ensure_pflog0_up()"):bootIdx]
		if !strings.Contains(afterDef, "\nensure_pflog0_up\n") && !strings.Contains(afterDef, "\n  ensure_pflog0_up\n") {
			t.Fatalf("%s does not invoke ensure_pflog0_up strictly before launchctl bootstrap", p)
		}
	}

	// Verify rollback checks backup binary, codesign, backup plist, and plutil -lint STRICTLY BEFORE launchctl bootout!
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
		`verify_trusted_file "$BAK_BIN" "755" "$EXPECTED_BAK_BIN_SHA"`,
		`verify_codesign "$BAK_BIN"`,
		`verify_trusted_file "$BAK_PLIST" "644" "$EXPECTED_BAK_PLIST_SHA"`,
		`/usr/bin/plutil -lint "$BAK_PLIST"`,
	} {
		idx := strings.Index(restoreBody, preCheck)
		if idx < 0 || bootoutIdx < 0 || idx > bootoutIdx {
			t.Fatalf("rollback check %q (idx=%d) must occur BEFORE launchctl bootout (idx=%d)", preCheck, idx, bootoutIdx)
		}
	}

	// 2. Live negative provenance execution tests on REAL tracked scripts (unprivileged).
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
			var exitErr *exec.ExitError

			out, runErr := exec.Command("/bin/bash", append([]string{tc.srcPath}, tc.extraArgs...)...).CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("%s missing script sha got err=%v out=%s, want exit 2", tc.name, runErr, out)
			}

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
			out, runErr = exec.Command("/bin/bash", append([]string{tmpCopy, "--expected-script-sha256", realSHA}, tc.extraArgs...)...).CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 || !strings.Contains(string(out), "refusing mutable temporary script path") {
				t.Fatalf("%s /tmp execution got err=%v out=%s, want exit 2 mutable tmp refusal", tc.name, runErr, out)
			}
			out, runErr = exec.Command("/bin/bash", append([]string{"/" + tmpCopy, "--expected-script-sha256", realSHA}, tc.extraArgs...)...).CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 || !strings.Contains(string(out), "refusing non-canonical script path") {
				t.Fatalf("%s repeated-slash //tmp got err=%v out=%s, want exit 2 non-canonical refusal", tc.name, runErr, out)
			}

			relCmd := exec.Command("/bin/bash", append([]string{filepath.Join("scripts", filepath.Base(tc.srcPath)), "--expected-script-sha256", realSHA}, tc.extraArgs...)...)
			relCmd.Dir = repoRoot
			out, runErr = relCmd.CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 || !strings.Contains(string(out), "refusing non-canonical script path") {
				t.Fatalf("%s relative path got err=%v out=%s, want exit 2 non-canonical refusal", tc.name, runErr, out)
			}

			nonTmpCopy := filepath.Join(t.TempDir(), filepath.Base(tc.srcPath))
			if err := os.WriteFile(nonTmpCopy, raw, 0o700); err != nil {
				t.Fatalf("write non-tmp copy: %v", err)
			}

			wrongSHA := badHex
			if wrongSHA == realSHA {
				wrongSHA = strings.Repeat("c", 64)
			}
			out, runErr = exec.Command("/bin/bash", append([]string{nonTmpCopy, "--expected-script-sha256", wrongSHA}, tc.extraArgs...)...).CombinedOutput()
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(string(out), "script SHA-256 mismatch") {
				t.Fatalf("%s bad sha got err=%v out=%s, want exit 1 SHA-256 mismatch", tc.name, runErr, out)
			}

			if os.Geteuid() != 0 {
				out, runErr = exec.Command("/bin/bash", append([]string{nonTmpCopy, "--expected-script-sha256", realSHA}, tc.extraArgs...)...).CombinedOutput()
				if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(string(out), "must run as root") {
					t.Fatalf("%s non-root got err=%v out=%s, want exit 1 root refusal", tc.name, runErr, out)
				}
			}
		})
	}

	// 3. Isolated execution fixture for BOTH extracted SIP pre-elevation verifier headers:
	//    enforces byte-identical verifier bodies, $DST canonical binding, symlink/digest refusal
	//    with zero destination/exec side effects, and independent 0700 stat + SHA-256 check on success.
	t.Run("isolated_pre_elevation_verifier", func(t *testing.T) {
		cutBlock := extractVerifierBlock(t, cutoverPath)
		rbBlock := extractVerifierBlock(t, rollbackPath)
		if cutBlock != rbBlock {
			t.Fatalf("cutover and rollback pre-elevation verifier headers diverged")
		}

		uid := strconv.Itoa(os.Geteuid())
		gid := strconv.Itoa(os.Getegid())

		for _, tc := range []struct {
			label   string
			block   string
			dstName string
		}{
			{"cutover_header", cutBlock, "pflog-watch-cutover.sh"},
			{"rollback_header", rbBlock, "pflog-watch-rollback.sh"},
		} {
			t.Run(tc.label, func(t *testing.T) {
				base := t.TempDir()
				sbRoot := filepath.Join(base, "sbroot")
				for _, rel := range []string{"Library/PrivilegedHelperTools", "Library/LaunchDaemons", "private/var/log"} {
					if err := os.MkdirAll(filepath.Join(sbRoot, rel), 0o755); err != nil {
						t.Fatalf("mkdir %s: %v", rel, err)
					}
				}
				_ = os.Chmod(filepath.Join(sbRoot, "Library/PrivilegedHelperTools"), os.ModeSticky|0o755)
				srcScript := filepath.Join(base, "src.sh")
				execLog := filepath.Join(base, "exec.log")
				payload := fmt.Sprintf("#!/bin/bash\necho \"EXECUTED:$0:$*\" > %q\n", execLog)
				if err := os.WriteFile(srcScript, []byte(payload), 0o600); err != nil {
					t.Fatalf("write src: %v", err)
				}
				goodSHA := sha256HexFile(t, srcScript)
				dstScript := filepath.Join(sbRoot, "Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch", tc.dstName)
				badDstScript := filepath.Join(sbRoot, "Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch/unapproved.sh")

				verifier := "set -euo pipefail\n" + tc.block
				for _, r := range []struct{ old, new string }{
					{`for d in / /Library /Library/LaunchDaemons /private /private/var /private/var/log; do`, fmt.Sprintf(`for d in %s %s/Library %s/Library/LaunchDaemons %s/private %s/private/var %s/private/var/log; do`, sbRoot, sbRoot, sbRoot, sbRoot, sbRoot, sbRoot)},
					{`/Library/PrivilegedHelperTools`, filepath.Join(sbRoot, "Library/PrivilegedHelperTools")},
					{`/usr/bin/install -d -o root -g wheel -m 0755`, `/bin/mkdir -m 0755`},
					{`/usr/sbin/chown root:wheel "$TMP"`, `/usr/bin/true`},
					{`"0:0"`, fmt.Sprintf(`"%s:%s"`, uid, gid)},
					{`"0:0:700:1"`, fmt.Sprintf(`"%s:%s:700:1"`, uid, gid)},
				} {
					verifier = strings.ReplaceAll(verifier, r.old, r.new)
				}

				// (a) Non-canonical $DST MUST fail before staging/exec, leaving destination & execLog absent!
				if out, err := exec.Command("/bin/bash", "-euo", "pipefail", "-c", verifier, "_", srcScript, badDstScript, goodSHA).CombinedOutput(); err == nil {
					t.Fatalf("non-canonical $DST unexpectedly succeeded: %s", out)
				}
				if _, err := os.Lstat(badDstScript); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("non-canonical $DST created destination file")
				}
				if _, err := os.Lstat(execLog); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("non-canonical $DST executed script")
				}

				// (b) Bad digest MUST fail before mv/exec, leaving destination & execLog absent!
				if out, err := exec.Command("/bin/bash", "-euo", "pipefail", "-c", verifier, "_", srcScript, dstScript, badHex, "--arg1").CombinedOutput(); err == nil {
					t.Fatalf("bad digest unexpectedly succeeded: %s", out)
				}
				if _, err := os.Lstat(dstScript); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("bad digest left destination file installed")
				}
				if _, err := os.Lstat(execLog); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("bad digest executed target script")
				}

				// (c) Symlink source MUST fail before mv/exec, leaving destination & execLog absent!
				symSrc := filepath.Join(base, "sym.sh")
				if err := os.Symlink(srcScript, symSrc); err != nil {
					t.Fatalf("symlink: %v", err)
				}
				if out, err := exec.Command("/bin/bash", "-euo", "pipefail", "-c", verifier, "_", symSrc, dstScript, goodSHA).CombinedOutput(); err == nil {
					t.Fatalf("symlink source unexpectedly succeeded: %s", out)
				}
				if _, err := os.Lstat(dstScript); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("symlink source left destination file installed")
				}
				if _, err := os.Lstat(execLog); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("symlink source executed target script")
				}

				// (d) Valid canonical $DST + digest installs 0700 non-symlink copy with exact SHA-256 and execs it!
				if out, err := exec.Command("/bin/bash", "-euo", "pipefail", "-c", verifier, "_", srcScript, dstScript, goodSHA, "--ok").CombinedOutput(); err != nil {
					t.Fatalf("valid verifier failed: %v\n%s", err, out)
				}
				fi, err := os.Lstat(dstScript)
				if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o700 {
					t.Fatalf("installed verifier target custody mismatch: err=%v mode=%v", err, fi.Mode())
				}
				if gotSHA := sha256HexFile(t, dstScript); gotSHA != goodSHA {
					t.Fatalf("installed verifier target sha=%s, want %s", gotSHA, goodSHA)
				}
				gotLog, err := os.ReadFile(execLog)
				if err != nil || !strings.Contains(string(gotLog), fmt.Sprintf("EXECUTED:%s:--expected-script-sha256 %s --ok", dstScript, goodSHA)) {
					t.Fatalf("exec log mismatch: err=%v log=%q", err, gotLog)
				}
			})
		}
	})

	// 4. Isolated state-machine execution tests for distinct versioned binary+plist pairs,
	//    repeat-cutover preservation of BOTH original backups, all 4 partial-install combinations
	//    (with and without existing backups), and all 4 independent pre-bootout rollback failures!
	t.Run("isolated_cutover_and_rollback_state_machine", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "root")
		stubBin := filepath.Join(t.TempDir(), "stubs")
		traceFile := filepath.Join(t.TempDir(), "trace.log")
		pflogModeFile := filepath.Join(t.TempDir(), "pflog_mode")
		codesignModeFile := filepath.Join(t.TempDir(), "codesign_mode")
		_ = os.WriteFile(pflogModeFile, []byte("UP"), 0o600)
		_ = os.WriteFile(codesignModeFile, []byte("OK"), 0o600)

		for _, rel := range []string{
			"Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch",
			"Library/LaunchDaemons",
			"private/var/log",
		} {
			if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
		}
		if err := os.Chmod(filepath.Join(root, "Library/PrivilegedHelperTools"), os.ModeSticky|0o755); err != nil {
			t.Fatalf("chmod sticky: %v", err)
		}
		if err := os.MkdirAll(stubBin, 0o755); err != nil {
			t.Fatalf("mkdir stubs: %v", err)
		}

		codesignStub := fmt.Sprintf("#!/bin/bash\nmode=$(cat %q)\nif [[ \"$mode\" != \"OK\" ]]; then echo 'codesign failed' >&2; exit 1; fi\nif [[ \"$1\" == \"-dvvv\" ]]; then echo 'Identifier=works.relux.mac-pflog-watch' >&2; fi\nexit 0\n", codesignModeFile)
		ifconfigStub := fmt.Sprintf("#!/bin/bash\necho \"ifconfig $*\" >> %q\nif [[ \"$#\" -eq 1 && \"$1\" == \"pflog0\" ]]; then\n  mode=$(cat %q)\n  if [[ \"$mode\" == \"UP\" ]]; then echo 'pflog0: flags=41<UP,RUNNING> mtu 33152'; else echo 'pflog0: flags=0<> mtu 33152'; fi\nfi\nexit 0\n", traceFile, pflogModeFile)
		launchctlStub := fmt.Sprintf("#!/bin/bash\necho \"launchctl $*\" >> %q\nexit 0\n", traceFile)
		for name, body := range map[string]string{
			"codesign":  codesignStub,
			"ifconfig":  ifconfigStub,
			"launchctl": launchctlStub,
		} {
			if err := os.WriteFile(filepath.Join(stubBin, name), []byte(body), 0o755); err != nil {
				t.Fatalf("write stub %s: %v", name, err)
			}
		}

		helperDir := filepath.Join(root, "Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch")
		launchDir := filepath.Join(root, "Library/LaunchDaemons")
		liveBin := filepath.Join(helperDir, "mac-pflog-watch")
		livePlist := filepath.Join(launchDir, "works.relux.mac-infra.pflog-watch.plist")
		bakBin := liveBin + ".pre-dir187.bak"
		bakPlist := livePlist + ".pre-dir187.bak"

		sbCutover := filepath.Join(helperDir, "pflog-watch-cutover.sh")
		sbRollback := filepath.Join(helperDir, "pflog-watch-rollback.sh")
		cutSHA := sandboxScript(t, cutoverPath, sbCutover, root, stubBin)
		rbSHA := sandboxScript(t, rollbackPath, sbRollback, root, stubBin)

		// Build 3 distinct binaries AND 3 distinct valid plists (passing real plutil -lint).
		artDir := t.TempDir()
		binV1 := filepath.Join(artDir, "bin-v1")
		binV2 := filepath.Join(artDir, "bin-v2")
		binV3 := filepath.Join(artDir, "bin-v3")
		_ = os.WriteFile(binV1, []byte("binary-version-1\n"), 0o755)
		_ = os.WriteFile(binV2, []byte("binary-version-2\n"), 0o755)
		_ = os.WriteFile(binV3, []byte("binary-version-3\n"), 0o755)
		shaV1, shaV2, shaV3 := sha256HexFile(t, binV1), sha256HexFile(t, binV2), sha256HexFile(t, binV3)

		plistV1 := filepath.Join(artDir, "plist-v1.plist")
		plistV2 := filepath.Join(artDir, "plist-v2.plist")
		plistV3 := filepath.Join(artDir, "plist-v3.plist")
		_ = os.WriteFile(plistV1, []byte(strings.Replace(text, "<string>30s</string>", "<string>31s</string>", 1)), 0o644)
		_ = os.WriteFile(plistV2, []byte(strings.Replace(text, "<string>30s</string>", "<string>32s</string>", 1)), 0o644)
		_ = os.WriteFile(plistV3, []byte(strings.Replace(text, "<string>30s</string>", "<string>33s</string>", 1)), 0o644)
		shaP1, shaP2, shaP3 := sha256HexFile(t, plistV1), sha256HexFile(t, plistV2), sha256HexFile(t, plistV3)

		runCut := func(bin, bsha, pl, psha string) (string, error) {
			_ = os.WriteFile(traceFile, nil, 0o600)
			out, err := exec.Command(sbCutover,
				"--expected-script-sha256", cutSHA,
				"--binary", bin, "--expected-sha256", bsha,
				"--plist", pl, "--expected-plist-sha256", psha,
			).CombinedOutput()
			return string(out), err
		}

		// (a) Fresh cutover #1 (v1 + plistV1): ensure_pflog0_up runs BEFORE launchctl bootstrap.
		if out, err := runCut(binV1, shaV1, plistV1, shaP1); err != nil {
			t.Fatalf("cutover #1 failed: %v\n%s", err, out)
		}
		tr1Bytes, _ := os.ReadFile(traceFile)
		tr1 := string(tr1Bytes)
		if idxUp, idxBoot := strings.Index(tr1, "ifconfig pflog0 up"), strings.Index(tr1, "launchctl bootstrap"); idxUp < 0 || idxBoot < 0 || idxUp > idxBoot {
			t.Fatalf("cutover #1 did not invoke ifconfig pflog0 up before launchctl bootstrap:\n%s", tr1)
		}

		// (b) Cutover #2 (v2 + plistV2): creates .pre-dir187.bak pair from v1 + plistV1.
		if out, err := runCut(binV2, shaV2, plistV2, shaP2); err != nil {
			t.Fatalf("cutover #2 failed: %v\n%s", err, out)
		}
		if gotB, gotP := sha256HexFile(t, bakBin), sha256HexFile(t, bakPlist); gotB != shaV1 || gotP != shaP1 {
			t.Fatalf("cutover #2 backup pair mismatch: bin=%s want %s, plist=%s want %s", gotB, shaV1, gotP, shaP1)
		}

		// (c) Cutover #3 (repeat cutover to v3 + plistV3): MUST preserve BOTH original v1 binary AND plistV1 backups!
		out3, err := runCut(binV3, shaV3, plistV3, shaP3)
		if err != nil || !strings.Contains(out3, "PRESERVING_EXISTING_PRE_DIR187_BACKUP") {
			t.Fatalf("cutover #3 repeat failed: err=%v out=%s", err, out3)
		}
		if gotB, gotP := sha256HexFile(t, bakBin), sha256HexFile(t, bakPlist); gotB != shaV1 || gotP != shaP1 {
			t.Fatalf("repeat cutover clobbered original backup pair: bin=%s want %s, plist=%s want %s", gotB, shaV1, gotP, shaP1)
		}

		// (d) Partial pre-existing install WITH existing backup pair: BOTH missing-live directions MUST fail closed!
		savedLiveBin, _ := os.ReadFile(liveBin)
		savedLivePlist, _ := os.ReadFile(livePlist)
		// (d1) Missing live plist, live binary + backup pair present
		_ = os.Remove(livePlist)
		if out, err := runCut(binV3, shaV3, plistV3, shaP3); err == nil {
			t.Fatalf("partial install (missing live plist, backup pair present) unexpectedly succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl") {
			t.Fatalf("partial install (d1) touched launchctl:\n%s", tr)
		}
		_ = os.WriteFile(livePlist, savedLivePlist, 0o644)
		// (d2) Missing live binary, live plist + backup pair present
		_ = os.Remove(liveBin)
		if out, err := runCut(binV3, shaV3, plistV3, shaP3); err == nil {
			t.Fatalf("partial install (missing live binary, backup pair present) unexpectedly succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl") {
			t.Fatalf("partial install (d2) touched launchctl:\n%s", tr)
		}
		_ = os.WriteFile(liveBin, savedLiveBin, 0o755)

		// (e) Independent rollback pre-bootout failures (0 launchctl bootout calls in ALL FOUR cases!):
		// (e1) Bad backup binary digest
		_ = os.WriteFile(traceFile, nil, 0o600)
		if out, err := exec.Command(sbRollback, "--expected-script-sha256", rbSHA, "--restore-bak", "--expected-bak-sha256", badHex, "--expected-bak-plist-sha256", shaP1).CombinedOutput(); err == nil {
			t.Fatalf("rollback bad bin sha succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl bootout") {
			t.Fatalf("rollback bad bin sha called bootout:\n%s", tr)
		}
		// (e2) Failing codesign on backup binary
		_ = os.WriteFile(codesignModeFile, []byte("FAIL"), 0o600)
		_ = os.WriteFile(traceFile, nil, 0o600)
		if out, err := exec.Command(sbRollback, "--expected-script-sha256", rbSHA, "--restore-bak", "--expected-bak-sha256", shaV1, "--expected-bak-plist-sha256", shaP1).CombinedOutput(); err == nil {
			t.Fatalf("rollback bad codesign succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl bootout") {
			t.Fatalf("rollback bad codesign called bootout:\n%s", tr)
		}
		_ = os.WriteFile(codesignModeFile, []byte("OK"), 0o600)
		// (e3) Bad backup plist digest
		_ = os.WriteFile(traceFile, nil, 0o600)
		if out, err := exec.Command(sbRollback, "--expected-script-sha256", rbSHA, "--restore-bak", "--expected-bak-sha256", shaV1, "--expected-bak-plist-sha256", badHex).CombinedOutput(); err == nil {
			t.Fatalf("rollback bad plist sha succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl bootout") {
			t.Fatalf("rollback bad plist sha called bootout:\n%s", tr)
		}
		// (e4) Corrupt XML failing plutil -lint (even with matching SHA-256!)
		origBakPlist, _ := os.ReadFile(bakPlist)
		corruptPlist := []byte("<plist><not-closed")
		_ = os.WriteFile(bakPlist, corruptPlist, 0o644)
		corruptSHA := sha256HexFile(t, bakPlist)
		_ = os.WriteFile(traceFile, nil, 0o600)
		if out, err := exec.Command(sbRollback, "--expected-script-sha256", rbSHA, "--restore-bak", "--expected-bak-sha256", shaV1, "--expected-bak-plist-sha256", corruptSHA).CombinedOutput(); err == nil {
			t.Fatalf("rollback plutil-lint failure succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl bootout") {
			t.Fatalf("rollback plutil-lint failure called bootout:\n%s", tr)
		}
		_ = os.WriteFile(bakPlist, origBakPlist, 0o644)

		// (f) Rollback when pflog0 fails to come UP aborts BEFORE launchctl bootstrap.
		_ = os.WriteFile(pflogModeFile, []byte("DOWN"), 0o600)
		_ = os.WriteFile(traceFile, nil, 0o600)
		if out, err := exec.Command(sbRollback, "--expected-script-sha256", rbSHA, "--restore-bak", "--expected-bak-sha256", shaV1, "--expected-bak-plist-sha256", shaP1).CombinedOutput(); err == nil {
			t.Fatalf("rollback with DOWN pflog0 succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl bootstrap") {
			t.Fatalf("rollback called bootstrap despite DOWN pflog0:\n%s", tr)
		}

		// (g) Re-seed and verify full valid rollback restore order: bootout -> ifconfig pflog0 up -> bootstrap,
		//     restoring BOTH binV1 and plistV1!
		_ = os.WriteFile(pflogModeFile, []byte("UP"), 0o600)
		if out, err := runCut(binV2, shaV2, plistV2, shaP2); err != nil {
			t.Fatalf("re-seed cutover failed: %v\n%s", err, out)
		}
		_ = os.WriteFile(traceFile, nil, 0o600)
		if out, err := exec.Command(sbRollback, "--expected-script-sha256", rbSHA, "--restore-bak", "--expected-bak-sha256", shaV1, "--expected-bak-plist-sha256", shaP1).CombinedOutput(); err != nil {
			t.Fatalf("valid rollback restore failed: %v\n%s", err, out)
		}
		trRestBytes, _ := os.ReadFile(traceFile)
		trRest := string(trRestBytes)
		idxBootout := strings.Index(trRest, "launchctl bootout")
		idxUp := strings.Index(trRest, "ifconfig pflog0 up")
		idxBootstrap := strings.Index(trRest, "launchctl bootstrap")
		if idxBootout < 0 || idxUp < 0 || idxBootstrap < 0 || !(idxBootout < idxUp && idxUp < idxBootstrap) {
			t.Fatalf("rollback restore invocation order wrong:\n%s", trRest)
		}
		if gotB, gotP := sha256HexFile(t, liveBin), sha256HexFile(t, livePlist); gotB != shaV1 || gotP != shaP1 {
			t.Fatalf("restored pair mismatch: bin=%s want %s, plist=%s want %s", gotB, shaV1, gotP, shaP1)
		}

		// (h) Partial pre-existing install WITHOUT backup pair: BOTH missing-live directions MUST fail closed!
		savedRestoredBin, _ := os.ReadFile(liveBin)
		savedRestoredPlist, _ := os.ReadFile(livePlist)
		// (h1) Missing live plist, no backup
		_ = os.Remove(livePlist)
		if out, err := runCut(binV3, shaV3, plistV3, shaP3); err == nil {
			t.Fatalf("partial install (missing live plist, no backup) succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl") {
			t.Fatalf("partial install (h1) touched launchctl:\n%s", tr)
		}
		_ = os.WriteFile(livePlist, savedRestoredPlist, 0o644)
		// (h2) Missing live binary, no backup
		_ = os.Remove(liveBin)
		if out, err := runCut(binV3, shaV3, plistV3, shaP3); err == nil {
			t.Fatalf("partial install (missing live binary, no backup) succeeded: %s", out)
		}
		if tr, _ := os.ReadFile(traceFile); strings.Contains(string(tr), "launchctl") {
			t.Fatalf("partial install (h2) touched launchctl:\n%s", tr)
		}
		_ = os.WriteFile(liveBin, savedRestoredBin, 0o755)
	})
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
