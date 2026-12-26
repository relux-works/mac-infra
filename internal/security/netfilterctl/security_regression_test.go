package netfilterctl

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestProtectListRejectsTraversalRelativeDirSpecialBitsAndWriteACL(t *testing.T) {
	root := t.TempDir()
	safeDir := filepath.Join(root, "safe")
	if err := os.Mkdir(safeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(safeDir, "protect.json")
	if err := os.WriteFile(file, []byte(protectJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(safeDir, filepath.Join(root, "sym")); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())

	// Positive control.
	if _, err := loadProtectList("/safe/protect.json", uid, root); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}

	// Negative 1: unclean traversal via symlinked component MUST be refused.
	if _, err := loadProtectList("/sym/../safe/protect.json", uid, root); err == nil {
		t.Fatal("loadProtectList collapsed /sym/../safe/protect.json")
	}

	// Negative 2: relative path MUST be refused.
	if _, err := loadProtectList("safe/protect.json", uid, root); err == nil {
		t.Fatal("loadProtectList accepted relative path")
	}

	// Negative 3: sticky bit on ancestor directory MUST be refused.
	if err := unix.Chmod(safeDir, 0o1755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProtectList("/safe/protect.json", uid, root); err == nil || !strings.Contains(err.Error(), "sticky") {
		t.Fatalf("expected sticky directory refusal, got err=%v", err)
	}
	if err := unix.Chmod(safeDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Negative 4: Darwin extended write ACL on file and ancestor directory MUST be refused.
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("/bin/chmod", "+a", "everyone allow write", file).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a failed on file: %v (%s)", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", file).Run() })
		if _, err := loadProtectList("/safe/protect.json", uid, root); err == nil || !strings.Contains(err.Error(), "ACL") {
			t.Fatalf("expected extended ACL refusal on file, got err=%v", err)
		}
		_ = exec.Command("/bin/chmod", "-N", file).Run()

		if out, err := exec.Command("/bin/chmod", "+a", "everyone allow add_file", safeDir).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a failed on dir: %v (%s)", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", safeDir).Run() })
		if _, err := loadProtectList("/safe/protect.json", uid, root); err == nil || !strings.Contains(err.Error(), "ACL") {
			t.Fatalf("expected extended ACL refusal on directory, got err=%v", err)
		}
		_ = exec.Command("/bin/chmod", "-N", safeDir).Run()
	}
}

func TestProtectListNormalizationSubSecondDurationAndOutcomeJournalFit(t *testing.T) {
	p, j := setup(t)

	// 1. Trailing FQDN dot, uppercase, and unclean/case-variant paths remain protected.
	for _, tg := range []Target{
		{Host: "matrix.relux.works."},
		{Host: "SYNC.MATRIX.RELUX.WORKS.."},
		{App: "/opt/homebrew/Cellar/sing-box/../sing-box/1.13.3/bin/sing-box"},
		{App: "/OPT/HOMEBREW/Cellar/sing-box/1.13.3/bin/sing-box"},
	} {
		if why := p.Protects(tg); why == "" {
			t.Fatalf("target %+v bypassed protect-list", tg)
		}
	}

	// 2. Unclean absolute app path is refused by Request.Validate.
	unclean := Request{Op: "kill", Actor: "a", Reason: "r", Target: Target{App: "/opt/../tmp/evil"}}
	if err := unclean.Validate(); err == nil {
		t.Fatal("unclean target app path accepted by Validate")
	}

	// 3. Sub-second block duration MUST be refused instead of formatting as --for 0.
	subSec := Request{Op: "block", Actor: "a", Reason: "r", Target: Target{Host: "bad.example"}, Duration: 100 * time.Millisecond}
	if err := subSec.Validate(); err == nil {
		t.Fatalf("sub-second duration accepted by Validate (args=%v)", subSec.appArgs())
	}

	// 4. Oversized max-valid block request MUST refuse BEFORE intent or app execution
	//    instead of applying the block and failing block_result journaling (>1024B).
	_ = Execute(context.Background(), Request{Op: "warning", Actor: "a", Reason: "seed"}, ProtectList{}, j, nil, fixedNow)
	maxReq := Request{
		Op: "block", Actor: strings.Repeat("a", 64), Reason: strings.Repeat("r", 120),
		Target:   Target{App: "/" + strings.Repeat("p", 255), Host: strings.Repeat("h", 128), Port: 443},
		Duration: time.Hour,
	}
	app := &fakeApp{out: `{"ok":true,"killed":[],"rule":{"id":"12345678-1234-1234-1234-1234567890123456","expiry":"2026-10-23T02:00:00Z"},"rules":[]}`}
	res := Execute(context.Background(), maxReq, p, j, app.run, fixedNow)
	if len(app.calls) != 0 || res.Intent != nil || res.OK || !strings.Contains(res.Error, "exceed size limit") {
		t.Fatalf("expected upfront refusal before app execution, got res=%+v calls=%d", res, len(app.calls))
	}

	// 5. Realistic block request with a very long extension refusal message
	//    clamps outcome.Action cleanly and journals block_result without error.
	refuseApp := &fakeApp{out: `{"ok":false,"error":"` + strings.Repeat("x", 300) + `","killed":[],"rules":[]}`}
	medReq := Request{
		Op: "block", Actor: "agent", Reason: "rule:policy_unsigned_outbound",
		Target:   Target{App: "/" + strings.Repeat("b", 120), Host: "bad.example", Port: 443},
		Duration: time.Hour,
	}
	res2 := Execute(context.Background(), medReq, p, j, refuseApp.run, fixedNow)
	if res2.OK || res2.Outcome == nil || strings.Contains(res2.Error, "result not journaled") {
		t.Fatalf("long refusal failed outcome journaling: %+v", res2)
	}
}
