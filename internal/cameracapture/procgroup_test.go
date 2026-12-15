//go:build darwin

package cameracapture

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitPIDDead(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if err == syscall.ESRCH {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("process %d survived termination", pid)
}

func TestProcessGroupKillBeforeReapTerminatesGrandchild(t *testing.T) {
	dir := shortTempDir(t)
	pidFile := filepath.Join(dir, "grandchild.pid")
	script := writeExecScript(t, dir, "trap-grandchild", `
trap '' TERM
/bin/sleep 30 &
echo $! > "$1.tmp"
/bin/mv "$1.tmp" "$1"
wait
`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Cancel deterministically ONLY AFTER grandchild PID is written, eliminating startup timing flakes.
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(pidFile); err == nil {
				cancel()
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
	}()

	res, err := RunProcessGroup(ctx, ProcSpec{
		Path:       script,
		Args:       []string{pidFile},
		Env:        BuildSanitizedEnv(nil),
		GraceDelay: 150 * time.Millisecond,
	})
	if err == nil || !res.Canceled {
		t.Fatalf("expected cancellation, res=%+v err=%v", res, err)
	}
	raw, rErr := os.ReadFile(pidFile)
	if rErr != nil {
		t.Fatalf("grandchild pid file missing: %v", rErr)
	}
	gpid, pErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if pErr != nil || gpid <= 0 {
		t.Fatalf("bad grandchild pid %q", string(raw))
	}
	waitPIDDead(t, gpid, 2*time.Second)
}

func TestProcessGroupFinalizesDetachedMemberOnNormalExit(t *testing.T) {
	dir := shortTempDir(t)
	pidFile := filepath.Join(dir, "detached.pid")
	// Leader closes stdout/stderr of background child and exits 0 immediately;
	// RunProcessGroup MUST still SIGKILL remaining members in -pgid before reaping.
	script := writeExecScript(t, dir, "detached-member", `
/bin/sleep 30 </dev/null >/dev/null 2>&1 &
echo $! > "$1"
exit 0
`)
	res, err := RunProcessGroup(context.Background(), ProcSpec{
		Path: script,
		Args: []string{pidFile},
		Env:  BuildSanitizedEnv(nil),
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("expected exit 0, res=%+v err=%v", res, err)
	}
	raw, rErr := os.ReadFile(pidFile)
	if rErr != nil {
		t.Fatalf("detached pid file missing: %v", rErr)
	}
	gpid, pErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if pErr != nil || gpid <= 0 {
		t.Fatalf("bad detached pid %q", string(raw))
	}
	waitPIDDead(t, gpid, 2*time.Second)
}

func TestProcessGroupDrainsOverCapOutputWithoutBlocking(t *testing.T) {
	dir := shortTempDir(t)
	// Emit 192 KiB (> 64 KiB cap) to stdout without blocking.
	script := writeExecScript(t, dir, "noisy", `
/usr/bin/head -c 196608 /dev/zero | /usr/bin/tr '\0' 'A'
exit 0
`)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := RunProcessGroup(ctx, ProcSpec{
		Path:      script,
		Env:       BuildSanitizedEnv(nil),
		MaxStdout: 64 * 1024,
		MaxStderr: 64 * 1024,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("noisy child failed: res=%+v err=%v", res, err)
	}
	if !res.StdoutTruncated || len(res.Stdout) != 64*1024 {
		t.Fatalf("expected truncated=true len=65536, got trunc=%t len=%d", res.StdoutTruncated, len(res.Stdout))
	}
}
