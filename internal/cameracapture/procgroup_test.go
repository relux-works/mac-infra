//go:build darwin

package cameracapture

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
		deadline := time.Now().Add(12 * time.Second)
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

func TestProcessGroupExactKillBeforeReapOrderingAndKqueueFailure(t *testing.T) {
	origKQ := kqueueOpenFn
	origKev := keventFn
	origKill := procKillFn
	origWait := procWaitFn
	t.Cleanup(func() {
		kqueueOpenFn = origKQ
		keventFn = origKev
		procKillFn = origKill
		procWaitFn = origWait
	})

	// 1. Prove exact ordering: kill(-pgid, SIGTERM) and kill(-pgid, SIGKILL)
	// MUST occur strictly BEFORE the single cmd.Wait() reap!
	var mu sync.Mutex
	var events []string
	procKillFn = func(pid int, sig syscall.Signal) error {
		mu.Lock()
		if pid < 0 {
			events = append(events, "kill:"+sig.String())
		}
		mu.Unlock()
		return origKill(pid, sig)
	}
	procWaitFn = func(cmd *exec.Cmd) error {
		mu.Lock()
		events = append(events, "wait")
		mu.Unlock()
		return origWait(cmd)
	}

	dir := shortTempDir(t)
	pidFile := filepath.Join(dir, "gc-order.pid")
	script := writeExecScript(t, dir, "trap-order", `
trap '' TERM
/bin/sleep 30 &
echo $! > "$1.tmp"
/bin/mv "$1.tmp" "$1"
wait
`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(pidFile); err == nil {
				cancel()
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
	}()
	if _, err := RunProcessGroup(ctx, ProcSpec{
		Path:       script,
		Args:       []string{pidFile},
		Env:        BuildSanitizedEnv(nil),
		GraceDelay: 100 * time.Millisecond,
	}); err == nil {
		t.Fatal("expected cancellation error")
	}
	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	if len(gotEvents) != 3 || gotEvents[0] != "kill:terminated" || gotEvents[1] != "kill:killed" || gotEvents[2] != "wait" {
		t.Fatalf("unexpected kill/reap ordering: %v (want [kill:terminated kill:killed wait])", gotEvents)
	}

	// 2. Post-start kqueue() creation failure MUST kill(-pgid, SIGTERM), kill(-pgid, SIGKILL), then wait.
	mu.Lock()
	events = nil
	mu.Unlock()
	kqueueOpenFn = func() (int, error) {
		return -1, unix.EMFILE
	}
	pidFile2 := filepath.Join(dir, "gc-kqfail.pid")
	res2, err2 := RunProcessGroup(context.Background(), ProcSpec{
		Path:       script,
		Args:       []string{pidFile2},
		Env:        BuildSanitizedEnv(nil),
		GraceDelay: 50 * time.Millisecond,
	})
	if !errors.Is(err2, unix.EMFILE) || !res2.Canceled {
		t.Fatalf("expected EMFILE setup failure, got res=%+v err=%v", res2, err2)
	}
	mu.Lock()
	gotEvents2 := append([]string(nil), events...)
	mu.Unlock()
	if len(gotEvents2) != 3 || gotEvents2[0] != "kill:terminated" || gotEvents2[1] != "kill:killed" || gotEvents2[2] != "wait" {
		t.Fatalf("kqueue failure ordering mismatch: %v", gotEvents2)
	}

	// 3a. Post-start kevent() failure on wakeup pipe registration.
	kqueueOpenFn = origKQ
	keventFn = func(kq int, changes, evs []unix.Kevent_t, ts *unix.Timespec) (int, error) {
		return 0, unix.EINVAL
	}
	mu.Lock()
	events = nil
	mu.Unlock()
	res3, err3 := RunProcessGroup(context.Background(), ProcSpec{
		Path:       script,
		Args:       []string{filepath.Join(dir, "gc-kevfail-wake.pid")},
		Env:        BuildSanitizedEnv(nil),
		GraceDelay: 50 * time.Millisecond,
	})
	if !errors.Is(err3, unix.EINVAL) || !res3.Canceled {
		t.Fatalf("expected EINVAL wakeup kevent failure, got res=%+v err=%v", res3, err3)
	}
	mu.Lock()
	gotEvents3 := append([]string(nil), events...)
	mu.Unlock()
	if len(gotEvents3) != 3 || gotEvents3[0] != "kill:terminated" || gotEvents3[1] != "kill:killed" || gotEvents3[2] != "wait" {
		t.Fatalf("wakeup kevent failure ordering mismatch: %v", gotEvents3)
	}

	// 3b. Post-start kevent() failure specifically on EVFILT_PROC registration (wakeup succeeds, proc fails).
	keventFn = func(kq int, changes, evs []unix.Kevent_t, ts *unix.Timespec) (int, error) {
		for _, ch := range changes {
			if ch.Filter == unix.EVFILT_PROC {
				return 0, unix.ENOMEM
			}
		}
		return origKev(kq, changes, evs, ts)
	}
	mu.Lock()
	events = nil
	mu.Unlock()
	pidFile4 := filepath.Join(dir, "gc-kevfail-proc.pid")
	res4, err4 := RunProcessGroup(context.Background(), ProcSpec{
		Path:       script,
		Args:       []string{pidFile4},
		Env:        BuildSanitizedEnv(nil),
		GraceDelay: 50 * time.Millisecond,
	})
	if !errors.Is(err4, unix.ENOMEM) || !res4.Canceled {
		t.Fatalf("expected ENOMEM EVFILT_PROC failure, got res=%+v err=%v", res4, err4)
	}
	mu.Lock()
	gotEvents4 := append([]string(nil), events...)
	mu.Unlock()
	if len(gotEvents4) != 3 || gotEvents4[0] != "kill:terminated" || gotEvents4[1] != "kill:killed" || gotEvents4[2] != "wait" {
		t.Fatalf("EVFILT_PROC kevent failure ordering mismatch: %v", gotEvents4)
	}
	if raw, err := os.ReadFile(pidFile4); err == nil {
		if gpid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && gpid > 0 {
			waitPIDDead(t, gpid, 2*time.Second)
		}
	}

	// 4. Repeated EINTR on keventRetryDeadline MUST recompute remaining time and return
	// strictly when deadline expires (never restarting the full relative timeout).
	calls := 0
	keventFn = func(kq int, changes, evs []unix.Kevent_t, ts *unix.Timespec) (int, error) {
		calls++
		time.Sleep(15 * time.Millisecond)
		return 0, unix.EINTR
	}
	startEINTR := time.Now()
	n, err := keventRetryDeadline(0, nil, make([]unix.Kevent_t, 1), startEINTR.Add(60*time.Millisecond))
	elapsedEINTR := time.Since(startEINTR)
	if err != nil || n != 0 || calls < 2 || elapsedEINTR > 250*time.Millisecond {
		t.Fatalf("keventRetryDeadline EINTR failed: n=%d err=%v calls=%d elapsed=%s", n, err, calls, elapsedEINTR)
	}
}
