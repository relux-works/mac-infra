//go:build darwin

package cameracapture

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHookNonNilSanitizedEnvAllowlistAndJSONPayload(t *testing.T) {
	// Empty parent MUST yield a non-nil empty slice so exec.Cmd never inherits parent env.
	empty := BuildSanitizedEnv([]string{})
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}

	sanitized := BuildSanitizedEnv([]string{
		"PATH=/usr/bin:/bin",
		"HOME=/tmp/home",
		"TMPDIR=/tmp",
		"LANG=en_US.UTF-8",
		"LC_ALL=C",
		"ARCHON_SESSION_TOKEN=secret",
		"CURATOR_SECRET=secret",
		"HALIGWARD_SECRET=secret",
		"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
		"AWS_SECRET_ACCESS_KEY=secret",
	})
	if len(sanitized) != 5 {
		t.Fatalf("expected exactly 5 allowlisted vars, got %v", sanitized)
	}
	for _, kv := range sanitized {
		if strings.Contains(kv, "secret") || strings.Contains(kv, "DYLD_") {
			t.Fatalf("forbidden env leaked: %s", kv)
		}
	}

	// End-to-end hook stdin + scrubbed env verification.
	dir := shortTempDir(t)
	envDump := filepath.Join(dir, "env.txt")
	stdinDump := filepath.Join(dir, "stdin.json")
	t.Setenv("ARCHON_LEAK_TEST", "must-not-appear")
	t.Setenv("DYLD_LEAK_TEST", "must-not-appear")
	hook := writeExecScript(t, dir, "hook.sh", fmt.Sprintf(`
/usr/bin/env > %q
/bin/cat > %q
exit 0
`, envDump, stdinDump))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{}, 1)
	w := NewHookWorker(ctx, HookConfig{Path: hook, Timeout: 5 * time.Second}, time.Now().Add(time.Minute), func(inv, fail, ov int64) {
		if inv > 0 {
			select {
			case done <- struct{}{}:
			default:
			}
		}
	})
	defer w.Close()

	ev := FrameEvent{
		Schema:        SchemaFrame,
		SeriesID:      "s-20261216T100000Z-0123456789abcdef",
		Seq:           1,
		TS:            time.Now().UTC().Format(time.RFC3339Nano),
		FullPath:      filepath.Join(dir, "frames", "f.jpg"),
		PreviewPath:   filepath.Join(dir, "frames", "p.jpg"),
		Device:        "Bench Cam",
		Changed:       true,
		DiffScore:     1.0,
		Width:         3840,
		Height:        2160,
		PreviewWidth:  1280,
		PreviewHeight: 720,
	}
	w.Enqueue(ev)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("hook timed out")
	}

	envBytes, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(envBytes), "ARCHON_LEAK_TEST") || strings.Contains(string(envBytes), "DYLD_LEAK_TEST") {
		t.Fatalf("hook inherited forbidden env:\n%s", string(envBytes))
	}
	stdinBytes, err := os.ReadFile(stdinDump)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(stdinBytes), "\n") || strings.Count(string(stdinBytes), "\n") != 1 {
		t.Fatalf("expected single compact LF-terminated JSON line, got %q", string(stdinBytes))
	}
	var got FrameEvent
	if err := json.Unmarshal(stdinBytes, &got); err != nil {
		t.Fatalf("unmarshal hook payload: %v", err)
	}
	if got != ev {
		t.Fatalf("payload mismatch: got %+v want %+v", got, ev)
	}
}

func TestHookCoalesceMaxOneInFlightOnePending(t *testing.T) {
	dir := shortTempDir(t)
	logPath := filepath.Join(dir, "seen.jsonl")
	gatePath := filepath.Join(dir, "gate")
	hook := writeExecScript(t, dir, "slow-hook.sh", fmt.Sprintf(`
line=$(/bin/cat)
printf '%%s\n' "$line" >> %q
if [ ! -f %q ]; then
  /bin/sleep 0.35
  : > %q
fi
exit 0
`, logPath, gatePath, gatePath))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var invocations, failures, overruns int64
	invCh := make(chan int64, 10)
	w := NewHookWorker(ctx, HookConfig{Path: hook, Timeout: 5 * time.Second}, time.Now().Add(time.Minute), func(inv, fail, ov int64) {
		mu.Lock()
		invocations += inv
		failures += fail
		overruns += ov
		cur := invocations
		mu.Unlock()
		if inv > 0 {
			invCh <- cur
		}
	})
	defer w.Close()

	// Enqueue seq 1 (starts immediately and sleeps 350ms), then enqueue 2,3,4,5 while 1 is in flight.
	for seq := int64(1); seq <= 5; seq++ {
		w.Enqueue(FrameEvent{Schema: SchemaFrame, SeriesID: "s-20261216T100000Z-0123456789abcdef", Seq: seq, Device: "Cam"})
		if seq == 1 {
			time.Sleep(80 * time.Millisecond)
		}
	}

	// Expect exactly 2 total hook executions: seq=1 and coalesced latest seq=5.
	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		inv := invocations
		mu.Unlock()
		if inv >= 2 {
			break
		}
		select {
		case <-invCh:
		case <-deadline:
			t.Fatalf("timed out waiting for coalesced hook completion (inv=%d)", inv)
		}
	}
	w.Close()

	mu.Lock()
	defer mu.Unlock()
	if invocations != 2 || failures != 0 || overruns != 3 {
		t.Fatalf("stats: inv=%d fail=%d overruns=%d, want inv=2 fail=0 overruns=3", invocations, failures, overruns)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 logged frames, got %d: %s", len(lines), string(raw))
	}
	var ev1, ev2 FrameEvent
	_ = json.Unmarshal([]byte(lines[0]), &ev1)
	_ = json.Unmarshal([]byte(lines[1]), &ev2)
	if ev1.Seq != 1 || ev2.Seq != 5 {
		t.Fatalf("expected seq 1 then coalesced seq 5, got %d and %d", ev1.Seq, ev2.Seq)
	}
}

func TestHookTimeoutKillsProcessGroupAndDrainsOverCapOutput(t *testing.T) {
	dir := shortTempDir(t)
	pidFile := filepath.Join(dir, "hook-child.pid")
	hook := writeExecScript(t, dir, "timeout-hook.sh", fmt.Sprintf(`
/bin/sleep 30 &
echo $! > %q
/usr/bin/head -c 131072 /dev/zero | /usr/bin/tr '\0' 'X'
wait
`, pidFile))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int64, 1)
	w := NewHookWorker(ctx, HookConfig{Path: hook, Timeout: 3 * time.Second}, time.Now().Add(time.Minute), func(inv, fail, ov int64) {
		if inv > 0 {
			done <- fail
		}
	})
	defer w.Close()

	w.Enqueue(FrameEvent{Schema: SchemaFrame, SeriesID: "s-20261216T100000Z-0123456789abcdef", Seq: 1, Device: "Cam"})
	select {
	case fail := <-done:
		if fail != 1 {
			t.Fatalf("expected hook failure=1 on timeout, got %d", fail)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for hook timeout")
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("hook grandchild pid missing: %v", err)
	}
	gpid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	waitPIDDead(t, gpid, 2*time.Second)
}

func TestHookRefusesRelativeOrMissingExecutable(t *testing.T) {
	for _, bad := range []string{"relative/hook.sh", "/tmp/does-not-exist-mcc-hook-12345", "/tmp"} {
		if err := ValidateExecutablePath(bad, CodeHookInvalid, "--on-frame"); ErrorCodeOf(err) != CodeHookInvalid || ExitCodeOf(err) != 2 {
			t.Fatalf("bad hook %q got %v, want hook_invalid/2", bad, err)
		}
	}
}

func TestHookNoShellMetacharInterpretation(t *testing.T) {
	dir := shortTempDir(t)
	pwned := filepath.Join(dir, "pwned")
	argOut := filepath.Join(dir, "arg.txt")
	hook := writeExecScript(t, dir, "echo-arg.sh", fmt.Sprintf(`
printf '%%s' "$1" > %q
exit 0
`, argOut))

	maliciousArg := fmt.Sprintf("$(/usr/bin/touch %s); echo pwned", pwned)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{}, 1)
	w := NewHookWorker(ctx, HookConfig{
		Path:    hook,
		Args:    []string{maliciousArg},
		Timeout: 5 * time.Second,
	}, time.Now().Add(time.Minute), func(inv, fail, ov int64) {
		if inv > 0 {
			done <- struct{}{}
		}
	})
	defer w.Close()

	w.Enqueue(FrameEvent{Schema: SchemaFrame, SeriesID: "s-20261216T100000Z-0123456789abcdef", Seq: 1, Device: "Cam"})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("hook timed out")
	}
	if _, err := os.Lstat(pwned); !os.IsNotExist(err) {
		t.Fatal("shell metacharacter was executed!")
	}
	gotArg, err := os.ReadFile(argOut)
	if err != nil || string(gotArg) != maliciousArg {
		t.Fatalf("arg not preserved verbatim: got %q want %q (err=%v)", string(gotArg), maliciousArg, err)
	}
}

func TestHookIncompleteStdinWriteCountsAsFailure(t *testing.T) {
	dir := shortTempDir(t)
	// Hook exits 0 immediately without reading stdin; sending >128 KiB payload
	// guarantees EPIPE on stdin write while child exits 0.
	hook := writeExecScript(t, dir, "early-exit.sh", `
exec 0<&-
exit 0
`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan int64, 1)
	w := NewHookWorker(ctx, HookConfig{Path: hook, Timeout: 5 * time.Second}, time.Now().Add(time.Minute), func(inv, fail, ov int64) {
		if inv > 0 {
			done <- fail
		}
	})
	defer w.Close()

	// Exceed macOS pipe buffer (64 KiB) so parent stdin Write hits EPIPE.
	w.Enqueue(FrameEvent{
		Schema:   SchemaFrame,
		SeriesID: "s-20261216T100000Z-0123456789abcdef",
		Seq:      1,
		Device:   strings.Repeat("D", 256*1024),
	})
	select {
	case fail := <-done:
		if fail != 1 {
			t.Fatalf("expected hook failure=1 on broken stdin delivery despite exit 0, got %d", fail)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for hook completion")
	}
}
