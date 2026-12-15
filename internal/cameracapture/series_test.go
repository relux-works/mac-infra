//go:build darwin

package cameracapture

import (
	"context"
	"fmt"
	"image/color"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func makeTestSeriesConfig(t *testing.T, dir, outSub, fakeFFmpeg string) SeriesConfig {
	t.Helper()
	return SeriesConfig{
		Capture: CaptureConfig{
			Device:         "0",
			OutDir:         filepath.Join(dir, outSub),
			FPS:            30,
			WarmupFrames:   2,
			PreviewWidth:   80,
			JPEGQuality:    85,
			CaptureTimeout: 5 * time.Second,
			FFmpegPath:     fakeFFmpeg,
			Retention:      RetentionConfig{MaxFrames: 20, MaxBytes: 1 << 20, MinRetain: 2},
		},
		Interval: 1 * time.Second,
		Duration: 30 * time.Second,
	}
}

func TestSeriesStartVerifiesFirstDetachedCaptureAndSnapSerializes(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 120, G: 100, B: 80, A: 255}), 85)
	j2 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 122, G: 100, B: 80, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j2, "Bench Cam 4K", "")
	cfg := makeTestSeriesConfig(t, dir, "s1", fake)

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	}()

	if !reply.OK || reply.State != StateRunning || reply.Latest == nil || reply.Latest.Seq != 1 {
		t.Fatalf("unexpected readiness reply: %+v", reply)
	}
	// First detached frame MUST already exist on disk before StartSeries returned.
	for _, p := range []string{reply.Latest.FullPath, reply.Latest.PreviewPath, filepath.Join(reply.OutDir, "latest.json"), filepath.Join(reply.OutDir, "series.json"), filepath.Join(reply.OutDir, "control.sock")} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("expected %s present after StartSeries: %v", p, err)
		}
	}

	// TestSnapSerializesWithSeriesLock: concurrent snap MUST fail closed with series_already_running (exit 2).
	if _, err := Snap(context.Background(), cfg.Capture); ErrorCodeOf(err) != CodeSeriesAlreadyRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("snap during active series got %v, want series_already_running/2", err)
	}

	// Status reports running=true, uncertain_cleanup=false.
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil || !st.Running || st.UncertainCleanup || st.Series == nil || st.Series.SeriesID != reply.SeriesID {
		t.Fatalf("StatusSeries: %+v err=%v", st, err)
	}

	// Graceful stop publishes terminal state BEFORE lock release and unlinks control.sock.
	stopRep, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || stopRep.State != StateStopped || stopRep.AlreadyStopped {
		t.Fatalf("StopSeries: %+v err=%v", stopRep, err)
	}
	if _, err := os.Lstat(filepath.Join(reply.OutDir, "control.sock")); !os.IsNotExist(err) {
		t.Fatalf("control.sock survived graceful stop")
	}

	// Idempotent stop on terminal state returns exit 0 with already_stopped=true.
	stopRep2, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	if err != nil || !stopRep2.AlreadyStopped || stopRep2.State != StateStopped {
		t.Fatalf("idempotent StopSeries: %+v err=%v", stopRep2, err)
	}

	// Snap now succeeds cleanly once series released series.lock.
	snapLatest, err := Snap(context.Background(), cfg.Capture)
	if err != nil || snapLatest.Seq != 1 {
		t.Fatalf("post-stop Snap failed: %+v err=%v", snapLatest, err)
	}
}

func TestSeriesStartAbandonmentTimeoutKillsSupervisor(t *testing.T) {
	dir := shortTempDir(t)
	// Fake ffmpeg enumerates cleanly, then hangs on capture.
	fake := writeExecScript(t, dir, "hang-ffmpeg", `
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
INV
    exit 1
  fi
done
/bin/sleep 30
`)
	cfg := makeTestSeriesConfig(t, dir, "hang", fake)
	cfg.StartTimeout = 400 * time.Millisecond
	cfg.Capture.CaptureTimeout = 10 * time.Second

	_, err := StartSeries(context.Background(), cfg, "")
	if ErrorCodeOf(err) != CodeSupervisorStartFailed || ExitCodeOf(err) != 1 {
		t.Fatalf("expected supervisor_start_failed/1, got %v", err)
	}
	// Supervisor MUST have been terminated & reaped so series.lock is free.
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil {
		t.Fatalf("StatusSeries: %v", err)
	}
	if st.Running {
		t.Fatal("abandoned supervisor is still holding series.lock")
	}
}

func TestMonotonicTicksSkipMissedAndCapByDuration(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 100, G: 100, B: 100, A: 255}), 85)
	j2 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 102, G: 102, B: 102, A: 255}), 85)
	f1 := filepath.Join(dir, "f1.jpg")
	f2 := filepath.Join(dir, "f2.jpg")
	countFile := filepath.Join(dir, "count")
	_ = os.WriteFile(f1, j1, 0o600)
	_ = os.WriteFile(f2, j2, 0o600)

	// Capture 1 is fast; capture 2 sleeps 1.3s (> 1s interval) causing at least 1 missed tick.
	fake := writeExecScript(t, dir, "slow-tick-ffmpeg", fmt.Sprintf(`
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
INV
    exit 1
  fi
done
c=0
if [ -f %q ]; then c=$(/bin/cat %q); fi
c=$((c + 1))
printf '%%d' "$c" > %q
if [ "$c" -eq 2 ]; then
  /bin/sleep 1.3
fi
echo "[AVFoundation indev @ 0x1] 'Bench Cam 4K' opened" >&2
want=1
prev=""
for a in "$@"; do
  if [ "$prev" = "-frames:v" ]; then want="$a"; fi
  prev="$a"
done
if [ "$want" = "2" ]; then /bin/cat %q %q; else /bin/cat %q; fi
exit 0
`, countFile, countFile, countFile, f1, f2, f1))

	cfg := makeTestSeriesConfig(t, dir, "cadence", fake)
	cfg.Interval = 1 * time.Second
	cfg.Duration = 3500 * time.Millisecond

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}

	// Wait for bounded duration to complete naturally.
	deadline := time.Now().Add(8 * time.Second)
	var st StatusReport
	for time.Now().Before(deadline) {
		st, err = StatusSeries("", cfg.Capture.OutDir)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Running && st.Series != nil && st.Series.State == StateCompleted {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st.Running || st.Series == nil || st.Series.State != StateCompleted || st.Series.SeriesID != reply.SeriesID {
		t.Fatalf("expected completed series, got running=%t series=%+v", st.Running, st.Series)
	}
	if st.Series.TicksMissed < 1 {
		t.Fatalf("expected >=1 missed tick from slow capture, got %+v", st.Series)
	}
}

func TestSeriesStopDuringStarting(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 100, G: 100, B: 100, A: 255}), 85)
	f1 := filepath.Join(dir, "f1.jpg")
	_ = os.WriteFile(f1, j1, 0o600)
	startedMarker := filepath.Join(dir, "in-capture")

	fake := writeExecScript(t, dir, "slow-start-ffmpeg", fmt.Sprintf(`
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
INV
    exit 1
  fi
done
: > %q
/bin/sleep 5
echo "[AVFoundation indev @ 0x1] 'Bench Cam 4K' opened" >&2
/bin/cat %q %q
`, startedMarker, f1, f1))

	cfg := makeTestSeriesConfig(t, dir, "stop-starting", fake)
	cfg.Capture.CaptureTimeout = 10 * time.Second
	cfg.StartTimeout = 10 * time.Second

	startDone := make(chan error, 1)
	go func() {
		_, err := StartSeries(context.Background(), cfg, "")
		startDone <- err
	}()

	// Wait until supervisor entered readiness capture and bound control.sock.
	waitDeadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(waitDeadline) {
		if _, err := os.Stat(startedMarker); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	stopRep, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || stopRep.State != StateStopped {
		t.Fatalf("StopSeries during starting: rep=%+v err=%v", stopRep, err)
	}
	select {
	case sErr := <-startDone:
		if sErr == nil {
			t.Fatal("expected StartSeries to fail when stopped during starting")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("StartSeries did not exit after stop during starting")
	}
}

func TestSeriesStopRefusesSuccessorMismatch(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 100, G: 100, B: 100, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	cfg := makeTestSeriesConfig(t, dir, "succ", fake)

	r1, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: r1.SeriesID, Timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}

	// Start successor series B.
	r2, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: r2.SeriesID, Timeout: 5 * time.Second})
	}()

	// Stale stop targeting series A MUST fail closed with series_id_mismatch (exit 2) and NOT stop B.
	if _, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: r1.SeriesID, Timeout: 5 * time.Second}); ErrorCodeOf(err) != CodeSeriesIDMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("stale stop got %v, want series_id_mismatch/2", err)
	}
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil || !st.Running || st.Series == nil || st.Series.SeriesID != r2.SeriesID || st.Series.State != StateRunning {
		t.Fatalf("successor series B was mutated: %+v err=%v", st, err)
	}
}

func TestSeriesLockNotInheritedAndUncertainCleanupOnAbruptDeath(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 100, G: 100, B: 100, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	// Slow hook running during SIGKILL to prove child did NOT inherit series.lock (O_CLOEXEC).
	hookStarted := filepath.Join(dir, "hook-started")
	hookPIDFile := filepath.Join(dir, "hook.pid")
	hook := writeExecScript(t, dir, "hold-hook.sh", fmt.Sprintf(`
echo $$ > %q
: > %q
/bin/sleep 10
`, hookPIDFile, hookStarted))

	cfg := makeTestSeriesConfig(t, dir, "crash", fake)
	cfg.Hook = HookConfig{Path: hook, Timeout: 10 * time.Second}
	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatal(err)
	}

	// Wait until hook child is actively running.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(hookStarted); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Kill supervisor abruptly with SIGKILL (simulating abnormal supervisor crash),
	// then reap our detached child so the kernel finishes closing its FDs.
	if err := syscall.Kill(reply.PID, syscall.SIGKILL); err != nil {
		t.Fatalf("kill supervisor: %v", err)
	}
	var ws unix.WaitStatus
	for {
		if _, wErr := unix.Wait4(reply.PID, &ws, 0, nil); wErr != unix.EINTR {
			break
		}
	}

	// Clean up orphaned hook child at test end (it survived supervisor SIGKILL, which
	// is precisely why series stop must report uncertain_cleanup!).
	t.Cleanup(func() {
		if raw, err := os.ReadFile(hookPIDFile); err == nil {
			var hpid int
			_, _ = fmt.Sscanf(string(raw), "%d", &hpid)
			if hpid > 0 {
				_ = syscall.Kill(-hpid, syscall.SIGKILL)
				_ = syscall.Kill(hpid, syscall.SIGKILL)
			}
		}
	})

	// Because series.lock had O_CLOEXEC, the surviving hook child does NOT hold series.lock.
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil {
		t.Fatalf("StatusSeries: %v", err)
	}
	if st.Running || !st.UncertainCleanup {
		t.Fatalf("expected running=false uncertain_cleanup=true (lock not inherited by hook), got %+v", st)
	}

	// series stop MUST report uncertain_cleanup (exit 1) and NOT overwrite series.json!
	_, err = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 3 * time.Second})
	if ErrorCodeOf(err) != CodeUncertainCleanup || ExitCodeOf(err) != 1 {
		t.Fatalf("abrupt death stop got %v, want uncertain_cleanup/1", err)
	}
	stAfter, _ := StatusSeries("", cfg.Capture.OutDir)
	if stAfter.Series == nil || stAfter.Series.State != StateRunning {
		t.Fatalf("series stop must NOT fabricate terminal state after crash, got %+v", stAfter.Series)
	}
}

func TestRefuseUnboundedOrInvalidDurationAndInterval(t *testing.T) {
	dir := shortTempDir(t)
	fake := writeExecScript(t, dir, "ff", "exit 0")
	base := makeTestSeriesConfig(t, dir, "bounds", fake)

	cases := []struct {
		name string
		mod  func(*SeriesConfig)
	}{
		{"interval_sub_1s", func(c *SeriesConfig) { c.Interval = 500 * time.Millisecond }},
		{"duration_zero_unbounded", func(c *SeriesConfig) { c.Duration = 0 }},
		{"duration_negative", func(c *SeriesConfig) { c.Duration = -1 * time.Second }},
		{"duration_over_24h", func(c *SeriesConfig) { c.Duration = 25 * time.Hour }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mod(&c)
			if err := ValidateSeriesConfig(&c); ErrorCodeOf(err) != CodeInvalidArgs || ExitCodeOf(err) != 2 {
				t.Fatalf("%s got %v, want invalid_args/2", tc.name, err)
			}
		})
	}
}
