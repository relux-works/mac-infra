//go:build darwin

package cameracapture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
		Diff:     DiffConfig{MinDiff: 0, MinDiffSet: true},
	}
}

func waitFileExists(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for marker file %s", path)
}

func TestSeriesStartVerifiesFirstDetachedCapture(t *testing.T) {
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

	if !reply.OK || reply.State != StateRunning || reply.Latest == nil || reply.Latest.Seq != 1 || reply.Series == nil || reply.Series.SeriesID != reply.SeriesID {
		t.Fatalf("unexpected readiness reply: %+v", reply)
	}
	for _, p := range []string{reply.Latest.FullPath, reply.Latest.PreviewPath, filepath.Join(reply.OutDir, "latest.json"), filepath.Join(reply.OutDir, "series.json"), filepath.Join(reply.OutDir, "control.sock")} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("expected %s present after StartSeries: %v", p, err)
		}
	}
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil || !st.Running || st.CaptureBusy || st.UncertainCleanup || st.Series == nil || st.Series.SeriesID != reply.SeriesID {
		t.Fatalf("StatusSeries: %+v err=%v", st, err)
	}
}

func TestSnapSerializesWithSeriesLock(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 120, G: 100, B: 80, A: 255}), 85)
	j2 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 122, G: 100, B: 80, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j2, "Bench Cam 4K", "")
	cfg := makeTestSeriesConfig(t, dir, "snap-ser", fake)

	// 1. Concurrent snap during active series fails closed with series_already_running (exit 2).
	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}
	if _, err := Snap(context.Background(), cfg.Capture); ErrorCodeOf(err) != CodeSeriesAlreadyRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("snap during active series got %v, want series_already_running/2", err)
	}
	if _, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second}); err != nil {
		t.Fatalf("StopSeries: %v", err)
	}

	// 2. Snap succeeds once series releases series.lock.
	snapLatest, err := Snap(context.Background(), cfg.Capture)
	if err != nil || snapLatest.Seq != 1 {
		t.Fatalf("post-stop Snap failed: %+v err=%v", snapLatest, err)
	}

	// 3. When series.lock is held by a non-series writer (snap), StatusSeries MUST report
	// capture_busy=true and running=false (not conflate snap contention with an active series).
	holder, err := OpenRootAndLock(cfg.Capture.OutDir, true)
	if err != nil {
		t.Fatalf("OpenRootAndLock: %v", err)
	}
	defer holder.Close()
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil {
		t.Fatalf("StatusSeries during lock hold: %v", err)
	}
	if st.Running || !st.CaptureBusy || st.UncertainCleanup {
		t.Fatalf("expected running=false capture_busy=true uncertain=false during snap lock, got %+v", st)
	}
}

func TestSeriesStopGracefulTerminalBeforeLockRelease(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 120, G: 100, B: 80, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	cfg := makeTestSeriesConfig(t, dir, "term-before-unlock", fake)

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}

	// Open a blocking LOCK_EX waiter on series.lock; the instant the supervisor releases
	// series.lock, series.json MUST ALREADY be committed in terminal state "stopped".
	lockPath := filepath.Join(reply.OutDir, "series.lock")
	waitFD, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open series.lock: %v", err)
	}
	defer unix.Close(waitFD)

	observedCh := make(chan SeriesState, 1)
	errCh := make(chan error, 1)
	go func() {
		if err := unix.Flock(waitFD, unix.LOCK_EX); err != nil {
			errCh <- err
			return
		}
		raw, rErr := os.ReadFile(filepath.Join(reply.OutDir, "series.json"))
		_ = unix.Flock(waitFD, unix.LOCK_UN)
		if rErr != nil {
			errCh <- rErr
			return
		}
		var man SeriesManifest
		if uErr := json.Unmarshal(raw, &man); uErr != nil {
			errCh <- uErr
			return
		}
		observedCh <- man.State
	}()
	time.Sleep(50 * time.Millisecond)

	stopRep, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	if err != nil || stopRep.State != StateStopped || stopRep.AlreadyStopped {
		t.Fatalf("StopSeries: %+v err=%v", stopRep, err)
	}
	select {
	case err := <-errCh:
		t.Fatalf("lock waiter err: %v", err)
	case stateAtUnlock := <-observedCh:
		if stateAtUnlock != StateStopped {
			t.Fatalf("series.json at instant of lock release was %q, want terminal %q", stateAtUnlock, StateStopped)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for lock waiter")
	}
	if _, err := os.Lstat(filepath.Join(reply.OutDir, "control.sock")); !os.IsNotExist(err) {
		t.Fatalf("control.sock survived graceful stop")
	}
}

func TestSeriesStopIdempotentOnTerminal(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 120, G: 100, B: 80, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	cfg := makeTestSeriesConfig(t, dir, "idemp-stop", fake)

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}
	if _, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second}); err != nil {
		t.Fatalf("first StopSeries: %v", err)
	}
	rep2, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	if err != nil || !rep2.AlreadyStopped || rep2.State != StateStopped || rep2.SeriesID != reply.SeriesID {
		t.Fatalf("idempotent StopSeries: %+v err=%v", rep2, err)
	}
}

func TestSeriesStartAndStopByName(t *testing.T) {
	home := shortTempDir(t)
	t.Setenv("HOME", home)
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 110, G: 110, B: 110, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")

	cfg := makeTestSeriesConfig(t, dir, "unused", fake)
	cfg.Capture.OutDir = ""
	cfg.Capture.Name = "bench-cam"

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries(--name bench-cam): %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{Name: "bench-cam", SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	}()

	if !strings.HasSuffix(reply.OutDir, filepath.Join(".local", "state", "mac-camera-capture", "bench-cam")) {
		t.Fatalf("unexpected canonical named out_dir: %q", reply.OutDir)
	}
	st, err := StatusSeries("bench-cam", "")
	if err != nil || !st.Running || st.Series == nil || st.Series.SeriesID != reply.SeriesID {
		t.Fatalf("StatusSeries(--name bench-cam): %+v err=%v", st, err)
	}
	stopRep, err := StopSeries(context.Background(), StopConfig{Name: "bench-cam", Timeout: 5 * time.Second})
	if err != nil || stopRep.State != StateStopped || stopRep.SeriesID != reply.SeriesID {
		t.Fatalf("StopSeries(--name bench-cam): %+v err=%v", stopRep, err)
	}
}

func TestSeriesTickRefusesSubstringCameraSwap(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 100, G: 100, B: 100, A: 255}), 85)
	f1 := filepath.Join(dir, "f1.jpg")
	if err := os.WriteFile(f1, j1, 0o600); err != nil {
		t.Fatal(err)
	}
	listCount := filepath.Join(dir, "list-count")
	// First enumeration (readiness) reports "Bench Cam".
	// Subsequent enumerations remove "Bench Cam" and present ONLY "Bench Cam 4K".
	// Supervisor MUST refuse substring replacement and NEVER publish a frame from "Bench Cam 4K"!
	fake := writeExecScript(t, dir, "swap-inv-ffmpeg", fmt.Sprintf(`
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    c=0
    if [ -f %q ]; then c=$(/bin/cat %q); fi
    c=$((c + 1))
    printf '%%d' "$c" > %q
    if [ "$c" -eq 1 ]; then
      cat >&2 <<'INV1'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam
INV1
    else
      cat >&2 <<'INV2'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
INV2
    fi
    exit 1
  fi
done
echo "[AVFoundation indev @ 0x1] 'Bench Cam' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam:none':" >&2
echo "  Stream #0:0: Video: rawvideo, uyvy422, 160x90, 30 fps" >&2
want=1
prev=""
for a in "$@"; do
  if [ "$prev" = "-frames:v" ]; then want="$a"; fi
  prev="$a"
done
if [ "$want" = "2" ]; then /bin/cat %q %q; else /bin/cat %q; fi
exit 0
`, listCount, listCount, listCount, f1, f1, f1))

	cfg := makeTestSeriesConfig(t, dir, "no-swap", fake)
	cfg.Interval = 1 * time.Second
	cfg.Duration = 2600 * time.Millisecond

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}

	deadline := time.Now().Add(7 * time.Second)
	var st StatusReport
	for time.Now().Before(deadline) {
		st, err = StatusSeries("", cfg.Capture.OutDir)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Running && st.Series != nil && st.Series.State.IsTerminal() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st.Series == nil || st.Latest == nil {
		t.Fatalf("missing series/latest after completion: %+v", st)
	}
	if st.Latest.Device != "Bench Cam" || st.Latest.Seq != 1 || st.Series.FramesEmitted != 1 {
		t.Fatalf("substring camera swap leaked into published frames: latest=%+v series=%+v", st.Latest, st.Series)
	}
	if st.Series.CaptureErrors < 1 || st.Series.LastErrorCode != CodeDeviceNotFound {
		t.Fatalf("expected device_not_found capture error recorded on subsequent tick, got %+v", st.Series)
	}
	_ = reply
}

func TestSeriesStartAbandonmentTimeoutKillsSupervisor(t *testing.T) {
	dir := shortTempDir(t)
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
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil {
		t.Fatalf("StatusSeries: %v", err)
	}
	if st.Running || st.CaptureBusy {
		t.Fatalf("abandoned supervisor is still holding series.lock: %+v", st)
	}
}

func TestSeriesStartMalformedIncompleteAndRefusalReadiness(t *testing.T) {
	dir := shortTempDir(t)
	dummyFF := writeExecScript(t, dir, "dummy-ff", "exit 0")

	cases := []struct {
		name     string
		script   string
		wantCode Code
	}{
		{
			name: "unterminated_eof_surviving",
			script: `
echo $$ > "$PIDFILE"
/bin/cat <&4 >/dev/null
printf '{"ok":true,"series_id":"s-1"}' >&3
exec 3>&-
/bin/sleep 30
`,
			wantCode: CodeSupervisorStartFailed,
		},
		{
			name: "incomplete_ok_envelope_surviving",
			script: `
echo $$ > "$PIDFILE"
/bin/cat <&4 >/dev/null
printf '{"ok":true}\n' >&3
exec 3>&-
/bin/sleep 30
`,
			wantCode: CodeSupervisorStartFailed,
		},
		{
			name: "structured_refusal_surviving",
			script: `
echo $$ > "$PIDFILE"
/bin/cat <&4 >/dev/null
printf '{"ok":false,"code":"device_not_found","error":"missing camera"}\n' >&3
exec 3>&-
/bin/sleep 30
`,
			wantCode: CodeDeviceNotFound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pidFile := filepath.Join(dir, tc.name+".pid")
			t.Setenv("PIDFILE", pidFile)
			fakeSup := writeExecScript(t, dir, "sup-"+tc.name, tc.script)
			cfg := makeTestSeriesConfig(t, dir, "out-"+tc.name, dummyFF)
			cfg.StartTimeout = 10 * time.Second

			_, err := StartSeries(context.Background(), cfg, fakeSup)
			if ErrorCodeOf(err) != tc.wantCode {
				t.Fatalf("%s got err=%v (code=%s), want %s", tc.name, err, ErrorCodeOf(err), tc.wantCode)
			}
			// Surviving fake supervisor MUST have been terminated & reaped by StartSeries!
			raw, rErr := os.ReadFile(pidFile)
			if rErr != nil {
				t.Fatalf("fake supervisor pid missing: %v", rErr)
			}
			spid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
			if spid <= 0 {
				t.Fatalf("bad pid %q", string(raw))
			}
			waitPIDDead(t, spid, 3*time.Second)
		})
	}
}

func TestSeriesSupervisorAbandonmentOnClosedReadyPipe(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 120, G: 120, B: 120, A: 255}), 85)
	f1 := filepath.Join(dir, "f1.jpg")
	_ = os.WriteFile(f1, j1, 0o600)
	startedMarker := filepath.Join(dir, "cap-started")
	releaseMarker := filepath.Join(dir, "cap-release")

	fake := writeExecScript(t, dir, "gated-ffmpeg", fmt.Sprintf(`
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
while [ ! -f %q ]; do /bin/sleep 0.02; done
echo "[AVFoundation indev @ 0x1] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0: Video: rawvideo, uyvy422, 64x48, 30 fps" >&2
/bin/cat %q %q
exit 0
`, startedMarker, releaseMarker, f1, f1))

	cfg := makeTestSeriesConfig(t, dir, "abandon-pipe", fake)
	if err := ValidateSeriesConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	cfgBytes, _ := json.Marshal(cfg)

	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "_supervise", "--readiness-fd", "3", "--config-fd", "4")
	var supStderr bytes.Buffer
	cmd.Stderr = &supStderr
	cmd.ExtraFiles = []*os.File{readyW, cfgR}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = readyW.Close()
	_ = cfgR.Close()
	_, _ = cfgW.Write(cfgBytes)
	_ = cfgW.Close()

	// Wait until supervisor entered readiness capture, THEN close readyR (simulating launcher crash)
	// before letting capture finish. Supervisor MUST observe broken readiness pipe, finalize, and exit!
	waitFileExists(t, startedMarker, 10*time.Second)
	_ = readyR.Close()
	_ = os.WriteFile(releaseMarker, []byte("go"), 0o600)

	// Single-owner non-reaping wait + fallback termination strictly before sole reap.
	if err := terminateAndReapSupervisor(cmd, 5*time.Second); err != nil {
		t.Fatalf("supervisor abandonment reap error: %v", err)
	}
	if strings.Contains(supStderr.String(), "WARNING: DATA RACE") {
		t.Fatalf("detached supervisor reported data race:\n%s", supStderr.String())
	}
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Running || st.Series == nil || st.Series.State != StateStopped {
		t.Fatalf("expected stopped terminal state after launcher abandonment, got %+v", st)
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
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0: Video: rawvideo, uyvy422, 64x48, 30 fps" >&2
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
	cfg.Duration = 4500 * time.Millisecond

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}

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

	waitFileExists(t, startedMarker, 10*time.Second)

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
	// Stopping during starting MUST NOT publish frame 1 or latest.json.
	if _, err := os.Lstat(filepath.Join(stopRep.OutDir, "latest.json")); !os.IsNotExist(err) {
		t.Fatalf("stop during starting published latest.json unexpectedly")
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

	r2, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: r2.SeriesID, Timeout: 5 * time.Second})
	}()

	if _, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: r1.SeriesID, Timeout: 5 * time.Second}); ErrorCodeOf(err) != CodeSeriesIDMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("stale stop got %v, want series_id_mismatch/2", err)
	}
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil || !st.Running || st.Series == nil || st.Series.SeriesID != r2.SeriesID || st.Series.State != StateRunning {
		t.Fatalf("successor series B was mutated: %+v err=%v", st, err)
	}
}

func TestSeriesStopDisappearingSocketInFlightSuccessionAndTimeout(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 100, G: 100, B: 100, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")

	// 1. Disappearing control.sock while supervisor exits cleanly -> StopSeries polls lock and succeeds.
	cfg1 := makeTestSeriesConfig(t, dir, "disappear-sock", fake)
	cfg1.Duration = 2500 * time.Millisecond
	r1, err := StartSeries(context.Background(), cfg1, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(r1.OutDir, "control.sock"))
	rep1, err := StopSeries(context.Background(), StopConfig{OutDir: cfg1.Capture.OutDir, SeriesID: r1.SeriesID, Timeout: 6 * time.Second})
	if err != nil || !rep1.State.IsTerminal() {
		t.Fatalf("disappearing socket stop got rep=%+v err=%v", rep1, err)
	}

	// 2. Bounded stop timeout MUST NOT accept a near-deadline late release (15ms past 120ms deadline,
	// well inside the old 25ms polling overshoot).
	out2 := filepath.Join(dir, "timeout-stop")
	holder, err := OpenRootAndLock(out2, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.InitSubdirsAndReconcile(RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}); err != nil {
		holder.Close()
		t.Fatal(err)
	}
	sidHold := "s-20261216T100000000000Z-00000000000000aa"
	if err := holder.WriteAtomicJSON("series.json", SeriesManifest{
		Schema:   SchemaSeries,
		SeriesID: sidHold,
		State:    StateRunning,
		PID:      os.Getpid(),
	}); err != nil {
		holder.Close()
		t.Fatal(err)
	}
	// Verify StatusSeries distinguishes a non-series lock holder (snap) even when stale
	// non-terminal series.json sits on disk with no live control.sock listener!
	stSnapOnStale, sErr := StatusSeries("", out2)
	if sErr != nil || stSnapOnStale.Running || !stSnapOnStale.CaptureBusy || !stSnapOnStale.UncertainCleanup {
		t.Fatalf("expected running=false capture_busy=true uncertain_cleanup=true for snap on stale series.json, got %+v err=%v", stSnapOnStale, sErr)
	}

	// Verify PlanAndPublishFramePair refuses to commit after an expired deadline and leaves zero frames.
	if _, pErr := holder.PlanAndPublishFramePair(
		RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
		sidHold, 1, time.Now().UTC(), time.Now().Add(-time.Millisecond), j1, j1, nil, LatestManifest{Device: "Cam"},
	); pErr == nil || ErrorCodeOf(pErr) != CodeCaptureTimeout {
		t.Fatalf("expired deadline publish got %v, want capture_timeout", pErr)
	}
	if _, lErr := os.Lstat(filepath.Join(holder.OutDir, "latest.json")); !os.IsNotExist(lErr) {
		t.Fatalf("expired deadline publish wrote latest.json")
	}

	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		time.Sleep(135 * time.Millisecond)
		holder.Close()
	}()
	defer func() { <-closeDone }()
	start := time.Now()
	_, err = StopSeries(context.Background(), StopConfig{OutDir: out2, SeriesID: sidHold, Timeout: 120 * time.Millisecond})
	elapsed := time.Since(start)
	if err == nil || ErrorCodeOf(err) != CodeStopTimeout || ExitCodeOf(err) != 1 {
		t.Fatalf("expected stop_timeout/1 on near-deadline release, got %v (elapsed=%s)", err, elapsed)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("stop timeout exceeded bounded wait: %s", elapsed)
	}

	// 3. In-flight succession: while StopSeries polls for series A (whose socket is absent),
	// successor B writes series.json -> StopSeries MUST fail closed with series_id_mismatch/2!
	out3 := filepath.Join(dir, "inflight-succ")
	h3, err := OpenRootAndLock(out3, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := h3.InitSubdirsAndReconcile(RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}); err != nil {
		h3.Close()
		t.Fatal(err)
	}
	sidA := "s-20261216T100000000000Z-00000000000000a1"
	sidB := "s-20261216T100001000000Z-00000000000000b2"
	if err := h3.WriteAtomicJSON("series.json", SeriesManifest{Schema: SchemaSeries, SeriesID: sidA, State: StateRunning}); err != nil {
		h3.Close()
		t.Fatal(err)
	}
	succWritten := make(chan struct{})
	go func() {
		defer close(succWritten)
		time.Sleep(60 * time.Millisecond)
		_ = h3.WriteAtomicJSON("series.json", SeriesManifest{Schema: SchemaSeries, SeriesID: sidB, State: StateRunning})
	}()
	defer func() {
		<-succWritten
		h3.Close()
	}()
	if _, err := StopSeries(context.Background(), StopConfig{OutDir: out3, SeriesID: sidA, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesIDMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("in-flight succession got %v, want series_id_mismatch/2", err)
	}
}

func startSeriesWithHoldingHookAndKill(t *testing.T, sub string) (SeriesConfig, ReadinessReply, int) {
	t.Helper()
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 100, G: 100, B: 100, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	hookStarted := filepath.Join(dir, "hook-started")
	hookPIDFile := filepath.Join(dir, "hook.pid")
	hook := writeExecScript(t, dir, "hold-hook.sh", fmt.Sprintf(`
echo $$ > %q
: > %q
/bin/sleep 15
`, hookPIDFile, hookStarted))

	cfg := makeTestSeriesConfig(t, dir, sub, fake)
	cfg.Interval = 5 * time.Second
	cfg.Hook = HookConfig{Path: hook, Timeout: 15 * time.Second}
	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	reaped := false
	t.Cleanup(func() {
		if !reaped {
			_ = syscall.Kill(-reply.PID, syscall.SIGKILL)
			_ = syscall.Kill(reply.PID, syscall.SIGKILL)
			var ws unix.WaitStatus
			_, _ = unix.Wait4(reply.PID, &ws, 0, nil)
		}
	})
	// Assert hook-start marker WAS deterministically reached before SIGKILL!
	waitFileExists(t, hookStarted, 10*time.Second)

	rawPID, err := os.ReadFile(hookPIDFile)
	if err != nil {
		t.Fatalf("read hook pid: %v", err)
	}
	hpid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || hpid <= 0 {
		t.Fatalf("invalid hook pid %q", string(rawPID))
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-hpid, syscall.SIGKILL)
		_ = syscall.Kill(hpid, syscall.SIGKILL)
	})

	if err := syscall.Kill(reply.PID, syscall.SIGKILL); err != nil {
		t.Fatalf("kill supervisor: %v", err)
	}
	var ws unix.WaitStatus
	for {
		if _, wErr := unix.Wait4(reply.PID, &ws, 0, nil); wErr != unix.EINTR {
			break
		}
	}
	reaped = true
	return cfg, reply, hpid
}

func TestSeriesLockNotInheritedByChildren(t *testing.T) {
	cfg, _, hpid := startSeriesWithHoldingHookAndKill(t, "no-inherit")
	// Verify the orphaned hook child is STILL alive right now.
	if err := syscall.Kill(hpid, 0); err != nil {
		t.Fatalf("expected hook child %d still alive after supervisor SIGKILL: %v", hpid, err)
	}
	// Because series.lock was opened O_CLOEXEC, the surviving hook child does NOT hold it!
	store, err := OpenRootReadOnly(cfg.Capture.OutDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	held, err := store.ProbeLock()
	if err != nil || held {
		t.Fatalf("series.lock was inherited by child process: held=%t err=%v", held, err)
	}
}

func TestSeriesStopReportsUncertainCleanupOnAbruptDeath(t *testing.T) {
	cfg, reply, _ := startSeriesWithHoldingHookAndKill(t, "uncertain")

	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil {
		t.Fatalf("StatusSeries: %v", err)
	}
	if st.Running || !st.UncertainCleanup {
		t.Fatalf("expected running=false uncertain_cleanup=true, got %+v", st)
	}
	_, err = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 3 * time.Second})
	if ErrorCodeOf(err) != CodeUncertainCleanup || ExitCodeOf(err) != 1 {
		t.Fatalf("abrupt death stop got %v, want uncertain_cleanup/1", err)
	}
	stAfter, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil || stAfter.Series == nil || stAfter.Series.State != StateRunning {
		t.Fatalf("series stop must NOT fabricate terminal state after crash, got %+v err=%v", stAfter, err)
	}
}

func TestSeriesGoldenWireJSONFields(t *testing.T) {
	// Starting/fresh SeriesManifest MUST always serialize required zero-valued fields.
	m := SeriesManifest{
		Schema:   SchemaSeries,
		SeriesID: "s-20261216T100000000000Z-0123456789abcdef",
		State:    StateStarting,
	}
	rawM, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var mMap map[string]any
	if err := json.Unmarshal(rawM, &mMap); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"mode", "diff_overlay", "diff_warnings", "last_diff_warning", "last_seq", "last_retention_warning", "last_error_code", "last_error"} {
		if _, ok := mMap[key]; !ok {
			t.Fatalf("SeriesManifest JSON omitted required zero-valued field %q: %s", key, string(rawM))
		}
	}

	// Verify frameEventFromLatest copies diff_overlay_path + diff_bbox on normal overlay.
	evOverlay := frameEventFromLatest(LatestManifest{
		SeriesID:        m.SeriesID,
		Seq:             2,
		FullPath:        "/private/tmp/a-full.jpg",
		PreviewPath:     "/private/tmp/a-preview.jpg",
		DiffOverlayPath: "/private/tmp/a-diff.jpg",
		DiffBBox:        &DiffBBox{X: 10, Y: 20, W: 30, H: 40},
	})
	if evOverlay.DiffOverlayPath != "/private/tmp/a-diff.jpg" || evOverlay.DiffBBox == nil || *evOverlay.DiffBBox != (DiffBBox{X: 10, Y: 20, W: 30, H: 40}) || evOverlay.DiffWarning != "" {
		t.Fatalf("frameEventFromLatest overlay fields mismatch: %+v", evOverlay)
	}
	// Verify production supervisor tick path handles injected overlay encode failure fail-open:
	// preserves exact diff_bbox, omits diff_overlay_path/diff_overlay_bytes, increments diff_warnings,
	// sets last_diff_warning, writes structured warning to attached warnOut, and emits matching
	// committed latest.json + hook event.
	ovDir := shortTempDir(t)
	ovBg := color.RGBA{R: 30, G: 60, B: 120, A: 255}
	ovRed := color.RGBA{R: 245, G: 20, B: 20, A: 255}
	ovF1 := filepath.Join(ovDir, "ov1.jpg")
	ovF2 := filepath.Join(ovDir, "ov2.jpg")
	// 16x16 top-left patch aligns cleanly on JPEG 16x16 MCU boundary (0 spill into adjacent tiles):
	// 160x90 -> 80x45 preview puts changed pixels in [0,8)x[0,8), covering 8x8 tiles (tc=0, tr=0..1)
	// => exact DiffBBox{X: 0, Y: 0, W: 10, H: 11}.
	wantOvBBox := DiffBBox{X: 0, Y: 0, W: 10, H: 11}
	if err := os.WriteFile(ovF1, encodeJPEG(t, makeSolidImage(160, 90, ovBg), 85), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ovF2, encodeJPEG(t, makePatchedImage(160, 90, ovBg, ovRed, image.Rect(0, 0, 16, 16)), 85), 0o600); err != nil {
		t.Fatal(err)
	}
	ovCtr := filepath.Join(ovDir, "ctr")
	ovFF := writeExecScript(t, ovDir, "ov-fail-ff", fmt.Sprintf(`
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
INV
    exit 1
  fi
done
n=1
if [ -f %q ]; then n=$(($(cat %q) + 1)); fi
echo "$n" > %q
if [ "$n" -eq 2 ]; then
  tries=0
  while [ ! -f %q/seen-1 ] && [ "$tries" -lt 100 ]; do
    /bin/sleep 0.05
    tries=$((tries + 1))
  done
  if [ ! -f %q/seen-1 ]; then
    echo "seen-1 barrier missing" >&2
    exit 1
  fi
elif [ "$n" -ge 3 ]; then
  # Hold capture 3+ until StopSeries cancels the process group so seq 3
  # can never coalesce seq 2's hook delivery or overwrite committed seq 2 latest.json.
  exec /bin/sleep 30
fi
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
if [ "$n" -eq 1 ]; then /bin/cat %q; else /bin/cat %q; fi
exit 0
`, ovCtr, ovCtr, ovCtr, ovDir, ovDir, ovF1, ovF2))
	ovEvFile := filepath.Join(ovDir, "ov-events.jsonl")
	ovHook := writeExecScript(t, ovDir, "ov-hook", fmt.Sprintf(`
line=$(/bin/cat)
printf '%%s\n' "$line" >> %q
seq=$(printf '%%s' "$line" | /usr/bin/sed -n 's/.*"seq":\([0-9]*\).*/\1/p')
if [ -n "$seq" ]; then : > %q/seen-"$seq"; fi
`, ovEvFile, ovDir))
	ovCfg := makeTestSeriesConfig(t, ovDir, "ov-fail-out", ovFF)
	ovCfg.Capture.WarmupFrames = 0
	ovCfg.Capture.CaptureTimeout = 8 * time.Second
	ovCfg.Interval = 1 * time.Second
	ovCfg.Duration = 20 * time.Second
	ovCfg.Diff = DiffConfig{MinDiff: 0.05, MinDiffSet: true, MaxSkipInterval: 10 * time.Second, MaxSkipIntervalSet: true, DiffOverlay: true}
	ovCfg.Hook = HookConfig{Path: ovHook, Timeout: 3 * time.Second}
	if err := ValidateSeriesConfig(&ovCfg); err != nil {
		t.Fatal(err)
	}
	rawOvCfg, err := json.Marshal(ovCfg)
	if err != nil {
		t.Fatal(err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		_ = readyR.Close()
		_ = readyW.Close()
		t.Fatal(err)
	}
	if _, err := cfgW.Write(rawOvCfg); err != nil {
		t.Fatal(err)
	}
	_ = cfgW.Close()
	readyDup, err := unix.Dup(int(readyW.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	cfgDup, err := unix.Dup(int(cfgR.Fd()))
	if err != nil {
		_ = unix.Close(readyDup)
		t.Fatal(err)
	}
	_ = readyW.Close()
	_ = cfgR.Close()

	origEncoder := encodeDiffOverlayFunc
	encodeDiffOverlayFunc = func(preview image.Image, mask DiffTileMask, quality int) ([]byte, error) {
		return nil, NewError(CodeFrameDecodeFailed, "injected overlay encoder fault", nil)
	}

	var warnOutBuf bytes.Buffer
	supDone := make(chan int, 1)
	supJoined := false
	var ovReady ReadinessReply
	go func() {
		supDone <- RunSupervisorWithStderr(readyDup, cfgDup, &warnOutBuf)
	}()
	defer func() {
		if !supJoined {
			if ovReady.OK && ovReady.OutDir != "" && ovReady.SeriesID != "" {
				_, _ = StopSeries(context.Background(), StopConfig{OutDir: ovReady.OutDir, SeriesID: ovReady.SeriesID, Timeout: 5 * time.Second})
			}
			<-supDone
		}
		encodeDiffOverlayFunc = origEncoder
	}()

	if err := json.NewDecoder(readyR).Decode(&ovReady); err != nil || !ovReady.OK {
		_ = readyR.Close()
		t.Fatalf("in-process supervisor readiness failed: %+v err=%v", ovReady, err)
	}
	_ = readyR.Close()
	waitFileExists(t, filepath.Join(ovDir, "seen-2"), 10*time.Second)
	ovStop, err := StopSeries(context.Background(), StopConfig{OutDir: ovReady.OutDir, SeriesID: ovReady.SeriesID, Timeout: 5 * time.Second})
	if err != nil || ovStop.State != StateStopped {
		t.Fatalf("StopSeries ov-fail: rep=%+v err=%v", ovStop, err)
	}
	rc := <-supDone
	supJoined = true
	encodeDiffOverlayFunc = origEncoder
	if rc != 0 {
		t.Fatalf("in-process supervisor exit=%d, want 0", rc)
	}

	if ovStop.Series == nil || ovStop.Series.FramesEmitted != 2 || ovStop.Series.LastSeq != 2 || ovStop.Series.DiffWarnings != 1 || ovStop.Series.LastDiffWarning != DiffWarningOverlayRenderFailed {
		t.Fatalf("production supervisor render-fail counters mismatch: %+v", ovStop.Series)
	}
	wantWarnPrefix := fmt.Sprintf("mac-camera-capture: warning: series_id=%s seq=2 code=%s detail=", ovReady.SeriesID, DiffWarningOverlayRenderFailed)
	if !strings.Contains(warnOutBuf.String(), wantWarnPrefix) || !strings.Contains(warnOutBuf.String(), "injected overlay encoder fault") {
		t.Fatalf("attached warnOut missing structured overlay render warning %q: %q", wantWarnPrefix, warnOutBuf.String())
	}

	// Verify committed latest.json on disk for seq 2 preserves exact diff_bbox + diff_warning
	// and omits both diff_overlay_path and diff_overlay_bytes.
	rawOvLatest, err := os.ReadFile(filepath.Join(ovReady.OutDir, "latest.json"))
	if err != nil {
		t.Fatalf("read ov-fail latest.json: %v", err)
	}
	var ovLatest LatestManifest
	if err := json.Unmarshal(rawOvLatest, &ovLatest); err != nil {
		t.Fatalf("unmarshal ov-fail latest.json: %v", err)
	}
	var ovLatestMap map[string]any
	if err := json.Unmarshal(rawOvLatest, &ovLatestMap); err != nil {
		t.Fatalf("unmarshal ov-fail latest.json map: %v", err)
	}
	if ovLatest.SeriesID != ovReady.SeriesID || ovLatest.Seq != 2 || !ovLatest.Changed {
		t.Fatalf("ov-fail committed latest.json header mismatch: %+v", ovLatest)
	}
	if ovLatest.DiffBBox == nil || *ovLatest.DiffBBox != wantOvBBox {
		t.Fatalf("ov-fail latest.json diff_bbox=%+v, want %+v", ovLatest.DiffBBox, wantOvBBox)
	}
	if ovLatest.DiffWarning != DiffWarningOverlayRenderFailed || ovLatest.DiffOverlayPath != "" || ovLatest.DiffOverlayBytes != 0 {
		t.Fatalf("ov-fail latest.json warning/overlay fields mismatch: %+v", ovLatest)
	}
	if ovLatestMap["diff_warning"] != DiffWarningOverlayRenderFailed {
		t.Fatalf("ov-fail latest.json raw diff_warning=%v, want %q", ovLatestMap["diff_warning"], DiffWarningOverlayRenderFailed)
	}
	for _, k := range []string{"diff_overlay_path", "diff_overlay_bytes"} {
		if _, has := ovLatestMap[k]; has {
			t.Fatalf("ov-fail latest.json MUST omit %q: %s", k, string(rawOvLatest))
		}
	}

	rawOvEvs, err := os.ReadFile(ovEvFile)
	if err != nil {
		t.Fatal(err)
	}
	foundOvSeq2 := false
	for _, line := range strings.Split(strings.TrimSpace(string(rawOvEvs)), "\n") {
		var ev FrameEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Seq != 2 {
			continue
		}
		foundOvSeq2 = true
		var evMap map[string]any
		if err := json.Unmarshal([]byte(line), &evMap); err != nil {
			t.Fatal(err)
		}
		if _, hasOv := evMap["diff_overlay_path"]; hasOv {
			t.Fatalf("injected render failure event MUST omit diff_overlay_path: %s", line)
		}
		if evMap["diff_warning"] != DiffWarningOverlayRenderFailed {
			t.Fatalf("injected render failure event raw diff_warning=%v, want %q", evMap["diff_warning"], DiffWarningOverlayRenderFailed)
		}
		if ev.DiffBBox == nil || *ev.DiffBBox != wantOvBBox || ev.DiffWarning != DiffWarningOverlayRenderFailed {
			t.Fatalf("injected render failure event must preserve exact diff_bbox=%+v and diff_warning: got %+v", wantOvBBox, ev)
		}
	}
	if !foundOvSeq2 {
		t.Fatalf("seq 2 hook event missing from ov-fail run: %s", string(rawOvEvs))
	}

	// ControlResponse during starting MUST always serialize last_seq=0.
	c := ControlResponse{OK: true, SeriesID: m.SeriesID, State: StateStarting, PID: 123, LastSeq: 0}
	rawC, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var cMap map[string]any
	if err := json.Unmarshal(rawC, &cMap); err != nil {
		t.Fatal(err)
	}
	if _, ok := cMap["last_seq"]; !ok {
		t.Fatalf("ControlResponse JSON omitted required last_seq at zero: %s", string(rawC))
	}

	// Stop control acknowledgement MUST carry the manifest's actual LastSeq (never hard-coded 0).
	base := shortTempDir(t)
	st, err := OpenRootAndLock(filepath.Join(base, "ack-seq"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.InitSubdirsAndReconcile(RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}); err != nil {
		t.Fatal(err)
	}
	lctx, lcancel := context.WithCancel(context.Background())
	defer lcancel()
	sup := &supervisor{
		store:      st,
		seriesID:   m.SeriesID,
		lifeCtx:    lctx,
		lifeCancel: lcancel,
		manifest: SeriesManifest{
			Schema:   SchemaSeries,
			SeriesID: m.SeriesID,
			State:    StateRunning,
			LastSeq:  7,
		},
	}
	stopAck := sup.handleControl(ControlRequest{Op: "stop", SeriesID: m.SeriesID})
	if !stopAck.OK || stopAck.State != StateStopping || stopAck.LastSeq != 7 {
		t.Fatalf("stop ACK missing serialized last_seq=7: %+v", stopAck)
	}

	// Verify isTransientControlDisconnect does NOT mask SetDeadline/storage errors
	// while still recognizing ENOENT/ECONNREFUSED socket shutdown transitions.
	if isTransientControlDisconnect(NewError(CodeStorageError, "set control socket deadline", os.ErrInvalid)) {
		t.Fatal("isTransientControlDisconnect must NOT suppress CodeStorageError")
	}
	if isTransientControlDisconnect(NewError(CodeStopTimeout, "timed out", nil)) {
		t.Fatal("isTransientControlDisconnect must NOT suppress CodeStopTimeout")
	}
	if !isTransientControlDisconnect(os.ErrNotExist) || !isTransientControlDisconnect(unix.ECONNREFUSED) {
		t.Fatal("isTransientControlDisconnect must allow ENOENT and ECONNREFUSED")
	}

	// Verify recordHookStats serializes fatal manifest write failure under pubMu
	// and transitions to stopping/StateError cleanly.
	sup2 := &supervisor{
		store:      st,
		seriesID:   m.SeriesID,
		lifeCtx:    lctx,
		lifeCancel: lcancel,
		hookWorker: NewHookWorker(lctx, HookConfig{}, time.Now().Add(time.Minute), nil),
		manifest: SeriesManifest{
			Schema:   SchemaSeries,
			SeriesID: m.SeriesID,
			State:    StateRunning,
		},
	}
	// Plant a symlink at series.json so commitManifest fails with CodeUnsafePath.
	_ = os.Remove(filepath.Join(st.OutDir, "series.json"))
	if err := os.Symlink("/private/tmp/other", filepath.Join(st.OutDir, "series.json")); err != nil {
		t.Fatal(err)
	}
	sup2.recordHookStats(1, 0, 0)
	if !sup2.isStopping() || !sup2.hasFatalErr() {
		t.Fatalf("recordHookStats manifest error did not serialize into stopping/fatalErr: stopping=%t fatal=%t", sup2.isStopping(), sup2.hasFatalErr())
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

func TestSeriesDiffOverlayEndToEndWireAndCleanup(t *testing.T) {
	dir := shortTempDir(t)
	bg := color.RGBA{R: 30, G: 60, B: 120, A: 255}
	red := color.RGBA{R: 245, G: 20, B: 20, A: 255}
	green := color.RGBA{R: 40, G: 200, B: 60, A: 255}

	// Frame 1 (160x90 -> preview 80x45): solid blue baseline.
	// Frame 2 (160x90 -> preview 80x45): red patch in top-left [0,20)x[0,12) -> changed!
	// Frame 3 (160x90 -> preview 80x45): identical to Frame 2 -> static forced_confirm!
	// Frame 4 (120x80 -> preview 80x53): dimension mismatch -> fail-open diff_dimension_mismatch!
	// Frame 5+ (120x80 -> preview 80x53): identical to Frame 4 -> static confirm on new baseline, prunes Frame 2!
	j1 := encodeJPEG(t, makeSolidImage(160, 90, bg), 85)
	j2 := encodeJPEG(t, makePatchedImage(160, 90, bg, red, image.Rect(0, 0, 20, 12)), 85)
	j4 := encodeJPEG(t, makeSolidImage(120, 80, green), 85)

	f1Path := filepath.Join(dir, "f1.jpg")
	f2Path := filepath.Join(dir, "f2.jpg")
	f4Path := filepath.Join(dir, "f4.jpg")
	for p, b := range map[string][]byte{f1Path: j1, f2Path: j2, f4Path: j4} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ctrFile := filepath.Join(dir, "ctr.txt")
	fakeFF := writeExecScript(t, dir, "fake-ff-diff", fmt.Sprintf(`
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
INV
    exit 1
  fi
done
n=1
if [ -f %q ]; then n=$(($(cat %q) + 1)); fi
echo "$n" > %q
# Barrier-gate captures 2..5 on bounded receipt of the preceding hook event
# so seq 1..4 are deterministically delivered without coalescing or early stop.
if [ "$n" -ge 2 ] && [ "$n" -le 5 ]; then
  prev=$((n - 1))
  tries=0
  while [ ! -f %q/hook-seen-"$prev" ] && [ "$tries" -lt 100 ]; do
    /bin/sleep 0.05
    tries=$((tries + 1))
  done
fi
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
if [ "$n" -le 3 ]; then
  echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
else
  echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 120x80, 0/1, 1000k tbn" >&2
fi
if [ "$n" -eq 1 ]; then
  /bin/cat %q
elif [ "$n" -le 3 ]; then
  /bin/cat %q
else
  /bin/cat %q
fi
exit 0
`, ctrFile, ctrFile, ctrFile, dir, f1Path, f2Path, f4Path))

	eventsFile := filepath.Join(dir, "events.jsonl")
	overlayCheckFile := filepath.Join(dir, "overlay-check.txt")
	hook := writeExecScript(t, dir, "diff-hook", fmt.Sprintf(`
line=$(/bin/cat)
printf '%%s\n' "$line" >> %q
ov=$(printf '%%s' "$line" | /usr/bin/sed -n 's/.*"diff_overlay_path":"\([^"]*\)".*/\1/p')
if [ -n "$ov" ] && [ -f "$ov" ]; then
  mode=$(/usr/bin/stat -f '%%Lp' "$ov")
  printf '%%s %%s\n' "$mode" "$ov" >> %q
fi
seq=$(printf '%%s' "$line" | /usr/bin/sed -n 's/.*"seq":\([0-9]*\).*/\1/p')
if [ -n "$seq" ]; then : > %q/hook-seen-"$seq"; fi
`, eventsFile, overlayCheckFile, dir))

	cfg := makeTestSeriesConfig(t, dir, "diff-e2e", fakeFF)
	cfg.Capture.WarmupFrames = 0
	cfg.Capture.Retention = RetentionConfig{MaxFrames: 3, MaxBytes: 1 << 20, MinRetain: 1}
	cfg.Interval = 1 * time.Second
	cfg.Duration = 30 * time.Second
	cfg.Diff = DiffConfig{
		MinDiff:            0.05,
		MinDiffSet:         true,
		MaxSkipInterval:    10 * time.Second,
		MaxSkipIntervalSet: true,
		DiffOverlay:        true,
	}
	cfg.Hook = HookConfig{Path: hook, Timeout: 3 * time.Second}

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}
	t.Cleanup(func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: reply.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	})

	// Seq 1 readiness MUST omit diff_bbox and diff_overlay_path.
	if reply.Latest == nil || reply.Latest.DiffBBox != nil || reply.Latest.DiffOverlayPath != "" || reply.Latest.DiffWarning != "" {
		t.Fatalf("seq 1 should omit diff_bbox/overlay/warning: %+v", reply.Latest)
	}

	// Wait until seq 5 has been emitted AND seq 4's hook delivery marker exists BEFORE stopping.
	waitFileExists(t, filepath.Join(dir, "hook-seen-4"), 20*time.Second)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		st, sErr := StatusSeries("", reply.OutDir)
		if sErr == nil && st.Series != nil && st.Series.FramesEmitted >= 5 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stopRep, err := StopSeries(context.Background(), StopConfig{OutDir: reply.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	if err != nil || stopRep.State != StateStopped {
		t.Fatalf("StopSeries: rep=%+v err=%v", stopRep, err)
	}
	if stopRep.Series == nil || !stopRep.Series.DiffOverlay || stopRep.Series.FramesEmitted < 5 {
		t.Fatalf("unexpected stopped series manifest: %+v", stopRep.Series)
	}
	if stopRep.Series.DiffWarnings != 1 || stopRep.Series.LastDiffWarning != DiffWarningDimensionMismatch {
		t.Fatalf("expected exactly 1 diff_dimension_mismatch warning, got count=%d last=%q", stopRep.Series.DiffWarnings, stopRep.Series.LastDiffWarning)
	}

	// Inspect raw JSON and decoded hook events UNCONDITIONALLY across seq 1..4.
	rawEv, err := os.ReadFile(eventsFile)
	if err != nil {
		t.Fatalf("read hook events: %v", err)
	}
	bySeq := map[int64]FrameEvent{}
	rawBySeq := map[int64]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(string(rawEv)), "\n") {
		if line == "" {
			continue
		}
		var ev FrameEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal hook event %q: %v", line, err)
		}
		var rawMap map[string]any
		if err := json.Unmarshal([]byte(line), &rawMap); err != nil {
			t.Fatalf("unmarshal raw hook map %q: %v", line, err)
		}
		bySeq[ev.Seq] = ev
		rawBySeq[ev.Seq] = rawMap
	}
	// Seq 1: baseline omits diff_bbox, diff_overlay_path, diff_warning on wire.
	if _, ok1 := bySeq[1]; !ok1 {
		t.Fatalf("missing seq 1 hook event (got seqs=%v)", bySeq)
	}
	for _, k := range []string{"diff_bbox", "diff_overlay_path", "diff_warning"} {
		if _, has := rawBySeq[1][k]; has {
			t.Fatalf("seq 1 raw hook JSON must omit %q: %+v", k, rawBySeq[1])
		}
	}
	// Seq 2: changed frame emits diff_bbox + diff_overlay_path and omits diff_warning.
	ev2, ok2 := bySeq[2]
	if !ok2 || !ev2.Changed || ev2.DiffBBox == nil || ev2.DiffOverlayPath == "" || ev2.DiffWarning != "" {
		t.Fatalf("seq 2 hook event missing diff_bbox or diff_overlay_path: %+v (all=%+v)", ev2, bySeq)
	}
	if _, hasWarn := rawBySeq[2]["diff_warning"]; hasWarn {
		t.Fatalf("seq 2 raw hook JSON must omit diff_warning: %+v", rawBySeq[2])
	}
	if ev2.DiffBBox.X < 0 || ev2.DiffBBox.Y < 0 || ev2.DiffBBox.W <= 0 || ev2.DiffBBox.H <= 0 ||
		ev2.DiffBBox.X+ev2.DiffBBox.W > ev2.PreviewWidth || ev2.DiffBBox.Y+ev2.DiffBBox.H > ev2.PreviewHeight {
		t.Fatalf("seq 2 diff_bbox out of bounds: %+v", ev2)
	}
	// Seq 3: static forced_confirm MUST be delivered and omit diff_bbox, diff_overlay_path, diff_warning.
	ev3, ok3 := bySeq[3]
	if !ok3 || ev3.Changed || ev3.DiffBBox != nil || ev3.DiffOverlayPath != "" || ev3.DiffWarning != "" {
		t.Fatalf("seq 3 static forced_confirm mismatch: ok=%t ev=%+v (all=%+v)", ok3, ev3, bySeq)
	}
	for _, k := range []string{"diff_bbox", "diff_overlay_path", "diff_warning"} {
		if _, has := rawBySeq[3][k]; has {
			t.Fatalf("seq 3 raw hook JSON must omit %q: %+v", k, rawBySeq[3])
		}
	}
	// Seq 4: dimension mismatch MUST be delivered with diff_warning and omit diff_bbox & diff_overlay_path!
	ev4, ok4 := bySeq[4]
	if !ok4 || ev4.DiffWarning != DiffWarningDimensionMismatch || ev4.DiffBBox != nil || ev4.DiffOverlayPath != "" {
		t.Fatalf("seq 4 dimension mismatch event missing/invalid: ok=%t ev=%+v (all=%+v)", ok4, ev4, bySeq)
	}
	if rawBySeq[4]["diff_warning"] != DiffWarningDimensionMismatch {
		t.Fatalf("seq 4 raw JSON diff_warning=%v, want %q", rawBySeq[4]["diff_warning"], DiffWarningDimensionMismatch)
	}
	for _, k := range []string{"diff_bbox", "diff_overlay_path"} {
		if _, has := rawBySeq[4][k]; has {
			t.Fatalf("seq 4 raw hook JSON must omit %q: %+v", k, rawBySeq[4])
		}
	}
	// Verify seq 2 diff.jpg actually existed with exact 0600 permissions when hook fired.
	ovCheck, err := os.ReadFile(overlayCheckFile)
	if err != nil || !strings.Contains(string(ovCheck), "600 "+ev2.DiffOverlayPath) {
		t.Fatalf("expected 0600 diff.jpg observed by hook, got %q (err=%v)", string(ovCheck), err)
	}
	// After seq 5 published with MaxFrames=3, seq 2 (including -000002-diff.jpg!) MUST be pruned with 0 orphans!
	if _, err := os.Lstat(ev2.DiffOverlayPath); !os.IsNotExist(err) {
		t.Fatalf("pruned seq 2 left orphan diff.jpg at %s", ev2.DiffOverlayPath)
	}
	entries, err := os.ReadDir(filepath.Join(reply.OutDir, "frames"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "-000001-") || strings.Contains(e.Name(), "-000002-") {
			t.Fatalf("unexpected unpruned seq 1/2 artifact in frames/: %s", e.Name())
		}
	}
}
