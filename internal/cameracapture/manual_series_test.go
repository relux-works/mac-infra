//go:build darwin

package cameracapture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func makeManualTestSeriesConfig(t *testing.T, dir, outSub, fakeFFmpeg string, minDiff float64, overlay bool) SeriesConfig {
	t.Helper()
	return SeriesConfig{
		Capture: CaptureConfig{
			Device:         "0",
			OutDir:         filepath.Join(dir, outSub),
			FPS:            30,
			WarmupFrames:   0,
			PreviewWidth:   80,
			JPEGQuality:    85,
			CaptureTimeout: 5 * time.Second,
			FFmpegPath:     fakeFFmpeg,
			Retention:      RetentionConfig{MaxFrames: 20, MaxBytes: 4 << 20, MinRetain: 2},
		},
		Manual:   true,
		Duration: 30 * time.Second,
		Diff: DiffConfig{
			MinDiff:     minDiff,
			MinDiffSet:  true,
			DiffOverlay: overlay,
		},
	}
}

func readCounterFile(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatalf("read counter %s: %v", path, err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse counter %s (%q): %v", path, string(raw), err)
	}
	return n
}

func TestManualSeriesStartSnapChangedStaticAndStop(t *testing.T) {
	dir := shortTempDir(t)
	bg := color.RGBA{R: 40, G: 70, B: 130, A: 255}
	red := color.RGBA{R: 245, G: 25, B: 25, A: 255}
	// 160x90 -> 80x45 preview; 16x16 top-left patch maps to [0,8)x[0,8) covering tiles (tc=0, tr=0..1) -> DiffBBox{0,0,10,11}.
	wantBBox := DiffBBox{X: 0, Y: 0, W: 10, H: 11}
	fBase := filepath.Join(dir, "base.jpg")
	fChanged := filepath.Join(dir, "changed.jpg")
	if err := os.WriteFile(fBase, encodeJPEG(t, makeSolidImage(160, 90, bg), 85), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fChanged, encodeJPEG(t, makePatchedImage(160, 90, bg, red, image.Rect(0, 0, 16, 16)), 85), 0o600); err != nil {
		t.Fatal(err)
	}

	// Sequence of frames emitted on capture calls:
	// 1 (readiness): fBase
	// 2 (snap #1):   fChanged (changed vs fBase -> diff_bbox + -diff.jpg)
	// 3 (snap #2):   fChanged (static vs fChanged -> emitted, changed=false, NO diff_bbox, NO -diff.jpg, baseline=fChanged)
	// 4 (snap #3):   fBase    (changed vs fChanged -> proves baseline stayed fChanged & updates cleanly)
	ctrFile := filepath.Join(dir, "cap-count")
	fake := writeExecScript(t, dir, "manual-seq-ff", fmt.Sprintf(`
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
printf '%%d' "$n" > %q
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
if [ "$n" -eq 1 ] || [ "$n" -eq 4 ]; then
  /bin/cat %q
else
  /bin/cat %q
fi
exit 0
`, ctrFile, ctrFile, ctrFile, fBase, fChanged))

	cfg := makeManualTestSeriesConfig(t, dir, "manual-ok", fake, 0.05, true)
	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries(--manual): %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	}()

	if !reply.OK || reply.State != StateRunning || reply.Series == nil || reply.Series.Mode != ModeManual {
		t.Fatalf("unexpected manual readiness reply: %+v", reply)
	}
	if reply.Series.IntervalMS != 0 || reply.Series.MaxSkipIntervalMS != 0 || reply.Series.LastSeq != 1 || reply.Latest == nil || reply.Latest.Seq != 1 {
		t.Fatalf("manual readiness bounds/seq mismatch: series=%+v latest=%+v", reply.Series, reply.Latest)
	}
	if reply.Latest.DiffBBox != nil || reply.Latest.DiffOverlayPath != "" || reply.Latest.ForcedConfirm || reply.Latest.ForcedMaxSkip {
		t.Fatalf("seq 1 should omit diff_bbox/overlay and forced flags: %+v", reply.Latest)
	}

	// Prove ZERO background periodic timer fires while idle.
	time.Sleep(600 * time.Millisecond)
	if got := readCounterFile(t, ctrFile); got != 1 {
		t.Fatalf("expected strictly 1 capture (readiness only) while manual series idles, got %d", got)
	}
	st, err := StatusSeries("", cfg.Capture.OutDir)
	if err != nil || !st.Running || st.CaptureBusy || st.UncertainCleanup || st.Series == nil || st.Series.Mode != ModeManual {
		t.Fatalf("StatusSeries manual: %+v err=%v", st, err)
	}

	// Snap #1 (seq 2): changed frame -> diff_bbox + 0600 -diff.jpg + clean preview untouched.
	rep2, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("SnapSeries #1 (changed): %v", err)
	}
	if rep2.SeriesID != reply.SeriesID || rep2.Latest.Seq != 2 || !rep2.Latest.Changed || rep2.Latest.DiffScore < 0.05 {
		t.Fatalf("snap #1 unexpected latest: %+v", rep2.Latest)
	}
	if rep2.Latest.ForcedConfirm || rep2.Latest.ForcedMaxSkip || rep2.Series.FramesSkippedStatic != 0 || rep2.Series.TicksMissed != 0 {
		t.Fatalf("snap #1 unexpected forced/skip counters: latest=%+v series=%+v", rep2.Latest, rep2.Series)
	}
	if rep2.Latest.DiffBBox == nil || *rep2.Latest.DiffBBox != wantBBox {
		t.Fatalf("snap #1 diff_bbox = %+v, want %+v", rep2.Latest.DiffBBox, wantBBox)
	}
	if rep2.Latest.DiffOverlayPath == "" || rep2.Latest.DiffOverlayBytes <= 0 {
		t.Fatalf("snap #1 expected diff overlay path and bytes: %+v", rep2.Latest)
	}
	if stDiff, err := os.Lstat(rep2.Latest.DiffOverlayPath); err != nil || stDiff.Mode().Perm() != 0o600 {
		t.Fatalf("diff overlay file custody failed: stat=%+v err=%v", stDiff, err)
	}
	// Verify clean preview.jpg is not dimmed on static background tile (bottom-right pixel stays near bg).
	prevRaw, err := os.ReadFile(rep2.Latest.PreviewPath)
	if err != nil {
		t.Fatal(err)
	}
	prevImg, err := jpeg.Decode(bytes.NewReader(prevRaw))
	if err != nil {
		t.Fatal(err)
	}
	diffRaw, err := os.ReadFile(rep2.Latest.DiffOverlayPath)
	if err != nil {
		t.Fatal(err)
	}
	diffImg, err := jpeg.Decode(bytes.NewReader(diffRaw))
	if err != nil {
		t.Fatal(err)
	}
	pr, pg, pb, _ := prevImg.At(75, 40).RGBA()
	dr, dg, db, _ := diffImg.At(75, 40).RGBA()
	if uint8(pb>>8) < 100 || uint8(db>>8) >= uint8(pb>>8)/2 || uint8(db>>8) == 0 {
		t.Fatalf("expected clean preview static pixel ~bg and diff overlay dimmed ~33%% (not 0): prev=(%d,%d,%d) diff=(%d,%d,%d)",
			pr>>8, pg>>8, pb>>8, dr>>8, dg>>8, db>>8)
	}

	// Snap #2 (seq 3): static frame identical to seq 2 -> ALWAYS emitted, changed=false, NO diff_bbox / -diff.jpg!
	rep3, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("SnapSeries #2 (static): %v", err)
	}
	if rep3.Latest.Seq != 3 || rep3.Latest.Changed || rep3.Latest.DiffScore >= 0.05 {
		t.Fatalf("snap #2 expected static committed frame seq=3 changed=false, got %+v", rep3.Latest)
	}
	if rep3.Latest.DiffBBox != nil || rep3.Latest.DiffOverlayPath != "" || rep3.Latest.DiffOverlayBytes != 0 {
		t.Fatalf("snap #2 static frame MUST omit diff_bbox and diff_overlay_path: %+v", rep3.Latest)
	}
	if rep3.Latest.ForcedConfirm || rep3.Latest.ForcedMaxSkip || rep3.Series.FramesSkippedStatic != 0 || rep3.Series.FramesEmitted != 3 {
		t.Fatalf("snap #2 counters mismatch: latest=%+v series=%+v", rep3.Latest, rep3.Series)
	}
	seq3Diff := filepath.Join(reply.OutDir, "frames", canonicalDiffOverlayName(reply.SeriesID, 3))
	if _, err := os.Lstat(seq3Diff); !os.IsNotExist(err) {
		t.Fatalf("static manual snap MUST NOT write sibling -diff.jpg: err=%v", err)
	}

	// Snap #3 (seq 4): reverts to fBase -> changed=true against seq 3's committed baseline!
	rep4, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("SnapSeries #3 (revert changed): %v", err)
	}
	if rep4.Latest.Seq != 4 || !rep4.Latest.Changed || rep4.Latest.DiffBBox == nil || *rep4.Latest.DiffBBox != wantBBox || rep4.Latest.DiffOverlayPath == "" {
		t.Fatalf("snap #3 expected changed diff_bbox+overlay against seq 3 baseline, got %+v", rep4.Latest)
	}

	stopRep, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	if err != nil || stopRep.State != StateStopped || stopRep.Series.Mode != ModeManual || stopRep.Series.LastSeq != 4 {
		t.Fatalf("StopSeries manual: %+v err=%v", stopRep, err)
	}
}

func TestManualSeriesHookRetentionAndDeadlineExpiry(t *testing.T) {
	dir := shortTempDir(t)
	bg := color.RGBA{R: 35, G: 65, B: 120, A: 255}
	red := color.RGBA{R: 240, G: 30, B: 30, A: 255}
	f1 := filepath.Join(dir, "f1.jpg")
	f2 := filepath.Join(dir, "f2.jpg")
	fWide := filepath.Join(dir, "fwide.jpg")
	if err := os.WriteFile(f1, encodeJPEG(t, makeSolidImage(160, 90, bg), 85), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, encodeJPEG(t, makePatchedImage(160, 90, bg, red, image.Rect(0, 0, 16, 16)), 85), 0o600); err != nil {
		t.Fatal(err)
	}
	// Different aspect ratio 160x120 -> 80x60 preview triggers diff_dimension_mismatch fail-open + baseline reset.
	if err := os.WriteFile(fWide, encodeJPEG(t, makeSolidImage(160, 120, bg), 85), 0o600); err != nil {
		t.Fatal(err)
	}

	ctr := filepath.Join(dir, "ctr")
	fake := writeExecScript(t, dir, "hook-ret-ff", fmt.Sprintf(`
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
printf '%%d' "$n" > %q
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
if [ "$n" -eq 3 ] || [ "$n" -eq 4 ]; then
  echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x120, 0/1, 1000k tbn" >&2
  /bin/cat %q
elif [ "$n" -eq 2 ]; then
  echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
  /bin/cat %q
else
  echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
  /bin/cat %q
fi
exit 0
`, ctr, ctr, ctr, fWide, f2, f1))

	evFile := filepath.Join(dir, "events.jsonl")
	hook := writeExecScript(t, dir, "rec-hook", fmt.Sprintf(`
line=$(/bin/cat)
printf '%%s\n' "$line" >> %q
seq=$(printf '%%s' "$line" | /usr/bin/sed -n 's/.*"seq":\([0-9]*\).*/\1/p')
if [ -n "$seq" ]; then : > %q/hook-seen-"$seq"; fi
`, evFile, dir))

	cfg := makeManualTestSeriesConfig(t, dir, "hook-ret", fake, 0.05, true)
	cfg.Capture.Retention = RetentionConfig{MaxFrames: 2, MaxBytes: 4 << 20, MinRetain: 2}
	cfg.Hook = HookConfig{Path: hook, Timeout: 3 * time.Second}

	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second})
	}()
	waitFileExists(t, filepath.Join(dir, "hook-seen-1"), 5*time.Second)

	// seq 2: changed -> diff overlay emitted + hook delivered.
	rep2, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || rep2.Latest.Seq != 2 || rep2.Latest.DiffOverlayPath == "" {
		t.Fatalf("snap seq 2: %+v err=%v", rep2, err)
	}
	waitFileExists(t, filepath.Join(dir, "hook-seen-2"), 5*time.Second)

	// seq 3: dimension mismatch -> fail-open with diff_dimension_mismatch warning, resets baseline to 80x60, prunes seq 1.
	rep3, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || rep3.Latest.Seq != 3 || rep3.Latest.DiffWarning != DiffWarningDimensionMismatch || rep3.Latest.DiffBBox != nil || rep3.Latest.DiffOverlayPath != "" {
		t.Fatalf("snap seq 3 dimension mismatch: %+v err=%v", rep3.Latest, err)
	}
	waitFileExists(t, filepath.Join(dir, "hook-seen-3"), 5*time.Second)

	// seq 4: same 80x60 dims as seq 3 -> static (changed=false, no warning!), prunes seq 2 INCLUDING seq 2's -diff.jpg!
	rep4, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || rep4.Latest.Seq != 4 || rep4.Latest.Changed || rep4.Latest.DiffWarning != "" {
		t.Fatalf("snap seq 4 post-reset static: %+v err=%v", rep4.Latest, err)
	}
	waitFileExists(t, filepath.Join(dir, "hook-seen-4"), 5*time.Second)

	// Verify seq 2 full, preview, AND -diff.jpg were ALL pruned cleanly (0 orphans).
	for _, p := range []string{rep2.Latest.FullPath, rep2.Latest.PreviewPath, rep2.Latest.DiffOverlayPath} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected pruned seq 2 artifact %s to be deleted, err=%v", p, err)
		}
	}
	if _, err := StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply.SeriesID, Timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}

	// Verify idle duration expiry transitions cleanly to StateCompleted (NOT StateStopped) and refuses subsequent snap.
	expFF, _ := writeFakeCaptureFFmpeg(t, dir, encodeJPEG(t, makeSolidImage(160, 90, bg), 85), encodeJPEG(t, makeSolidImage(160, 90, bg), 85), "Bench Cam 4K", "")
	expCfg := makeManualTestSeriesConfig(t, dir, "idle-expire", expFF, 0.0, false)
	expCfg.Duration = 3500 * time.Millisecond
	expReply, err := StartSeries(context.Background(), expCfg, "")
	if err != nil {
		t.Fatalf("StartSeries idle-expire: %v", err)
	}
	// Verify --min-diff 0 manual snap emits changed=true without diff_bbox/overlay.
	repZ, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: expCfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || repZ.Latest.Seq != 2 || !repZ.Latest.Changed || repZ.Latest.DiffBBox != nil || repZ.Latest.DiffOverlayPath != "" {
		t.Fatalf("manual --min-diff 0 snap: %+v err=%v", repZ, err)
	}

	waitDeadline := time.Now().Add(6 * time.Second)
	var finalSt StatusReport
	for time.Now().Before(waitDeadline) {
		finalSt, err = StatusSeries("", expCfg.Capture.OutDir)
		if err != nil {
			t.Fatal(err)
		}
		if !finalSt.Running && finalSt.Series != nil && finalSt.Series.State.IsTerminal() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if finalSt.Running || finalSt.Series == nil || finalSt.Series.State != StateCompleted || finalSt.Series.Mode != ModeManual {
		t.Fatalf("expected manual idle expiry to reach StateCompleted, got %+v", finalSt)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: expCfg.Capture.OutDir, SeriesID: expReply.SeriesID, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesNotRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("snap after completed expiry got %v, want series_not_running/2", err)
	}
}

func TestManualSeriesOptionBCrashRecovery(t *testing.T) {
	dir := shortTempDir(t)
	bg := color.RGBA{R: 50, G: 80, B: 120, A: 255}
	red := color.RGBA{R: 230, G: 30, B: 30, A: 255}
	f1 := filepath.Join(dir, "f1.jpg")
	f2 := filepath.Join(dir, "f2.jpg")
	if err := os.WriteFile(f1, encodeJPEG(t, makeSolidImage(160, 90, bg), 85), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, encodeJPEG(t, makePatchedImage(160, 90, bg, red, image.Rect(0, 0, 16, 16)), 85), 0o600); err != nil {
		t.Fatal(err)
	}
	ctr := filepath.Join(dir, "crash-ctr")
	fake := writeExecScript(t, dir, "crash-ff", fmt.Sprintf(`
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
printf '%%d' "$n" > %q
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
if [ "$n" -eq 2 ]; then /bin/cat %q; else /bin/cat %q; fi
exit 0
`, ctr, ctr, ctr, f2, f1))

	cfg := makeManualTestSeriesConfig(t, dir, "crash-rec", fake, 0.05, true)
	reply, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("StartSeries: %v", err)
	}
	rep2, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || rep2.Latest.Seq != 2 || rep2.Latest.DiffOverlayPath == "" {
		t.Fatalf("snap seq 2 before crash: %+v err=%v", rep2, err)
	}

	// Abruptly kill supervisor with SIGKILL so series.lock is released while series.json remains "running".
	if err := syscall.Kill(-reply.PID, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL supervisor: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, err := StatusSeries("", cfg.Capture.OutDir)
		if err == nil && !st.Running && st.UncertainCleanup {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	// series snap MUST fail closed with uncertain_cleanup (exit 1) and NOT overwrite series.json.
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: cfg.Capture.OutDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeUncertainCleanup || ExitCodeOf(err) != 1 {
		t.Fatalf("SnapSeries after SIGKILL got %v, want uncertain_cleanup/1", err)
	}

	// Plant proven .tmp staging artifact + orphan seq 3 -diff.jpg; next manual start MUST clean ONLY those and preserve seq 1 & seq 2.
	provenTmp := filepath.Join(reply.OutDir, ".tmp", ".diff-0123456789abcdef")
	orphanDiff := filepath.Join(reply.OutDir, "frames", canonicalDiffOverlayName(reply.SeriesID, 3))
	if err := os.WriteFile(provenTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanDiff, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}

	reply2, err := StartSeries(context.Background(), cfg, "")
	if err != nil {
		t.Fatalf("successor StartSeries after crash: %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: cfg.Capture.OutDir, SeriesID: reply2.SeriesID, Timeout: 5 * time.Second})
	}()
	if _, err := os.Lstat(provenTmp); !os.IsNotExist(err) {
		t.Fatalf("expected proven .tmp file cleaned by Reconcile, err=%v", err)
	}
	if _, err := os.Lstat(orphanDiff); !os.IsNotExist(err) {
		t.Fatalf("expected orphan -diff.jpg cleaned by Reconcile, err=%v", err)
	}
	for _, keep := range []string{reply.Latest.FullPath, reply.Latest.PreviewPath, rep2.Latest.FullPath, rep2.Latest.PreviewPath, rep2.Latest.DiffOverlayPath} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("expected committed frame %s preserved non-destructively: %v", keep, err)
		}
	}
}

func TestRefuseManualWithIntervalOrMaxSkip(t *testing.T) {
	dir := shortTempDir(t)
	fake := writeExecScript(t, dir, "noop-ff", "exit 0")

	base := func() SeriesConfig {
		return makeManualTestSeriesConfig(t, dir, "val", fake, 0.05, false)
	}

	// Valid manual configs (short duration with min-diff > 0, min-diff == 0, 25h, and exact 168h ManualMaxDuration).
	cOK := base()
	cOK.Duration = 5 * time.Second
	if err := ValidateSeriesConfig(&cOK); err != nil {
		t.Fatalf("valid manual config rejected: %v", err)
	}
	cZero := base()
	cZero.Diff.MinDiff = 0
	if err := ValidateSeriesConfig(&cZero); err != nil {
		t.Fatalf("valid manual --min-diff 0 rejected: %v", err)
	}
	c25h := base()
	c25h.Duration = 25 * time.Hour
	if err := ValidateSeriesConfig(&c25h); err != nil {
		t.Fatalf("valid manual 25h duration rejected: %v", err)
	}
	c168h := base()
	c168h.Duration = ManualMaxDuration
	if err := ValidateSeriesConfig(&c168h); err != nil {
		t.Fatalf("valid manual 168h (7d) duration rejected: %v", err)
	}
	// Periodic mode stays strictly capped at 24h (exact 24h PASS, 25h refused below).
	cPer24 := base()
	cPer24.Manual = false
	cPer24.Interval = time.Second
	cPer24.Duration = MaxDuration
	if err := ValidateSeriesConfig(&cPer24); err != nil {
		t.Fatalf("valid periodic 24h duration rejected: %v", err)
	}

	cases := []struct {
		name     string
		mutate   func(*SeriesConfig)
		wantCode Code
	}{
		{"manual+intervalSet0", func(c *SeriesConfig) { c.IntervalSet = true; c.Interval = 0 }, CodeInvalidArgs},
		{"manual+intervalNonZero", func(c *SeriesConfig) { c.Interval = 20 * time.Second }, CodeInvalidArgs},
		{"manual+maxSkipSet0", func(c *SeriesConfig) { c.Diff.MaxSkipIntervalSet = true; c.Diff.MaxSkipInterval = 0 }, CodeInvalidArgs},
		{"manual+maxSkipNonZero", func(c *SeriesConfig) { c.Diff.MaxSkipInterval = 120 * time.Second }, CodeInvalidArgs},
		{"manual+missingMinDiff", func(c *SeriesConfig) { c.Diff.MinDiffSet = false }, CodeInvalidArgs},
		{"manual+overlayWithZeroMinDiff", func(c *SeriesConfig) { c.Diff.MinDiff = 0; c.Diff.DiffOverlay = true }, CodeInvalidArgs},
		{"manual+zeroDuration", func(c *SeriesConfig) { c.Duration = 0 }, CodeInvalidArgs},
		{"manual+overMaxDuration168h1ns", func(c *SeriesConfig) { c.Duration = ManualMaxDuration + time.Nanosecond }, CodeInvalidArgs},
		{"manual+overMaxDuration169h", func(c *SeriesConfig) { c.Duration = 169 * time.Hour }, CodeInvalidArgs},
		{"periodic+overMaxDuration25h", func(c *SeriesConfig) { c.Manual = false; c.Interval = time.Second; c.Duration = 25 * time.Hour }, CodeInvalidArgs},
		{"manual+relativeHook", func(c *SeriesConfig) { c.Hook.Path = "rel/hook.sh"; c.Hook.Timeout = time.Second }, CodeHookInvalid},
		{"manual+hookArgWithoutHook", func(c *SeriesConfig) { c.Hook.Args = []string{"--x"} }, CodeInvalidArgs},
		{"manual+controlPathTooLong", func(c *SeriesConfig) { c.Capture.OutDir = filepath.Join(dir, strings.Repeat("a", 95)) }, CodeControlSocketPathTooLong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(&c)
			err := ValidateSeriesConfig(&c)
			if ErrorCodeOf(err) != tc.wantCode || ExitCodeOf(err) != 2 {
				t.Fatalf("%s: got %v (code=%q exit=%d), want %q/2", tc.name, err, ErrorCodeOf(err), ExitCodeOf(err), tc.wantCode)
			}
		})
	}

	// Live detached supervisor round-trip with --manual --duration 168h proves exact DurationMS serialization and stop.
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 75, G: 95, B: 115, A: 255}), 85)
	okFF, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	m168Cfg := makeManualTestSeriesConfig(t, dir, "manual-168h-live", okFF, 0.05, false)
	m168Cfg.Duration = ManualMaxDuration
	m168Rep, err := StartSeries(context.Background(), m168Cfg, "")
	if err != nil {
		t.Fatalf("StartSeries(--manual --duration 168h): %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: m168Cfg.Capture.OutDir, SeriesID: m168Rep.SeriesID, Timeout: 5 * time.Second})
	}()
	if m168Rep.Series == nil || m168Rep.Series.Mode != ModeManual || m168Rep.Series.DurationMS != ManualMaxDuration.Milliseconds() {
		t.Fatalf("unexpected 168h manual series manifest: %+v", m168Rep.Series)
	}

	// Verify exact exit code classification of new codes (P2-1).
	if !CodeNotManualSeries.IsRefusal() || ExitCodeOf(NewError(CodeNotManualSeries, "x", nil)) != 2 {
		t.Fatalf("CodeNotManualSeries must be exit 2 refusal")
	}
	if !CodeSeriesNotRunning.IsRefusal() || ExitCodeOf(NewError(CodeSeriesNotRunning, "x", nil)) != 2 {
		t.Fatalf("CodeSeriesNotRunning must be exit 2 refusal")
	}
	if CodeCaptureBusy.IsRefusal() || ExitCodeOf(NewError(CodeCaptureBusy, "x", nil)) != 1 {
		t.Fatalf("CodeCaptureBusy must be exit 1 retryable runtime error")
	}
}

func TestSeriesSnapRefusalsPeriodicMismatchStoppedAndBusy(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 100, G: 110, B: 120, A: 255}), 85)
	f1 := filepath.Join(dir, "f1.jpg")
	if err := os.WriteFile(f1, j1, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Missing out-dir -> series_not_found/2; non-positive timeout -> invalid_args/2.
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: filepath.Join(dir, "does-not-exist"), Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesNotFound || ExitCodeOf(err) != 2 {
		t.Fatalf("missing out-dir got %v, want series_not_found/2", err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: filepath.Join(dir, "any"), Timeout: 0}); ErrorCodeOf(err) != CodeInvalidArgs || ExitCodeOf(err) != 2 {
		t.Fatalf("zero timeout got %v, want invalid_args/2", err)
	}

	// 2. Active periodic series -> not_manual_series (exit 2).
	perFF, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	perCfg := makeTestSeriesConfig(t, dir, "periodic-target", perFF)
	perReply, err := StartSeries(context.Background(), perCfg, "")
	if err != nil {
		t.Fatalf("StartSeries periodic: %v", err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: perCfg.Capture.OutDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeNotManualSeries || ExitCodeOf(err) != 2 {
		t.Fatalf("SnapSeries on active periodic series got %v, want not_manual_series/2", err)
	}
	if _, err := StopSeries(context.Background(), StopConfig{OutDir: perCfg.Capture.OutDir, SeriesID: perReply.SeriesID, Timeout: 5 * time.Second}); err != nil {
		t.Fatal(err)
	}
	// Stopped periodic series -> series_not_running (exit 2).
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: perCfg.Capture.OutDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesNotRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("SnapSeries on stopped series got %v, want series_not_running/2", err)
	}

	// 3. Standalone snap holding series.lock without active supervisor -> series_not_running (NOT uncertain_cleanup!).
	holder, err := OpenRootAndLock(perCfg.Capture.OutDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: perCfg.Capture.OutDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesNotRunning || ExitCodeOf(err) != 2 {
		holder.Close()
		t.Fatalf("SnapSeries during standalone snap lock hold got %v, want series_not_running/2", err)
	}
	holder.Close()

	// 4. Manual series: wrong --series-id -> series_id_mismatch/2; concurrent snap -> capture_busy/1;
	// recoverable capture failure keeps series running; fatal identity mismatch transitions to StateError.
	ctr := filepath.Join(dir, "busy-ctr")
	inCap := filepath.Join(dir, "in-cap")
	releaseCap := filepath.Join(dir, "release-cap")
	busyFF := writeExecScript(t, dir, "busy-ff", fmt.Sprintf(`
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
printf '%%d' "$n" > %q
if [ "$n" -eq 2 ]; then
  : > %q
  tries=0
  while [ ! -f %q ] && [ "$tries" -lt 200 ]; do
    /bin/sleep 0.02
    tries=$((tries + 1))
  done
elif [ "$n" -eq 3 ]; then
  echo "transient sensor glitch" >&2
  exit 1
elif [ "$n" -eq 5 ]; then
  echo "[in#0 @ 0x100] 'Wrong Camera' opened" >&2
  echo "Input #0, avfoundation, from 'Wrong Camera:none':" >&2
  echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
  /bin/cat %q
  exit 0
fi
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
/bin/cat %q
exit 0
`, ctr, ctr, ctr, inCap, releaseCap, f1, f1))

	mCfg := makeManualTestSeriesConfig(t, dir, "manual-busy", busyFF, 0.05, false)
	mReply, err := StartSeries(context.Background(), mCfg, "")
	if err != nil {
		t.Fatalf("StartSeries manual-busy: %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: mCfg.Capture.OutDir, SeriesID: mReply.SeriesID, Timeout: 5 * time.Second})
	}()

	// Wrong --series-id -> series_id_mismatch (exit 2).
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: mCfg.Capture.OutDir, SeriesID: "s-20261220T000000000000Z-0000000000000000", Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesIDMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("wrong series-id got %v, want series_id_mismatch/2", err)
	}

	// Start snap #1 in background (pauses at barrier); concurrent snap #2 MUST fail immediately with capture_busy (exit 1).
	snap1Ch := make(chan error, 1)
	go func() {
		rep, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: mCfg.Capture.OutDir, Timeout: 5 * time.Second})
		if err == nil && rep.Latest.Seq != 2 {
			err = fmt.Errorf("snap1 seq=%d, want 2", rep.Latest.Seq)
		}
		snap1Ch <- err
	}()
	waitFileExists(t, inCap, 5*time.Second)

	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: mCfg.Capture.OutDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeCaptureBusy || ExitCodeOf(err) != 1 {
		_ = os.WriteFile(releaseCap, []byte("go"), 0o600)
		<-snap1Ch
		t.Fatalf("concurrent snap during busy capture got %v, want capture_busy/1", err)
	}
	if got := readCounterFile(t, ctr); got != 2 {
		_ = os.WriteFile(releaseCap, []byte("go"), 0o600)
		<-snap1Ch
		t.Fatalf("expected zero overlapping ffmpeg invocation (count==2), got %d", got)
	}
	if err := os.WriteFile(releaseCap, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-snap1Ch; err != nil {
		t.Fatalf("snap #1 failed: %v", err)
	}

	// Call #3: transient ffmpeg_failed -> returns ffmpeg_failed/1, increments capture_errors, series stays running!
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: mCfg.Capture.OutDir, Timeout: 5 * time.Second}); ErrorCodeOf(err) != CodeFFmpegFailed || ExitCodeOf(err) != 1 {
		t.Fatalf("transient capture failure got %v, want ffmpeg_failed/1", err)
	}
	stAfterErr, err := StatusSeries("", mCfg.Capture.OutDir)
	if err != nil || !stAfterErr.Running || stAfterErr.Series == nil || stAfterErr.Series.CaptureErrors != 1 {
		t.Fatalf("expected running series with capture_errors=1 after transient error, got %+v err=%v", stAfterErr, err)
	}

	// Call #4: succeeds immediately (seq 3, proving snapInFlight freed cleanly!).
	rep3, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: mCfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || rep3.Latest.Seq != 3 {
		t.Fatalf("snap after recoverable error got %+v err=%v", rep3, err)
	}

	// Call #5: fatal device_identity_mismatch -> returns exit 2 and transitions series cleanly to StateError!
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: mCfg.Capture.OutDir, Timeout: 5 * time.Second}); ErrorCodeOf(err) != CodeDeviceIdentityMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("fatal identity mismatch got %v, want device_identity_mismatch/2", err)
	}
	waitDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitDeadline) {
		st, err := StatusSeries("", mCfg.Capture.OutDir)
		if err == nil && !st.Running && st.Series != nil && st.Series.State == StateError {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	stFinal, _ := StatusSeries("", mCfg.Capture.OutDir)
	t.Fatalf("expected StateError after fatal identity mismatch, got %+v", stFinal)
}

func startInProcessManualSupervisor(t *testing.T, cfg SeriesConfig) (readyR *os.File, supExitCh chan int) {
	t.Helper()
	if err := ValidateSeriesConfig(&cfg); err != nil {
		t.Fatalf("ValidateSeriesConfig: %v", err)
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	rR, rW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cR, cW, err := os.Pipe()
	if err != nil {
		_ = rR.Close()
		_ = rW.Close()
		t.Fatal(err)
	}
	if _, err := cW.Write(rawCfg); err != nil {
		t.Fatal(err)
	}
	_ = cW.Close()
	rDup, err := unix.Dup(int(rW.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	cDup, err := unix.Dup(int(cR.Fd()))
	if err != nil {
		_ = unix.Close(rDup)
		t.Fatal(err)
	}
	_ = rW.Close()
	_ = cR.Close()
	supExitCh = make(chan int, 1)
	go func() {
		supExitCh <- RunSupervisorWithStderr(rDup, cDup, &bytes.Buffer{})
	}()
	return rR, supExitCh
}

func TestSeriesSnapReadinessAbandonAndStopRaces(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 90, G: 90, B: 90, A: 255}), 85)
	f1 := filepath.Join(dir, "f1.jpg")
	if err := os.WriteFile(f1, j1, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1a. P0-1 regression (exact admission window AFTER markRunningLocked, BEFORE manualReady==true):
	// Block inside running-manifest commitManifest, prove concurrent SnapSeries receives capture_busy
	// (NOT deadlock!), then inject manifest commit error and verify clean supervisor finalization.
	readyFF, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	winCfg := makeManualTestSeriesConfig(t, dir, "ready-window-fail", readyFF, 0.05, false)
	enteredRunningCommit := make(chan struct{})
	releaseRunningCommit := make(chan struct{})
	var enteredOnce atomic.Bool
	origBeforeCommit := beforeCommitManifestForTest
	beforeCommitManifestForTest = func(state SeriesState, lastSeq int64) error {
		if state == StateRunning && lastSeq == 1 && enteredOnce.CompareAndSwap(false, true) {
			close(enteredRunningCommit)
			<-releaseRunningCommit
			return NewError(CodeStorageError, "injected readiness running manifest failure", nil)
		}
		return nil
	}
	rWin, exitWin := startInProcessManualSupervisor(t, winCfg)
	defer func() { beforeCommitManifestForTest = origBeforeCommit }()

	select {
	case <-enteredRunningCommit:
	case <-time.After(5 * time.Second):
		close(releaseRunningCommit)
		_ = rWin.Close()
		<-exitWin
		t.Fatal("timed out waiting for supervisor running-manifest commit window")
	}
	// State is now StateRunning in memory (post markRunningLocked), yet manualReady==false!
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: winCfg.Capture.OutDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeCaptureBusy || ExitCodeOf(err) != 1 {
		close(releaseRunningCommit)
		_ = rWin.Close()
		<-exitWin
		t.Fatalf("snap during post-markRunningLocked readiness commit got %v, want capture_busy/1", err)
	}
	close(releaseRunningCommit)
	_, _ = readBoundedLineStrict(rWin, 1<<20, CodeSupervisorStartFailed)
	_ = rWin.Close()
	select {
	case code := <-exitWin:
		if code == 0 {
			t.Fatalf("readiness-manifest-failure supervisor returned exit 0, want non-zero")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DEADLOCK: supervisor did not exit after readiness running-manifest failure")
	}
	beforeCommitManifestForTest = origBeforeCommit

	// 1b. P0-1 regression (abandoned readiness delivery): close readiness pipe right as running manifest succeeds.
	abCfg := makeManualTestSeriesConfig(t, dir, "ready-abandon", readyFF, 0.05, false)
	enteredAb := make(chan struct{})
	releaseAb := make(chan struct{})
	var abOnce atomic.Bool
	beforeCommitManifestForTest = func(state SeriesState, lastSeq int64) error {
		if state == StateRunning && lastSeq == 1 && abOnce.CompareAndSwap(false, true) {
			close(enteredAb)
			<-releaseAb
		}
		return nil
	}
	rAb, exitAb := startInProcessManualSupervisor(t, abCfg)
	<-enteredAb
	_ = rAb.Close() // launcher abandons readiness pipe strictly before sendReady
	close(releaseAb)
	select {
	case code := <-exitAb:
		if code == 0 {
			t.Fatalf("abandoned readiness supervisor returned exit 0, want non-zero")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DEADLOCK: supervisor did not exit after abandoned readiness pipe")
	}
	beforeCommitManifestForTest = origBeforeCommit

	// 2. P0-2 + P1-4 regression: concurrent snap + stop + hook-stat manifest failure completes bounded with StateError priority.
	ctr2 := filepath.Join(dir, "stop-race-ctr")
	inSnap2 := filepath.Join(dir, "in-snap2")
	stopRaceFF := writeExecScript(t, dir, "stop-race-ff", fmt.Sprintf(`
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
printf '%%d' "$n" > %q
if [ "$n" -ge 2 ]; then
  : > %q
  exec /bin/sleep 30
fi
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
/bin/cat %q
exit 0
`, ctr2, ctr2, ctr2, inSnap2, f1))

	hookRelease := filepath.Join(dir, "hook-rel")
	hookStarted := filepath.Join(dir, "hook-started")
	slowHook := writeExecScript(t, dir, "race-hook", fmt.Sprintf(`
/bin/cat >/dev/null
: > %q
tries=0
while [ ! -f %q ] && [ "$tries" -lt 200 ]; do
  /bin/sleep 0.02
  tries=$((tries + 1))
done
`, hookStarted, hookRelease))

	srCfg := makeManualTestSeriesConfig(t, dir, "stop-race", stopRaceFF, 0.05, false)
	srCfg.Hook = HookConfig{Path: slowHook, Timeout: 5 * time.Second}
	var armHookStatFail atomic.Bool
	hookCommitEntered := make(chan struct{})
	hookCommitRelease := make(chan struct{})
	beforeCommitManifestForTest = func(state SeriesState, lastSeq int64) error {
		if state == StateRunning && lastSeq == 1 && armHookStatFail.CompareAndSwap(true, false) {
			close(hookCommitEntered)
			<-hookCommitRelease
			return NewError(CodeStorageError, "injected hook-stat manifest commit failure", nil)
		}
		return nil
	}
	rSR, exitSR := startInProcessManualSupervisor(t, srCfg)
	lineSR, err := readBoundedLineStrict(rSR, 1<<20, CodeSupervisorStartFailed)
	_ = rSR.Close()
	if err != nil {
		t.Fatalf("read stop-race readiness: %v", err)
	}
	var srReply ReadinessReply
	if err := json.Unmarshal(lineSR, &srReply); err != nil || !srReply.OK {
		t.Fatalf("bad stop-race readiness: %+v err=%v", srReply, err)
	}
	waitFileExists(t, hookStarted, 5*time.Second)

	snapErrCh := make(chan error, 1)
	go func() {
		_, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: srCfg.Capture.OutDir, SeriesID: srReply.SeriesID, Timeout: 10 * time.Second})
		snapErrCh <- err
	}()
	waitFileExists(t, inSnap2, 5*time.Second)

	// Arm and deterministically synchronize on entry into recordHookStats's failing commitManifest()
	// BEFORE launching StopSeries concurrently so StateError priority over StateStopped is proven!
	armHookStatFail.Store(true)
	if err := os.WriteFile(hookRelease, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hookCommitEntered:
	case <-time.After(5 * time.Second):
		close(hookCommitRelease)
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: srCfg.Capture.OutDir, SeriesID: srReply.SeriesID, Timeout: 5 * time.Second})
		<-exitSR
		beforeCommitManifestForTest = origBeforeCommit
		t.Fatal("timed out waiting for recordHookStats manifest commit entry")
	}

	stopResCh := make(chan struct {
		rep StopReport
		err error
	}, 1)
	go func() {
		rep, sErr := StopSeries(context.Background(), StopConfig{OutDir: srCfg.Capture.OutDir, SeriesID: srReply.SeriesID, Timeout: 5 * time.Second})
		stopResCh <- struct {
			rep StopReport
			err error
		}{rep: rep, err: sErr}
	}()
	// Give StopSeries a brief moment to contend on pubMu, then fail recordHookStats commitManifest.
	time.Sleep(30 * time.Millisecond)
	close(hookCommitRelease)

	var stopRes struct {
		rep StopReport
		err error
	}
	select {
	case stopRes = <-stopResCh:
	case <-time.After(5 * time.Second):
		<-exitSR
		beforeCommitManifestForTest = origBeforeCommit
		t.Fatal("DEADLOCK: StopSeries did not complete during concurrent snap + hook-stat failure")
	}
	if stopRes.err != nil || stopRes.rep.State != StateError || stopRes.rep.Series == nil || stopRes.rep.Series.LastSeq != 1 {
		<-exitSR
		beforeCommitManifestForTest = origBeforeCommit
		t.Fatalf("expected StateError (error > stopped priority) last_seq=1, got %+v err=%v", stopRes.rep, stopRes.err)
	}
	select {
	case sErr := <-snapErrCh:
		if ErrorCodeOf(sErr) != CodeSeriesNotRunning || ExitCodeOf(sErr) != 2 {
			<-exitSR
			beforeCommitManifestForTest = origBeforeCommit
			t.Fatalf("in-flight snap interrupted by stop/error got %v, want series_not_running/2", sErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight manual snap did not return after concurrent stop")
	}
	select {
	case exitCode := <-exitSR:
		if exitCode != 1 {
			beforeCommitManifestForTest = origBeforeCommit
			t.Fatalf("expected supervisor exit 1 after fatal hook-stat manifest error, got %d", exitCode)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DEADLOCK: supervisor did not exit after concurrent snap + stop + hook-stat failure")
	}
	beforeCommitManifestForTest = origBeforeCommit

	// 3. P1-5 regression: successor replacement with stale targetID refuses series_id_mismatch (exit 2).
	succFF, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	succCfg := makeManualTestSeriesConfig(t, dir, "stop-race", succFF, 0.05, false)
	succReply, err := StartSeries(context.Background(), succCfg, "")
	if err != nil {
		t.Fatalf("StartSeries successor: %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: succCfg.Capture.OutDir, SeriesID: succReply.SeriesID, Timeout: 5 * time.Second})
	}()
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: succCfg.Capture.OutDir, SeriesID: srReply.SeriesID, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesIDMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("stale series_id against successor got %v, want series_id_mismatch/2", err)
	}
}

func TestSeriesSnapPostCommitAndTimeoutSettlement(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 80, G: 100, B: 140, A: 255}), 85)
	f1 := filepath.Join(dir, "f1.jpg")
	if err := os.WriteFile(f1, j1, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. P1-2: Client RPC timeout after dispatch MUST NOT auto-replay; supervisor settles cleanly.
	ctr := filepath.Join(dir, "slow-ctr")
	slowFF := writeExecScript(t, dir, "slow-ff", fmt.Sprintf(`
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
printf '%%d' "$n" > %q
if [ "$n" -eq 2 ]; then
  /bin/sleep 0.5
fi
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
/bin/cat %q
exit 0
`, ctr, ctr, ctr, f1))

	slowCfg := makeManualTestSeriesConfig(t, dir, "slow-snap", slowFF, 0.05, false)
	slowReply, err := StartSeries(context.Background(), slowCfg, "")
	if err != nil {
		t.Fatalf("StartSeries slow: %v", err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: slowCfg.Capture.OutDir, SeriesID: slowReply.SeriesID, Timeout: 5 * time.Second})
	}()
	_, err = SnapSeries(context.Background(), SeriesSnapConfig{OutDir: slowCfg.Capture.OutDir, Timeout: 120 * time.Millisecond})
	if ErrorCodeOf(err) != CodeCaptureTimeout || ExitCodeOf(err) != 1 {
		t.Fatalf("timed-out manual snap got %v, want capture_timeout/1", err)
	}
	// Wait briefly and confirm strictly 2 ffmpeg calls total (readiness + 1 timed-out snap, ZERO auto-replay!).
	time.Sleep(200 * time.Millisecond)
	if got := readCounterFile(t, ctr); got != 2 {
		t.Fatalf("expected zero auto-replay (2 total captures), got %d", got)
	}
	// Next sequential snap MUST succeed once timed-out capture cleaned up.
	repNext, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: slowCfg.Capture.OutDir, Timeout: 5 * time.Second})
	if err != nil || repNext.Latest.Seq != 2 {
		t.Fatalf("snap after prior timeout got %+v err=%v", repNext, err)
	}
	_, _ = StopSeries(context.Background(), StopConfig{OutDir: slowCfg.Capture.OutDir, SeriesID: slowReply.SeriesID, Timeout: 5 * time.Second})

	// 2. P1-6: Cancellation-aware chdirSem acquisition respects ctx cancellation and deadline immediately.
	chdirSem <- struct{}{}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := acquireChdir(cancelCtx, time.Now().Add(5*time.Second), CodeCaptureTimeout); ErrorCodeOf(err) != CodeCaptureTimeout {
		<-chdirSem
		t.Fatalf("acquireChdir canceled ctx got %v, want capture_timeout", err)
	}
	startWait := time.Now()
	if err := acquireChdir(context.Background(), time.Now().Add(30*time.Millisecond), CodeCaptureTimeout); ErrorCodeOf(err) != CodeCaptureTimeout || time.Since(startWait) > 500*time.Millisecond {
		<-chdirSem
		t.Fatalf("acquireChdir deadline got %v in %s, want bounded capture_timeout", err, time.Since(startWait))
	}
	<-chdirSem

	// 3. P1-3 & P1-4: Coordinated pre-rename expiry (shared deadlineNow) rolls back seq 2 cleanly ->
	// exact CodeSeriesNotRunning (exit 2), Committed==false, supervisor exit 0, terminal StateCompleted!
	preExpFF, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	origAfterStage := afterStageManifestForTest
	origAfterRename := afterRenameLatestForTest
	origBeforePrune := beforePruneUnlinkForTest
	origRollbackFail := rollbackFailForTest
	origNow := nowForDeadlineCheckForTest
	origBeforeCommit := beforeCommitManifestForTest
	origAfterCommitRun := afterCommitRunningManifestForTest
	resetHooks := func() {
		afterStageManifestForTest = origAfterStage
		afterRenameLatestForTest = origAfterRename
		beforePruneUnlinkForTest = origBeforePrune
		rollbackFailForTest = origRollbackFail
		nowForDeadlineCheckForTest = origNow
		beforeCommitManifestForTest = origBeforeCommit
		afterCommitRunningManifestForTest = origAfterCommitRun
	}
	defer resetHooks()

	runInProc := func(sub string, hookCfg HookConfig) (ReadinessReply, chan int, string) {
		c := makeManualTestSeriesConfig(t, dir, sub, preExpFF, 0.0, false)
		c.Duration = 20 * time.Second
		c.Hook = hookCfg
		rR, exitCh := startInProcessManualSupervisor(t, c)
		line, err := readBoundedLineStrict(rR, 1<<20, CodeSupervisorStartFailed)
		_ = rR.Close()
		if err != nil {
			<-exitCh
			t.Fatalf("%s read readiness: %v", sub, err)
		}
		var rr ReadinessReply
		if err := json.Unmarshal(line, &rr); err != nil || !rr.OK {
			<-exitCh
			t.Fatalf("%s bad readiness: %+v err=%v", sub, rr, err)
		}
		return rr, exitCh, c.Capture.OutDir
	}

	// 3a. Clean pre-rename expiry: exact series_not_running/2, Committed==false, exit 0, StateCompleted, rolled back.
	var armPreExp atomic.Bool
	var expiredClock atomic.Bool
	afterStageManifestForTest = func() {
		if armPreExp.CompareAndSwap(true, false) {
			expiredClock.Store(true)
		}
	}
	nowForDeadlineCheckForTest = func() time.Time {
		if expiredClock.Load() {
			return time.Now().Add(48 * time.Hour)
		}
		return time.Now()
	}
	preReady, preExit, preDir := runInProc("pre-exp-clean", HookConfig{})
	armPreExp.Store(true)
	_, snapErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: preDir, SeriesID: preReady.SeriesID, Timeout: 5 * time.Second})
	if ErrorCodeOf(snapErr) != CodeSeriesNotRunning || ExitCodeOf(snapErr) != 2 {
		<-preExit
		resetHooks()
		t.Fatalf("clean pre-rename expiry got %v, want series_not_running/2", snapErr)
	}
	if committed, _ := CommittedInfoOf(snapErr); committed {
		<-preExit
		resetHooks()
		t.Fatalf("pre-rename expiry MUST NOT report committed=true: %v", snapErr)
	}
	if exitCode := <-preExit; exitCode != 0 {
		resetHooks()
		t.Fatalf("clean pre-rename expiry supervisor exit=%d, want 0", exitCode)
	}
	resetHooks()
	ro, err := OpenRootReadOnly(preDir)
	if err != nil {
		t.Fatal(err)
	}
	serPre, err := ro.ReadSeries()
	latPre, lErr := ro.ReadLatest()
	ro.Close()
	if err != nil || lErr != nil || serPre.State != StateCompleted || latPre.Seq != 1 {
		t.Fatalf("clean pre-rename expiry state mismatch: ser=%+v (%v) lat=%+v (%v)", serPre, err, latPre, lErr)
	}
	s2f, s2p := canonicalFramePairNames(preReady.SeriesID, 2)
	for _, fn := range []string{s2f, s2p} {
		if _, err := os.Lstat(filepath.Join(preReady.OutDir, "frames", fn)); !os.IsNotExist(err) {
			t.Fatalf("expected rolled-back seq 2 artifact %s absent, err=%v", fn, err)
		}
	}

	// 3b. Pre-rename expiry WITH rollback failure: prioritized storage_error/1, Committed==false, exit 1, StateError.
	expiredClock.Store(false)
	armPreExp.Store(false)
	afterStageManifestForTest = func() {
		if armPreExp.CompareAndSwap(true, false) {
			expiredClock.Store(true)
		}
	}
	nowForDeadlineCheckForTest = func() time.Time {
		if expiredClock.Load() {
			return time.Now().Add(48 * time.Hour)
		}
		return time.Now()
	}
	rollbackFailForTest = func() error { return errors.New("injected rollback unlink failure") }
	rbReady, rbExit, rbDir := runInProc("pre-exp-rb-fail", HookConfig{})
	armPreExp.Store(true)
	_, rbErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: rbDir, SeriesID: rbReady.SeriesID, Timeout: 5 * time.Second})
	if ErrorCodeOf(rbErr) != CodeStorageError || ExitCodeOf(rbErr) != 1 {
		<-rbExit
		resetHooks()
		t.Fatalf("pre-rename rollback failure got %v, want storage_error/1", rbErr)
	}
	if committed, _ := CommittedInfoOf(rbErr); committed {
		<-rbExit
		resetHooks()
		t.Fatalf("pre-rename rollback failure MUST NOT report committed=true: %v", rbErr)
	}
	if exitCode := <-rbExit; exitCode == 0 {
		resetHooks()
		t.Fatalf("rollback failure supervisor exit=0, want non-zero")
	}
	resetHooks()
	if st, err := StatusSeries("", rbDir); err != nil || st.Series == nil || st.Series.State != StateError {
		t.Fatalf("rollback failure terminal state got %+v err=%v, want StateError", st, err)
	}

	// 4a. P1-1 & P1-3: Deterministic post-commit expiry (clean stopping manifest) MUST return OK:true, seq 2,
	// finalize to StateCompleted (exit 0), and suppress the late seq 2 hook!
	expiredClock.Store(false)
	expHookFile := filepath.Join(dir, "exp-after-commit-hooks.jsonl")
	expHook := writeExecScript(t, dir, "exp-hook", fmt.Sprintf(`
line=$(/bin/cat)
printf '%%s\n' "$line" >> %q
seq=$(printf '%%s' "$line" | /usr/bin/sed -n 's/.*"seq":\([0-9]*\).*/\1/p')
if [ -n "$seq" ]; then : > %q/exp-hook-seen-"$seq"; fi
`, expHookFile, dir))
	nowForDeadlineCheckForTest = func() time.Time {
		if expiredClock.Load() {
			return time.Now().Add(48 * time.Hour)
		}
		return time.Now()
	}
	afterCommitRunningManifestForTest = func(seq int64) {
		if seq == 2 {
			expiredClock.Store(true)
		}
	}
	postReady, postExit, postDir := runInProc("post-exp-clean", HookConfig{Path: expHook, Timeout: 2 * time.Second})
	waitFileExists(t, filepath.Join(dir, "exp-hook-seen-1"), 5*time.Second)
	repPost, postErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: postDir, SeriesID: postReady.SeriesID, Timeout: 5 * time.Second})
	if postErr != nil || repPost.Latest == nil || repPost.Latest.Seq != 2 || repPost.Series == nil || repPost.Series.LastSeq != 2 {
		<-postExit
		resetHooks()
		t.Fatalf("clean post-commit expiry must return OK:true seq=2: rep=%+v err=%v", repPost, postErr)
	}
	if exitCode := <-postExit; exitCode != 0 {
		resetHooks()
		t.Fatalf("clean post-commit expiry supervisor exit=%d, want 0", exitCode)
	}
	resetHooks()
	if st, err := StatusSeries("", postDir); err != nil || st.Running || st.Series == nil || st.Series.State != StateCompleted || st.Series.LastSeq != 2 {
		t.Fatalf("expected StateCompleted last_seq=2 after post-commit expiry, got %+v err=%v", st, err)
	}
	hookLines, err := os.ReadFile(expHookFile)
	if err != nil {
		t.Fatalf("read exp hook log: %v", err)
	}
	if gotLines := strings.Split(strings.TrimSpace(string(hookLines)), "\n"); len(gotLines) != 1 || !strings.Contains(gotLines[0], `"seq":1`) {
		t.Fatalf("expected strictly 1 hook event (seq 1, late seq 2 suppressed), got %q", string(hookLines))
	}

	// 4b. P1-3: Post-commit expiry WITH failing stopping-manifest write inside requestStopLocked MUST return
	// storage_error (exit 1) with committed:true, committed_seq:2, supervisor exit 1, StateError!
	expiredClock.Store(false)
	nowForDeadlineCheckForTest = func() time.Time {
		if expiredClock.Load() {
			return time.Now().Add(48 * time.Hour)
		}
		return time.Now()
	}
	afterCommitRunningManifestForTest = func(seq int64) {
		if seq == 2 {
			expiredClock.Store(true)
		}
	}
	var failStopManifest atomic.Bool
	beforeCommitManifestForTest = func(state SeriesState, lastSeq int64) error {
		if state == StateStopping && lastSeq == 2 && failStopManifest.CompareAndSwap(true, false) {
			return NewError(CodeStorageError, "injected stopping manifest persistence failure", nil)
		}
		return nil
	}
	postFailReady, postFailExit, postFailDir := runInProc("post-exp-stop-fail", HookConfig{})
	failStopManifest.Store(true)
	_, pfErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: postFailDir, SeriesID: postFailReady.SeriesID, Timeout: 5 * time.Second})
	gotComm, gotSeq := CommittedInfoOf(pfErr)
	if ErrorCodeOf(pfErr) != CodeStorageError || ExitCodeOf(pfErr) != 1 || !gotComm || gotSeq != 2 {
		<-postFailExit
		resetHooks()
		t.Fatalf("post-commit expiry stopping-manifest failure got err=%v comm=%v seq=%d, want storage_error/1 comm=true seq=2", pfErr, gotComm, gotSeq)
	}
	if exitCode := <-postFailExit; exitCode == 0 {
		resetHooks()
		t.Fatalf("stopping-manifest failure supervisor exit=0, want non-zero")
	}
	resetHooks()
	if st, err := StatusSeries("", postFailDir); err != nil || st.Series == nil || st.Series.State != StateError || st.Series.LastSeq != 2 {
		t.Fatalf("expected StateError last_seq=2 after stopping-manifest failure, got %+v err=%v", st, err)
	}

	// 5a. P1-3 (real post-rename sync failure): latest.json Renameat succeeds -> afterRenameLatestForTest returns error ->
	// supervisor records emitted seq 2 ONCE, transitions to StateError, returns storage_error/1 with committed=true, seq=2!
	var armRenameFail atomic.Bool
	afterRenameLatestForTest = func(name string) error {
		if name == "latest.json" && armRenameFail.CompareAndSwap(true, false) {
			return NewError(CodeStorageError, "injected post-rename outFD fsync failure", nil)
		}
		return nil
	}
	renReady, renExit, renDir := runInProc("post-rename-fail", HookConfig{})
	armRenameFail.Store(true)
	_, renErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: renDir, SeriesID: renReady.SeriesID, Timeout: 5 * time.Second})
	gotComm, gotSeq = CommittedInfoOf(renErr)
	if ErrorCodeOf(renErr) != CodeStorageError || ExitCodeOf(renErr) != 1 || !gotComm || gotSeq != 2 {
		<-renExit
		resetHooks()
		t.Fatalf("real post-rename failure got err=%v comm=%v seq=%d, want storage_error/1 comm=true seq=2", renErr, gotComm, gotSeq)
	}
	if exitCode := <-renExit; exitCode == 0 {
		resetHooks()
		t.Fatalf("post-rename failure supervisor exit=0, want non-zero")
	}
	resetHooks()
	if st, err := StatusSeries("", renDir); err != nil || st.Series == nil || st.Series.State != StateError || st.Series.FramesEmitted != 2 || st.Series.LastSeq != 2 {
		t.Fatalf("post-rename failure must record seq 2 exactly once with StateError: %+v err=%v", st, err)
	}

	// 5b. P1-3 + P2-1 (real post-publish series.json failure returning a refusal code):
	// MUST normalize to runtime storage_error (exit 1, NEVER exit 2!) with committed=true, seq=2!
	var armSeriesFail atomic.Bool
	beforeCommitManifestForTest = func(state SeriesState, lastSeq int64) error {
		if state == StateRunning && lastSeq == 2 && armSeriesFail.CompareAndSwap(true, false) {
			return NewError(CodeUnsafePermissions, "injected post-commit custody error", nil)
		}
		return nil
	}
	serFailReady, serFailExit, serFailDir := runInProc("post-series-fail", HookConfig{})
	armSeriesFail.Store(true)
	_, sfErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: serFailDir, SeriesID: serFailReady.SeriesID, Timeout: 5 * time.Second})
	gotComm, gotSeq = CommittedInfoOf(sfErr)
	if ErrorCodeOf(sfErr) != CodeStorageError || ExitCodeOf(sfErr) != 1 || !gotComm || gotSeq != 2 {
		<-serFailExit
		resetHooks()
		t.Fatalf("post-publish refusal normalization got err=%v comm=%v seq=%d, want storage_error/1 comm=true seq=2", sfErr, gotComm, gotSeq)
	}
	if exitCode := <-serFailExit; exitCode == 0 {
		resetHooks()
		t.Fatalf("post-publish series.json failure supervisor exit=0, want non-zero")
	}
	resetHooks()

	// 5c. P1-3 (real hook-overrun manifest commit failure inside enqueueHookLocked):
	// Slow hook holds seq 1 -> seq 2 queued pending -> seq 3 triggers overrun manifest write failure ->
	// returns storage_error/1 with committed=true, committed_seq=3!
	ovHookStart := filepath.Join(dir, "ov-hook-start")
	ovHookRel := filepath.Join(dir, "ov-hook-rel")
	ovSlowHook := writeExecScript(t, dir, "ov-slow-hook", fmt.Sprintf(`
/bin/cat >/dev/null
: > %q
tries=0
while [ ! -f %q ] && [ "$tries" -lt 200 ]; do
  /bin/sleep 0.02
  tries=$((tries + 1))
done
`, ovHookStart, ovHookRel))
	var seq3Commits atomic.Int32
	beforeCommitManifestForTest = func(state SeriesState, lastSeq int64) error {
		if state == StateRunning && lastSeq == 3 {
			// 1st commit is post-publish series.json; 2nd commit is HookOverruns++ inside enqueueHookLocked!
			if seq3Commits.Add(1) == 2 {
				return NewError(CodeStorageError, "injected hook-overrun manifest commit failure", nil)
			}
		}
		return nil
	}
	ovReady, ovExit, ovDir := runInProc("post-hook-overrun-fail", HookConfig{Path: ovSlowHook, Timeout: 5 * time.Second})
	waitFileExists(t, ovHookStart, 5*time.Second)
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: ovDir, SeriesID: ovReady.SeriesID, Timeout: 5 * time.Second}); err != nil {
		_ = os.WriteFile(ovHookRel, []byte("go"), 0o600)
		<-ovExit
		resetHooks()
		t.Fatalf("seq 2 snap before overrun failed: %v", err)
	}
	_, ovErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: ovDir, SeriesID: ovReady.SeriesID, Timeout: 5 * time.Second})
	_ = os.WriteFile(ovHookRel, []byte("go"), 0o600)
	gotComm, gotSeq = CommittedInfoOf(ovErr)
	if ErrorCodeOf(ovErr) != CodeStorageError || ExitCodeOf(ovErr) != 1 || !gotComm || gotSeq != 3 {
		<-ovExit
		resetHooks()
		t.Fatalf("hook-overrun manifest failure got err=%v comm=%v seq=%d, want storage_error/1 comm=true seq=3", ovErr, gotComm, gotSeq)
	}
	if exitCode := <-ovExit; exitCode == 0 {
		resetHooks()
		t.Fatalf("hook-overrun failure supervisor exit=0, want non-zero")
	}
	resetHooks()

	// 5d. P1-3 (real post-commit prune failure): latest.json(seq=3) commits, then prune unlink of seq 1 fails ->
	// supervisor records seq 3 exactly ONCE, exits 1 with StateError, and returns storage_error/1 with committed=true, seq=3!
	pruneCfg := makeManualTestSeriesConfig(t, dir, "post-prune-fail", preExpFF, 0.0, false)
	pruneCfg.Duration = 20 * time.Second
	pruneCfg.Capture.Retention = RetentionConfig{MaxFrames: 2, MaxBytes: 4 << 20, MinRetain: 2}
	var armPruneFail atomic.Bool
	beforePruneUnlinkForTest = func(name string) error {
		if armPruneFail.CompareAndSwap(true, false) {
			return NewError(CodeStorageError, "injected post-commit prune unlink failure", nil)
		}
		return nil
	}
	rPr, prExit := startInProcessManualSupervisor(t, pruneCfg)
	prLine, err := readBoundedLineStrict(rPr, 1<<20, CodeSupervisorStartFailed)
	_ = rPr.Close()
	if err != nil {
		<-prExit
		resetHooks()
		t.Fatalf("prune-fail read readiness: %v", err)
	}
	var prReady ReadinessReply
	if err := json.Unmarshal(prLine, &prReady); err != nil || !prReady.OK {
		<-prExit
		resetHooks()
		t.Fatalf("prune-fail bad readiness: %+v err=%v", prReady, err)
	}
	// seq 2 fills MaxFrames=2 without pruning yet.
	if rep2, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: pruneCfg.Capture.OutDir, SeriesID: prReady.SeriesID, Timeout: 5 * time.Second}); err != nil || rep2.Latest.Seq != 2 {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: pruneCfg.Capture.OutDir, SeriesID: prReady.SeriesID, Timeout: 5 * time.Second})
		<-prExit
		resetHooks()
		t.Fatalf("prune-fail seq 2 failed: %+v err=%v", rep2, err)
	}
	// seq 3 commits latest.json(seq=3) and then hits injected prune failure evicting seq 1!
	armPruneFail.Store(true)
	_, prErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: pruneCfg.Capture.OutDir, SeriesID: prReady.SeriesID, Timeout: 5 * time.Second})
	gotComm, gotSeq = CommittedInfoOf(prErr)
	if ErrorCodeOf(prErr) != CodeStorageError || ExitCodeOf(prErr) != 1 || !gotComm || gotSeq != 3 {
		<-prExit
		resetHooks()
		t.Fatalf("real post-commit prune failure got err=%v comm=%v seq=%d, want storage_error/1 comm=true seq=3", prErr, gotComm, gotSeq)
	}
	if exitCode := <-prExit; exitCode != 1 {
		resetHooks()
		t.Fatalf("post-commit prune failure supervisor exit=%d, want 1", exitCode)
	}
	resetHooks()
	if st, err := StatusSeries("", pruneCfg.Capture.OutDir); err != nil || st.Series == nil || st.Series.State != StateError || st.Series.FramesEmitted != 3 || st.Series.LastSeq != 3 || st.Latest == nil || st.Latest.Seq != 3 {
		t.Fatalf("post-commit prune failure accounting mismatch: %+v err=%v", st, err)
	}

	// 5e. P1-2: Real disconnect during publication settlement (latest.json committed, paused in series.json commit)
	// proves zero auto-replay, bounded client cancellation, and exactly-once final supervisor accounting!
	pubCtr := filepath.Join(dir, "pub-disc-ctr")
	pubFF := writeExecScript(t, dir, "pub-disc-ff", fmt.Sprintf(`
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
printf '%%d' "$n" > %q
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
/bin/cat %q
exit 0
`, pubCtr, pubCtr, pubCtr, f1))
	pubCfg := makeManualTestSeriesConfig(t, dir, "pub-disc-real", pubFF, 0.0, false)
	pubEntered := make(chan struct{})
	pubRelease := make(chan struct{})
	var pubOnce atomic.Bool
	beforeCommitManifestForTest = func(state SeriesState, lastSeq int64) error {
		if state == StateRunning && lastSeq == 2 && pubOnce.CompareAndSwap(false, true) {
			close(pubEntered)
			<-pubRelease
		}
		return nil
	}
	rPub, pubExit := startInProcessManualSupervisor(t, pubCfg)
	pubLine, err := readBoundedLineStrict(rPub, 1<<20, CodeSupervisorStartFailed)
	_ = rPub.Close()
	if err != nil {
		<-pubExit
		resetHooks()
		t.Fatalf("pub-disc read readiness: %v", err)
	}
	var pubReady ReadinessReply
	if err := json.Unmarshal(pubLine, &pubReady); err != nil || !pubReady.OK {
		<-pubExit
		resetHooks()
		t.Fatalf("pub-disc bad readiness: %+v err=%v", pubReady, err)
	}
	snapCtx, snapCancel := context.WithCancel(context.Background())
	pubSnapErrCh := make(chan error, 1)
	go func() {
		_, sErr := SnapSeries(snapCtx, SeriesSnapConfig{OutDir: pubCfg.Capture.OutDir, SeriesID: pubReady.SeriesID, Timeout: 5 * time.Second})
		pubSnapErrCh <- sErr
	}()
	select {
	case <-pubEntered:
	case <-time.After(5 * time.Second):
		snapCancel()
		close(pubRelease)
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: pubCfg.Capture.OutDir, SeriesID: pubReady.SeriesID, Timeout: 5 * time.Second})
		<-pubExit
		resetHooks()
		t.Fatal("timed out waiting for supervisor publication settlement barrier")
	}
	// Disconnect client strictly while latest.json(seq=2) is committed and supervisor is settling series.json!
	snapCancel()
	if sErr := <-pubSnapErrCh; ErrorCodeOf(sErr) != CodeCaptureTimeout || ExitCodeOf(sErr) != 1 {
		close(pubRelease)
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: pubCfg.Capture.OutDir, SeriesID: pubReady.SeriesID, Timeout: 5 * time.Second})
		<-pubExit
		resetHooks()
		t.Fatalf("client cancel during publication settlement got %v, want capture_timeout/1", sErr)
	}
	close(pubRelease)
	// Wait briefly for supervisor to finish settling seq 2, then verify zero replay (strictly 2 captures) & exactly-once accounting!
	deadlineSettle := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadlineSettle) {
		st, sErr := StatusSeries("", pubCfg.Capture.OutDir)
		if sErr == nil && st.Running && st.Series != nil && st.Series.LastSeq == 2 && st.Series.FramesEmitted == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stPub, err := StatusSeries("", pubCfg.Capture.OutDir)
	if err != nil || !stPub.Running || stPub.Series == nil || stPub.Series.LastSeq != 2 || stPub.Series.FramesEmitted != 2 || readCounterFile(t, pubCtr) != 2 {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: pubCfg.Capture.OutDir, SeriesID: pubReady.SeriesID, Timeout: 5 * time.Second})
		<-pubExit
		resetHooks()
		t.Fatalf("publication-disconnect accounting mismatch: st=%+v captures=%d", stPub, readCounterFile(t, pubCtr))
	}
	// Next explicit snap advances cleanly to seq 3 (proving snapInFlight cleared & supervisor healthy).
	if rep3, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: pubCfg.Capture.OutDir, SeriesID: pubReady.SeriesID, Timeout: 5 * time.Second}); err != nil || rep3.Latest.Seq != 3 {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: pubCfg.Capture.OutDir, SeriesID: pubReady.SeriesID, Timeout: 5 * time.Second})
		<-pubExit
		resetHooks()
		t.Fatalf("post-disconnect sequential snap got %+v err=%v", rep3, err)
	}
	_, _ = StopSeries(context.Background(), StopConfig{OutDir: pubCfg.Capture.OutDir, SeriesID: pubReady.SeriesID, Timeout: 5 * time.Second})
	<-pubExit
	resetHooks()

	// 5f. P1-2: Multi-accept raw EOF socket fixture proves client NEVER dials a 2nd attempt after post-dispatch EOF!
	discDir := filepath.Join(dir, "disc-pub")
	discStore, err := OpenRootAndLock(discDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer discStore.Close()
	if err := discStore.InitSubdirsAndReconcile(RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 1}); err != nil {
		t.Fatal(err)
	}
	discID := "s-20261220T120002000000Z-abcdef0123456789"
	if err := discStore.WriteAtomicJSON("series.json", SeriesManifest{
		Schema:   SchemaSeries,
		SeriesID: discID,
		Mode:     ModeManual,
		State:    StateRunning,
		PID:      os.Getpid(),
		LastSeq:  1,
	}); err != nil {
		t.Fatal(err)
	}
	var discCalls atomic.Int32
	discSock := filepath.Join(discStore.OutDir, controlSockName)
	discLn, err := net.Listen("unix", discSock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(discSock, 0o600); err != nil {
		_ = discLn.Close()
		t.Fatal(err)
	}
	discDone := make(chan struct{})
	go func() {
		defer close(discDone)
		for {
			c, aErr := discLn.Accept()
			if aErr != nil {
				return
			}
			discCalls.Add(1)
			_, _ = readBoundedLineStrict(c, MaxControlRequestLineSize, CodeInvalidArgs)
			_ = c.Close() // Abrupt EOF immediately after receiving dispatched snap RPC!
		}
	}()
	_, discErr := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: discDir, SeriesID: discID, Timeout: 2 * time.Second})
	_ = discLn.Close()
	<-discDone
	_ = os.Remove(discSock)
	if ErrorCodeOf(discErr) != CodeStorageError || ExitCodeOf(discErr) != 1 || discCalls.Load() != 1 {
		t.Fatalf("post-dispatch EOF got err=%v calls=%d, want storage_error/1 calls=1", discErr, discCalls.Load())
	}

	// 6. P1-3: Oversized response fallback preserves series_id, committed=true, and committed_seq!
	hugeName := strings.Repeat("&", 12000)
	oversizedResp := ControlResponse{
		OK:       true,
		SeriesID: preReady.SeriesID,
		State:    StateRunning,
		PID:      1234,
		LastSeq:  2,
		Latest:   &LatestManifest{Schema: SchemaLatest, SeriesID: preReady.SeriesID, Seq: 2, Device: hugeName},
		Series:   &SeriesManifest{Schema: SchemaSeries, SeriesID: preReady.SeriesID, Mode: ModeManual, State: StateRunning, Device: CameraDevice{Name: hugeName}, LastSeq: 2},
	}
	fbBytes, err := marshalBoundedControlResponse(oversizedResp)
	if err != nil {
		t.Fatalf("marshalBoundedControlResponse: %v", err)
	}
	if len(fbBytes) > MaxControlResponseLineSize || fbBytes[len(fbBytes)-1] != '\n' {
		t.Fatalf("fallback response invalid size/LF: len=%d", len(fbBytes))
	}
	var fb ControlResponse
	if err := json.Unmarshal(fbBytes, &fb); err != nil {
		t.Fatal(err)
	}
	if fb.OK || fb.Code != CodeStorageError || !fb.Committed || fb.CommittedSeq != 2 || fb.SeriesID != preReady.SeriesID {
		t.Fatalf("oversized fallback must preserve committed=true & committed_seq=2: %+v", fb)
	}
}

func TestSeriesSnapLegacyManifestAndFramingBounds(t *testing.T) {
	dir := shortTempDir(t)

	// 1. P2-3 & P2-4: Live legacy r8 supervisor (mode == "" in series.json) that rejects unknown "snap" with invalid_args
	// MUST be classified by SnapSeries as not_manual_series (exit 2) using ONLY "status" (zero "snap" ops sent!).
	legDir := filepath.Join(dir, "legacy-r8")
	store, err := OpenRootAndLock(legDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.InitSubdirsAndReconcile(RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 1}); err != nil {
		t.Fatal(err)
	}

	legID := "s-20261220T120000000000Z-1122334455667788"
	legManifest := SeriesManifest{
		Schema:   SchemaSeries,
		SeriesID: legID,
		Mode:     "", // legacy pre-DIR-204 manifest omitted mode
		State:    StateRunning,
		PID:      os.Getpid(),
		LastSeq:  1,
	}
	if err := store.WriteAtomicJSON("series.json", legManifest); err != nil {
		t.Fatal(err)
	}
	var snapOpsSeen atomic.Int32
	ctrl, err := ListenControl(store.OutFD(), store.OutDir, func(req ControlRequest) ControlResponse {
		if req.Op == "status" {
			return ControlResponse{OK: true, SeriesID: legID, State: StateRunning, PID: os.Getpid(), LastSeq: 1}
		}
		if req.Op == "snap" {
			snapOpsSeen.Add(1)
		}
		return ControlResponse{OK: false, Code: CodeInvalidArgs, Error: "unknown control op"}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeNotManualSeries || ExitCodeOf(err) != 2 {
		_ = ctrl.Close()
		t.Fatalf("legacy r8 live supervisor got %v, want not_manual_series/2", err)
	}
	if snapOpsSeen.Load() != 0 {
		_ = ctrl.Close()
		t.Fatalf("SnapSeries sent %d unsupported snap RPCs to legacy r8 supervisor, want 0", snapOpsSeen.Load())
	}
	_ = ctrl.Close()

	// 2. P2-3: Invalid unknown mode in series.json MUST fail closed (storage_error).
	badMode := legManifest
	badMode.Mode = "bogus_mode"
	if err := store.WriteAtomicJSON("series.json", badMode); err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeStorageError || ExitCodeOf(err) != 1 {
		t.Fatalf("invalid mode in series.json got %v, want storage_error/1", err)
	}

	// 3. P1-5: Custody violation on control.sock (mode 0644) MUST propagate unsafe_permissions (exit 2), NOT series_not_running!
	validMan := legManifest
	validMan.Mode = ModeManual
	if err := store.WriteAtomicJSON("series.json", validMan); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(store.OutDir, controlSockName)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockPath, 0o644); err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeUnsafePermissions || ExitCodeOf(err) != 2 {
		_ = ln.Close()
		t.Fatalf("loose 0644 control.sock got %v, want unsafe_permissions/2", err)
	}
	_ = ln.Close()
	_ = os.Remove(sockPath)

	// 4. P2-6 & P2-5: Truncated non-LF response -> storage_error/1; inconsistent correlated snap response -> storage_error/1;
	// negative wire timeout_ms -> invalid_args/2; sub-ms timeout rounds up to timeout_ms==1.
	ln2, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln2.Close()
		t.Fatal(err)
	}
	go func() {
		c, aErr := ln2.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = readBoundedLineStrict(c, MaxControlRequestLineSize, CodeInvalidArgs)
		// Write partial JSON WITHOUT trailing LF and close!
		_, _ = c.Write([]byte(`{"ok":true,"series_id":"` + legID + `"}`))
	}()
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, SeriesID: legID, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeStorageError || ExitCodeOf(err) != 1 {
		_ = ln2.Close()
		t.Fatalf("non-LF truncated control response got %v, want storage_error/1", err)
	}
	_ = ln2.Close()
	_ = os.Remove(sockPath)

	// Test sub-ms timeout rounding (must send timeout_ms==1, never 0) and inconsistent correlated snap reply.
	var gotTimeoutMS atomic.Int64
	ctrlBadReply, err := ListenControl(store.OutFD(), store.OutDir, func(req ControlRequest) ControlResponse {
		gotTimeoutMS.Store(req.TimeoutMS)
		return ControlResponse{
			OK:       true,
			SeriesID: legID,
			State:    StateRunning,
			PID:      os.Getpid(),
			LastSeq:  2,
			Latest: &LatestManifest{
				Schema:      SchemaLatest,
				SeriesID:    legID,
				Seq:         2,
				FullPath:    filepath.Join(store.OutDir, "frames", legID+"-000002-full.jpg"),
				PreviewPath: filepath.Join(store.OutDir, "frames", legID+"-000002-preview.jpg"),
			},
			Series: &SeriesManifest{
				Schema:   SchemaSeries,
				SeriesID: legID,
				Mode:     ModeManual,
				State:    StateRunning,
				LastSeq:  1, // Mismatched LastSeq != Latest.Seq!
			},
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, SeriesID: legID, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeStorageError || ExitCodeOf(err) != 1 {
		_ = ctrlBadReply.Close()
		t.Fatalf("mismatched latest.seq vs series.last_seq response got %v, want storage_error/1", err)
	}
	if gotTimeoutMS.Load() <= 0 {
		_ = ctrlBadReply.Close()
		t.Fatalf("expected positive wire timeout_ms populated by DialControlCtx, got %d", gotTimeoutMS.Load())
	}
	_ = ctrlBadReply.Close()

	// 5. P1-4, P2-2, P2-3, P2-5, P2-6: Validate error envelopes, top-level PID/State correlation,
	// legacy status correlation, implicit target pinning, reconciliation deadline, exact framing caps, and MaxInt64 clamp!
	errCases := []struct {
		name     string
		resp     ControlResponse
		wantCode Code
		wantComm bool
		wantSeq  int64
	}{
		{"peer_uncertain_cleanup_rejected", ControlResponse{OK: false, SeriesID: legID, Code: CodeUncertainCleanup, Error: "forged"}, CodeStorageError, false, 0},
		{"missing_series_id_rejected", ControlResponse{OK: false, SeriesID: "", Code: CodeCaptureBusy, Error: "missing id"}, CodeStorageError, false, 0},
		{"unregistered_code_rejected", ControlResponse{OK: false, SeriesID: legID, Code: Code("bogus_unregistered"), Error: "unknown"}, CodeStorageError, false, 0},
		{"committed_capture_busy_rejected", ControlResponse{OK: false, SeriesID: legID, Code: CodeCaptureBusy, Committed: true, CommittedSeq: 2, LastSeq: 2}, CodeStorageError, false, 0},
		{"committed_missing_seq", ControlResponse{OK: false, SeriesID: legID, Code: CodeStorageError, Committed: true, CommittedSeq: 0}, CodeStorageError, false, 0},
		{"committed_seq_1", ControlResponse{OK: false, SeriesID: legID, Code: CodeStorageError, Committed: true, CommittedSeq: 1}, CodeStorageError, false, 0},
		{"committed_refusal_code", ControlResponse{OK: false, SeriesID: legID, Code: CodeInvalidArgs, Committed: true, CommittedSeq: 2, LastSeq: 2}, CodeStorageError, false, 0},
		{"committed_seq_mismatch_last_seq", ControlResponse{OK: false, SeriesID: legID, Code: CodeStorageError, Committed: true, CommittedSeq: 2, LastSeq: 3}, CodeStorageError, false, 0},
		{"uncommitted_nonzero_seq", ControlResponse{OK: false, SeriesID: legID, Code: CodeStorageError, Committed: false, CommittedSeq: 2}, CodeStorageError, false, 0},
		{"error_wrong_series_id", ControlResponse{OK: false, SeriesID: "s-20261220T120000000000Z-ffffffffffffffff", Code: CodeStorageError}, CodeStorageError, false, 0},
		{"mismatch_missing_series_id_rejected", ControlResponse{OK: false, SeriesID: "", Code: CodeSeriesIDMismatch}, CodeStorageError, false, 0},
		{"mismatch_with_committed_rejected", ControlResponse{OK: false, SeriesID: "s-20261220T120000000000Z-ffffffffffffffff", Code: CodeSeriesIDMismatch, Committed: true, CommittedSeq: 2}, CodeStorageError, false, 0},
		{"legitimate_mismatch_preserved", ControlResponse{OK: false, SeriesID: "s-20261220T120000000000Z-ffffffffffffffff", Code: CodeSeriesIDMismatch, Error: "different"}, CodeSeriesIDMismatch, false, 0},
		{"legitimate_committed_storage_error", ControlResponse{OK: false, SeriesID: legID, Code: CodeStorageError, Committed: true, CommittedSeq: 2, LastSeq: 2, Error: "sync failed"}, CodeStorageError, true, 2},
	}
	for _, tc := range errCases {
		vErr := validateControlErrorResponse(legID, tc.resp)
		gotComm, gotSeq := CommittedInfoOf(vErr)
		if ErrorCodeOf(vErr) != tc.wantCode || gotComm != tc.wantComm || gotSeq != tc.wantSeq {
			t.Fatalf("error envelope %s: got code=%q comm=%v seq=%d, want code=%q comm=%v seq=%d",
				tc.name, ErrorCodeOf(vErr), gotComm, gotSeq, tc.wantCode, tc.wantComm, tc.wantSeq)
		}
	}

	// Legacy status correlation: empty ID -> storage_error; stopping state -> series_not_running; starting periodic without socket -> series_not_running.
	if err := store.WriteAtomicJSON("series.json", legManifest); err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesNotRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("running legacy without socket got %v, want series_not_running/2", err)
	}
	startPer := legManifest
	startPer.Mode = ModePeriodic
	startPer.State = StateStarting
	if err := store.WriteAtomicJSON("series.json", startPer); err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesNotRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("starting periodic without socket got %v, want series_not_running/2", err)
	}
	if err := store.WriteAtomicJSON("series.json", legManifest); err != nil {
		t.Fatal(err)
	}
	ctrlEmptyStatus, err := ListenControl(store.OutFD(), store.OutDir, func(req ControlRequest) ControlResponse {
		return ControlResponse{OK: true, SeriesID: "", State: StateRunning}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeStorageError {
		_ = ctrlEmptyStatus.Close()
		t.Fatalf("legacy status missing series_id got %v, want storage_error", err)
	}
	_ = ctrlEmptyStatus.Close()

	ctrlStopStatus, err := ListenControl(store.OutFD(), store.OutDir, func(req ControlRequest) ControlResponse {
		return ControlResponse{OK: true, SeriesID: legID, State: StateStopping}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeSeriesNotRunning {
		_ = ctrlStopStatus.Close()
		t.Fatalf("legacy status stopping state got %v, want series_not_running", err)
	}
	_ = ctrlStopStatus.Close()

	// P1-1 & P1-5: Implicit target pinning & reconciliation deadline/ctx cancellation.
	if err := store.WriteAtomicJSON("series.json", validMan); err != nil {
		t.Fatal(err)
	}
	roLeg, err := OpenRootReadOnly(legDir)
	if err != nil {
		t.Fatal(err)
	}
	defer roLeg.Close()
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	pinEmpty := ""
	if _, _, err := reconcileLockAndSeriesCtx(cCtx, roLeg, &pinEmpty, time.Now().Add(time.Second)); ErrorCodeOf(err) != CodeCaptureTimeout {
		t.Fatalf("reconcile canceled ctx got %v, want capture_timeout", err)
	}
	if _, _, err := reconcileLockAndSeriesCtx(context.Background(), roLeg, &pinEmpty, time.Now().Add(-time.Millisecond)); ErrorCodeOf(err) != CodeCaptureTimeout {
		t.Fatalf("reconcile expired deadline got %v, want capture_timeout", err)
	}
	// Pinning rejects a differing series ID immediately.
	otherID := "s-20261220T120000000000Z-ffffffffffffffff"
	if _, _, err := reconcileLockAndSeriesCtx(context.Background(), roLeg, &otherID, time.Now().Add(time.Second)); ErrorCodeOf(err) != CodeSeriesIDMismatch {
		t.Fatalf("reconcile differing pinned ID got %v, want series_id_mismatch", err)
	}

	// P2-3: Success envelope PID/State correlation check (contradictory PID -> storage_error).
	ctrlBadPID, err := ListenControl(store.OutFD(), store.OutDir, func(req ControlRequest) ControlResponse {
		return ControlResponse{
			OK:       true,
			SeriesID: legID,
			State:    StateRunning,
			PID:      999999,
			LastSeq:  2,
			Latest: &LatestManifest{
				Schema:      SchemaLatest,
				SeriesID:    legID,
				Seq:         2,
				FullPath:    filepath.Join(store.OutDir, "frames", legID+"-000002-full.jpg"),
				PreviewPath: filepath.Join(store.OutDir, "frames", legID+"-000002-preview.jpg"),
			},
			Series: &SeriesManifest{
				Schema:   SchemaSeries,
				SeriesID: legID,
				Mode:     ModeManual,
				State:    StateRunning,
				PID:      os.Getpid(), // Contradicts top-level PID!
				LastSeq:  2,
			},
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SnapSeries(context.Background(), SeriesSnapConfig{OutDir: legDir, SeriesID: legID, Timeout: 2 * time.Second}); ErrorCodeOf(err) != CodeStorageError {
		_ = ctrlBadPID.Close()
		t.Fatalf("contradictory top-level PID got %v, want storage_error", err)
	}
	_ = ctrlBadPID.Close()

	// P2-6: Exact LF-inclusive framing boundaries (4 KiB request & 128 KiB response).
	exactReq := append(bytes.Repeat([]byte("a"), MaxControlRequestLineSize-1), '\n')
	if line, err := readBoundedLineStrict(bytes.NewReader(exactReq), MaxControlRequestLineSize, CodeInvalidArgs); err != nil || len(line) != MaxControlRequestLineSize {
		t.Fatalf("exact 4 KiB request line rejected: len=%d err=%v", len(line), err)
	}
	overReq := append(bytes.Repeat([]byte("a"), MaxControlRequestLineSize), '\n')
	if _, err := readBoundedLineStrict(bytes.NewReader(overReq), MaxControlRequestLineSize, CodeInvalidArgs); ErrorCodeOf(err) != CodeInvalidArgs {
		t.Fatalf("4 KiB+1 request line got %v, want invalid_args", err)
	}
	if _, err := readBoundedLineStrict(bytes.NewReader([]byte(`{"op":"status"}`)), MaxControlRequestLineSize, CodeInvalidArgs); ErrorCodeOf(err) != CodeInvalidArgs {
		t.Fatalf("unterminated request missing LF got %v, want invalid_args", err)
	}
	exactResp := append(bytes.Repeat([]byte("b"), MaxControlResponseLineSize-1), '\n')
	if line, err := readBoundedLineStrict(bytes.NewReader(exactResp), MaxControlResponseLineSize, CodeStorageError); err != nil || len(line) != MaxControlResponseLineSize {
		t.Fatalf("exact 128 KiB response line rejected: len=%d err=%v", len(line), err)
	}
	overResp := append(bytes.Repeat([]byte("b"), MaxControlResponseLineSize), '\n')
	if _, err := readBoundedLineStrict(bytes.NewReader(overResp), MaxControlResponseLineSize, CodeStorageError); ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("128 KiB+1 response line got %v, want storage_error", err)
	}

	// Negative wire timeout_ms rejected directly by real manual supervisor as invalid_args (exit 2),
	// and math.MaxInt64 wire timeout_ms clamped safely without overflowing time.Duration!
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 80, G: 80, B: 80, A: 255}), 85)
	okFF, _ := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	mCfg := makeManualTestSeriesConfig(t, dir, "neg-timeout-ms", okFF, 0.05, false)
	mReply, err := StartSeries(context.Background(), mCfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = StopSeries(context.Background(), StopConfig{OutDir: mCfg.Capture.OutDir, SeriesID: mReply.SeriesID, Timeout: 5 * time.Second})
	}()
	ro, err := OpenRootReadOnly(mReply.OutDir)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	negResp, _, err := DialControlCtx(context.Background(), ro.OutFD(), mReply.OutDir, ControlRequest{Op: "snap", SeriesID: mReply.SeriesID, TimeoutMS: -5}, time.Now().Add(2*time.Second), CodeCaptureTimeout)
	if err != nil || negResp.OK || negResp.Code != CodeInvalidArgs {
		t.Fatalf("negative wire timeout_ms got resp=%+v err=%v, want invalid_args", negResp, err)
	}
	maxResp, _, err := DialControlCtx(context.Background(), ro.OutFD(), mReply.OutDir, ControlRequest{Op: "snap", SeriesID: mReply.SeriesID, TimeoutMS: math.MaxInt64}, time.Now().Add(5*time.Second), CodeCaptureTimeout)
	if err != nil || !maxResp.OK || maxResp.Latest == nil || maxResp.Latest.Seq != 2 {
		t.Fatalf("MaxInt64 wire timeout_ms clamp failed: resp=%+v err=%v", maxResp, err)
	}
	// Deterministic server-side timeout clamping & overflow prevention check (P2-2).
	if d, err := clampControlSnapTimeout(math.MaxInt64); err != nil || d != MaxCaptureTimeout {
		t.Fatalf("clampControlSnapTimeout(MaxInt64) = (%s, %v), want (%s, nil)", d, err, MaxCaptureTimeout)
	}
	if _, err := clampControlSnapTimeout(-1); ErrorCodeOf(err) != CodeInvalidArgs {
		t.Fatalf("clampControlSnapTimeout(-1) got %v, want invalid_args", err)
	}
	if d, err := clampControlSnapTimeout(0); err != nil || d != 0 {
		t.Fatalf("clampControlSnapTimeout(0) = (%s, %v), want (0, nil)", d, err)
	}
	if d, err := clampControlSnapTimeout(1); err != nil || d != time.Millisecond {
		t.Fatalf("clampControlSnapTimeout(1) = (%s, %v), want (1ms, nil)", d, err)
	}
	// Deterministic sub-ms remaining budget rounding check (0 < rem < 1ms -> 1ms, never 0).
	if got := remainingTimeoutMS(500 * time.Microsecond); got != 1 {
		t.Fatalf("remainingTimeoutMS(500us) = %d, want 1", got)
	}
	if got := remainingTimeoutMS(1 * time.Nanosecond); got != 1 {
		t.Fatalf("remainingTimeoutMS(1ns) = %d, want 1", got)
	}
	if got := remainingTimeoutMS(2500 * time.Microsecond); got != 2 {
		t.Fatalf("remainingTimeoutMS(2500us) = %d, want 2", got)
	}
	if got := remainingTimeoutMS(0); got != 0 {
		t.Fatalf("remainingTimeoutMS(0) = %d, want 0", got)
	}
}
