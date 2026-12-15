//go:build darwin

package cameracapture

import (
	"context"
	"fmt"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMarkerAwareJPEGSplitterAndBounds(t *testing.T) {
	j1 := encodeJPEG(t, makeSolidImage(40, 30, color.RGBA{R: 100, G: 50, B: 20, A: 255}), 85)
	j2 := encodeJPEG(t, makeSolidImage(40, 30, color.RGBA{R: 110, G: 55, B: 25, A: 255}), 85)
	concat := append(append([]byte{}, j1...), j2...)

	got1, err := SplitJPEGFrames(j1, 1)
	if err != nil || len(got1) != 1 || len(got1[0]) != len(j1) {
		t.Fatalf("single split failed: len=%d err=%v", len(got1), err)
	}
	got2, err := SplitJPEGFrames(concat, 2)
	if err != nil || len(got2) != 2 || len(got2[0]) != len(j1) || len(got2[1]) != len(j2) {
		t.Fatalf("pair split failed: len=%d err=%v", len(got2), err)
	}
	_, w, h, err := DecodeBoundedJPEG(got2[1])
	if err != nil || w != 40 || h != 30 {
		t.Fatalf("decode bounded failed: %dx%d err=%v", w, h, err)
	}
}

func TestRefuseCorruptOrExcessJPEGStream(t *testing.T) {
	j1 := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 80, G: 80, B: 80, A: 255}), 85)
	j2 := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 90, G: 90, B: 90, A: 255}), 85)

	cases := []struct {
		name     string
		data     []byte
		expected int
	}{
		{"empty", nil, 1},
		{"leading_garbage", append([]byte("bad"), j1...), 1},
		{"trailing_garbage", append(append([]byte{}, j1...), []byte("tail")...), 1},
		{"truncated", j1[:len(j1)-5], 1},
		{"too_few", j1, 2},
		{"too_many", append(append([]byte{}, j1...), j2...), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SplitJPEGFrames(tc.data, tc.expected); ErrorCodeOf(err) != CodeFrameDecodeFailed {
				t.Fatalf("%s got %v, want frame_decode_failed", tc.name, err)
			}
		})
	}
}

func writeFakeCaptureFFmpeg(t *testing.T, dir string, frame1, frame2 []byte, openedName string, extraStderr string) (string, string) {
	t.Helper()
	f1Path := filepath.Join(dir, "f1.jpg")
	f2Path := filepath.Join(dir, "f2.jpg")
	argLog := filepath.Join(dir, "args.log")
	if err := os.WriteFile(f1Path, frame1, 0o600); err != nil {
		t.Fatal(err)
	}
	if len(frame2) > 0 {
		if err := os.WriteFile(f2Path, frame2, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`
printf '%%s\n' "$*" >> %q
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
[AVFoundation indev @ 0x1] [1] Capture screen 0
[AVFoundation indev @ 0x1] AVFoundation audio devices:
[AVFoundation indev @ 0x1] [0] Bench Mic
INV
    exit 1
  fi
done
echo "[AVFoundation indev @ 0x1] '%s' opened" >&2
echo "Stream #0:0: Video: rawvideo (UYVY), uyvy422, 640x480, 30 fps" >&2
%s
want=1
prev=""
for a in "$@"; do
  if [ "$prev" = "-frames:v" ]; then
    want="$a"
  fi
  prev="$a"
done
if [ "$want" = "2" ]; then
  /bin/cat %q %q
else
  /bin/cat %q
fi
exit 0
`, argLog, openedName, extraStderr, f1Path, f2Path, f1Path)
	return writeExecScript(t, dir, "fake-ffmpeg", script), argLog
}

func TestExposureStabilityPassesSettledPair(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 120, G: 120, B: 120, A: 255}), 85)
	j2 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 124, G: 124, B: 124, A: 255}), 85)
	fake, argLog := writeFakeCaptureFFmpeg(t, dir, j1, j2, "Bench Cam 4K", "")

	cfg := CaptureConfig{
		Device:         "0",
		OutDir:         filepath.Join(dir, "out"),
		Size:           "160x90",
		FPS:            30,
		PixelFormat:    "uyvy422",
		WarmupFrames:   15,
		PreviewWidth:   80,
		JPEGQuality:    85,
		CaptureTimeout: 5 * time.Second,
		FFmpegPath:     fake,
		Retention:      RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
	}
	if err := ValidateCaptureConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	inv, err := ListDevices(context.Background(), fake, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := SelectCamera(inv, cfg.Device)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := CaptureSingleShot(context.Background(), cfg, inv, dev, true)
	if err != nil {
		t.Fatalf("CaptureSingleShot: %v", err)
	}
	if frame.Width != 160 || frame.Height != 90 || frame.PreviewWidth != 80 || frame.PreviewHeight != 45 || frame.PixelFormat != "uyvy422" {
		t.Fatalf("unexpected frame metadata: %+v", frame)
	}
	rawArgs, _ := os.ReadFile(argLog)
	s := string(rawArgs)
	// Verify post-filter -frames:v 2, -fps_mode passthrough, and input options before -i.
	if !strings.Contains(s, "-framerate 30 -video_size 160x90 -pixel_format uyvy422 -i Bench Cam 4K:none") {
		t.Fatalf("input options not before -i:\n%s", s)
	}
	if !strings.Contains(s, "select=gte(n\\,14) -fps_mode passthrough -frames:v 2") {
		t.Fatalf("missing readiness tail-pair filter/frames:v 2:\n%s", s)
	}
}

func TestRefuseAllBlackOrUnstableExposure(t *testing.T) {
	dir := shortTempDir(t)
	black := encodeJPEG(t, makeSolidImage(64, 64, color.RGBA{R: 0, G: 0, B: 0, A: 255}), 85)
	fakeBlack, _ := writeFakeCaptureFFmpeg(t, dir, black, black, "Bench Cam 4K", "")
	inv, _ := ListDevices(context.Background(), fakeBlack, 5*time.Second)
	dev, _ := SelectCamera(inv, "0")
	cfg := CaptureConfig{
		OutDir:         filepath.Join(dir, "out1"),
		FPS:            30,
		WarmupFrames:   2,
		PreviewWidth:   64,
		JPEGQuality:    85,
		CaptureTimeout: 5 * time.Second,
		FFmpegPath:     fakeBlack,
		Retention:      RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
	}
	if _, err := CaptureSingleShot(context.Background(), cfg, inv, dev, true); ErrorCodeOf(err) != CodeExposureUnstable {
		t.Fatalf("all-black frame got %v, want exposure_unstable", err)
	}

	// Oscillating dark->bright tail pair must also fail closed with exposure_unstable.
	dir2 := shortTempDir(t)
	dark := encodeJPEG(t, makeSolidImage(64, 64, color.RGBA{R: 10, G: 10, B: 10, A: 255}), 85)
	bright := encodeJPEG(t, makeSolidImage(64, 64, color.RGBA{R: 220, G: 220, B: 220, A: 255}), 85)
	fakeSwing, _ := writeFakeCaptureFFmpeg(t, dir2, dark, bright, "Bench Cam 4K", "")
	cfg.FFmpegPath = fakeSwing
	if _, err := CaptureSingleShot(context.Background(), cfg, inv, dev, true); ErrorCodeOf(err) != CodeExposureUnstable {
		t.Fatalf("unstable swing got %v, want exposure_unstable", err)
	}
}

func TestRefuseFormatMismatch(t *testing.T) {
	dir := shortTempDir(t)
	small := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 120, G: 120, B: 120, A: 255}), 85)
	fake, _ := writeFakeCaptureFFmpeg(t, dir, small, small, "Bench Cam 4K", "")
	inv, _ := ListDevices(context.Background(), fake, 5*time.Second)
	dev, _ := SelectCamera(inv, "0")

	cfg := CaptureConfig{
		OutDir:         filepath.Join(dir, "out"),
		Size:           "1920x1080",
		FPS:            30,
		WarmupFrames:   0,
		PreviewWidth:   640,
		JPEGQuality:    85,
		CaptureTimeout: 5 * time.Second,
		FFmpegPath:     fake,
		Retention:      RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
	}
	if _, err := CaptureSingleShot(context.Background(), cfg, inv, dev, true); ErrorCodeOf(err) != CodeFormatMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("size mismatch got %v, want format_mismatch/2", err)
	}
}
