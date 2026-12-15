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

	// Inject a COM (0xFF 0xFE) segment right after SOI containing fake EOI (0xFF 0xD9)
	// and fake SOI (0xFF 0xD8) bytes so naive byte-scanning splitters would corrupt framing.
	comPayload := []byte{0xFF, 0xD9, 0xFF, 0xD8, 't', 'e', 's', 't'}
	comSeg := make([]byte, 0, 4+len(comPayload))
	comSeg = append(comSeg, 0xFF, 0xFE, byte((len(comPayload)+2)>>8), byte((len(comPayload)+2)&0xFF))
	comSeg = append(comSeg, comPayload...)
	j1WithCOM := make([]byte, 0, len(j1)+len(comSeg))
	j1WithCOM = append(j1WithCOM, j1[:2]...)
	j1WithCOM = append(j1WithCOM, comSeg...)
	j1WithCOM = append(j1WithCOM, j1[2:]...)

	// Craft a minimal valid marker-framed JPEG stream containing 0xFF 0x00 byte-stuffing
	// and a 0xFF 0xD0 RST0 restart marker inside the SOS entropy scan.
	stuffedJPEG := []byte{
		0xFF, 0xD8, // SOI
		0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, // SOS header (len 4)
		0x12, 0xFF, 0x00, 0xD9, // stuffed 0xFF followed by 0xD9 (NOT EOI!)
		0xFF, 0xD0, // RST0 restart marker inside scan
		0x34,
		0xFF, 0xD9, // real EOI
	}
	gotStuffed, err := SplitJPEGFrames(append(append([]byte{}, stuffedJPEG...), j2...), 2)
	if err != nil || len(gotStuffed) != 2 || len(gotStuffed[0]) != len(stuffedJPEG) || len(gotStuffed[1]) != len(j2) {
		t.Fatalf("stuffed/RST entropy split failed: len=%d err=%v", len(gotStuffed), err)
	}

	concat := append(append([]byte{}, j1WithCOM...), j2...)
	got1, err := SplitJPEGFrames(j1WithCOM, 1)
	if err != nil || len(got1) != 1 || len(got1[0]) != len(j1WithCOM) {
		t.Fatalf("single COM-marker split failed: len=%d err=%v", len(got1), err)
	}
	got2, err := SplitJPEGFrames(concat, 2)
	if err != nil || len(got2) != 2 || len(got2[0]) != len(j1WithCOM) || len(got2[1]) != len(j2) {
		t.Fatalf("pair COM-marker split failed: len=%d err=%v", len(got2), err)
	}
	_, w, h, err := DecodeBoundedJPEG(got2[1])
	if err != nil || w != 40 || h != 30 {
		t.Fatalf("decode bounded failed: %dx%d err=%v", w, h, err)
	}

	// Oversized JPEG SOF0 header (8000x4100 = 32,800,000 > 32,000,000 exact pixel cap)
	// patched from a real valid JPEG so jpeg.DecodeConfig succeeds and DecodeBoundedJPEG
	// MUST reject specifically at the pixel-ceiling bounds check BEFORE full decode!
	oversizedHeader := append([]byte(nil), j1...)
	patchedSOF := false
	for i := 0; i+9 < len(oversizedHeader); i++ {
		if oversizedHeader[i] == 0xFF && oversizedHeader[i+1] == 0xC0 {
			oversizedHeader[i+5] = byte(4100 >> 8)
			oversizedHeader[i+6] = byte(4100 & 0xFF)
			oversizedHeader[i+7] = byte(8000 >> 8)
			oversizedHeader[i+8] = byte(8000 & 0xFF)
			patchedSOF = true
			break
		}
	}
	if !patchedSOF {
		t.Fatal("failed to locate SOF0 marker in fixture JPEG")
	}
	if _, _, _, err := DecodeBoundedJPEG(oversizedHeader); err == nil || ErrorCodeOf(err) != CodeFrameDecodeFailed || !strings.Contains(err.Error(), "exceed safe bounds") {
		t.Fatalf("8000x4100 header (>32MP) got %v, want frame_decode_failed with 'exceed safe bounds'", err)
	}
	// Exact ParseSize & warmup-frames boundaries.
	if w, h, err := ParseSize("8000x4000"); err != nil || w != 8000 || h != 4000 {
		t.Fatalf("exact 32MP ParseSize failed: %dx%d err=%v", w, h, err)
	}
	if _, _, err := ParseSize("8000x4001"); ErrorCodeOf(err) != CodeInvalidArgs {
		t.Fatalf("8000x4001 (>32MP) ParseSize got %v, want invalid_args", err)
	}
	dir := shortTempDir(t)
	fake := writeExecScript(t, dir, "ff-ok", "exit 0")
	for _, tc := range []struct {
		warmup  int
		wantErr bool
	}{{0, false}, {MaxWarmupFrames, false}, {-1, true}, {MaxWarmupFrames + 1, true}} {
		c := CaptureConfig{
			OutDir: filepath.Join(dir, "w"), FPS: 30, WarmupFrames: tc.warmup,
			PreviewWidth: 640, JPEGQuality: 85, CaptureTimeout: 5 * time.Second,
			FFmpegPath: fake, Retention: RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
		}
		err := ValidateCaptureConfig(&c)
		if tc.wantErr && ErrorCodeOf(err) != CodeInvalidArgs {
			t.Fatalf("warmup=%d got %v, want invalid_args", tc.warmup, err)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("warmup=%d unexpected err: %v", tc.warmup, err)
		}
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
req_size="160x90"
req_pix="uyvy422"
want=1
prev=""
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
  if [ "$prev" = "-video_size" ]; then req_size="$a"; fi
  if [ "$prev" = "-pixel_format" ]; then req_pix="$a"; fi
  if [ "$prev" = "-frames:v" ]; then want="$a"; fi
  prev="$a"
done
echo "[AVFoundation indev @ 0x1] '%s' opened" >&2
echo "Input #0, avfoundation, from '%s:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, ${req_pix}(tv), ${req_size} [SAR 1:1], 0/1, 1000k tbn" >&2
%s
if [ "$want" = "2" ]; then
  /bin/cat %q %q
else
  /bin/cat %q
fi
exit 0
`, argLog, openedName, openedName, extraStderr, f1Path, f2Path, f1Path)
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
	// Penultimate black frame + low-luma final frame (swing < 0.15) MUST still fail exposure_unstable.
	dir3 := shortTempDir(t)
	dim := encodeJPEG(t, makeSolidImage(64, 64, color.RGBA{R: 25, G: 25, B: 25, A: 255}), 85)
	fakePenultBlack, _ := writeFakeCaptureFFmpeg(t, dir3, black, dim, "Bench Cam 4K", "")
	cfg.FFmpegPath = fakePenultBlack
	if _, err := CaptureSingleShot(context.Background(), cfg, inv, dev, true); ErrorCodeOf(err) != CodeExposureUnstable {
		t.Fatalf("penultimate black frame got %v, want exposure_unstable", err)
	}
}

func TestCaptureSteadyStateArgsOverflowAndSilentPixFmt(t *testing.T) {
	dir := shortTempDir(t)
	j1 := encodeJPEG(t, makeSolidImage(160, 90, color.RGBA{R: 120, G: 120, B: 120, A: 255}), 85)
	fake, argLog := writeFakeCaptureFFmpeg(t, dir, j1, j1, "Bench Cam 4K", "")
	inv, err := ListDevices(context.Background(), fake, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := SelectCamera(inv, "0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := CaptureConfig{
		OutDir:         filepath.Join(dir, "out"),
		Size:           "160x90",
		FPS:            30,
		PixelFormat:    "uyvy422",
		WarmupFrames:   5,
		PreviewWidth:   80,
		JPEGQuality:    85,
		CaptureTimeout: 5 * time.Second,
		FFmpegPath:     fake,
		Retention:      RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
	}
	// Steady-state capture (readiness=false) MUST use select=eq(n\,5) -fps_mode passthrough -frames:v 1.
	if _, err := CaptureSingleShot(context.Background(), cfg, inv, dev, false); err != nil {
		t.Fatalf("steady-state capture failed: %v", err)
	}
	rawArgs, _ := os.ReadFile(argLog)
	if !strings.Contains(string(rawArgs), "select=eq(n\\,5) -fps_mode passthrough -frames:v 1") {
		t.Fatalf("missing steady-state filter/frames:v 1:\n%s", string(rawArgs))
	}

	// Silent pixel-format substitution without override warning MUST fail closed with format_mismatch/2.
	silentFake := writeExecScript(t, dir, "silent-pixfmt", fmt.Sprintf(`
echo "[AVFoundation indev @ 0x1] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422(tv), 160x90, 0/1, 1000k tbn" >&2
/bin/cat %q
exit 0
`, filepath.Join(dir, "f1.jpg")))
	cfgSilent := cfg
	cfgSilent.FFmpegPath = silentFake
	cfgSilent.PixelFormat = "nv12"
	if _, err := CaptureSingleShot(context.Background(), cfgSilent, inv, dev, false); ErrorCodeOf(err) != CodeFormatMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("silent pixfmt swap got %v, want format_mismatch/2", err)
	}

	// Capture-level stdout overflow (> MaxJPEGStreamBytes = 32 MiB) MUST fail specifically
	// at res.StdoutTruncated (NOT JPEG marker parsing!).
	overflowFake := writeExecScript(t, dir, "overflow-stdout", `
echo "[AVFoundation indev @ 0x1] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0: Video: rawvideo, uyvy422, 160x90, 30 fps" >&2
/usr/bin/head -c 34603008 /dev/zero
exit 0
`)
	cfgOver := cfg
	cfgOver.FFmpegPath = overflowFake
	cfgOver.WarmupFrames = 0
	if _, err := CaptureSingleShot(context.Background(), cfgOver, inv, dev, false); err == nil || ErrorCodeOf(err) != CodeFrameDecodeFailed || !strings.Contains(err.Error(), "exceeded maximum JPEG stream cap") {
		t.Fatalf("stdout overflow got %v, want frame_decode_failed at stdout cap", err)
	}

	// Missing Input #0 dimensions when explicit --size is requested MUST fail format_mismatch/2
	// even if decoded JPEG happens to match 160x90.
	noDimFake := writeExecScript(t, dir, "nodim-stdout", fmt.Sprintf(`
echo "[AVFoundation indev @ 0x1] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0: Video: rawvideo, uyvy422, 30 fps" >&2
/bin/cat %q
exit 0
`, filepath.Join(dir, "f1.jpg")))
	cfgNoDim := cfg
	cfgNoDim.FFmpegPath = noDimFake
	cfgNoDim.WarmupFrames = 0
	if _, err := CaptureSingleShot(context.Background(), cfgNoDim, inv, dev, false); err == nil || ErrorCodeOf(err) != CodeFormatMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("missing Input #0 dims got %v, want format_mismatch/2", err)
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
