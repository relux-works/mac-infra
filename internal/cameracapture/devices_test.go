//go:build darwin

package cameracapture

import (
	"context"
	"testing"
	"time"
)

const sampleAVFInventory = `[AVFoundation indev @ 0x100] AVFoundation video devices:
[AVFoundation indev @ 0x100] [0] OBSBOT Meet 2 StreamCamera
[AVFoundation indev @ 0x100] [1] FaceTime HD Camera
[AVFoundation indev @ 0x100] [2] Capture screen 0
[AVFoundation indev @ 0x100] AVFoundation audio devices:
[AVFoundation indev @ 0x100] [0] OBSBOT Meet 2 Microphone
[AVFoundation indev @ 0x100] [1] MacBook Pro Microphone
[in#0 @ 0x200] Error opening input: Input/output error
`

func TestParseAVFoundationDevicesVideoCamerasOnly(t *testing.T) {
	inv, ok := ParseAVFoundationDevices(sampleAVFInventory)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if len(inv.Cameras) != 2 {
		t.Fatalf("cameras=%+v, want 2", inv.Cameras)
	}
	if inv.Cameras[0].Index != 0 || inv.Cameras[0].Name != "OBSBOT Meet 2 StreamCamera" {
		t.Fatalf("cam0=%+v", inv.Cameras[0])
	}
	if inv.Cameras[1].Index != 1 || inv.Cameras[1].Name != "FaceTime HD Camera" {
		t.Fatalf("cam1=%+v", inv.Cameras[1])
	}
	if len(inv.Screens) != 1 || inv.Screens[0].Index != 2 {
		t.Fatalf("screens=%+v, want [2] Capture screen 0", inv.Screens)
	}
	if len(inv.Audios) != 2 {
		t.Fatalf("audios=%+v, want 2", inv.Audios)
	}
}

func TestSelectCameraByIndexAndUniqueName(t *testing.T) {
	inv, _ := ParseAVFoundationDevices(sampleAVFInventory)
	c0, err := SelectCamera(inv, "")
	if err != nil || c0.Index != 0 {
		t.Fatalf("default select: %+v %v", c0, err)
	}
	c1, err := SelectCamera(inv, "1")
	if err != nil || c1.Name != "FaceTime HD Camera" {
		t.Fatalf("index select: %+v %v", c1, err)
	}
	c2, err := SelectCamera(inv, "obsbot meet 2")
	if err != nil || c2.Index != 0 {
		t.Fatalf("name select: %+v %v", c2, err)
	}
	if got := FFmpegInputTarget(inv, c2); got != "OBSBOT Meet 2 StreamCamera:none" {
		t.Fatalf("input target=%q", got)
	}
}

func TestRefuseScreenCaptureDevice(t *testing.T) {
	inv, _ := ParseAVFoundationDevices(sampleAVFInventory)
	for _, sel := range []string{"2", "Capture screen 0", "capture screen"} {
		_, err := SelectCamera(inv, sel)
		if ErrorCodeOf(err) != CodeScreenCaptureForbidden || ExitCodeOf(err) != 2 {
			t.Fatalf("sel=%q got err=%v code=%s exit=%d, want %s/2", sel, err, ErrorCodeOf(err), ExitCodeOf(err), CodeScreenCaptureForbidden)
		}
	}
}

func TestRefuseAudioOnlyDevice(t *testing.T) {
	inv, _ := ParseAVFoundationDevices(sampleAVFInventory)
	for _, sel := range []string{":0", "0:1", "MacBook Pro Microphone", "OBSBOT Meet 2 Microphone"} {
		_, err := SelectCamera(inv, sel)
		if ErrorCodeOf(err) != CodeAudioDeviceForbidden || ExitCodeOf(err) != 2 {
			t.Fatalf("sel=%q got err=%v code=%s exit=%d, want %s/2", sel, err, ErrorCodeOf(err), ExitCodeOf(err), CodeAudioDeviceForbidden)
		}
	}
}

func TestRefuseAmbiguousAndMissingDevice(t *testing.T) {
	inv, _ := ParseAVFoundationDevices(sampleAVFInventory)
	if _, err := SelectCamera(inv, "Camera"); ErrorCodeOf(err) != CodeDeviceAmbiguous {
		t.Fatalf("ambiguous substring: got %v, want device_ambiguous", err)
	}
	if _, err := SelectCamera(inv, "99"); ErrorCodeOf(err) != CodeDeviceNotFound {
		t.Fatalf("missing index: got %v, want device_not_found", err)
	}
	if _, err := SelectCamera(inv, "Nonexistent Cam"); ErrorCodeOf(err) != CodeDeviceNotFound {
		t.Fatalf("missing name: got %v, want device_not_found", err)
	}

	// Gate-1 P0-2 closure: duplicate localized names MUST be refused even for numeric selection.
	dupStderr := `[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] USB Camera
[AVFoundation indev @ 0x1] [1] USB Camera
`
	dupInv, ok := ParseAVFoundationDevices(dupStderr)
	if !ok {
		t.Fatal("parse failed")
	}
	if _, err := SelectCamera(dupInv, "0"); ErrorCodeOf(err) != CodeDeviceAmbiguous || ExitCodeOf(err) != 2 {
		t.Fatalf("duplicate localized name with numeric index must fail closed: got %v", err)
	}
}

func TestRefuseCameraPermissionDeniedTCC(t *testing.T) {
	dir := shortTempDir(t)
	fake := writeExecScript(t, dir, "fake-ffmpeg", `
echo "[AVFoundation indev @ 0x1] Failed to create AV capture input device: Not Authorized to capture video" >&2
exit 1
`)
	_, err := ListDevices(context.Background(), fake, 5*time.Second)
	if ErrorCodeOf(err) != CodeCameraPermissionDenied || ExitCodeOf(err) != 2 {
		t.Fatalf("TCC denial got %v (code=%s exit=%d), want camera_permission_denied/2", err, ErrorCodeOf(err), ExitCodeOf(err))
	}
}

func TestVerifyOpenedDeviceNameMatchesSelected(t *testing.T) {
	selected := CameraDevice{Index: 0, Name: "OBSBOT Meet 2 StreamCamera"}
	// Real FFmpeg 8.1.2 -loglevel debug emits "1 reference frame" and color tags
	// in Input #0, followed by Output #0 with different format/dimensions.
	stderr := `[AVFoundation indev @ 0x100] 'OBSBOT Meet 2 StreamCamera' opened
Input #0, avfoundation, from 'OBSBOT Meet 2 StreamCamera:none':
  Duration: N/A, start: 1.000000, bitrate: N/A
  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame (UYVY / 0x59565955), uyvy422(tv, bt709/unknown/unknown), 3840x2160 [SAR 1:1 DAR 16:9], 0/1, 1000k tbn
Output #0, image2pipe, to 'pipe:1':
  Stream #0:0, 0, 1/30: Video: mjpeg, 1 reference frame, yuvj422p(pc), 640x480, q=2-31
`
	info, err := VerifyOpenedDevice(stderr, selected, "3840x2160", "uyvy422")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if info.OpenedName != selected.Name || info.PixelFormat != "uyvy422" || info.InputWidth != 3840 || info.InputHeight != 2160 {
		t.Fatalf("info=%+v", info)
	}
}

func TestVerifyOpenedDeviceApostropheWhitespaceAndConflicts(t *testing.T) {
	// Apostrophe and internal spaces MUST be preserved verbatim.
	invStderr := `[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Alex's Bench Camera  Pro
[AVFoundation indev @ 0x1] [1] Capture screen 0
`
	inv, ok := ParseAVFoundationDevices(invStderr)
	if !ok || len(inv.Cameras) != 1 || inv.Cameras[0].Name != "Alex's Bench Camera  Pro" {
		t.Fatalf("apostrophe/whitespace inventory mismatch: ok=%t cams=%+v", ok, inv.Cameras)
	}
	sel := inv.Cameras[0]
	openStderr := `[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened
Input #0, avfoundation, from 'Alex's Bench Camera  Pro:none':
  Stream #0:0: Video: rawvideo (NV12), nv12(tv), 1920x1080, 30 fps
`
	info, err := VerifyOpenedDevice(openStderr, sel, "1920x1080", "nv12")
	if err != nil || info.OpenedName != sel.Name || info.PixelFormat != "nv12" {
		t.Fatalf("apostrophe verify failed: info=%+v err=%v", info, err)
	}

	// Conflicting video-open records MUST fail closed regardless of order.
	conflict1 := "[AVFoundation indev @ 0x1] 'Other Cam' opened\n[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened\n"
	if _, err := VerifyOpenedDevice(conflict1, sel, "", ""); ErrorCodeOf(err) != CodeDeviceIdentityMismatch {
		t.Fatalf("conflict1 got %v, want device_identity_mismatch", err)
	}
	conflict2 := "[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened\n[AVFoundation indev @ 0x1] 'Other Cam' opened\n"
	if _, err := VerifyOpenedDevice(conflict2, sel, "", ""); ErrorCodeOf(err) != CodeDeviceIdentityMismatch {
		t.Fatalf("conflict2 got %v, want device_identity_mismatch", err)
	}

	// Silent pixel-format substitution (requested nv12, Input #0 reports uyvy422 without warning) MUST refuse.
	silentSub := `[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened
Input #0, avfoundation, from 'Alex's Bench Camera  Pro:none':
  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422(tv), 1920x1080, 0/1, 1000k tbn
`
	if _, err := VerifyOpenedDevice(silentSub, sel, "1920x1080", "nv12"); ErrorCodeOf(err) != CodeFormatMismatch {
		t.Fatalf("silent pixfmt substitution got %v, want format_mismatch", err)
	}
	// Missing Input #0 pixel format when explicit --pixel-format requested MUST also refuse.
	if _, err := VerifyOpenedDevice("[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened\n", sel, "", "nv12"); ErrorCodeOf(err) != CodeFormatMismatch {
		t.Fatalf("missing pixfmt diagnostic got %v, want format_mismatch", err)
	}

	// ListDevices rejects explicit nonpositive timeout.
	dir := shortTempDir(t)
	fake := writeExecScript(t, dir, "fake-ff", "exit 1")
	if _, err := ListDevices(context.Background(), fake, 0); ErrorCodeOf(err) != CodeInvalidArgs || ExitCodeOf(err) != 2 {
		t.Fatalf("zero timeout got %v, want invalid_args/2", err)
	}
	if _, err := ListDevices(context.Background(), fake, -time.Second); ErrorCodeOf(err) != CodeInvalidArgs || ExitCodeOf(err) != 2 {
		t.Fatalf("negative timeout got %v, want invalid_args/2", err)
	}

	// Incremental scanner handles >256 KiB of preceding debug noise without losing inventory.
	noisy := writeExecScript(t, dir, "noisy-inv", `
i=0
while [ "$i" -lt 300 ]; do
  printf '[debug] %01000d\n' "$i" >&2
  i=$((i + 1))
done
cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Tail Camera After Noise
[AVFoundation indev @ 0x1] [1] Capture screen 0
INV
exit 1
`)
	noisyInv, err := ListDevices(context.Background(), noisy, 5*time.Second)
	if err != nil || len(noisyInv.Cameras) != 1 || noisyInv.Cameras[0].Name != "Tail Camera After Noise" {
		t.Fatalf("incremental inventory failed after >256KiB noise: inv=%+v err=%v", noisyInv, err)
	}

	// Abnormally terminated (SIGKILLed) enumeration MUST be refused even after emitting video header.
	killed := writeExecScript(t, dir, "killed-inv", `
echo "[AVFoundation indev @ 0x1] AVFoundation video devices:" >&2
echo "[AVFoundation indev @ 0x1] [0] Partial Cam" >&2
kill -9 $$
`)
	if _, err := ListDevices(context.Background(), killed, 5*time.Second); err == nil || ErrorCodeOf(err) != CodeFFmpegFailed {
		t.Fatalf("SIGKILLed enumeration got %v, want ffmpeg_failed", err)
	}

	// Diagnostic line >8192 bytes MUST trigger StderrLineTruncated refusal.
	longLine := writeExecScript(t, dir, "longline-inv", `
echo "[AVFoundation indev @ 0x1] AVFoundation video devices:" >&2
printf '[AVFoundation indev @ 0x1] [0] %9000s\n' "X" >&2
exit 1
`)
	if _, err := ListDevices(context.Background(), longLine, 5*time.Second); err == nil || ErrorCodeOf(err) != CodeFFmpegFailed {
		t.Fatalf("overlong line enumeration got %v, want ffmpeg_failed", err)
	}

	// Contradictory, split partial, or missing Input #0 Stream #0:0 records MUST fail closed
	// with format_mismatch even when BOTH --size and --pixel-format are empty.
	contradictoryInput := `[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened
Input #0, avfoundation, from 'Alex's Bench Camera  Pro:none':
  Stream #0:0: Video: rawvideo, nv12, 1920x1080, 30 fps
  Stream #0:0: Video: rawvideo, uyvy422, 1280x720, 30 fps
`
	if _, err := VerifyOpenedDevice(contradictoryInput, sel, "1920x1080", "nv12"); err == nil || ErrorCodeOf(err) != CodeFormatMismatch {
		t.Fatalf("contradictory Input #0 stream records got %v, want format_mismatch", err)
	}
	if _, err := VerifyOpenedDevice(contradictoryInput, sel, "", ""); err == nil || ErrorCodeOf(err) != CodeFormatMismatch {
		t.Fatalf("contradictory Input #0 with empty flags got %v, want format_mismatch", err)
	}

	splitPartialInput := `[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened
Input #0, avfoundation, from 'Alex's Bench Camera  Pro:none':
  Stream #0:0: Video: rawvideo, nv12, 30 fps
  Stream #0:0: Video: rawvideo, 1920x1080, 30 fps
`
	if _, err := VerifyOpenedDevice(splitPartialInput, sel, "1920x1080", "nv12"); err == nil || ErrorCodeOf(err) != CodeFormatMismatch {
		t.Fatalf("split partial Input #0 stream records got %v, want format_mismatch", err)
	}
	if _, err := VerifyOpenedDevice(splitPartialInput, sel, "", ""); err == nil || ErrorCodeOf(err) != CodeFormatMismatch {
		t.Fatalf("split partial Input #0 with empty flags got %v, want format_mismatch", err)
	}
	if _, err := VerifyOpenedDevice("[AVFoundation indev @ 0x1] 'Alex's Bench Camera  Pro' opened\n", sel, "", ""); err == nil || ErrorCodeOf(err) != CodeFormatMismatch {
		t.Fatalf("missing Input #0 with empty flags got %v, want format_mismatch", err)
	}
}

func TestSelectCameraExactRefusesSubstringSwap(t *testing.T) {
	inv, ok := ParseAVFoundationDevices(`[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
`)
	if !ok {
		t.Fatal("parse failed")
	}
	// Initial SelectCamera allows substring match ("Bench Cam" -> "Bench Cam 4K"),
	// but SelectCameraExact for a running series MUST refuse substring replacement!
	if _, err := SelectCameraExact(inv, "Bench Cam"); ErrorCodeOf(err) != CodeDeviceNotFound || ExitCodeOf(err) != 2 {
		t.Fatalf("SelectCameraExact accepted substring swap: err=%v", err)
	}
	got, err := SelectCameraExact(inv, "Bench Cam 4K")
	if err != nil || got.Name != "Bench Cam 4K" {
		t.Fatalf("SelectCameraExact exact match failed: got=%+v err=%v", got, err)
	}
}

func TestRefuseOpenedDeviceIdentityMismatchOrScreenSwap(t *testing.T) {
	selected := CameraDevice{Index: 0, Name: "OBSBOT Meet 2 StreamCamera"}
	if _, err := VerifyOpenedDevice("[AVFoundation indev @ 0x1] 'Capture screen 0' opened\n", selected, "", ""); ErrorCodeOf(err) != CodeScreenCaptureForbidden {
		t.Fatalf("screen swap got %v, want screen_capture_forbidden", err)
	}
	if _, err := VerifyOpenedDevice("[AVFoundation indev @ 0x1] 'FaceTime HD Camera' opened\n", selected, "", ""); ErrorCodeOf(err) != CodeDeviceIdentityMismatch {
		t.Fatalf("camera swap got %v, want device_identity_mismatch", err)
	}
	if _, err := VerifyOpenedDevice("no opened line here\n", selected, "", ""); ErrorCodeOf(err) != CodeDeviceIdentityMismatch {
		t.Fatalf("missing opened line got %v, want device_identity_mismatch", err)
	}
	if _, err := VerifyOpenedDevice("[AVFoundation indev @ 0x1] 'OBSBOT Meet 2 StreamCamera' opened\n[AVFoundation indev @ 0x1] audio device 'Mic' opened\n", selected, "", ""); ErrorCodeOf(err) != CodeAudioDeviceForbidden {
		t.Fatalf("opened audio got %v, want audio_device_forbidden", err)
	}
}

func TestVerifyOpenedDeviceFFmpeg8PrefixesAndSpoofRejection(t *testing.T) {
	selected := CameraDevice{Index: 1, Name: "OBSBOT Meet 2 StreamCamera"}

	const inputBlock = `Input #0, avfoundation, from 'OBSBOT Meet 2 StreamCamera:none':
  Duration: N/A, start: 688289.579400, bitrate: N/A
  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame (UYVY / 0x59565955), uyvy422, 3840x2160, 0/1, 1000k tbr, 1000k tbn, start 688289.579400
Stream mapping:
  Stream #0:0 -> #0:0 (rawvideo (native) -> mjpeg (native))
Output #0, image2pipe, to 'pipe:1':
  Stream #0:0, 0, 1/1000000: Video: mjpeg, 1 reference frame, yuv422p(pc, progressive), 3840x2160, 0/1, q=2-31
`

	// (a) Legacy [AVFoundation indev @ 0x...] + (b) FFmpeg 7/8 [in#0 @ 0x...] and [in#0/avfoundation @ 0x...]
	for _, tc := range []struct {
		name   string
		stderr string
	}{
		{
			name:   "legacy-avfoundation-indev",
			stderr: "[AVFoundation indev @ 0xaad010140] 'OBSBOT Meet 2 StreamCamera' opened\n" + inputBlock,
		},
		{
			name: "ffmpeg8-in0-live-capture",
			stderr: "[in#0 @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n" +
				"[in#0 @ 0xa6a810000] Selected pixel format (yuv420p) is not supported by the input device.\n" +
				"[in#0 @ 0xa6a810000] Overriding selected pixel format to use uyvy422 instead.\n" +
				"[in#0/avfoundation @ 0xa6a810000] Probe buffer size limit of 5000000 bytes reached\n" +
				inputBlock,
		},
		{
			name:   "ffmpeg8-in0-avfoundation-qualified",
			stderr: "[in#0/avfoundation @ 0xC4C814000] 'OBSBOT Meet 2 StreamCamera' opened\n" + inputBlock,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := VerifyOpenedDevice(tc.stderr, selected, "", "")
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if info.OpenedName != selected.Name || info.PixelFormat != "uyvy422" || info.InputWidth != 3840 || info.InputHeight != 2160 {
				t.Fatalf("unexpected info: %+v", info)
			}
		})
	}

	// Explicit --pixel-format yuv420p MUST still refuse on FFmpeg 8 override lines.
	overrideStderr := "[in#0 @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n" +
		"[in#0 @ 0xa6a810000] Selected pixel format (yuv420p) is not supported by the input device.\n" +
		"[in#0 @ 0xa6a810000] Overriding selected pixel format to use uyvy422 instead.\n" +
		inputBlock
	if _, err := VerifyOpenedDevice(overrideStderr, selected, "", "yuv420p"); ErrorCodeOf(err) != CodeFormatMismatch || ExitCodeOf(err) != 2 {
		t.Fatalf("explicit pixfmt override got %v, want format_mismatch/2", err)
	}

	// Forbidden audio-device open MUST fail closed across legacy and FFmpeg 7/8 prefixes.
	for _, prefix := range []string{
		"[AVFoundation indev @ 0x1]",
		"[in#0 @ 0xa6a810000]",
		"[in#0/avfoundation @ 0xa6a810000]",
	} {
		stderr := prefix + " 'OBSBOT Meet 2 StreamCamera' opened\n" +
			prefix + " audio device 'OBSBOT Meet 2 Microphone' opened\n" +
			inputBlock
		if _, err := VerifyOpenedDevice(stderr, selected, "", ""); ErrorCodeOf(err) != CodeAudioDeviceForbidden || ExitCodeOf(err) != 2 {
			t.Fatalf("prefix %s audio open got %v, want audio_device_forbidden/2", prefix, err)
		}
	}

	// Screen swap under FFmpeg 8 prefix MUST fail closed as screen_capture_forbidden.
	if _, err := VerifyOpenedDevice("[in#0 @ 0xa6a810000] 'Capture screen 0' opened\n"+inputBlock, selected, "", ""); ErrorCodeOf(err) != CodeScreenCaptureForbidden || ExitCodeOf(err) != 2 {
		t.Fatalf("ffmpeg8 screen swap got %v, want screen_capture_forbidden/2", err)
	}

	// (c) Wrong camera name under FFmpeg 7/8 prefixes -> device_identity_mismatch (exit 2).
	for _, line := range []string{
		"[in#0 @ 0xa6a810000] 'FaceTime HD Camera' opened\n",
		"[in#0/avfoundation @ 0xa6a810000] 'FaceTime HD Camera' opened\n",
		"[in#0 @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n[AVFoundation indev @ 0x1] 'FaceTime HD Camera' opened\n",
	} {
		if _, err := VerifyOpenedDevice(line+inputBlock, selected, "", ""); ErrorCodeOf(err) != CodeDeviceIdentityMismatch || ExitCodeOf(err) != 2 {
			t.Fatalf("wrong camera %q got %v, want device_identity_mismatch/2", line, err)
		}
	}

	// (d) Negative / spoof rejection: [in#1 ...], [out#0 ...], unanchored mid-line spoofs, and non-hex pointers.
	for _, spoof := range []string{
		"[in#1 @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n",
		"[in#1/avfoundation @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n",
		"[out#0/image2pipe @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n",
		"debug: [in#0 @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n",
		" [in#0 @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n",
		"prefix [AVFoundation indev @ 0x1] 'OBSBOT Meet 2 StreamCamera' opened\n",
		"[in#0 @ not-a-ptr] 'OBSBOT Meet 2 StreamCamera' opened\n",
		"[in#0/lavfi @ 0xa6a810000] 'OBSBOT Meet 2 StreamCamera' opened\n",
	} {
		if _, err := VerifyOpenedDevice(spoof+inputBlock, selected, "", ""); ErrorCodeOf(err) != CodeDeviceIdentityMismatch || ExitCodeOf(err) != 2 {
			t.Fatalf("spoof %q MUST be refused as device_identity_mismatch/2, got %v", spoof, err)
		}
	}
}
