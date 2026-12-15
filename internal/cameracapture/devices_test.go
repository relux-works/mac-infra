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
	stderr := `[AVFoundation indev @ 0x100] 'OBSBOT Meet 2 StreamCamera' opened
Stream #0:0: Video: rawvideo (UYVY / 0x59565955), uyvy422, 3840x2160, 30 fps
`
	info, err := VerifyOpenedDevice(stderr, selected, "3840x2160", "uyvy422")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if info.OpenedName != selected.Name || info.PixelFormat != "uyvy422" {
		t.Fatalf("info=%+v", info)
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
