package cameracapture

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	avfDeviceLinePattern  = regexp.MustCompile(`\[AVFoundation indev @ [^\]]+\]\s+\[([0-9]+)\]\s+(.+)$`)
	screenNamePattern     = regexp.MustCompile(`(?i)(?:^capture\s+screen\b|\bscreen\s*capture\b)`)
	openedVideoPattern    = regexp.MustCompile(`\[AVFoundation indev @ [^\]]+\]\s+'([^']+)' opened`)
	openedAudioPattern    = regexp.MustCompile(`\[AVFoundation indev @ [^\]]+\]\s+audio device '([^']+)' opened`)
	streamVideoPixFmtRe   = regexp.MustCompile(`Stream #0:0[^\n]*Video:\s*[^,\n]+,\s*([a-z0-9_]+)`)
	audioSyntaxSelectorRe = regexp.MustCompile(`^[0-9]*:[0-9a-zA-Z_-]+$`)
	digitsOnlyRe          = regexp.MustCompile(`^[0-9]+$`)
)

func IsScreenDeviceName(name string) bool {
	return screenNamePattern.MatchString(strings.TrimSpace(name))
}

func DetectTCCDenial(stderr string) bool {
	low := strings.ToLower(stderr)
	indicators := []string{
		"not authorized to capture",
		"not authorized",
		"avauthorizationstatusdenied",
		"avauthorizationstatusrestricted",
		"authorization status",
		"camera access denied",
		"access to the camera",
	}
	for _, needle := range indicators {
		if strings.Contains(low, needle) {
			return true
		}
	}
	if strings.Contains(low, "failed to create av capture input device") && strings.Contains(low, "permission") {
		return true
	}
	return false
}

// ParseAVFoundationDevices parses FFmpeg's AVFoundation -list_devices stderr.
// It returns ok=true only when the "AVFoundation video devices:" header was
// cleanly observed. Video cameras are exposed in Cameras; screen-capture and
// audio entries are retained internally for deterministic policy refusals.
func ParseAVFoundationDevices(stderr string) (DeviceInventory, bool) {
	var inv DeviceInventory
	inv.Cameras = []CameraDevice{}
	section := ""
	sawVideoHeader := false

	for _, rawLine := range strings.Split(stderr, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.Contains(line, "AVFoundation video devices:") {
			section = "video"
			sawVideoHeader = true
			continue
		}
		if strings.Contains(line, "AVFoundation audio devices:") {
			section = "audio"
			continue
		}
		if section == "" {
			continue
		}
		m := avfDeviceLinePattern.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		idx, err := strconv.Atoi(m[1])
		if err != nil || idx < 0 {
			continue
		}
		name := strings.TrimSpace(m[2])
		if name == "" {
			continue
		}
		dev := CameraDevice{Index: idx, Name: name}
		switch section {
		case "video":
			if IsScreenDeviceName(name) {
				inv.Screens = append(inv.Screens, dev)
			} else {
				inv.Cameras = append(inv.Cameras, dev)
			}
		case "audio":
			inv.Audios = append(inv.Audios, dev)
		}
	}
	return inv, sawVideoHeader
}

func ListDevices(ctx context.Context, ffmpegPath string, timeout time.Duration) (DeviceInventory, error) {
	if err := ValidateCredentials(); err != nil {
		return DeviceInventory{}, err
	}
	if ffmpegPath == "" {
		ffmpegPath = DefaultFFmpegPath
	}
	if err := ValidateExecutablePath(ffmpegPath, CodeFFmpegInvalid, "--ffmpeg"); err != nil {
		return DeviceInventory{}, err
	}
	if timeout <= 0 {
		timeout = DefaultListTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, err := RunProcessGroup(runCtx, ProcSpec{
		Path:      ffmpegPath,
		Args:      []string{"-hide_banner", "-f", "avfoundation", "-list_devices", "true", "-i", ""},
		Env:       BuildSanitizedEnv(nil),
		MaxStdout: MaxHookOutputBytes,
		MaxStderr: MaxFFmpegStderr,
	})
	stderrStr := string(res.Stderr)
	if DetectTCCDenial(stderrStr) {
		return DeviceInventory{}, NewError(CodeCameraPermissionDenied, "macOS TCC denied camera access", nil)
	}
	if res.TimedOut {
		return DeviceInventory{}, NewError(CodeCaptureTimeout, "ffmpeg device enumeration timed out", err)
	}
	if res.Canceled {
		return DeviceInventory{}, NewError(CodeCaptureTimeout, "ffmpeg device enumeration canceled", err)
	}
	// FFmpeg exits non-zero on empty -i "" after printing the full AVFoundation
	// inventory; admit non-zero exit ONLY when the video header parsed cleanly.
	inv, ok := ParseAVFoundationDevices(stderrStr)
	if !ok {
		return DeviceInventory{}, NewError(CodeFFmpegFailed, "ffmpeg did not emit AVFoundation device inventory", err)
	}
	return inv, nil
}

// SelectCamera resolves selector (empty=first camera, non-negative integer index,
// or unique case-insensitive name) against inv with deterministic refusal
// precedence. Duplicate localized video device names are ALWAYS refused as
// device_ambiguous (even on numeric selection) because FFmpeg's open log
// identifies opened devices by localizedName alone.
func SelectCamera(inv DeviceInventory, selector string) (CameraDevice, error) {
	sel := strings.TrimSpace(selector)
	if sel != "" && audioSyntaxSelectorRe.MatchString(sel) {
		return CameraDevice{}, NewError(CodeAudioDeviceForbidden, fmt.Sprintf("audio input syntax %q is forbidden", sel), nil)
	}
	if strings.EqualFold(sel, "none") {
		return CameraDevice{}, NewError(CodeInvalidArgs, "device selector \"none\" is invalid", nil)
	}

	var chosen *CameraDevice
	if sel == "" {
		if len(inv.Cameras) == 0 {
			return CameraDevice{}, NewError(CodeDeviceNotFound, "no eligible video camera found", nil)
		}
		c := inv.Cameras[0]
		chosen = &c
	} else if digitsOnlyRe.MatchString(sel) {
		idx, err := strconv.Atoi(sel)
		if err != nil || idx < 0 {
			return CameraDevice{}, NewError(CodeInvalidArgs, fmt.Sprintf("invalid device index %q", sel), err)
		}
		for _, sc := range inv.Screens {
			if sc.Index == idx {
				return CameraDevice{}, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("device [%d] %q is a screen capture input", sc.Index, sc.Name), nil)
			}
		}
		for _, cam := range inv.Cameras {
			if cam.Index == idx {
				c := cam
				chosen = &c
				break
			}
		}
		if chosen == nil {
			return CameraDevice{}, NewError(CodeDeviceNotFound, fmt.Sprintf("video camera index %d not found", idx), nil)
		}
	} else {
		// Name match: exact case-insensitive first, then substring.
		lowSel := strings.ToLower(sel)
		if IsScreenDeviceName(sel) {
			return CameraDevice{}, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("screen capture device %q is forbidden", sel), nil)
		}
		var exactCams, subCams []CameraDevice
		for _, cam := range inv.Cameras {
			lowName := strings.ToLower(cam.Name)
			if lowName == lowSel {
				exactCams = append(exactCams, cam)
			} else if strings.Contains(lowName, lowSel) {
				subCams = append(subCams, cam)
			}
		}
		var matches []CameraDevice
		if len(exactCams) > 0 {
			matches = exactCams
		} else {
			matches = subCams
		}
		if len(matches) == 1 {
			c := matches[0]
			chosen = &c
		} else if len(matches) > 1 {
			return CameraDevice{}, NewError(CodeDeviceAmbiguous, fmt.Sprintf("device selector %q matched %d video cameras", sel, len(matches)), nil)
		} else {
			// Check forbidden screen or audio matches for deterministic refusal code.
			for _, sc := range inv.Screens {
				if strings.Contains(strings.ToLower(sc.Name), lowSel) {
					return CameraDevice{}, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("device %q matched screen capture input %q", sel, sc.Name), nil)
				}
			}
			for _, au := range inv.Audios {
				if strings.Contains(strings.ToLower(au.Name), lowSel) {
					return CameraDevice{}, NewError(CodeAudioDeviceForbidden, fmt.Sprintf("device %q matched audio-only input %q", sel, au.Name), nil)
				}
			}
			return CameraDevice{}, NewError(CodeDeviceNotFound, fmt.Sprintf("video camera %q not found", sel), nil)
		}
	}

	// Gate-1 P0-2 closure: refuse duplicate localized names across all video
	// devices even under numeric index selection, because FFmpeg's open log
	// reports '<localizedName>' opened without a hardware serial.
	nameCount := 0
	for _, cam := range inv.Cameras {
		if cam.Name == chosen.Name {
			nameCount++
		}
	}
	for _, sc := range inv.Screens {
		if sc.Name == chosen.Name {
			nameCount++
		}
	}
	if nameCount != 1 {
		return CameraDevice{}, NewError(CodeDeviceAmbiguous, fmt.Sprintf("camera name %q is not unique among AVFoundation video devices; cannot verify capture-time identity", chosen.Name), nil)
	}
	return *chosen, nil
}

// FFmpegInputTarget returns "<name>:none" when dev.Name is unambiguous under
// AVFoundation substring matching and syntactically safe, else "<index>:none".
// In both cases, capture-time identity is strictly verified from FFmpeg's open log.
func FFmpegInputTarget(inv DeviceInventory, dev CameraDevice) string {
	name := dev.Name
	canUseName := name != "" && !strings.Contains(name, ":") && !digitsOnlyRe.MatchString(name) && !strings.EqualFold(name, "default") && !strings.EqualFold(name, "none")
	if canUseName {
		low := strings.ToLower(name)
		for _, other := range inv.Cameras {
			if other.Index != dev.Index && strings.Contains(strings.ToLower(other.Name), low) {
				canUseName = false
				break
			}
		}
		if canUseName {
			for _, sc := range inv.Screens {
				if strings.Contains(strings.ToLower(sc.Name), low) {
					canUseName = false
					break
				}
			}
		}
	}
	if canUseName {
		return name + ":none"
	}
	return fmt.Sprintf("%d:none", dev.Index)
}

type OpenedDeviceInfo struct {
	OpenedName  string
	PixelFormat string
}

// VerifyOpenedDevice inspects FFmpeg's -loglevel debug stderr to verify that
// AVFoundation actually opened the exact selected non-screen camera and zero
// audio inputs, and checks for format/size substitution when requested.
func VerifyOpenedDevice(stderr string, selected CameraDevice, requestedSize, requestedPixFmt string) (OpenedDeviceInfo, error) {
	var info OpenedDeviceInfo
	if DetectTCCDenial(stderr) {
		return info, NewError(CodeCameraPermissionDenied, "macOS TCC denied camera access", nil)
	}
	if m := openedAudioPattern.FindStringSubmatch(stderr); m != nil {
		return info, NewError(CodeAudioDeviceForbidden, fmt.Sprintf("AVFoundation opened forbidden audio device %q", m[1]), nil)
	}
	matches := openedVideoPattern.FindAllStringSubmatch(stderr, -1)
	if len(matches) == 0 {
		return info, NewError(CodeDeviceIdentityMismatch, "FFmpeg did not report opened AVFoundation video device identity", nil)
	}
	opened := strings.TrimSpace(matches[len(matches)-1][1])
	info.OpenedName = opened
	if IsScreenDeviceName(opened) {
		return info, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("AVFoundation opened forbidden screen capture device %q", opened), nil)
	}
	if opened != selected.Name {
		return info, NewError(CodeDeviceIdentityMismatch, fmt.Sprintf("AVFoundation opened %q, expected %q", opened, selected.Name), nil)
	}

	if pm := streamVideoPixFmtRe.FindStringSubmatch(stderr); pm != nil {
		info.PixelFormat = pm[1]
	}

	if requestedSize != "" {
		if strings.Contains(stderr, "Selected video size") && strings.Contains(stderr, "is not supported") {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("requested --size %s not supported by camera", requestedSize), nil)
		}
		if strings.Contains(stderr, "Configuration of video device failed, falling back to default") {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("camera rejected requested configuration (--size %s)", requestedSize), nil)
		}
	}
	if requestedPixFmt != "" {
		if strings.Contains(stderr, "Selected pixel format") && strings.Contains(stderr, "is not supported") {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("requested --pixel-format %s not supported", requestedPixFmt), nil)
		}
		if strings.Contains(stderr, "Overriding selected pixel format") {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("camera overrode requested --pixel-format %s", requestedPixFmt), nil)
		}
	}
	return info, nil
}
