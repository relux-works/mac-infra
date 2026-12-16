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
	// FFmpeg <= 6 logged AVFoundation input events under "[AVFoundation indev @ 0x...]";
	// FFmpeg 7/8 still uses "[AVFoundation indev @ 0x...]" for -list_devices, while
	// AVFormatContext capture-open logs use "[in#0 @ 0x...]" or "[in#0/avfoundation @ 0x...]".
	// Anchor strictly at line start with an exact hex pointer to reject [in#1 ...] and mid-line spoofs.
	avfLogPrefix = `^\[(?:AVFoundation indev|in#0(?:/avfoundation)?) @ 0x[0-9a-fA-F]+\]\s+`
	// Preserve exact localizedName characters (including spaces and apostrophes).
	avfDeviceLinePattern  = regexp.MustCompile(avfLogPrefix + `\[([0-9]+)\]\s(.*)$`)
	screenNamePattern     = regexp.MustCompile(`(?i)(?:^capture\s+screen\b|\bscreen\s*capture\b)`)
	openedVideoPattern    = regexp.MustCompile(avfLogPrefix + `'(.*)' opened$`)
	openedAudioPattern    = regexp.MustCompile(avfLogPrefix + `audio device '(.*)' opened$`)
	streamDimTokenRe      = regexp.MustCompile(`^([0-9]{2,5})x([0-9]{2,5})(?:\s|$)`)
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

// avfInventoryScanner parses AVFoundation -list_devices output incrementally
// line-by-line so even large stderr streams never miss devices.
type avfInventoryScanner struct {
	inv            DeviceInventory
	section        string
	sawVideoHeader bool
	tccDenied      bool
}

func newAVFInventoryScanner() *avfInventoryScanner {
	return &avfInventoryScanner{
		inv: DeviceInventory{Cameras: []CameraDevice{}},
	}
}

func (s *avfInventoryScanner) feedLine(line string) {
	line = strings.TrimRight(line, "\r\n")
	if DetectTCCDenial(line) {
		s.tccDenied = true
	}
	if strings.Contains(line, "AVFoundation video devices:") {
		s.section = "video"
		s.sawVideoHeader = true
		return
	}
	if strings.Contains(line, "AVFoundation audio devices:") {
		s.section = "audio"
		return
	}
	if s.section == "" {
		return
	}
	m := avfDeviceLinePattern.FindStringSubmatch(line)
	if m == nil {
		return
	}
	idx, err := strconv.Atoi(m[1])
	if err != nil || idx < 0 {
		return
	}
	name := m[2]
	if strings.TrimSpace(name) == "" {
		return
	}
	dev := CameraDevice{Index: idx, Name: name}
	switch s.section {
	case "video":
		if IsScreenDeviceName(name) {
			s.inv.Screens = append(s.inv.Screens, dev)
		} else {
			s.inv.Cameras = append(s.inv.Cameras, dev)
		}
	case "audio":
		s.inv.Audios = append(s.inv.Audios, dev)
	}
}

// ParseAVFoundationDevices parses FFmpeg's AVFoundation -list_devices stderr.
// It returns ok=true only when the "AVFoundation video devices:" header was
// cleanly observed. Video cameras are exposed in Cameras; screen-capture and
// audio entries are retained internally for deterministic policy refusals.
func ParseAVFoundationDevices(stderr string) (DeviceInventory, bool) {
	sc := newAVFInventoryScanner()
	for _, rawLine := range strings.Split(stderr, "\n") {
		sc.feedLine(rawLine)
	}
	return sc.inv, sc.sawVideoHeader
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
		return DeviceInventory{}, NewError(CodeInvalidArgs, "--timeout must be > 0", nil)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	scanner := newAVFInventoryScanner()
	res, err := RunProcessGroup(runCtx, ProcSpec{
		Path:      ffmpegPath,
		Args:      []string{"-hide_banner", "-f", "avfoundation", "-list_devices", "true", "-i", ""},
		Env:       BuildSanitizedEnv(nil),
		MaxStdout: MaxHookOutputBytes,
		MaxStderr: MaxFFmpegStderr,
		OnStderr:  scanner.feedLine,
	})
	if scanner.tccDenied || DetectTCCDenial(string(res.Stderr)) {
		return DeviceInventory{}, NewError(CodeCameraPermissionDenied, "macOS TCC denied camera access", nil)
	}
	if res.TimedOut {
		return DeviceInventory{}, NewError(CodeCaptureTimeout, "ffmpeg device enumeration timed out", err)
	}
	if res.Canceled {
		return DeviceInventory{}, NewError(CodeCaptureTimeout, "ffmpeg device enumeration canceled", err)
	}
	if res.ReadErr != nil {
		return DeviceInventory{}, NewError(CodeFFmpegFailed, "failed reading ffmpeg device enumeration output", res.ReadErr)
	}
	if res.StderrLineTruncated {
		return DeviceInventory{}, NewError(CodeFFmpegFailed, "ffmpeg device enumeration emitted truncated diagnostic line", nil)
	}
	if res.Signaled || res.ExitCode < 0 {
		return DeviceInventory{}, NewError(CodeFFmpegFailed, "ffmpeg device enumeration terminated abnormally", err)
	}
	// FFmpeg exits normally with non-zero code (typically 1) on empty -i "" after
	// printing the full AVFoundation inventory; admit ONLY when video header parsed cleanly.
	if !scanner.sawVideoHeader {
		return DeviceInventory{}, NewError(CodeFFmpegFailed, "ffmpeg did not emit AVFoundation device inventory", err)
	}
	return scanner.inv, nil
}

func verifyUniqueVideoLocalizedName(inv DeviceInventory, name string) error {
	nameCount := 0
	for _, cam := range inv.Cameras {
		if cam.Name == name {
			nameCount++
		}
	}
	for _, sc := range inv.Screens {
		if sc.Name == name {
			nameCount++
		}
	}
	if nameCount != 1 {
		return NewError(CodeDeviceAmbiguous, fmt.Sprintf("camera name %q is not unique among AVFoundation video devices; cannot verify capture-time identity", name), nil)
	}
	return nil
}

// SelectCameraExact resolves a running series's pinned camera strictly by exact
// verbatim localizedName on subsequent ticks (NEVER substring-matching a
// replacement camera if the original device disappeared).
func SelectCameraExact(inv DeviceInventory, exactName string) (CameraDevice, error) {
	if exactName == "" {
		return CameraDevice{}, NewError(CodeDeviceNotFound, "empty pinned camera name", nil)
	}
	if IsScreenDeviceName(exactName) {
		return CameraDevice{}, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("pinned device %q is a screen capture input", exactName), nil)
	}
	var matches []CameraDevice
	for _, cam := range inv.Cameras {
		if cam.Name == exactName {
			matches = append(matches, cam)
		}
	}
	if len(matches) == 0 {
		for _, sc := range inv.Screens {
			if sc.Name == exactName {
				return CameraDevice{}, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("device %q is a screen capture input", exactName), nil)
			}
		}
		return CameraDevice{}, NewError(CodeDeviceNotFound, fmt.Sprintf("pinned camera %q is no longer present", exactName), nil)
	}
	if len(matches) > 1 {
		return CameraDevice{}, NewError(CodeDeviceAmbiguous, fmt.Sprintf("pinned camera name %q matched %d video devices", exactName, len(matches)), nil)
	}
	if err := verifyUniqueVideoLocalizedName(inv, matches[0].Name); err != nil {
		return CameraDevice{}, err
	}
	return matches[0], nil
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
		// Exact verbatim match first, then case-insensitive exact, then substring.
		lowSel := strings.ToLower(sel)
		if IsScreenDeviceName(sel) {
			return CameraDevice{}, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("screen capture device %q is forbidden", sel), nil)
		}
		var verbatimCams, exactCams, subCams []CameraDevice
		for _, cam := range inv.Cameras {
			if cam.Name == selector {
				verbatimCams = append(verbatimCams, cam)
			}
			lowName := strings.ToLower(cam.Name)
			if lowName == lowSel {
				exactCams = append(exactCams, cam)
			} else if strings.Contains(lowName, lowSel) {
				subCams = append(subCams, cam)
			}
		}
		var matches []CameraDevice
		switch {
		case len(verbatimCams) > 0:
			matches = verbatimCams
		case len(exactCams) > 0:
			matches = exactCams
		default:
			matches = subCams
		}
		if len(matches) == 1 {
			c := matches[0]
			chosen = &c
		} else if len(matches) > 1 {
			return CameraDevice{}, NewError(CodeDeviceAmbiguous, fmt.Sprintf("device selector %q matched %d video cameras", sel, len(matches)), nil)
		} else {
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

	if err := verifyUniqueVideoLocalizedName(inv, chosen.Name); err != nil {
		return CameraDevice{}, err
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
	InputWidth  int
	InputHeight int
}

type inputStreamRecord struct {
	pixFmt string
	width  int
	height int
}

// avfCaptureDiagScanner scans FFmpeg -loglevel debug stderr incrementally
// line-by-line so identity and input-stream diagnostics are NEVER truncated.
type avfCaptureDiagScanner struct {
	tccDenied      bool
	openedVideos   []string
	openedAudios   []string
	inInputSection bool
	inputRecords   []inputStreamRecord
	sizeRejected   bool
	pixFmtRejected bool
	pixFmtOverride bool
	configFallback bool
}

func (d *avfCaptureDiagScanner) feedLine(line string) {
	line = strings.TrimRight(line, "\r\n")
	if DetectTCCDenial(line) {
		d.tccDenied = true
	}
	if m := openedAudioPattern.FindStringSubmatch(line); m != nil {
		d.openedAudios = append(d.openedAudios, m[1])
		return
	}
	if m := openedVideoPattern.FindStringSubmatch(line); m != nil {
		d.openedVideos = append(d.openedVideos, m[1])
		return
	}
	if strings.HasPrefix(line, "Input #0,") {
		d.inInputSection = true
		return
	}
	if strings.HasPrefix(line, "Input #") || strings.HasPrefix(line, "Output #") || strings.HasPrefix(line, "Stream mapping:") {
		d.inInputSection = false
		return
	}
	if d.inInputSection && strings.Contains(line, "Stream #0:0") && strings.Contains(line, "Video:") {
		pixFmt, w, h := parseStreamVideoFields(line)
		d.inputRecords = append(d.inputRecords, inputStreamRecord{
			pixFmt: pixFmt,
			width:  w,
			height: h,
		})
	}
	if strings.Contains(line, "Selected video size") && strings.Contains(line, "is not supported") {
		d.sizeRejected = true
	}
	if strings.Contains(line, "Selected pixel format") && strings.Contains(line, "is not supported") {
		d.pixFmtRejected = true
	}
	if strings.Contains(line, "Overriding selected pixel format") {
		d.pixFmtOverride = true
	}
	if strings.Contains(line, "Configuration of video device failed, falling back to default") {
		d.configFallback = true
	}
}

func (d *avfCaptureDiagScanner) verify(selected CameraDevice, requestedSize, requestedPixFmt string) (OpenedDeviceInfo, error) {
	var info OpenedDeviceInfo
	if d.tccDenied {
		return info, NewError(CodeCameraPermissionDenied, "macOS TCC denied camera access", nil)
	}
	if len(d.openedAudios) > 0 {
		return info, NewError(CodeAudioDeviceForbidden, fmt.Sprintf("AVFoundation opened forbidden audio device %q", d.openedAudios[0]), nil)
	}
	if len(d.openedVideos) == 0 {
		return info, NewError(CodeDeviceIdentityMismatch, "FFmpeg did not report opened AVFoundation video device identity", nil)
	}
	// Require every reported video-open record to agree verbatim with selected.Name.
	for _, opened := range d.openedVideos {
		if IsScreenDeviceName(opened) {
			return info, NewError(CodeScreenCaptureForbidden, fmt.Sprintf("AVFoundation opened forbidden screen capture device %q", opened), nil)
		}
		if opened != selected.Name {
			return info, NewError(CodeDeviceIdentityMismatch, fmt.Sprintf("AVFoundation opened %q, expected %q", opened, selected.Name), nil)
		}
	}
	info.OpenedName = d.openedVideos[0]

	// Require all Input #0 Stream #0:0 video records to agree as one consistent
	// record (never stitching pixFmt from one record with dimensions from another).
	var rec inputStreamRecord
	hasRec := false
	inconsistentRec := false
	for _, r := range d.inputRecords {
		if !hasRec {
			rec = r
			hasRec = true
			continue
		}
		if r != rec {
			inconsistentRec = true
		}
	}
	if !hasRec {
		return info, NewError(CodeFormatMismatch, "FFmpeg did not report Input #0 video stream record", nil)
	}
	if inconsistentRec {
		return info, NewError(CodeFormatMismatch, "contradictory Input #0 video stream records in FFmpeg diagnostics", nil)
	}
	info.PixelFormat = rec.pixFmt
	info.InputWidth = rec.width
	info.InputHeight = rec.height

	if requestedSize != "" {
		if d.sizeRejected {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("requested --size %s not supported by camera", requestedSize), nil)
		}
		if d.configFallback {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("camera rejected requested configuration (--size %s)", requestedSize), nil)
		}
		reqW, reqH, err := ParseSize(requestedSize)
		if err == nil {
			if info.InputWidth <= 0 || info.InputHeight <= 0 {
				return info, NewError(CodeFormatMismatch, fmt.Sprintf("missing Input #0 video dimensions for requested --size %s", requestedSize), nil)
			}
			if info.InputWidth != reqW || info.InputHeight != reqH {
				return info, NewError(CodeFormatMismatch, fmt.Sprintf("negotiated input dimensions %dx%d != requested --size %s", info.InputWidth, info.InputHeight, requestedSize), nil)
			}
		}
	}
	if requestedPixFmt != "" {
		if d.pixFmtRejected {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("requested --pixel-format %s not supported", requestedPixFmt), nil)
		}
		if d.pixFmtOverride {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("camera overrode requested --pixel-format %s", requestedPixFmt), nil)
		}
		if info.PixelFormat != requestedPixFmt {
			return info, NewError(CodeFormatMismatch, fmt.Sprintf("negotiated input pixel format %q != requested --pixel-format %q", info.PixelFormat, requestedPixFmt), nil)
		}
	}
	return info, nil
}

// parseStreamVideoFields extracts the negotiated input pixel format and WxH
// dimensions from FFmpeg's Input #0 Stream #0:0 Video line across both standard
// and -loglevel debug formats (including optional "N reference frame" fields
// and parenthesized color tags like "uyvy422(tv, bt709)").
func parseStreamVideoFields(line string) (pixFmt string, width, height int) {
	idx := strings.Index(line, "Video:")
	if idx < 0 {
		return "", 0, 0
	}
	fields := splitTopLevelCommas(line[idx+len("Video:"):])
	// Field 0 is codec (e.g. "rawvideo" or "rawvideo (NV12 / 0x3231564E)").
	for i := 1; i < len(fields); i++ {
		f := strings.TrimSpace(fields[i])
		if f == "" {
			continue
		}
		if strings.Contains(strings.ToLower(f), "reference frame") {
			continue
		}
		if pixFmt == "" {
			tok := f
			if p := strings.IndexAny(tok, "([ "); p >= 0 {
				tok = tok[:p]
			}
			if pixelFormatPattern.MatchString(tok) && !digitsOnlyRe.MatchString(tok) && !streamDimTokenRe.MatchString(tok) {
				pixFmt = tok
				continue
			}
		}
		if width == 0 {
			if m := streamDimTokenRe.FindStringSubmatch(f); m != nil {
				w, err1 := strconv.Atoi(m[1])
				h, err2 := strconv.Atoi(m[2])
				if err1 == nil && err2 == nil && w > 0 && h > 0 {
					width, height = w, h
				}
			}
		}
	}
	return pixFmt, width, height
}

func splitTopLevelCommas(s string) []string {
	var out []string
	depthParen, depthBracket := 0, 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depthParen++
		case ')':
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		case ',':
			if depthParen == 0 && depthBracket == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

// VerifyOpenedDevice inspects FFmpeg's -loglevel debug stderr to verify that
// AVFoundation actually opened the exact selected non-screen camera and zero
// audio inputs, and checks explicit input format/size negotiation.
func VerifyOpenedDevice(stderr string, selected CameraDevice, requestedSize, requestedPixFmt string) (OpenedDeviceInfo, error) {
	sc := &avfCaptureDiagScanner{}
	for _, rawLine := range strings.Split(stderr, "\n") {
		sc.feedLine(rawLine)
	}
	return sc.verify(selected, requestedSize, requestedPixFmt)
}
