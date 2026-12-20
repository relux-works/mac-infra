package cameracapture

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	SchemaFrame  = "mac-camera-frame/v1"
	SchemaLatest = "mac-camera-latest/v1"
	SchemaSeries = "mac-camera-series/v1"

	DefaultFFmpegPath        = "/opt/homebrew/bin/ffmpeg"
	DefaultName              = "default"
	DefaultWarmupFrames      = 15
	DefaultPreviewWidth      = 1280
	DefaultJPEGQuality       = 85
	DefaultCaptureTimeout    = 20 * time.Second
	DefaultListTimeout       = 10 * time.Second
	DefaultInterval          = 20 * time.Second
	DefaultDuration          = 30 * time.Minute
	MaxDuration              = 24 * time.Hour
	ManualMaxDuration        = 7 * 24 * time.Hour
	MinInterval              = 1 * time.Second
	DefaultMinDiff           = 0.0
	DefaultMaxSkipInterval   = 120 * time.Second
	DefaultHookTimeout       = 10 * time.Second
	DefaultStopTimeout       = 15 * time.Second
	DefaultSeriesSnapTimeout = 30 * time.Second
	MaxCaptureTimeout        = 5 * time.Minute
	DefaultMaxFrames         = 400
	DefaultMaxBytes          = int64(2) << 30 // 2 GiB
	DefaultMinRetain         = 10
	MinMaxBytes              = int64(4096)

	MaxJPEGStreamBytes         = 32 << 20 // 32 MiB stdout cap for FFmpeg pipe:1
	MaxFFmpegStderr            = 256 << 10
	MaxHookOutputBytes         = 64 << 10
	MaxManifestJSONBytes       = 4 << 20 // 4 MiB shared read/write cap for manifests
	MaxImageDimension          = 8192
	MaxImagePixels             = 32_000_000 // exact 32 MP ceiling per SPEC-008
	MaxWarmupFrames            = 300
	MaxControlRequestLineSize  = 4096
	MaxControlResponseLineSize = 128 << 10 // 128 KiB bounded response cap for manual snap manifests
	MaxControlLineSize         = MaxControlRequestLineSize
	MaxDarwinSunPath           = 104 // darwin sockaddr_un.sun_path including NUL

	RetentionWarningMinRetainExceedsMaxBytes = "min_retain_exceeds_max_bytes"

	DiffWarningDimensionMismatch   = "diff_dimension_mismatch"
	DiffWarningEvalFailed          = "diff_eval_failed"
	DiffWarningOverlayRenderFailed = "diff_overlay_render_failed"

	// Static tile dimming factor for --diff-overlay: 85/256 = 33.203125% (in [30%, 35%]).
	DiffOverlayDimFactorNum = 85
	DiffOverlayDimFactorDen = 256
)

type Code string

const (
	// Deterministic refusals (exit 2)
	CodeInvalidArgs              Code = "invalid_args"
	CodeInvalidOutDir            Code = "invalid_out_dir"
	CodeUnsafePath               Code = "unsafe_path"
	CodeUnsafePermissions        Code = "unsafe_permissions"
	CodeControlSocketPathTooLong Code = "control_socket_path_too_long"
	CodeFFmpegInvalid            Code = "ffmpeg_invalid"
	CodeHookInvalid              Code = "hook_invalid"
	CodeScreenCaptureForbidden   Code = "screen_capture_forbidden"
	CodeAudioDeviceForbidden     Code = "audio_device_forbidden"
	CodeDeviceNotFound           Code = "device_not_found"
	CodeDeviceAmbiguous          Code = "device_ambiguous"
	CodeDeviceIdentityMismatch   Code = "device_identity_mismatch"
	CodeCameraPermissionDenied   Code = "camera_permission_denied"
	CodeFormatMismatch           Code = "format_mismatch"
	CodeRetentionPolicyConflict  Code = "retention_policy_conflict"
	CodeSeriesAlreadyRunning     Code = "series_already_running"
	CodeSeriesNotFound           Code = "series_not_found"
	CodeSeriesIDMismatch         Code = "series_id_mismatch"
	CodeNotManualSeries          Code = "not_manual_series"
	CodeSeriesNotRunning         Code = "series_not_running"

	// Runtime errors (exit 1)
	CodeMaxBytesExceeded      Code = "max_bytes_exceeded"
	CodeFFmpegFailed          Code = "ffmpeg_failed"
	CodeCaptureTimeout        Code = "capture_timeout"
	CodeCaptureBusy           Code = "capture_busy"
	CodeFrameDecodeFailed     Code = "frame_decode_failed"
	CodeExposureUnstable      Code = "exposure_unstable"
	CodeStorageError          Code = "storage_error"
	CodeSupervisorStartFailed Code = "supervisor_start_failed"
	CodeStopTimeout           Code = "stop_timeout"
	CodeUncertainCleanup      Code = "uncertain_cleanup"
)

func (c Code) IsRefusal() bool {
	switch c {
	case CodeInvalidArgs,
		CodeInvalidOutDir,
		CodeUnsafePath,
		CodeUnsafePermissions,
		CodeControlSocketPathTooLong,
		CodeFFmpegInvalid,
		CodeHookInvalid,
		CodeScreenCaptureForbidden,
		CodeAudioDeviceForbidden,
		CodeDeviceNotFound,
		CodeDeviceAmbiguous,
		CodeDeviceIdentityMismatch,
		CodeCameraPermissionDenied,
		CodeFormatMismatch,
		CodeRetentionPolicyConflict,
		CodeSeriesAlreadyRunning,
		CodeSeriesNotFound,
		CodeSeriesIDMismatch,
		CodeNotManualSeries,
		CodeSeriesNotRunning:
		return true
	default:
		return false
	}
}

func (c Code) IsValid() bool {
	if c.IsRefusal() {
		return true
	}
	switch c {
	case CodeMaxBytesExceeded,
		CodeFFmpegFailed,
		CodeCaptureTimeout,
		CodeCaptureBusy,
		CodeFrameDecodeFailed,
		CodeExposureUnstable,
		CodeStorageError,
		CodeSupervisorStartFailed,
		CodeStopTimeout,
		CodeUncertainCleanup:
		return true
	default:
		return false
	}
}

func (c Code) IsPostCommitError() bool {
	return c == CodeStorageError || c == CodeCaptureTimeout
}

type Error struct {
	Code         Code
	Message      string
	Err          error
	Committed    bool
	CommittedSeq int64
}

func NewError(code Code, msg string, err error) *Error {
	return &Error{Code: code, Message: msg, Err: err}
}

func NewCommittedError(code Code, msg string, seq int64, err error) *Error {
	return &Error{Code: code, Message: msg, Err: err, Committed: true, CommittedSeq: seq}
}

func CommittedInfoOf(err error) (bool, int64) {
	if err == nil {
		return false, 0
	}
	var ce *Error
	if errors.As(err, &ce) && ce.Committed {
		return true, ce.CommittedSeq
	}
	return false, 0
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error { return e.Err }

func (e *Error) ExitCode() int {
	if e != nil && e.Code.IsRefusal() {
		return 2
	}
	return 1
}

func ErrorCodeOf(err error) Code {
	if err == nil {
		return ""
	}
	var ce *Error
	if errors.As(err, &ce) && ce.Code != "" {
		return ce.Code
	}
	return CodeStorageError
}

func ExitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ce *Error
	if errors.As(err, &ce) {
		return ce.ExitCode()
	}
	return 1
}

type CameraDevice struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
}

type DeviceInventory struct {
	Cameras []CameraDevice `json:"cameras"`
	Screens []CameraDevice `json:"-"`
	Audios  []CameraDevice `json:"-"`
}

type SeriesMode string

const (
	ModePeriodic SeriesMode = "periodic"
	ModeManual   SeriesMode = "manual"
)

type SeriesState string

const (
	StateStarting  SeriesState = "starting"
	StateRunning   SeriesState = "running"
	StateStopping  SeriesState = "stopping"
	StateStopped   SeriesState = "stopped"
	StateCompleted SeriesState = "completed"
	StateError     SeriesState = "error"
)

func (s SeriesState) IsTerminal() bool {
	return s == StateStopped || s == StateCompleted || s == StateError
}

type RetentionConfig struct {
	MaxFrames      int   `json:"max_frames"`
	MaxBytes       int64 `json:"max_bytes"`
	MinRetain      int   `json:"min_retain"`
	StrictMaxBytes bool  `json:"strict_max_bytes"`
}

type CaptureConfig struct {
	Device         string          `json:"device"`
	Name           string          `json:"name"`
	OutDir         string          `json:"out_dir"`
	Size           string          `json:"size,omitempty"`
	FPS            int             `json:"fps,omitempty"`
	PixelFormat    string          `json:"pixel_format,omitempty"`
	WarmupFrames   int             `json:"warmup_frames"`
	PreviewWidth   int             `json:"preview_width"`
	JPEGQuality    int             `json:"jpeg_quality"`
	CaptureTimeout time.Duration   `json:"capture_timeout"`
	AllowDark      bool            `json:"allow_dark"`
	FFmpegPath     string          `json:"ffmpeg_path"`
	Retention      RetentionConfig `json:"retention"`
}

type HookConfig struct {
	Path       string        `json:"path,omitempty"`
	Args       []string      `json:"args,omitempty"`
	Timeout    time.Duration `json:"timeout"`
	TimeoutSet bool          `json:"timeout_set,omitempty"`
}

type DiffBBox struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

type DiffConfig struct {
	MinDiff            float64       `json:"min_diff"`
	MinDiffSet         bool          `json:"min_diff_set"`
	MaxSkipInterval    time.Duration `json:"max_skip_interval"`
	MaxSkipIntervalSet bool          `json:"max_skip_interval_set"`
	DiffOverlay        bool          `json:"diff_overlay"`
}

type SeriesConfig struct {
	Capture      CaptureConfig `json:"capture"`
	Manual       bool          `json:"manual,omitempty"`
	Interval     time.Duration `json:"interval"`
	IntervalSet  bool          `json:"interval_set,omitempty"`
	Duration     time.Duration `json:"duration"`
	Diff         DiffConfig    `json:"diff"`
	Hook         HookConfig    `json:"hook"`
	StartTimeout time.Duration `json:"start_timeout,omitempty"`
}

type StopConfig struct {
	Name     string
	OutDir   string
	SeriesID string
	Timeout  time.Duration
}

type SeriesSnapConfig struct {
	Name     string
	OutDir   string
	SeriesID string
	Timeout  time.Duration
}

type SeriesSnapReport struct {
	OutDir   string          `json:"out_dir"`
	SeriesID string          `json:"series_id"`
	Latest   *LatestManifest `json:"latest"`
	Series   *SeriesManifest `json:"series"`
}

type FrameEvent struct {
	Schema          string    `json:"schema"`
	SeriesID        string    `json:"series_id"`
	Seq             int64     `json:"seq"`
	TS              string    `json:"ts"`
	FullPath        string    `json:"full_path"`
	PreviewPath     string    `json:"preview_path"`
	DiffOverlayPath string    `json:"diff_overlay_path,omitempty"`
	Device          string    `json:"device"`
	Changed         bool      `json:"changed"`
	DiffScore       float64   `json:"diff_score"`
	DiffBBox        *DiffBBox `json:"diff_bbox,omitempty"`
	DiffWarning     string    `json:"diff_warning,omitempty"`
	Width           int       `json:"width"`
	Height          int       `json:"height"`
	PreviewWidth    int       `json:"preview_width"`
	PreviewHeight   int       `json:"preview_height"`
}

type LatestManifest struct {
	Schema           string    `json:"schema"`
	SeriesID         string    `json:"series_id"`
	Seq              int64     `json:"seq"`
	TS               string    `json:"ts"`
	FullPath         string    `json:"full_path"`
	PreviewPath      string    `json:"preview_path"`
	DiffOverlayPath  string    `json:"diff_overlay_path,omitempty"`
	FullBytes        int64     `json:"full_bytes"`
	PreviewBytes     int64     `json:"preview_bytes"`
	DiffOverlayBytes int64     `json:"diff_overlay_bytes,omitempty"`
	Device           string    `json:"device"`
	DeviceIndex      int       `json:"device_index"`
	Width            int       `json:"width"`
	Height           int       `json:"height"`
	PreviewWidth     int       `json:"preview_width"`
	PreviewHeight    int       `json:"preview_height"`
	PixelFormat      string    `json:"pixel_format,omitempty"`
	Changed          bool      `json:"changed"`
	DiffScore        float64   `json:"diff_score"`
	GlobalMAD        float64   `json:"global_mad"`
	MaxTileDelta     float64   `json:"max_tile_delta"`
	DiffBBox         *DiffBBox `json:"diff_bbox,omitempty"`
	DiffWarning      string    `json:"diff_warning,omitempty"`
	ForcedConfirm    bool      `json:"forced_confirm"`
	ForcedMaxSkip    bool      `json:"forced_max_skip"`
	RetainedMinSeq   int64     `json:"retained_min_seq"`
	RetainedCount    int       `json:"retained_count"`
	RetainedBytes    int64     `json:"retained_bytes"`
	RetentionWarning string    `json:"retention_warning,omitempty"`
}

type SeriesManifest struct {
	Schema               string       `json:"schema"`
	SeriesID             string       `json:"series_id"`
	Mode                 SeriesMode   `json:"mode"`
	State                SeriesState  `json:"state"`
	PID                  int          `json:"pid"`
	Device               CameraDevice `json:"device"`
	StartedAt            string       `json:"started_at"`
	UpdatedAt            string       `json:"updated_at"`
	DeadlineAt           string       `json:"deadline_at"`
	EndedAt              string       `json:"ended_at,omitempty"`
	IntervalMS           int64        `json:"interval_ms"`
	DurationMS           int64        `json:"duration_ms"`
	WarmupFrames         int          `json:"warmup_frames"`
	MinDiff              float64      `json:"min_diff"`
	MaxSkipIntervalMS    int64        `json:"max_skip_interval_ms"`
	DiffOverlay          bool         `json:"diff_overlay"`
	MaxFrames            int          `json:"max_frames"`
	MaxBytes             int64        `json:"max_bytes"`
	MinRetain            int          `json:"min_retain"`
	StrictMaxBytes       bool         `json:"strict_max_bytes"`
	FramesCaptured       int64        `json:"frames_captured"`
	FramesEmitted        int64        `json:"frames_emitted"`
	FramesSkippedStatic  int64        `json:"frames_skipped_static"`
	TicksMissed          int64        `json:"ticks_missed"`
	CaptureErrors        int64        `json:"capture_errors"`
	HookInvocations      int64        `json:"hook_invocations"`
	HookOverruns         int64        `json:"hook_overruns"`
	HookFailures         int64        `json:"hook_failures"`
	RetentionPruned      int64        `json:"retention_pruned"`
	RetentionWarnings    int64        `json:"retention_warnings"`
	DiffWarnings         int64        `json:"diff_warnings"`
	LastSeq              int64        `json:"last_seq"`
	LastRetentionWarning string       `json:"last_retention_warning"`
	LastDiffWarning      string       `json:"last_diff_warning"`
	LastErrorCode        Code         `json:"last_error_code"`
	LastError            string       `json:"last_error"`
}

type ControlRequest struct {
	Op        string `json:"op"`
	SeriesID  string `json:"series_id,omitempty"`
	TimeoutMS int64  `json:"timeout_ms,omitempty"`
}

type ControlResponse struct {
	OK           bool            `json:"ok"`
	SeriesID     string          `json:"series_id,omitempty"`
	State        SeriesState     `json:"state,omitempty"`
	PID          int             `json:"pid,omitempty"`
	LastSeq      int64           `json:"last_seq"`
	Latest       *LatestManifest `json:"latest,omitempty"`
	Series       *SeriesManifest `json:"series,omitempty"`
	Code         Code            `json:"code,omitempty"`
	Error        string          `json:"error,omitempty"`
	Committed    bool            `json:"committed,omitempty"`
	CommittedSeq int64           `json:"committed_seq,omitempty"`
}

type ReadinessReply struct {
	OK       bool            `json:"ok"`
	SeriesID string          `json:"series_id,omitempty"`
	State    SeriesState     `json:"state,omitempty"`
	PID      int             `json:"pid,omitempty"`
	OutDir   string          `json:"out_dir,omitempty"`
	Latest   *LatestManifest `json:"latest,omitempty"`
	Series   *SeriesManifest `json:"series,omitempty"`
	Code     Code            `json:"code,omitempty"`
	Error    string          `json:"error,omitempty"`
}

type StatusReport struct {
	OutDir           string          `json:"out_dir"`
	Running          bool            `json:"running"`
	CaptureBusy      bool            `json:"capture_busy"`
	UncertainCleanup bool            `json:"uncertain_cleanup"`
	Series           *SeriesManifest `json:"series,omitempty"`
	Latest           *LatestManifest `json:"latest,omitempty"`
}

type StopReport struct {
	OutDir         string          `json:"out_dir"`
	SeriesID       string          `json:"series_id"`
	State          SeriesState     `json:"state"`
	AlreadyStopped bool            `json:"already_stopped"`
	Series         *SeriesManifest `json:"series,omitempty"`
}

var (
	namePattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sizePattern        = regexp.MustCompile(`^([0-9]{2,5})x([0-9]{2,5})$`)
	pixelFormatPattern = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	seriesIDPattern    = regexp.MustCompile(`^(s|snap)-([0-9]{8}T[0-9]{6}(?:[0-9]{6})?Z)-([0-9a-f]{16})$`)
	frameFilePattern   = regexp.MustCompile(`^((?:s|snap)-[0-9]{8}T[0-9]{6}(?:[0-9]{6})?Z-[0-9a-f]{16})-([0-9]{6,})-(full|preview|diff)\.jpg$`)
)

func GenerateID(prefix string, now time.Time) (string, error) {
	if prefix != "s" && prefix != "snap" {
		return "", NewError(CodeInvalidArgs, "invalid series id prefix", nil)
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", NewError(CodeStorageError, "generate series id", err)
	}
	u := now.UTC()
	return fmt.Sprintf("%s-%s%06dZ-%s", prefix, u.Format("20060102T150405"), u.Nanosecond()/1000, hex.EncodeToString(buf[:])), nil
}

func ParseSeriesIDTime(id string) (time.Time, bool) {
	m := seriesIDPattern.FindStringSubmatch(id)
	if m == nil {
		return time.Time{}, false
	}
	ts := m[2]
	if len(ts) == 22 { // YYYYMMDDTHHMMSSuuuuuuZ
		base, err := time.Parse("20060102T150405", ts[:15])
		if err != nil {
			return time.Time{}, false
		}
		usec, err := strconv.Atoi(ts[15:21])
		if err != nil {
			return time.Time{}, false
		}
		return base.UTC().Add(time.Duration(usec) * time.Microsecond), true
	}
	t, err := time.Parse("20060102T150405Z", ts)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func ValidateCredentials() error {
	uid := os.Getuid()
	euid := os.Geteuid()
	gid := os.Getgid()
	egid := os.Getegid()
	if uid == 0 || euid == 0 || uid != euid || gid != egid {
		return NewError(CodeUnsafePermissions, "elevated or mismatched process credentials refused", nil)
	}
	return nil
}

func ValidateName(name string) error {
	if name == "" || name == "." || name == ".." || !namePattern.MatchString(name) {
		return NewError(CodeInvalidArgs, fmt.Sprintf("invalid --name %q", name), nil)
	}
	return nil
}

func ParseSize(size string) (int, int, error) {
	if size == "" {
		return 0, 0, nil
	}
	m := sizePattern.FindStringSubmatch(size)
	if m == nil {
		return 0, 0, NewError(CodeInvalidArgs, fmt.Sprintf("invalid --size %q (want WxH)", size), nil)
	}
	w, err1 := strconv.Atoi(m[1])
	h, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil || w < 16 || h < 16 || w > MaxImageDimension || h > MaxImageDimension || int64(w)*int64(h) > MaxImagePixels {
		return 0, 0, NewError(CodeInvalidArgs, fmt.Sprintf("--size %q out of bounds", size), nil)
	}
	return w, h, nil
}

func ValidateExecutablePath(path string, code Code, label string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return NewError(code, fmt.Sprintf("%s must be a clean absolute path", label), nil)
	}
	if strings.ContainsAny(path, "\x00\n\r") {
		return NewError(code, fmt.Sprintf("%s contains control characters", label), nil)
	}
	info, err := os.Stat(path)
	if err != nil {
		return NewError(code, fmt.Sprintf("%s is not accessible", label), err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return NewError(code, fmt.Sprintf("%s must be a regular executable file", label), nil)
	}
	return nil
}

func ValidateRetentionConfig(r RetentionConfig) error {
	if r.MinRetain < 1 {
		return NewError(CodeInvalidArgs, "--min-retain must be >= 1", nil)
	}
	if r.MaxFrames < 1 {
		return NewError(CodeInvalidArgs, "--max-frames must be >= 1", nil)
	}
	if r.MaxFrames < r.MinRetain {
		return NewError(CodeRetentionPolicyConflict, fmt.Sprintf("--max-frames (%d) must be >= --min-retain (%d)", r.MaxFrames, r.MinRetain), nil)
	}
	if r.MaxBytes < MinMaxBytes {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--max-bytes (%d) must be >= %d", r.MaxBytes, MinMaxBytes), nil)
	}
	return nil
}

func ResolveOutDirConfig(name, outDir string) (string, error) {
	if outDir != "" && name != "" {
		return "", NewError(CodeInvalidArgs, "--name and --out-dir are mutually exclusive", nil)
	}
	if outDir != "" {
		return CanonicalizeOutDir(outDir)
	}
	if name == "" {
		name = DefaultName
	}
	if err := ValidateName(name); err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", NewError(CodeInvalidOutDir, "cannot resolve user home directory", err)
	}
	return CanonicalizeOutDir(filepath.Join(home, ".local", "state", "mac-camera-capture", name))
}

func ValidateCaptureConfig(c *CaptureConfig) error {
	if err := ValidateCredentials(); err != nil {
		return err
	}
	if c.FFmpegPath == "" {
		c.FFmpegPath = DefaultFFmpegPath
	}
	if err := ValidateExecutablePath(c.FFmpegPath, CodeFFmpegInvalid, "--ffmpeg"); err != nil {
		return err
	}
	if _, _, err := ParseSize(c.Size); err != nil {
		return err
	}
	if c.FPS < 0 || c.FPS > 120 {
		return NewError(CodeInvalidArgs, "--fps must be in 0..120", nil)
	}
	if c.PixelFormat != "" && !pixelFormatPattern.MatchString(c.PixelFormat) {
		return NewError(CodeInvalidArgs, fmt.Sprintf("invalid --pixel-format %q", c.PixelFormat), nil)
	}
	if c.WarmupFrames < 0 || c.WarmupFrames > MaxWarmupFrames {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--warmup-frames must be in 0..%d", MaxWarmupFrames), nil)
	}
	if c.PreviewWidth < 64 || c.PreviewWidth > MaxImageDimension {
		return NewError(CodeInvalidArgs, "--preview-width must be in 64..8192", nil)
	}
	if c.JPEGQuality < 1 || c.JPEGQuality > 100 {
		return NewError(CodeInvalidArgs, "--jpeg-quality must be in 1..100", nil)
	}
	if c.CaptureTimeout <= 0 || c.CaptureTimeout > 5*time.Minute {
		return NewError(CodeInvalidArgs, "--capture-timeout must be in (0, 5m]", nil)
	}
	if err := ValidateRetentionConfig(c.Retention); err != nil {
		return err
	}
	canon, err := ResolveOutDirConfig(c.Name, c.OutDir)
	if err != nil {
		return err
	}
	c.OutDir = canon
	// Normalize to canonical OutDir so serialized configs (e.g. passed to _supervise)
	// never carry both Name and OutDir.
	c.Name = ""
	return nil
}

func ValidateSeriesConfig(c *SeriesConfig) error {
	if err := ValidateCaptureConfig(&c.Capture); err != nil {
		return err
	}
	maxDur := MaxDuration
	maxDurLabel := "24h"
	if c.Manual {
		maxDur = ManualMaxDuration
		maxDurLabel = "168h"
	}
	if c.Duration <= 0 || c.Duration > maxDur {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--duration must be in (0, %s]", maxDurLabel), nil)
	}
	if !c.Diff.MinDiffSet {
		return NewError(CodeInvalidArgs, "--min-diff is required on series start (pass 0 to disable diff filtering)", nil)
	}
	if math.IsNaN(c.Diff.MinDiff) || math.IsInf(c.Diff.MinDiff, 0) || c.Diff.MinDiff < 0 || c.Diff.MinDiff > 1.0 {
		return NewError(CodeInvalidArgs, "--min-diff must be finite in [0.0, 1.0]", nil)
	}
	if c.Diff.DiffOverlay && c.Diff.MinDiff == 0 {
		return NewError(CodeInvalidArgs, "--diff-overlay requires --min-diff > 0", nil)
	}
	if c.Manual {
		if c.IntervalSet || c.Interval != 0 {
			return NewError(CodeInvalidArgs, "--manual cannot be combined with --interval", nil)
		}
		if c.Diff.MaxSkipIntervalSet || c.Diff.MaxSkipInterval != 0 {
			return NewError(CodeInvalidArgs, "--manual cannot be combined with --max-skip-interval", nil)
		}
	} else {
		if c.Interval < MinInterval {
			return NewError(CodeInvalidArgs, "--interval must be >= 1s", nil)
		}
		if c.Diff.MinDiff > 0 {
			if c.Duration < c.Interval {
				return NewError(CodeInvalidArgs, "--duration must be >= --interval when --min-diff > 0", nil)
			}
			if !c.Diff.MaxSkipIntervalSet {
				if c.Duration < DefaultMaxSkipInterval {
					c.Diff.MaxSkipInterval = c.Duration
				} else {
					c.Diff.MaxSkipInterval = DefaultMaxSkipInterval
				}
			}
			if c.Diff.MaxSkipInterval < c.Interval || c.Diff.MaxSkipInterval > c.Duration {
				return NewError(CodeInvalidArgs, "--max-skip-interval must be in [--interval, --duration] when --min-diff > 0", nil)
			}
		}
	}
	if c.Hook.Path != "" {
		if err := ValidateExecutablePath(c.Hook.Path, CodeHookInvalid, "--on-frame"); err != nil {
			return err
		}
		if c.Hook.Timeout <= 0 || c.Hook.Timeout > 5*time.Minute {
			return NewError(CodeInvalidArgs, "--hook-timeout must be in (0, 5m]", nil)
		}
	} else {
		if len(c.Hook.Args) > 0 {
			return NewError(CodeInvalidArgs, "--on-frame-arg requires --on-frame", nil)
		}
		if c.Hook.TimeoutSet && (c.Hook.Timeout <= 0 || c.Hook.Timeout > 5*time.Minute) {
			return NewError(CodeInvalidArgs, "--hook-timeout must be in (0, 5m]", nil)
		}
		if c.Hook.Timeout < 0 {
			return NewError(CodeInvalidArgs, "--hook-timeout must be > 0", nil)
		}
	}
	if _, err := ControlSocketPath(c.Capture.OutDir); err != nil {
		return err
	}
	return nil
}
