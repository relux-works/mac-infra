package pflogwatch

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"time"
)

const (
	SchemaPFDropsV1  = "mac-bastion.pf-drops/v1"
	SchemaPFHealthV1 = "mac-bastion.pf-drops-health/v1"

	// Fixed constant filenames inside --out-dir eliminate staging collisions by construction.
	ActiveLogName   = "relux-pf-drops.jsonl"
	BackupLogName   = "relux-pf-drops.jsonl.1"
	StageLogName    = ".relux-pf-drops.stage"
	HealthFileName  = "relux-pf-drops.health.json"
	HealthStageName = ".relux-pf-drops.health.stage"
	LockFileName    = "relux-pf-drops.lock"

	DefaultOutDir          = "/private/var/log"
	DefaultIface           = "pflog0"
	DefaultGroup           = "staff"
	DefaultMaxBytes        = int64(5 * 1024 * 1024) // 5 MiB per generation (<= 10 MiB steady-state + 1 backup)
	MinMaxBytes            = int64(512 * 1024)      // 512 KiB
	MaxMaxBytes            = int64(5 * 1024 * 1024) // 5 MiB
	MaxRecordBytes         = 512
	MaxHealthBytes         = 4096
	MaxTailInspectBytes    = 4096
	MaxBPFSnaplen          = 128
	RequestedBPFBufferSize = 65536
	MinBPFBufferSize       = 4096
	MaxBPFBufferSize       = 524288 // XNU BPF_MAXBUFSIZE

	DefaultTunRatePerSec   = 20.0
	DefaultTunBurst        = 60
	DefaultOtherRatePerSec = 40.0
	DefaultOtherBurst      = 180
	DefaultRatePerSec      = 20.0
	DefaultBurst           = 60
	MaxCombinedRatePerSec  = 500.0
	MaxCombinedBurst       = 240
	MaxTrackedTunIfaces    = 16
	MaxTrackedOtherIfaces  = 48

	DefaultReadTimeout    = 500 * time.Millisecond
	MinReadTimeout        = 50 * time.Millisecond
	MaxReadTimeout        = 1 * time.Second
	DefaultHealthInterval = 30 * time.Second
	MinHealthInterval     = 1 * time.Second
	MaxHealthInterval     = 5 * time.Minute
)

// XNU supports exactly 16 pflog units: pflog0..pflog15 (bsd/net/if_pflog.h).
var canonicalPFLOGIfaceRe = regexp.MustCompile(`^pflog([0-9]|1[0-5])$`)

// Code classifies deterministic refusals (exit 2) vs runtime failures (exit 1).
type Code string

const (
	CodeInvalidArgs       Code = "invalid_args"
	CodeUnsafePath        Code = "unsafe_path"
	CodeUnsafePermissions Code = "unsafe_permissions"
	CodeAlreadyRunning    Code = "already_running"

	CodeBPFError     Code = "bpf_error"
	CodeStorageError Code = "storage_error"
)

func (c Code) IsRefusal() bool {
	switch c {
	case CodeInvalidArgs, CodeUnsafePath, CodeUnsafePermissions, CodeAlreadyRunning:
		return true
	default:
		return false
	}
}

type Error struct {
	Code    Code
	Message string
	Err     error
}

func NewError(code Code, msg string, err error) *Error {
	return &Error{Code: code, Message: msg, Err: err}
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
	var pe *Error
	if errors.As(err, &pe) && pe.Code != "" {
		return pe.Code
	}
	return CodeStorageError
}

func ExitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var pe *Error
	if errors.As(err, &pe) {
		return pe.ExitCode()
	}
	return 1
}

type Config struct {
	Iface           string
	OutDir          string
	Group           string
	MaxBytes        int64
	TunRatePerSec   float64
	TunBurst        int
	OtherRatePerSec float64
	OtherBurst      int
	RatePerSec      float64
	Burst           int
	ReadTimeout     time.Duration
	HealthInterval  time.Duration
}

func DefaultConfig() Config {
	return Config{
		Iface:           DefaultIface,
		OutDir:          DefaultOutDir,
		Group:           DefaultGroup,
		MaxBytes:        DefaultMaxBytes,
		TunRatePerSec:   DefaultTunRatePerSec,
		TunBurst:        DefaultTunBurst,
		OtherRatePerSec: DefaultOtherRatePerSec,
		OtherBurst:      DefaultOtherBurst,
		RatePerSec:      DefaultRatePerSec,
		Burst:           DefaultBurst,
		ReadTimeout:     DefaultReadTimeout,
		HealthInterval:  DefaultHealthInterval,
	}
}

func ValidateConfig(c Config) error {
	if !canonicalPFLOGIfaceRe.MatchString(c.Iface) {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--iface %q must match pflog0..pflog15", c.Iface), nil)
	}
	if c.OutDir == "" || !filepath.IsAbs(c.OutDir) || filepath.Clean(c.OutDir) != c.OutDir {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--out-dir %q must be a clean absolute path", c.OutDir), nil)
	}
	if c.OutDir == "/" {
		return NewError(CodeUnsafePath, "--out-dir must not be filesystem root", nil)
	}
	if c.MaxBytes < MinMaxBytes || c.MaxBytes > MaxMaxBytes {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--max-bytes %d outside [%d, %d]", c.MaxBytes, MinMaxBytes, MaxMaxBytes), nil)
	}
	for _, r := range []struct {
		name string
		val  float64
		lo   float64
		hi   float64
	}{
		{"--tun-rate-per-sec", c.TunRatePerSec, 1, 200},
		{"--other-rate-per-sec", c.OtherRatePerSec, 1, 400},
		{"--rate-per-sec", c.RatePerSec, 1, 200},
	} {
		if math.IsNaN(r.val) || math.IsInf(r.val, 0) || r.val < r.lo || r.val > r.hi {
			return NewError(CodeInvalidArgs, fmt.Sprintf("%s %v outside [%v, %v]", r.name, r.val, r.lo, r.hi), nil)
		}
	}
	if c.TunRatePerSec+c.OtherRatePerSec > MaxCombinedRatePerSec {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--tun-rate-per-sec + --other-rate-per-sec exceeds %v", MaxCombinedRatePerSec), nil)
	}
	if c.RatePerSec > c.TunRatePerSec || c.RatePerSec > c.OtherRatePerSec {
		return NewError(CodeInvalidArgs, "--rate-per-sec must not exceed --tun-rate-per-sec or --other-rate-per-sec", nil)
	}
	for _, b := range []struct {
		name string
		val  int
		lo   int
		hi   int
	}{
		{"--tun-burst", c.TunBurst, 1, 100},
		{"--other-burst", c.OtherBurst, 1, 240},
		{"--burst", c.Burst, 1, 100},
	} {
		if b.val < b.lo || b.val > b.hi {
			return NewError(CodeInvalidArgs, fmt.Sprintf("%s %d outside [%d, %d]", b.name, b.val, b.lo, b.hi), nil)
		}
	}
	if c.TunBurst+c.OtherBurst > MaxCombinedBurst {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--tun-burst + --other-burst exceeds %d", MaxCombinedBurst), nil)
	}
	if c.Burst > c.TunBurst || c.Burst > c.OtherBurst {
		return NewError(CodeInvalidArgs, "--burst must not exceed --tun-burst or --other-burst", nil)
	}
	if c.ReadTimeout < MinReadTimeout || c.ReadTimeout > MaxReadTimeout {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--read-timeout %s outside [%s, %s]", c.ReadTimeout, MinReadTimeout, MaxReadTimeout), nil)
	}
	if c.HealthInterval < MinHealthInterval || c.HealthInterval > MaxHealthInterval {
		return NewError(CodeInvalidArgs, fmt.Sprintf("--health-interval %s outside [%s, %s]", c.HealthInterval, MinHealthInterval, MaxHealthInterval), nil)
	}
	return nil
}

// DropRecord is the locked mac-bastion.pf-drops/v1 wire schema (header metadata ONLY, zero payload).
type DropRecord struct {
	Schema     string  `json:"schema"`
	RunID      string  `json:"run_id"`
	Gen        uint64  `json:"gen"`
	Seq        uint64  `json:"seq"`
	TS         string  `json:"ts"`
	TSSource   string  `json:"ts_source"`
	Iface      string  `json:"iface"`
	Dir        string  `json:"dir"`
	Action     string  `json:"action"`
	AF         string  `json:"af"`
	Proto      string  `json:"proto"`
	Src        string  `json:"src"`
	Dst        string  `json:"dst"`
	Sport      *uint16 `json:"sport,omitempty"`
	Dport      *uint16 `json:"dport,omitempty"`
	RuleNR     int64   `json:"rule_nr"`
	SubruleNR  *int64  `json:"subrule_nr,omitempty"`
	Ruleset    string  `json:"ruleset,omitempty"`
	Reason     string  `json:"reason"`
	Suppressed uint64  `json:"suppressed,omitempty"`
}

// HealthSnapshot is the bounded mac-bastion.pf-drops-health/v1 coverage contract.
type HealthSnapshot struct {
	Schema             string `json:"schema"`
	RunID              string `json:"run_id"`
	State              string `json:"state"`
	StartedAt          string `json:"started_at"`
	UpdatedAt          string `json:"updated_at"`
	Iface              string `json:"iface"`
	ActiveGen          uint64 `json:"active_gen"`
	ActiveSeq          uint64 `json:"active_seq"`
	EmittedTotal       uint64 `json:"emitted_total"`
	SuppressedIface    uint64 `json:"suppressed_iface"`
	SuppressedOverflow uint64 `json:"suppressed_overflow"`
	BPFStatsOK         bool   `json:"bpf_stats_ok"`
	KernelBPFRecv      uint64 `json:"kernel_bpf_recv"`
	KernelBPFDrop      uint64 `json:"kernel_bpf_drop"`
	DecodeErrors       uint64 `json:"decode_errors"`
	Rotations          uint64 `json:"rotations"`
	LastError          string `json:"last_error,omitempty"`
}

func GenerateRunID(now time.Time) (string, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", NewError(CodeStorageError, "generate run id", err)
	}
	u := now.UTC()
	return fmt.Sprintf("pflog-%s%06dZ-%s", u.Format("20060102T150405"), u.Nanosecond()/1000, hex.EncodeToString(buf[:])), nil
}
