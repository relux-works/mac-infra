//go:build darwin

package pflogwatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// RotatingWriter owns a verified directory FD, single-instance lock FD, and
// active JSONL FD for fixed constant filenames inside --out-dir.
type RotatingWriter struct {
	dirFD     int
	dirGID    uint32
	lockFD    int
	activeFD  int
	activeDev int32
	activeIno uint64
	size      int64
	activeGen uint64
	rotations uint64

	euid      uint32
	targetGID int // Always >= 0: explicit --group GID or caller EGID when empty.
	maxBytes  int64

	// Test-only fault injection hooks (nil in production).
	afterSwapHook func() error
	writeHook     func(fd int, p []byte) (int, error)
	fullSyncHook  func(fd int) error
}

type StorageConfig struct {
	OutDir   string
	Group    string
	MaxBytes int64
}

type leafSchemaKind int

const (
	schemaNone leafSchemaKind = iota
	schemaDropActive
	schemaDropBackup
	schemaDropStage
	schemaHealth
	schemaHealthStage
)

const (
	dropRecordJSONPrefix   = `{"schema":"` + SchemaPFDropsV1 + `",`
	healthRecordJSONPrefix = `{"schema":"` + SchemaPFHealthV1 + `",`
)

type jsonValKind uint8

const (
	valStr jsonValKind = iota + 1
	valUint
	valInt
	valBool
)

var dropAllowedKeys = map[string]jsonValKind{
	"schema": valStr, "run_id": valStr, "gen": valUint, "seq": valUint,
	"ts": valStr, "ts_source": valStr, "iface": valStr, "dir": valStr,
	"action": valStr, "af": valStr, "proto": valStr, "src": valStr,
	"dst": valStr, "sport": valUint, "dport": valUint, "rule_nr": valInt,
	"subrule_nr": valInt, "ruleset": valStr, "reason": valStr, "suppressed": valUint,
}

var healthAllowedKeys = map[string]jsonValKind{
	"schema": valStr, "run_id": valStr, "state": valStr, "started_at": valStr,
	"updated_at": valStr, "iface": valStr, "active_gen": valUint, "active_seq": valUint,
	"emitted_total": valUint, "suppressed_iface": valUint, "suppressed_overflow": valUint,
	"bpf_stats_ok": valBool, "kernel_bpf_recv": valUint, "kernel_bpf_drop": valUint,
	"decode_errors": valUint, "rotations": valUint, "last_error": valStr,
}

func resolveGroupGID(groupName string) (int, error) {
	if groupName == "" {
		return unix.Getegid(), nil
	}
	g, err := user.LookupGroup(groupName)
	if err != nil {
		return -1, NewError(CodeInvalidArgs, fmt.Sprintf("unknown group %q", groupName), err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil || gid < 0 {
		return -1, NewError(CodeInvalidArgs, fmt.Sprintf("invalid gid %q for group %q", g.Gid, groupName), err)
	}
	return gid, nil
}

// expandDarwinSystemPrefix expands ONLY verified root-owned Apple system
// symlinks (/var -> private/var, /tmp -> private/tmp) relative to pinned /.
func expandDarwinSystemPrefix(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", NewError(CodeInvalidArgs, fmt.Sprintf("path %q must be absolute and clean", path), nil)
	}
	for _, sys := range []struct {
		prefix string
		rel    string
		abs    string
	}{
		{"/var", "private/var", "/private/var"},
		{"/tmp", "private/tmp", "/private/tmp"},
	} {
		if path != sys.prefix && !strings.HasPrefix(path, sys.prefix+"/") {
			continue
		}
		var st unix.Stat_t
		if err := unix.Lstat(sys.prefix, &st); err != nil {
			return "", NewError(CodeUnsafePath, fmt.Sprintf("lstat %s", sys.prefix), err)
		}
		if uint32(st.Mode)&unix.S_IFMT == unix.S_IFLNK {
			if st.Uid != 0 {
				return "", NewError(CodeUnsafePermissions, fmt.Sprintf("system link %s is not root-owned", sys.prefix), nil)
			}
			buf := make([]byte, 256)
			n, err := unix.Readlink(sys.prefix, buf)
			if err != nil {
				return "", NewError(CodeUnsafePath, fmt.Sprintf("readlink %s", sys.prefix), err)
			}
			target := string(buf[:n])
			if target != sys.rel && target != sys.abs {
				return "", NewError(CodeUnsafePath, fmt.Sprintf("unexpected symlink target %q for %s", target, sys.prefix), nil)
			}
			return sys.abs + strings.TrimPrefix(path, sys.prefix), nil
		}
	}
	return path, nil
}

// openTrustedDirFD walks every path component from pinned / using O_NOFOLLOW|O_DIRECTORY
// and verifies ownership, mode bits, and Darwin extended ACLs on every ancestor and leaf.
func openTrustedDirFD(outDir string, euid uint32) (int, uint32, error) {
	canonical, err := expandDarwinSystemPrefix(outDir)
	if err != nil {
		return -1, 0, err
	}
	if canonical == "/" {
		return -1, 0, NewError(CodeUnsafePath, "--out-dir must not be filesystem root", nil)
	}

	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, 0, NewError(CodeStorageError, "open /", err)
	}
	if _, err := checkDirCustody(rootFD, "/", euid, false); err != nil {
		_ = unix.Close(rootFD)
		return -1, 0, err
	}

	curFD := rootFD
	var curGID uint32
	parts := strings.Split(strings.TrimPrefix(canonical, "/"), "/")
	curPath := "/"
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(curFD)
			return -1, 0, NewError(CodeUnsafePath, fmt.Sprintf("invalid path component %q", part), nil)
		}
		nextPath := filepath.Join(curPath, part)
		nextFD, err := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = unix.Close(curFD)
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return -1, 0, NewError(CodeUnsafePath, fmt.Sprintf("refusing symlink or non-directory at %s", nextPath), err)
			}
			return -1, 0, NewError(CodeStorageError, fmt.Sprintf("open directory %s", nextPath), err)
		}
		isFinal := i == len(parts)-1
		st, err := checkDirCustody(nextFD, nextPath, euid, isFinal)
		if err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, 0, err
		}
		_ = unix.Close(curFD)
		curFD = nextFD
		curGID = st.Gid
		curPath = nextPath
	}
	return curFD, curGID, nil
}

func checkDirCustody(fd int, path string, euid uint32, isFinal bool) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return unix.Stat_t{}, NewError(CodeStorageError, fmt.Sprintf("fstat %s", path), err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return unix.Stat_t{}, NewError(CodeUnsafePath, fmt.Sprintf("%s is not a directory", path), nil)
	}
	if st.Uid != 0 && st.Uid != euid {
		return unix.Stat_t{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s owned by uid %d (want 0 or %d)", path, st.Uid, euid), nil)
	}
	if st.Mode&0o6000 != 0 {
		return unix.Stat_t{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s has setuid/setgid bits", path), nil)
	}
	if isFinal {
		if st.Mode&0o022 != 0 || st.Mode&unix.S_ISVTX != 0 {
			return unix.Stat_t{}, NewError(CodeUnsafePermissions, fmt.Sprintf("output directory %s has unsafe mode %#o", path, st.Mode&0o7777), nil)
		}
	} else {
		// Non-final ancestors may be sticky (e.g. /private/tmp 01777 or /Library/PrivilegedHelperTools 01755),
		// but never non-sticky group/world-writable.
		if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			return unix.Stat_t{}, NewError(CodeUnsafePermissions, fmt.Sprintf("ancestor directory %s is group/world writable (%#o)", path, st.Mode&0o7777), nil)
		}
	}
	if err := requireSafeACL(fd); err != nil {
		return unix.Stat_t{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s ACL check failed", path), err)
	}
	return st, nil
}

type genRange struct {
	has   bool
	first uint64
	last  uint64
}

type dropScanResult struct {
	gens        genRange
	hasTornTail bool
	truncTo     int64
}

type leafMeta struct {
	exists bool
	st     unix.Stat_t
	scan   dropScanResult
}

func checkLeafGID(name string, mode uint16, gid uint32, dirGID uint32, targetGID int) error {
	egid := uint32(unix.Getegid())
	switch mode {
	case 0o640:
		if targetGID < 0 || int(gid) != targetGID {
			return NewError(CodeUnsafePermissions, fmt.Sprintf("%s has gid %d (want exact target gid %d)", name, gid, targetGID), nil)
		}
		return nil
	case 0o600:
		// Newly created 0600 files on Darwin inherit parent dirGID before Fchown;
		// allow dirGID, caller EGID, or targetGID, and reject alien groups.
		if gid == dirGID || gid == egid || (targetGID >= 0 && int(gid) == targetGID) {
			return nil
		}
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s (0600) has unexpected gid %d", name, gid), nil)
	default:
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s has unsupported mode %#o", name, mode), nil)
	}
}

func inspectExistingLeaf(dirFD int, name string, euid uint32, dirGID uint32, targetGID int, wantModes []uint16, maxSize int64, schema leafSchemaKind) (leafMeta, error) {
	var lst unix.Stat_t
	err := unix.Fstatat(dirFD, name, &lst, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return leafMeta{exists: false}, nil
	}
	if err != nil {
		return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("fstatat %s", name), err)
	}
	if uint32(lst.Mode)&unix.S_IFMT != unix.S_IFREG {
		return leafMeta{}, NewError(CodeUnsafePath, fmt.Sprintf("%s is not a regular file", name), nil)
	}
	if lst.Uid != euid {
		return leafMeta{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s owned by uid %d (want %d)", name, lst.Uid, euid), nil)
	}
	if lst.Nlink != 1 {
		return leafMeta{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s has %d hard links (want 1)", name, lst.Nlink), nil)
	}

	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return leafMeta{}, NewError(CodeUnsafePath, fmt.Sprintf("%s is a symlink", name), err)
		}
		return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("open %s for custody check", name), err)
	}
	defer unix.Close(fd)

	var fst unix.Stat_t
	if err := unix.Fstat(fd, &fst); err != nil {
		return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("fstat %s", name), err)
	}
	if fst.Dev != lst.Dev || fst.Ino != lst.Ino || uint32(fst.Mode)&unix.S_IFMT != unix.S_IFREG || fst.Uid != euid || fst.Nlink != 1 {
		return leafMeta{}, NewError(CodeUnsafePath, fmt.Sprintf("%s changed or failed custody during inspection", name), nil)
	}
	if err := requireSafeACL(fd); err != nil {
		return leafMeta{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s ACL check failed", name), err)
	}

	mode := fst.Mode & 0o7777
	modeOK := false
	for _, wm := range wantModes {
		if mode == wm {
			modeOK = true
			break
		}
	}
	if !modeOK {
		return leafMeta{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s has mode %#o (want %v)", name, mode, wantModes), nil)
	}
	if err := checkLeafGID(name, mode, fst.Gid, dirGID, targetGID); err != nil {
		return leafMeta{}, err
	}
	if maxSize >= 0 && fst.Size > maxSize {
		return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("%s size %d exceeds limit %d", name, fst.Size, maxSize), nil)
	}

	var scan dropScanResult
	if fst.Size > 0 {
		scan, err = validateLeafContent(fd, name, mode, fst.Size, schema)
		if err != nil {
			return leafMeta{}, err
		}
	}
	return leafMeta{exists: true, st: fst, scan: scan}, nil
}

// validateLeafContent validates EVERY record and strict torn-prefix boundary of
// an existing non-empty leaf file without mutating disk state.
func validateLeafContent(fd int, name string, mode uint16, size int64, schema leafSchemaKind) (dropScanResult, error) {
	switch schema {
	case schemaNone:
		return dropScanResult{}, nil
	case schemaDropActive:
		return scanDropFile(fd, name, size, true, false)
	case schemaDropBackup:
		return scanDropFile(fd, name, size, false, false)
	case schemaDropStage:
		// mac-pflog-watch ALWAYS transitions stages to 0640 BEFORE writing a single byte;
		// therefore any non-empty 0600 stage is anomalous and MUST fail closed untouched!
		if mode == 0o600 {
			return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("refusing non-empty 0600 drop stage %s (%d B); preserving untouched", name, size), nil)
		}
		// A 0640 stage is either complete monotonic records (no torn tail) OR a single torn
		// trigger-record JSON prefix (0 complete lines) from a mid-write pre-swap crash.
		return scanDropFile(fd, name, size, false, true)
	case schemaHealth:
		return dropScanResult{}, validateCompleteHealthFD(fd, name, size)
	case schemaHealthStage:
		// Same write-order invariant: never write while 0600.
		if mode == 0o600 {
			return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("refusing non-empty 0600 health stage %s (%d B); preserving untouched", name, size), nil)
		}
		if err := validateCompleteHealthFD(fd, name, size); err == nil {
			return dropScanResult{}, nil
		}
		raw := make([]byte, size)
		if _, err := readFullAt(fd, raw, 0); err != nil {
			return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("read health stage %s", name), err)
		}
		if isValidTornJSONPrefix(raw, MaxHealthBytes, healthRecordJSONPrefix, healthAllowedKeys, nil) {
			return dropScanResult{}, nil
		}
		return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("refusing alien or corrupt health stage %s; preserving untouched", name), nil)
	default:
		return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("unknown schema check for %s", name), nil)
	}
}

// scanDropFile streams and validates EVERY record in a drops JSONL file:
//   - Every complete LF-terminated line MUST be 1..MaxRecordBytes, valid DropRecord JSON,
//     Schema == SchemaPFDropsV1, Gen > 0, and monotonically non-decreasing (Gen >= prevGen).
//   - If allowTornTail is true, a trailing non-LF fragment <= MaxRecordBytes is permitted ONLY
//     if it passes strict syntactic & key-allowlist JSON prefix validation.
//   - If allowSingleTornPrefixOnly is true, a torn fragment is permitted ONLY when 0 complete
//     lines precede it (pre-swap single trigger-record mid-write crash).
func scanDropFile(fd int, name string, size int64, allowTornTail bool, allowSingleTornPrefixOnly bool) (dropScanResult, error) {
	const chunkSize = 64 * 1024
	chunk := make([]byte, chunkSize)
	var (
		off           int64
		carry         []byte
		completeBytes int64
		res           dropScanResult
	)
	for off < size {
		toRead := size - off
		if toRead > chunkSize {
			toRead = chunkSize
		}
		n, err := readFullAt(fd, chunk[:toRead], off)
		if err != nil {
			return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("read %s", name), err)
		}
		if n == 0 {
			return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("unexpected short read on %s", name), nil)
		}
		off += int64(n)
		data := chunk[:n]

		for len(data) > 0 {
			nl := bytes.IndexByte(data, '\n')
			if nl < 0 {
				if len(carry)+len(data) > MaxRecordBytes {
					return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("%s contains line/tail exceeding %d B cap", name, MaxRecordBytes), nil)
				}
				carry = append(carry, data...)
				break
			}
			lineLen := len(carry) + nl + 1 // including '\n'
			if lineLen <= 1 || lineLen > MaxRecordBytes {
				return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("%s line length %d outside [2, %d]", name, lineLen, MaxRecordBytes), nil)
			}
			var line []byte
			if len(carry) > 0 {
				line = append(carry, data[:nl]...)
				carry = carry[:0]
			} else {
				line = data[:nl]
			}
			var rec DropRecord
			if err := decodeStrictJSON(line, &rec); err != nil {
				return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("%s contains corrupt or alien JSON record", name), err)
			}
			if rec.Schema != SchemaPFDropsV1 || rec.Gen == 0 {
				return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("%s contains alien or zero-gen record", name), nil)
			}
			if !res.gens.has {
				res.gens.has = true
				res.gens.first = rec.Gen
				res.gens.last = rec.Gen
			} else {
				if rec.Gen < res.gens.last {
					return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("%s has non-monotonic generations (%d after %d)", name, rec.Gen, res.gens.last), nil)
				}
				res.gens.last = rec.Gen
			}
			completeBytes += int64(lineLen)
			data = data[nl+1:]
		}
	}

	if len(carry) > 0 {
		permitted := allowTornTail || (allowSingleTornPrefixOnly && !res.gens.has)
		if !permitted || !isValidTornJSONPrefix(carry, MaxRecordBytes, dropRecordJSONPrefix, dropAllowedKeys, validateClosedDropTail) {
			return dropScanResult{}, NewError(CodeStorageError, fmt.Sprintf("%s contains invalid or disallowed trailing fragment (%d B)", name, len(carry)), nil)
		}
		res.hasTornTail = true
		res.truncTo = completeBytes
	} else {
		res.truncTo = size
	}
	return res, nil
}

func validateClosedDropTail(raw []byte) bool {
	var rec DropRecord
	return decodeStrictJSON(raw, &rec) == nil && rec.Schema == SchemaPFDropsV1 && rec.Gen > 0
}

func validateCompleteHealthFD(fd int, name string, size int64) error {
	raw := make([]byte, size)
	if _, err := readFullAt(fd, raw, 0); err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("read health file %s", name), err)
	}
	var h HealthSnapshot
	if err := decodeStrictJSON(raw, &h); err != nil || h.Schema != SchemaPFHealthV1 {
		return NewError(CodeStorageError, fmt.Sprintf("refusing alien or corrupt health file %s", name), err)
	}
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing or malformed JSON content")
	}
	return nil
}

// isValidIncompleteUTF8Prefix returns true iff tail (1..3 bytes at the very end
// of a truncated JSON string) is a valid RFC 3629 incomplete UTF-8 lead prefix.
func isValidIncompleteUTF8Prefix(tail []byte) bool {
	rem := len(tail)
	if rem < 1 || rem > 3 {
		return false
	}
	b0 := tail[0]
	switch {
	case b0 >= 0xC2 && b0 <= 0xDF:
		return rem == 1
	case b0 >= 0xE0 && b0 <= 0xEF:
		if rem == 1 {
			return true
		}
		if rem != 2 {
			return false
		}
		b1 := tail[1]
		if b0 == 0xE0 {
			return b1 >= 0xA0 && b1 <= 0xBF
		}
		if b0 == 0xED {
			return b1 >= 0x80 && b1 <= 0x9F // forbid UTF-16 surrogates
		}
		return b1 >= 0x80 && b1 <= 0xBF
	case b0 >= 0xF0 && b0 <= 0xF4:
		if rem == 1 {
			return true
		}
		b1 := tail[1]
		var ok1 bool
		switch b0 {
		case 0xF0:
			ok1 = b1 >= 0x90 && b1 <= 0xBF
		case 0xF4:
			ok1 = b1 >= 0x80 && b1 <= 0x8F
		default:
			ok1 = b1 >= 0x80 && b1 <= 0xBF
		}
		if !ok1 {
			return false
		}
		if rem == 2 {
			return true
		}
		return tail[2] >= 0x80 && tail[2] <= 0xBF
	default:
		return false
	}
}

// isValidTornJSONPrefix deterministically validates that raw is a genuine
// truncated byte prefix of a flat JSON object produced by encoding/json for
// DropRecord or HealthSnapshot, enforcing valid UTF-8 and typed closed-object checks.
func isValidTornJSONPrefix(raw []byte, maxBytes int64, wantPrefix string, allowedKeys map[string]jsonValKind, validateClosed func([]byte) bool) bool {
	if len(raw) == 0 || int64(len(raw)) > maxBytes {
		return false
	}
	for _, b := range raw {
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	s := string(raw)
	if len(s) <= len(wantPrefix) {
		return strings.HasPrefix(wantPrefix, s)
	}
	if !strings.HasPrefix(s, wantPrefix) {
		return false
	}

	const (
		stKeyStart = iota
		stKey
		stColon
		stValStart
		stStr
		stStrEsc
		stStrU
		stLit
		stNumMinus
		stNumZero
		stNumDigits
		stAfterVal
		stDone
	)
	state := stKeyStart
	var (
		keyBuf   []byte
		wantKind jsonValKind
		lit      string
		litPos   int
		uRem     int
	)
	for i := len(wantPrefix); i < len(raw); i++ {
		b := raw[i]
		switch state {
		case stKeyStart:
			if b != '"' {
				return false
			}
			keyBuf = keyBuf[:0]
			state = stKey
		case stKey:
			if b == '"' {
				k, ok := allowedKeys[string(keyBuf)]
				if !ok {
					return false
				}
				wantKind = k
				state = stColon
			} else if (b >= 'a' && b <= 'z') || b == '_' {
				keyBuf = append(keyBuf, b)
			} else {
				return false
			}
		case stColon:
			if b != ':' {
				return false
			}
			state = stValStart
		case stValStart:
			switch wantKind {
			case valStr:
				if b != '"' {
					return false
				}
				state = stStr
			case valBool:
				if b == 't' {
					lit, litPos, state = "true", 1, stLit
				} else if b == 'f' {
					lit, litPos, state = "false", 1, stLit
				} else {
					return false
				}
			case valUint:
				if b == '0' {
					state = stNumZero
				} else if b >= '1' && b <= '9' {
					state = stNumDigits
				} else {
					return false
				}
			case valInt:
				if b == '-' {
					state = stNumMinus
				} else if b == '0' {
					state = stNumZero
				} else if b >= '1' && b <= '9' {
					state = stNumDigits
				} else {
					return false
				}
			default:
				return false
			}
		case stStr:
			if b == '\\' {
				state = stStrEsc
			} else if b == '"' {
				state = stAfterVal
			} else if b >= 0x80 {
				r, sz := utf8.DecodeRune(raw[i:])
				if r == utf8.RuneError && sz == 1 {
					if isValidIncompleteUTF8Prefix(raw[i:]) {
						return true
					}
					return false
				}
				i += sz - 1
			}
		case stStrEsc:
			switch b {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				state = stStr
			case 'u':
				uRem = 4
				state = stStrU
			default:
				return false
			}
		case stStrU:
			isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
			if !isHex {
				return false
			}
			uRem--
			if uRem == 0 {
				state = stStr
			}
		case stLit:
			if b != lit[litPos] {
				return false
			}
			litPos++
			if litPos == len(lit) {
				state = stAfterVal
			}
		case stNumMinus:
			if b == '0' {
				state = stNumZero
			} else if b >= '1' && b <= '9' {
				state = stNumDigits
			} else {
				return false
			}
		case stNumZero:
			if b == ',' {
				state = stKeyStart
			} else if b == '}' {
				state = stDone
			} else {
				return false
			}
		case stNumDigits:
			if b >= '0' && b <= '9' {
				// stay in stNumDigits
			} else if b == ',' {
				state = stKeyStart
			} else if b == '}' {
				state = stDone
			} else {
				return false
			}
		case stAfterVal:
			if b == ',' {
				state = stKeyStart
			} else if b == '}' {
				state = stDone
			} else {
				return false
			}
		case stDone:
			return false
		}
	}
	if state == stDone {
		return validateClosed != nil && validateClosed(raw)
	}
	if state == stKey && len(keyBuf) > 0 {
		prefix := string(keyBuf)
		matched := false
		for k := range allowedKeys {
			if strings.HasPrefix(k, prefix) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

type leafSnapshot struct {
	active      leafMeta
	backup      leafMeta
	stage       leafMeta
	health      leafMeta
	healthStage leafMeta
}

func preflightAllLeaves(dirFD int, euid uint32, dirGID uint32, targetGID int, maxBytes int64) (leafSnapshot, error) {
	var snap leafSnapshot
	var err error
	if _, err = inspectExistingLeaf(dirFD, LockFileName, euid, dirGID, targetGID, []uint16{0o600}, 0, schemaNone); err != nil {
		return leafSnapshot{}, err
	}
	if snap.active, err = inspectExistingLeaf(dirFD, ActiveLogName, euid, dirGID, targetGID, []uint16{0o640}, maxBytes, schemaDropActive); err != nil {
		return leafSnapshot{}, err
	}
	if snap.backup, err = inspectExistingLeaf(dirFD, BackupLogName, euid, dirGID, targetGID, []uint16{0o640}, maxBytes, schemaDropBackup); err != nil {
		return leafSnapshot{}, err
	}
	if snap.health, err = inspectExistingLeaf(dirFD, HealthFileName, euid, dirGID, targetGID, []uint16{0o640}, MaxHealthBytes, schemaHealth); err != nil {
		return leafSnapshot{}, err
	}
	if snap.stage, err = inspectExistingLeaf(dirFD, StageLogName, euid, dirGID, targetGID, []uint16{0o600, 0o640}, maxBytes, schemaDropStage); err != nil {
		return leafSnapshot{}, err
	}
	if snap.healthStage, err = inspectExistingLeaf(dirFD, HealthStageName, euid, dirGID, targetGID, []uint16{0o600, 0o640}, MaxHealthBytes, schemaHealthStage); err != nil {
		return leafSnapshot{}, err
	}
	return snap, nil
}

type stageRecoveryAction int

const (
	stageNoop stageRecoveryAction = iota
	stageUnlink
	stageRenameToBackup
)

type recoveryPlan struct {
	unlinkHealthStage bool
	stageAction       stageRecoveryAction
	truncateActive    bool
	activeTruncTo     int64
	activeGen         uint64
}

// planRecoveryUnderLock performs a 100% read-only classification across ALL 6 leaves
// and validates three-way generation ordering (backup, stage, active) BEFORE any
// Unlinkat, Renameat, or Ftruncate mutation is permitted.
func planRecoveryUnderLock(dirFD int, euid uint32, dirGID uint32, targetGID int, maxBytes int64) (recoveryPlan, leafSnapshot, error) {
	snap, err := preflightAllLeaves(dirFD, euid, dirGID, targetGID, maxBytes)
	if err != nil {
		return recoveryPlan{}, leafSnapshot{}, err
	}

	var plan recoveryPlan
	plan.unlinkHealthStage = snap.healthStage.exists

	backupRange := snap.backup.scan.gens
	activeRange := snap.active.scan.gens
	if snap.active.exists && snap.active.scan.hasTornTail {
		plan.truncateActive = true
		plan.activeTruncTo = snap.active.scan.truncTo
	}

	// 1. Validate original backup vs active generation ordering BEFORE any stage action.
	if backupRange.has && activeRange.has && backupRange.last >= activeRange.first {
		return recoveryPlan{}, leafSnapshot{}, NewError(CodeStorageError, fmt.Sprintf("backup generation %d is not strictly older than active generation %d; preserving all files untouched", backupRange.last, activeRange.first), nil)
	}

	// 2. Classify StageLogName (read-only) against both active and original backup bounds.
	var effectiveBackupLast uint64
	if backupRange.has {
		effectiveBackupLast = backupRange.last
	}
	if snap.stage.exists {
		if snap.stage.st.Size == 0 {
			// Empty 0600 or 0640 stage from crash before writeAll/Renameat.
			plan.stageAction = stageUnlink
		} else if snap.stage.scan.hasTornTail && !snap.stage.scan.gens.has {
			// Single torn trigger-record JSON prefix on 0640 stage (mid-write pre-swap crash).
			if !snap.active.exists || !activeRange.has {
				return recoveryPlan{}, leafSnapshot{}, NewError(CodeStorageError, "unclassifiable torn 0640 stage with missing or empty active log; preserving all files untouched", nil)
			}
			plan.stageAction = stageUnlink
		} else {
			// Complete monotonic 0640 stage records: require non-empty active to establish ordering.
			if !snap.active.exists || !activeRange.has {
				return recoveryPlan{}, leafSnapshot{}, NewError(CodeStorageError, "unclassifiable non-empty 0640 stage with missing or empty active log; preserving all files untouched", nil)
			}
			stageRange := snap.stage.scan.gens
			switch {
			case stageRange.last < activeRange.first:
				// Case A (post-RENAME_SWAP crash): stage holds retired generation strictly older than active.
				// Refuse if existing backup already holds a generation >= stage.first!
				if backupRange.has && backupRange.last >= stageRange.first {
					return recoveryPlan{}, leafSnapshot{}, NewError(CodeStorageError, fmt.Sprintf("refusing post-swap backup rename: existing backup gen %d >= stage gen %d (active gen %d); preserving all files untouched", backupRange.last, stageRange.first, activeRange.first), nil)
				}
				plan.stageAction = stageRenameToBackup
				effectiveBackupLast = stageRange.last
			case stageRange.first > activeRange.last:
				// Case B (pre-RENAME_SWAP crash): unswapped trigger stage strictly newer than active.
				plan.stageAction = stageUnlink
			default:
				// Case C: ambiguous generation overlap — fail closed preserving all files untouched!
				return recoveryPlan{}, leafSnapshot{}, NewError(CodeStorageError, fmt.Sprintf("ambiguous stage/active generation overlap (stage=%d..%d, active=%d..%d); preserving all files untouched", stageRange.first, stageRange.last, activeRange.first, activeRange.last), nil)
			}
		}
	}

	// 3. Compute resulting activeGen deterministically, failing closed on uint64 exhaustion.
	if activeRange.has {
		plan.activeGen = activeRange.last
	} else if effectiveBackupLast > 0 {
		if effectiveBackupLast == math.MaxUint64 {
			return recoveryPlan{}, leafSnapshot{}, NewError(CodeStorageError, "backup generation exhausted (MaxUint64); preserving all files untouched", nil)
		}
		plan.activeGen = effectiveBackupLast + 1
	} else {
		plan.activeGen = 1
	}

	return plan, snap, nil
}

// OpenRotatingWriter validates directory & leaf custody without mutating anything,
// acquires the exclusive non-blocking single-instance lock, classifies ALL recovery
// invariants read-only before mutating anything, commits validated recovery steps,
// and opens the active 0640 JSONL file.
func OpenRotatingWriter(cfg StorageConfig) (*RotatingWriter, error) {
	if cfg.MaxBytes < MinMaxBytes || cfg.MaxBytes > MaxMaxBytes {
		return nil, NewError(CodeInvalidArgs, fmt.Sprintf("max_bytes %d outside [%d, %d]", cfg.MaxBytes, MinMaxBytes, MaxMaxBytes), nil)
	}
	targetGID, err := resolveGroupGID(cfg.Group)
	if err != nil {
		return nil, err
	}
	euid := uint32(unix.Geteuid())

	dirFD, dirGID, err := openTrustedDirFD(cfg.OutDir, euid)
	if err != nil {
		return nil, err
	}
	closeDir := func() { _ = unix.Close(dirFD) }

	// Zero-mutation preflight of all 6 fixed leaves BEFORE creating/locking anything.
	if _, err := preflightAllLeaves(dirFD, euid, dirGID, targetGID, cfg.MaxBytes); err != nil {
		closeDir()
		return nil, err
	}

	// Acquire single-instance lock (creating 0600 lock file only after preflight passes).
	lockFD, err := unix.Openat(dirFD, LockFileName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		closeDir()
		return nil, NewError(CodeStorageError, "open lock file", err)
	}
	closeLockAndDir := func() {
		_ = unix.Close(lockFD)
		_ = unix.Close(dirFD)
	}

	var lockSt unix.Stat_t
	if err := unix.Fstat(lockFD, &lockSt); err != nil {
		closeLockAndDir()
		return nil, NewError(CodeStorageError, "fstat lock file", err)
	}
	if uint32(lockSt.Mode)&unix.S_IFMT != unix.S_IFREG || lockSt.Uid != euid || lockSt.Nlink != 1 || lockSt.Mode&0o7777 != 0o600 || lockSt.Size != 0 {
		closeLockAndDir()
		return nil, NewError(CodeUnsafePermissions, "lock file custody violation", nil)
	}
	if err := checkLeafGID(LockFileName, 0o600, lockSt.Gid, dirGID, targetGID); err != nil {
		closeLockAndDir()
		return nil, err
	}
	if err := requireSafeACL(lockFD); err != nil {
		closeLockAndDir()
		return nil, err
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		closeLockAndDir()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, NewError(CodeAlreadyRunning, "another mac-pflog-watch instance holds the lock", err)
		}
		return nil, NewError(CodeStorageError, "flock lock file", err)
	}

	// Phase 1 (Read-Only): Re-verify all 6 leaves & classify complete recovery plan BEFORE any mutation!
	plan, snap, err := planRecoveryUnderLock(dirFD, euid, dirGID, targetGID, cfg.MaxBytes)
	if err != nil {
		closeLockAndDir()
		return nil, err
	}

	// Phase 2 (Commit): Execute ONLY validated recovery mutations.
	if plan.unlinkHealthStage {
		if err := unix.Unlinkat(dirFD, HealthStageName, 0); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "unlink stale health stage", err)
		}
		if err := fullSyncFD(dirFD, nil); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "F_FULLFSYNC dir after health stage cleanup", err)
		}
	}

	switch plan.stageAction {
	case stageRenameToBackup:
		if err := unix.Renameat(dirFD, StageLogName, dirFD, BackupLogName); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "complete post-swap backup rename", err)
		}
		if err := fullSyncFD(dirFD, nil); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "F_FULLFSYNC dir after post-swap backup rename", err)
		}
	case stageUnlink:
		if err := unix.Unlinkat(dirFD, StageLogName, 0); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "unlink pre-swap stage", err)
		}
		if err := fullSyncFD(dirFD, nil); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "F_FULLFSYNC dir after stage unlink", err)
		}
	}

	// Phase 3: Open or create ActiveLogName and apply any validated torn-tail truncation.
	activeFD, activeSt, err := openOrCreateActiveUnderLock(dirFD, euid, dirGID, targetGID, snap.active, plan)
	if err != nil {
		closeLockAndDir()
		return nil, err
	}

	return &RotatingWriter{
		dirFD:     dirFD,
		dirGID:    dirGID,
		lockFD:    lockFD,
		activeFD:  activeFD,
		activeDev: activeSt.Dev,
		activeIno: activeSt.Ino,
		size:      activeSt.Size,
		activeGen: plan.activeGen,
		euid:      euid,
		targetGID: targetGID,
		maxBytes:  cfg.MaxBytes,
	}, nil
}

func openOrCreateActiveUnderLock(dirFD int, euid uint32, dirGID uint32, targetGID int, baseMeta leafMeta, plan recoveryPlan) (int, unix.Stat_t, error) {
	if !baseMeta.exists {
		fd, err := unix.Openat(dirFD, StageLogName, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return -1, unix.Stat_t{}, NewError(CodeStorageError, "create initial stage file", err)
		}
		if err := applyOwnershipAndMode(fd, euid, targetGID, 0o640); err != nil {
			_ = unix.Close(fd)
			_ = unix.Unlinkat(dirFD, StageLogName, 0)
			return -1, unix.Stat_t{}, err
		}
		if err := fullSyncFD(fd, nil); err != nil {
			_ = unix.Close(fd)
			_ = unix.Unlinkat(dirFD, StageLogName, 0)
			return -1, unix.Stat_t{}, NewError(CodeStorageError, "F_FULLFSYNC initial active file", err)
		}
		if err := unix.Renameat(dirFD, StageLogName, dirFD, ActiveLogName); err != nil {
			_ = unix.Close(fd)
			_ = unix.Unlinkat(dirFD, StageLogName, 0)
			return -1, unix.Stat_t{}, NewError(CodeStorageError, "install initial active file", err)
		}
		if err := fullSyncFD(dirFD, nil); err != nil {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, NewError(CodeStorageError, "F_FULLFSYNC dir after initial active install", err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, NewError(CodeStorageError, "fstat initial active file", err)
		}
		return fd, st, nil
	}

	fd, err := unix.Openat(dirFD, ActiveLogName, unix.O_RDWR|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, NewError(CodeStorageError, "open active log", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, NewError(CodeStorageError, "fstat active log", err)
	}
	if st.Dev != baseMeta.st.Dev || st.Ino != baseMeta.st.Ino || uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || st.Uid != euid || st.Nlink != 1 || st.Mode&0o7777 != 0o640 || st.Size != baseMeta.st.Size {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, NewError(CodeUnsafePath, "active log changed during open", nil)
	}
	if err := checkLeafGID(ActiveLogName, 0o640, st.Gid, dirGID, targetGID); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, err
	}
	if err := requireSafeACL(fd); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, err
	}

	if plan.truncateActive {
		if err := unix.Ftruncate(fd, plan.activeTruncTo); err != nil {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, NewError(CodeStorageError, "truncate torn tail", err)
		}
		if err := fullSyncFD(fd, nil); err != nil {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, NewError(CodeStorageError, "F_FULLFSYNC after torn tail truncate", err)
		}
		st.Size = plan.activeTruncTo
	}
	return fd, st, nil
}

func (w *RotatingWriter) ActiveGen() uint64 { return w.activeGen }
func (w *RotatingWriter) Rotations() uint64 { return w.rotations }
func (w *RotatingWriter) Size() int64       { return w.size }
func (w *RotatingWriter) WillRotate(lineLen int) bool {
	return w.size+int64(lineLen) > w.maxBytes
}

func (w *RotatingWriter) verifyActiveUnchanged() error {
	var fst unix.Stat_t
	if err := unix.Fstat(w.activeFD, &fst); err != nil {
		return NewError(CodeStorageError, "fstat active log before write", err)
	}
	if uint32(fst.Mode)&unix.S_IFMT != unix.S_IFREG || fst.Uid != w.euid || fst.Nlink != 1 || fst.Mode&0o7777 != 0o640 {
		return NewError(CodeUnsafePath, "active log custody violated before write", nil)
	}
	if err := checkLeafGID(ActiveLogName, 0o640, fst.Gid, w.dirGID, w.targetGID); err != nil {
		return err
	}
	if err := requireSafeACL(w.activeFD); err != nil {
		return err
	}
	if fst.Size != w.size {
		return NewError(CodeStorageError, fmt.Sprintf("active log size changed externally (%d -> %d); refusing write", w.size, fst.Size), nil)
	}
	var lst unix.Stat_t
	if err := unix.Fstatat(w.dirFD, ActiveLogName, &lst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return NewError(CodeUnsafePath, "active log pathname disappeared before write", err)
	}
	if lst.Dev != w.activeDev || lst.Ino != w.activeIno {
		return NewError(CodeUnsafePath, "active log pathname replaced externally before write", nil)
	}
	return nil
}

// Append writes one complete LF-terminated JSONL record, rotating atomically via
// Darwin RENAME_SWAP when size+len(line) > maxBytes.
//
// published is true iff line is already live at ActiveLogName on disk (even if
// a post-swap retirement rename or directory F_FULLFSYNC subsequently fails),
// allowing callers to commit rate-limiter & sequence state accurately.
func (w *RotatingWriter) Append(line []byte, expectedGen uint64) (published bool, rotated bool, err error) {
	if len(line) == 0 || len(line) > MaxRecordBytes || line[len(line)-1] != '\n' {
		return false, false, NewError(CodeInvalidArgs, "record line must be non-empty, LF-terminated, and <= 512 B", nil)
	}
	if err := w.verifyActiveUnchanged(); err != nil {
		return false, false, err
	}

	if w.size+int64(len(line)) <= w.maxBytes {
		if expectedGen != w.activeGen {
			return false, false, NewError(CodeStorageError, fmt.Sprintf("non-rotating append gen=%d, want %d", expectedGen, w.activeGen), nil)
		}
		if wErr := w.writeAll(w.activeFD, line); wErr != nil {
			// Roll back strictly to the verified pre-write size boundary.
			tErr := unix.Ftruncate(w.activeFD, w.size)
			sErr := unix.Fsync(w.activeFD)
			if tErr != nil || sErr != nil {
				return false, false, NewError(CodeStorageError, fmt.Sprintf("append failed (%v) and rollback failed (truncate=%v fsync=%v)", wErr, tErr, sErr), wErr)
			}
			return false, false, NewError(CodeStorageError, "append record failed (rolled back cleanly)", wErr)
		}
		w.size += int64(len(line))
		return true, false, nil
	}

	// Atomic RENAME_SWAP rotation with strict mandatory F_FULLFSYNC barriers.
	if w.activeGen == math.MaxUint64 {
		return false, false, NewError(CodeStorageError, "active generation exhausted (MaxUint64); refusing rotation", nil)
	}
	if expectedGen != w.activeGen+1 {
		return false, false, NewError(CodeStorageError, fmt.Sprintf("rotating append gen=%d, want %d", expectedGen, w.activeGen+1), nil)
	}
	// Re-verify BackupLogName custody and StageLogName absence before staging.
	if _, err := inspectExistingLeaf(w.dirFD, BackupLogName, w.euid, w.dirGID, w.targetGID, []uint16{0o640}, w.maxBytes, schemaDropBackup); err != nil {
		return false, false, err
	}
	var stStage unix.Stat_t
	if err := unix.Fstatat(w.dirFD, StageLogName, &stStage, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return false, false, NewError(CodeStorageError, "reserved stage path already exists before rotation", err)
	}

	stageFD, err := unix.Openat(w.dirFD, StageLogName, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false, false, NewError(CodeStorageError, "create rotation stage", err)
	}
	abortPreSwap := func(cause error) (bool, bool, error) {
		_ = unix.Close(stageFD)
		_ = unix.Unlinkat(w.dirFD, StageLogName, 0)
		return false, false, cause
	}

	if err := applyOwnershipAndMode(stageFD, w.euid, w.targetGID, 0o640); err != nil {
		return abortPreSwap(err)
	}
	if err := w.writeAll(stageFD, line); err != nil {
		return abortPreSwap(NewError(CodeStorageError, "write rotation trigger line", err))
	}
	if err := fullSyncFD(stageFD, w.fullSyncHook); err != nil {
		return abortPreSwap(NewError(CodeStorageError, "F_FULLFSYNC rotation stage", err))
	}
	if err := fullSyncFD(w.activeFD, w.fullSyncHook); err != nil {
		return abortPreSwap(NewError(CodeStorageError, "F_FULLFSYNC active log before swap", err))
	}

	// Step 4: Atomic Darwin RENAME_SWAP (zero ENOENT window on ActiveLogName!).
	if err := unix.RenameatxNp(w.dirFD, StageLogName, w.dirFD, ActiveLogName, unix.RENAME_SWAP); err != nil {
		return abortPreSwap(NewError(CodeStorageError, "atomic RENAME_SWAP rotation", err))
	}

	// POST-SWAP: line is now live at ActiveLogName (published == true).
	// Immediately transfer writer FD ownership to stageFD so Close() never leaks.
	var newSt unix.Stat_t
	statErr := unix.Fstat(stageFD, &newSt)
	oldFD := w.activeFD
	w.activeFD = stageFD
	if statErr == nil {
		w.activeDev = newSt.Dev
		w.activeIno = newSt.Ino
	}
	w.size = int64(len(line))
	w.activeGen = expectedGen

	if w.afterSwapHook != nil {
		if hErr := w.afterSwapHook(); hErr != nil {
			_ = unix.Close(oldFD)
			return true, false, NewError(CodeStorageError, "post-swap hook fault", hErr)
		}
	}

	// Step 5: Retire old generation from StageLogName -> BackupLogName.
	if err := unix.Renameat(w.dirFD, StageLogName, w.dirFD, BackupLogName); err != nil {
		_ = unix.Close(oldFD)
		return true, false, NewError(CodeStorageError, "retire swapped generation to backup", err)
	}
	w.rotations++

	// Step 6: Mandatory directory F_FULLFSYNC for power-loss durability.
	if err := fullSyncFD(w.dirFD, w.fullSyncHook); err != nil {
		_ = unix.Close(oldFD)
		return true, true, NewError(CodeStorageError, "F_FULLFSYNC directory after rotation", err)
	}
	if statErr != nil {
		_ = unix.Close(oldFD)
		return true, true, NewError(CodeStorageError, "fstat rotated active file", statErr)
	}
	if err := unix.Close(oldFD); err != nil {
		return true, true, NewError(CodeStorageError, "close retired active fd", err)
	}
	return true, true, nil
}

// WriteHealth atomically publishes the bounded HealthSnapshot (<= 4 KiB) to
// HealthFileName via reserved HealthStageName.
func (w *RotatingWriter) WriteHealth(h HealthSnapshot) error {
	raw, err := json.Marshal(h)
	if err != nil {
		return NewError(CodeStorageError, "marshal health snapshot", err)
	}
	raw = append(raw, '\n')
	if len(raw) > MaxHealthBytes {
		return NewError(CodeStorageError, fmt.Sprintf("health snapshot %d B exceeds %d B cap", len(raw), MaxHealthBytes), nil)
	}

	// Re-verify HealthFileName (if present) before staging.
	if _, err := inspectExistingLeaf(w.dirFD, HealthFileName, w.euid, w.dirGID, w.targetGID, []uint16{0o640}, MaxHealthBytes, schemaHealth); err != nil {
		return err
	}
	fd, err := unix.Openat(w.dirFD, HealthStageName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return NewError(CodeStorageError, "create health stage", err)
	}
	abort := func(cause error) error {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(w.dirFD, HealthStageName, 0)
		return cause
	}
	if err := applyOwnershipAndMode(fd, w.euid, w.targetGID, 0o640); err != nil {
		return abort(err)
	}
	if err := w.writeAll(fd, raw); err != nil {
		return abort(NewError(CodeStorageError, "write health stage", err))
	}
	if err := unix.Fsync(fd); err != nil {
		return abort(NewError(CodeStorageError, "fsync health stage", err))
	}
	if err := unix.Close(fd); err != nil {
		_ = unix.Unlinkat(w.dirFD, HealthStageName, 0)
		return NewError(CodeStorageError, "close health stage", err)
	}
	if err := unix.Renameat(w.dirFD, HealthStageName, w.dirFD, HealthFileName); err != nil {
		_ = unix.Unlinkat(w.dirFD, HealthStageName, 0)
		return NewError(CodeStorageError, "rename health snapshot", err)
	}
	if err := unix.Fsync(w.dirFD); err != nil {
		return NewError(CodeStorageError, "fsync dir after health snapshot", err)
	}
	return nil
}

func (w *RotatingWriter) Close() error {
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if w.activeFD >= 0 {
		recordErr(unix.Fsync(w.activeFD))
		recordErr(unix.Close(w.activeFD))
		w.activeFD = -1
	}
	if w.lockFD >= 0 {
		recordErr(unix.Close(w.lockFD))
		w.lockFD = -1
	}
	if w.dirFD >= 0 {
		recordErr(unix.Close(w.dirFD))
		w.dirFD = -1
	}
	return firstErr
}

func applyOwnershipAndMode(fd int, euid uint32, targetGID int, mode uint32) error {
	if err := unix.Fchown(fd, int(euid), targetGID); err != nil {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("fchown %d:%d", euid, targetGID), err)
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("fchmod %#o", mode), err)
	}
	return nil
}

// fullSyncFD enforces mandatory Darwin F_FULLFSYNC power-loss barriers with zero
// silent fallback to weaker Fsync on ENOTSUP/EINVAL (MB-PFLOG-006).
func fullSyncFD(fd int, hook func(int) error) error {
	if hook != nil {
		return hook(fd)
	}
	_, err := unix.FcntlInt(uintptr(fd), unix.F_FULLFSYNC, 0)
	return err
}

func (w *RotatingWriter) writeAll(fd int, p []byte) error {
	for len(p) > 0 {
		var (
			n   int
			err error
		)
		if w.writeHook != nil {
			n, err = w.writeHook(fd, p)
		} else {
			n, err = unix.Write(fd, p)
		}
		if err != nil {
			if isInterrupted(err) {
				continue
			}
			return err
		}
		if n <= 0 {
			return errors.New("short zero-byte write")
		}
		p = p[n:]
	}
	return nil
}

func readFullAt(fd int, buf []byte, off int64) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := unix.Pread(fd, buf[total:], off+int64(total))
		if err != nil {
			if isInterrupted(err) {
				continue
			}
			return total, err
		}
		if n == 0 {
			break
		}
		total += n
	}
	return total, nil
}
