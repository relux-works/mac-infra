//go:build darwin

package pflogwatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// RotatingWriter owns a verified directory FD, single-instance lock FD, and
// active JSONL FD for fixed constant filenames inside --out-dir.
type RotatingWriter struct {
	dirFD     int
	lockFD    int
	activeFD  int
	activeDev int32
	activeIno uint64
	size      int64
	activeGen uint64
	rotations uint64

	euid      uint32
	targetGID int // -1 preserves caller EGID
	maxBytes  int64

	// Test-only fault injection hooks (nil in production).
	afterSwapHook func() error
	writeHook     func(fd int, p []byte) (int, error)
}

type StorageConfig struct {
	OutDir   string
	Group    string
	MaxBytes int64
}

func resolveGroupGID(groupName string) (int, error) {
	if groupName == "" {
		return -1, nil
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
func openTrustedDirFD(outDir string, euid uint32) (int, error) {
	canonical, err := expandDarwinSystemPrefix(outDir)
	if err != nil {
		return -1, err
	}
	if canonical == "/" {
		return -1, NewError(CodeUnsafePath, "--out-dir must not be filesystem root", nil)
	}

	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, NewError(CodeStorageError, "open /", err)
	}
	if err := checkDirCustody(rootFD, "/", euid, false); err != nil {
		_ = unix.Close(rootFD)
		return -1, err
	}

	curFD := rootFD
	parts := strings.Split(strings.TrimPrefix(canonical, "/"), "/")
	curPath := "/"
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(curFD)
			return -1, NewError(CodeUnsafePath, fmt.Sprintf("invalid path component %q", part), nil)
		}
		nextPath := filepath.Join(curPath, part)
		nextFD, err := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = unix.Close(curFD)
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return -1, NewError(CodeUnsafePath, fmt.Sprintf("refusing symlink or non-directory at %s", nextPath), err)
			}
			return -1, NewError(CodeStorageError, fmt.Sprintf("open directory %s", nextPath), err)
		}
		isFinal := i == len(parts)-1
		if err := checkDirCustody(nextFD, nextPath, euid, isFinal); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, err
		}
		_ = unix.Close(curFD)
		curFD = nextFD
		curPath = nextPath
	}
	return curFD, nil
}

func checkDirCustody(fd int, path string, euid uint32, isFinal bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("fstat %s", path), err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return NewError(CodeUnsafePath, fmt.Sprintf("%s is not a directory", path), nil)
	}
	if st.Uid != 0 && st.Uid != euid {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s owned by uid %d (want 0 or %d)", path, st.Uid, euid), nil)
	}
	if st.Mode&0o6000 != 0 {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s has setuid/setgid bits", path), nil)
	}
	if isFinal {
		if st.Mode&0o022 != 0 || st.Mode&unix.S_ISVTX != 0 {
			return NewError(CodeUnsafePermissions, fmt.Sprintf("output directory %s has unsafe mode %#o", path, st.Mode&0o7777), nil)
		}
	} else {
		// Non-final ancestors may be sticky (e.g. /private/tmp 01777 or /Library/PrivilegedHelperTools 01755),
		// but never non-sticky group/world-writable.
		if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			return NewError(CodeUnsafePermissions, fmt.Sprintf("ancestor directory %s is group/world writable (%#o)", path, st.Mode&0o7777), nil)
		}
	}
	if err := requireSafeACL(fd); err != nil {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s ACL check failed", path), err)
	}
	return nil
}

type leafMeta struct {
	exists bool
	st     unix.Stat_t
}

func inspectExistingLeaf(dirFD int, name string, euid uint32, targetGID int, wantModes []uint16, maxSize int64, schemaCheck string) (leafMeta, error) {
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
	// When file is 0640 and targetGID is configured, verify group strictly BEFORE any mutation.
	if mode == 0o640 && targetGID >= 0 && int(fst.Gid) != targetGID {
		return leafMeta{}, NewError(CodeUnsafePermissions, fmt.Sprintf("%s has gid %d (want %d)", name, fst.Gid, targetGID), nil)
	}
	if maxSize >= 0 && fst.Size > maxSize {
		return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("%s size %d exceeds limit %d", name, fst.Size, maxSize), nil)
	}

	if schemaCheck != "" && fst.Size > 0 {
		switch schemaCheck {
		case SchemaPFDropsV1:
			rec, ok, err := readFirstDropRecord(fd)
			if err != nil || !ok || rec.Schema != SchemaPFDropsV1 || rec.Gen == 0 {
				// For ActiveLogName only: allow a genuine torn first-line prefix
				// (<= MaxRecordBytes, no newline yet) that will be truncated to 0
				// by recoverTornTail under lock; refuse any alien content!
				if name == ActiveLogName && isTornFirstDropPrefix(fd, fst.Size) {
					break
				}
				return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("refusing alien or corrupt drops file %s", name), err)
			}
		case SchemaPFHealthV1:
			raw := make([]byte, fst.Size)
			if _, err := readFullAt(fd, raw, 0); err != nil {
				return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("read health file %s", name), err)
			}
			var h HealthSnapshot
			if err := json.Unmarshal(raw, &h); err != nil || h.Schema != SchemaPFHealthV1 {
				return leafMeta{}, NewError(CodeStorageError, fmt.Sprintf("refusing alien or corrupt health file %s", name), err)
			}
		}
	}
	return leafMeta{exists: true, st: fst}, nil
}

func preflightAllLeaves(dirFD int, euid uint32, targetGID int, maxBytes int64) error {
	checks := []struct {
		name      string
		wantModes []uint16
		maxSize   int64
		schema    string
	}{
		{LockFileName, []uint16{0o600}, 0, ""},
		{ActiveLogName, []uint16{0o640}, maxBytes, SchemaPFDropsV1},
		{BackupLogName, []uint16{0o640}, maxBytes, SchemaPFDropsV1},
		{HealthFileName, []uint16{0o640}, MaxHealthBytes, SchemaPFHealthV1},
		{StageLogName, []uint16{0o600, 0o640}, maxBytes, ""},
		{HealthStageName, []uint16{0o600, 0o640}, MaxHealthBytes, ""},
	}
	for _, c := range checks {
		if _, err := inspectExistingLeaf(dirFD, c.name, euid, targetGID, c.wantModes, c.maxSize, c.schema); err != nil {
			return err
		}
	}
	return nil
}

// OpenRotatingWriter validates directory & leaf custody without mutating anything,
// acquires the exclusive non-blocking single-instance lock, runs deterministic
// cross-restart RENAME_SWAP recovery and bounded tail recovery, and opens the
// active 0640 JSONL file.
func OpenRotatingWriter(cfg StorageConfig) (*RotatingWriter, error) {
	if cfg.MaxBytes < MinMaxBytes || cfg.MaxBytes > MaxMaxBytes {
		return nil, NewError(CodeInvalidArgs, fmt.Sprintf("max_bytes %d outside [%d, %d]", cfg.MaxBytes, MinMaxBytes, MaxMaxBytes), nil)
	}
	targetGID, err := resolveGroupGID(cfg.Group)
	if err != nil {
		return nil, err
	}
	euid := uint32(unix.Geteuid())

	dirFD, err := openTrustedDirFD(cfg.OutDir, euid)
	if err != nil {
		return nil, err
	}
	closeDir := func() { _ = unix.Close(dirFD) }

	// Zero-mutation preflight of all 6 fixed leaves BEFORE creating/locking anything.
	if err := preflightAllLeaves(dirFD, euid, targetGID, cfg.MaxBytes); err != nil {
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

	// Re-verify ALL leaves strictly under the exclusive lock before any recovery or open.
	if err := preflightAllLeaves(dirFD, euid, targetGID, cfg.MaxBytes); err != nil {
		closeLockAndDir()
		return nil, err
	}

	// 1. Clean any leftover health staging file (never authoritative).
	if hm, err := inspectExistingLeaf(dirFD, HealthStageName, euid, targetGID, []uint16{0o600, 0o640}, MaxHealthBytes, ""); err != nil {
		closeLockAndDir()
		return nil, err
	} else if hm.exists {
		if err := unix.Unlinkat(dirFD, HealthStageName, 0); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "unlink stale health stage", err)
		}
		if err := fullSync(dirFD); err != nil {
			closeLockAndDir()
			return nil, NewError(CodeStorageError, "sync dir after health stage cleanup", err)
		}
	}

	// 2. Deterministic cross-restart RENAME_SWAP recovery for StageLogName.
	if err := recoverStageUnderLock(dirFD, euid, targetGID, cfg.MaxBytes); err != nil {
		closeLockAndDir()
		return nil, err
	}

	// 3. Open or create ActiveLogName with bounded torn-tail recovery & generation tracking.
	activeFD, activeSt, activeGen, err := openOrCreateActiveUnderLock(dirFD, euid, targetGID, cfg.MaxBytes)
	if err != nil {
		closeLockAndDir()
		return nil, err
	}

	return &RotatingWriter{
		dirFD:     dirFD,
		lockFD:    lockFD,
		activeFD:  activeFD,
		activeDev: activeSt.Dev,
		activeIno: activeSt.Ino,
		size:      activeSt.Size,
		activeGen: activeGen,
		euid:      euid,
		targetGID: targetGID,
		maxBytes:  cfg.MaxBytes,
	}, nil
}

// recoverStageUnderLock handles StageLogName deterministically across restarts
// using monotonic generation numbers (gen uint64):
//   - Case A (post-RENAME_SWAP crash): 0640 valid stage with stageLastGen < baseFirstGen
//     -> complete Renameat(StageLogName -> BackupLogName) + fullSync(dirFD). 0 records lost!
//   - Case B (pre-RENAME_SWAP crash): 0600 or empty stage, OR active absent/empty,
//     OR valid stage with stageFirstGen > baseLastGen -> unlink StageLogName + fullSync(dirFD).
//   - Case C (ambiguous 0640 non-empty stage): FAIL CLOSED preserving file untouched!
func recoverStageUnderLock(dirFD int, euid uint32, targetGID int, maxBytes int64) error {
	stageMeta, err := inspectExistingLeaf(dirFD, StageLogName, euid, targetGID, []uint16{0o600, 0o640}, maxBytes, "")
	if err != nil {
		return err
	}
	if !stageMeta.exists {
		return nil
	}

	baseMeta, err := inspectExistingLeaf(dirFD, ActiveLogName, euid, targetGID, []uint16{0o640}, maxBytes, SchemaPFDropsV1)
	if err != nil {
		return err
	}

	stageMode := stageMeta.st.Mode & 0o7777
	// Pre-fchmod (0600) or empty stage or missing/empty active can only be pre-swap.
	if stageMode == 0o600 || stageMeta.st.Size == 0 || !baseMeta.exists || baseMeta.st.Size == 0 {
		if err := unix.Unlinkat(dirFD, StageLogName, 0); err != nil {
			return NewError(CodeStorageError, "unlink pre-swap stage", err)
		}
		return fullSync(dirFD)
	}

	// Both ActiveLogName and 0640 non-empty StageLogName exist: inspect first/last gen bounds.
	stageFD, err := unix.Openat(dirFD, StageLogName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return NewError(CodeStorageError, "open stage for recovery", err)
	}
	stageFirst, okSF, errSF := readFirstDropRecord(stageFD)
	stageLast, okSL, errSL := readLastCompleteDropRecord(stageFD, stageMeta.st.Size)
	_ = unix.Close(stageFD)
	if errSF != nil || errSL != nil || !okSF || !okSL || stageFirst.Schema != SchemaPFDropsV1 || stageLast.Schema != SchemaPFDropsV1 || stageFirst.Gen == 0 || stageLast.Gen == 0 || stageFirst.Gen > stageLast.Gen {
		return NewError(CodeStorageError, "ambiguous non-empty 0640 stage file; refusing deletion", nil)
	}

	baseFD, err := unix.Openat(dirFD, ActiveLogName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return NewError(CodeStorageError, "open active for stage recovery", err)
	}
	baseFirst, okBF, errBF := readFirstDropRecord(baseFD)
	baseLast, okBL, errBL := readLastCompleteDropRecord(baseFD, baseMeta.st.Size)
	_ = unix.Close(baseFD)
	if errBF != nil || errBL != nil || !okBF || !okBL || baseFirst.Gen == 0 || baseLast.Gen == 0 || baseFirst.Gen > baseLast.Gen {
		return NewError(CodeStorageError, "cannot read active generation bounds for stage recovery", nil)
	}

	// Case A: Interrupted post-RENAME_SWAP retired generation (stage strictly older than active).
	if stageLast.Gen < baseFirst.Gen {
		if err := unix.Renameat(dirFD, StageLogName, dirFD, BackupLogName); err != nil {
			return NewError(CodeStorageError, "complete post-swap backup rename", err)
		}
		return fullSync(dirFD)
	}

	// Case B: Unswapped pre-RENAME_SWAP trigger record (stage strictly newer than active).
	if stageFirst.Gen > baseLast.Gen {
		if err := unix.Unlinkat(dirFD, StageLogName, 0); err != nil {
			return NewError(CodeStorageError, "unlink unswapped trigger stage", err)
		}
		return fullSync(dirFD)
	}

	// Case C: Ambiguous generation overlap (stage.Gen == base.Gen): preserve & fail closed.
	return NewError(CodeStorageError, fmt.Sprintf("ambiguous stage/active generation overlap (stage=%d..%d, active=%d..%d); refusing deletion", stageFirst.Gen, stageLast.Gen, baseFirst.Gen, baseLast.Gen), nil)
}

func openOrCreateActiveUnderLock(dirFD int, euid uint32, targetGID int, maxBytes int64) (int, unix.Stat_t, uint64, error) {
	backupGen := uint64(0)
	backupMeta, err := inspectExistingLeaf(dirFD, BackupLogName, euid, targetGID, []uint16{0o640}, maxBytes, SchemaPFDropsV1)
	if err != nil {
		return -1, unix.Stat_t{}, 0, err
	}
	if backupMeta.exists && backupMeta.st.Size > 0 {
		bfd, err := unix.Openat(dirFD, BackupLogName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "open backup for generation read", err)
		}
		lastB, ok, lErr := readLastCompleteDropRecord(bfd, backupMeta.st.Size)
		_ = unix.Close(bfd)
		if lErr != nil || !ok || lastB.Gen == 0 {
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "corrupt backup tail record", lErr)
		}
		backupGen = lastB.Gen
	}

	baseMeta, err := inspectExistingLeaf(dirFD, ActiveLogName, euid, targetGID, []uint16{0o640}, maxBytes, SchemaPFDropsV1)
	if err != nil {
		return -1, unix.Stat_t{}, 0, err
	}
	if !baseMeta.exists {
		fd, err := unix.Openat(dirFD, StageLogName, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "create initial stage file", err)
		}
		if err := applyOwnershipAndMode(fd, euid, targetGID, 0o640); err != nil {
			_ = unix.Close(fd)
			_ = unix.Unlinkat(dirFD, StageLogName, 0)
			return -1, unix.Stat_t{}, 0, err
		}
		if err := fullSync(fd); err != nil {
			_ = unix.Close(fd)
			_ = unix.Unlinkat(dirFD, StageLogName, 0)
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "sync initial active file", err)
		}
		if err := unix.Renameat(dirFD, StageLogName, dirFD, ActiveLogName); err != nil {
			_ = unix.Close(fd)
			_ = unix.Unlinkat(dirFD, StageLogName, 0)
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "install initial active file", err)
		}
		if err := fullSync(dirFD); err != nil {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "sync dir after initial active install", err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "fstat initial active file", err)
		}
		startGen := uint64(1)
		if backupGen > 0 {
			startGen = backupGen + 1
		}
		return fd, st, startGen, nil
	}

	fd, err := unix.Openat(dirFD, ActiveLogName, unix.O_RDWR|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "open active log", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "fstat active log", err)
	}
	if st.Dev != baseMeta.st.Dev || st.Ino != baseMeta.st.Ino || uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || st.Uid != euid || st.Nlink != 1 || st.Mode&0o7777 != 0o640 {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, 0, NewError(CodeUnsafePath, "active log changed during open", nil)
	}
	if targetGID >= 0 && int(st.Gid) != targetGID {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, 0, NewError(CodeUnsafePermissions, "active log gid changed during open", nil)
	}
	if err := requireSafeACL(fd); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, 0, err
	}

	// Bounded torn-tail recovery: truncate any trailing non-LF partial write before appending.
	if st.Size > 0 {
		newSize, err := recoverTornTail(fd, st.Size)
		if err != nil {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, 0, err
		}
		st.Size = newSize
	}

	activeGen := uint64(1)
	if st.Size > 0 {
		lastRec, ok, lErr := readLastCompleteDropRecord(fd, st.Size)
		if lErr != nil || !ok || lastRec.Gen == 0 {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, "active log tail is corrupt", lErr)
		}
		if backupGen > 0 && lastRec.Gen <= backupGen {
			_ = unix.Close(fd)
			return -1, unix.Stat_t{}, 0, NewError(CodeStorageError, fmt.Sprintf("active generation %d is not newer than backup generation %d", lastRec.Gen, backupGen), nil)
		}
		activeGen = lastRec.Gen
	} else if backupGen > 0 {
		activeGen = backupGen + 1
	}
	return fd, st, activeGen, nil
}

func recoverTornTail(fd int, size int64) (int64, error) {
	win := size
	if win > MaxTailInspectBytes {
		win = MaxTailInspectBytes
	}
	buf := make([]byte, win)
	startOff := size - win
	if _, err := readFullAt(fd, buf, startOff); err != nil {
		return 0, NewError(CodeStorageError, "read active tail", err)
	}
	if buf[len(buf)-1] == '\n' {
		return size, nil
	}
	lastNL := bytes.LastIndexByte(buf, '\n')
	var truncTo int64
	if lastNL >= 0 {
		tornLen := len(buf) - (lastNL + 1)
		if tornLen > MaxRecordBytes {
			return 0, NewError(CodeStorageError, fmt.Sprintf("trailing non-LF fragment (%d B) exceeds max record size", tornLen), nil)
		}
		truncTo = startOff + int64(lastNL+1)
	} else {
		if size > MaxRecordBytes {
			return 0, NewError(CodeStorageError, fmt.Sprintf("no newline found in last %d bytes of active log", win), nil)
		}
		truncTo = 0
	}
	if err := unix.Ftruncate(fd, truncTo); err != nil {
		return 0, NewError(CodeStorageError, "truncate torn tail", err)
	}
	if err := unix.Fsync(fd); err != nil {
		return 0, NewError(CodeStorageError, "fsync after torn tail truncate", err)
	}
	return truncTo, nil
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
	if w.targetGID >= 0 && int(fst.Gid) != w.targetGID {
		return NewError(CodeUnsafePermissions, "active log gid changed externally before write", nil)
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

	// Atomic RENAME_SWAP rotation.
	if expectedGen != w.activeGen+1 {
		return false, false, NewError(CodeStorageError, fmt.Sprintf("rotating append gen=%d, want %d", expectedGen, w.activeGen+1), nil)
	}
	// Re-verify BackupLogName custody and StageLogName absence before staging.
	if _, err := inspectExistingLeaf(w.dirFD, BackupLogName, w.euid, w.targetGID, []uint16{0o640}, w.maxBytes, SchemaPFDropsV1); err != nil {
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
	if err := fullSync(stageFD); err != nil {
		return abortPreSwap(NewError(CodeStorageError, "F_FULLFSYNC rotation stage", err))
	}
	if err := fullSync(w.activeFD); err != nil {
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

	// Step 6: Directory sync for power-loss durability.
	if err := fullSync(w.dirFD); err != nil {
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

	// Re-verify HealthFileName (if present) and HealthStageName (must be absent) before staging.
	if _, err := inspectExistingLeaf(w.dirFD, HealthFileName, w.euid, w.targetGID, []uint16{0o640}, MaxHealthBytes, SchemaPFHealthV1); err != nil {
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
	if targetGID >= 0 {
		if err := unix.Fchown(fd, int(euid), targetGID); err != nil {
			return NewError(CodeUnsafePermissions, fmt.Sprintf("fchown %d:%d", euid, targetGID), err)
		}
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("fchmod %#o", mode), err)
	}
	return nil
}

// fullSync uses Darwin F_FULLFSYNC for real power-loss barrier semantics on APFS,
// falling back to Fsync only if the underlying mount returns ENOTSUP/EINVAL.
func fullSync(fd int) error {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_FULLFSYNC, 0)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) {
		return unix.Fsync(fd)
	}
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

func readFirstDropRecord(fd int) (DropRecord, bool, error) {
	buf := make([]byte, MaxTailInspectBytes)
	n, err := readFullAt(fd, buf, 0)
	if err != nil {
		return DropRecord{}, false, err
	}
	if n == 0 {
		return DropRecord{}, false, nil
	}
	buf = buf[:n]
	nl := bytes.IndexByte(buf, '\n')
	if nl <= 0 {
		return DropRecord{}, false, errors.New("missing newline in first record")
	}
	var rec DropRecord
	if err := json.Unmarshal(buf[:nl], &rec); err != nil {
		return DropRecord{}, false, err
	}
	return rec, true, nil
}

func readLastCompleteDropRecord(fd int, size int64) (DropRecord, bool, error) {
	if size <= 0 {
		return DropRecord{}, false, nil
	}
	win := size
	if win > MaxTailInspectBytes {
		win = MaxTailInspectBytes
	}
	buf := make([]byte, win)
	n, err := readFullAt(fd, buf, size-win)
	if err != nil {
		return DropRecord{}, false, err
	}
	buf = buf[:n]
	end := bytes.LastIndexByte(buf, '\n')
	if end <= 0 {
		return DropRecord{}, false, errors.New("no complete JSONL record in tail")
	}
	prev := bytes.LastIndexByte(buf[:end], '\n')
	if prev < 0 && size > win {
		return DropRecord{}, false, errors.New("last JSONL record exceeds tail inspect window")
	}
	line := buf[prev+1 : end]
	var rec DropRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return DropRecord{}, false, err
	}
	return rec, true, nil
}

func isTornFirstDropPrefix(fd int, size int64) bool {
	if size <= 0 || size > MaxRecordBytes {
		return false
	}
	buf := make([]byte, size)
	n, err := readFullAt(fd, buf, 0)
	if err != nil || int64(n) != size {
		return false
	}
	if bytes.IndexByte(buf, '\n') >= 0 {
		return false
	}
	const wantPrefix = `{"schema":"` + SchemaPFDropsV1 + `",`
	s := string(buf)
	if len(s) < len(wantPrefix) {
		return strings.HasPrefix(wantPrefix, s)
	}
	return strings.HasPrefix(s, wantPrefix)
}
