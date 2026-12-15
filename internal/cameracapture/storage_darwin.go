//go:build darwin

package cameracapture

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type DirStore struct {
	OutDir   string
	outFD    int
	lockFD   int
	framesFD int
	tmpFD    int
	locked   bool
}

func (s *DirStore) OutFD() int { return s.outFD }

func (s *DirStore) Close() {
	if s == nil {
		return
	}
	if s.tmpFD >= 0 {
		_ = unix.Close(s.tmpFD)
		s.tmpFD = -1
	}
	if s.framesFD >= 0 {
		_ = unix.Close(s.framesFD)
		s.framesFD = -1
	}
	if s.lockFD >= 0 {
		_ = unix.Close(s.lockFD)
		s.lockFD = -1
		s.locked = false
	}
	if s.outFD >= 0 {
		_ = unix.Close(s.outFD)
		s.outFD = -1
	}
}

func isDangerousRoot(cleanPath string) bool {
	if cleanPath == "" || cleanPath == "/" {
		return true
	}
	home, _ := os.UserHomeDir()
	exactForbidden := []string{
		"/",
		"/tmp",
		"/var",
		"/private",
		"/private/tmp",
		"/private/var",
		"/private/var/folders",
		"/Users",
		"/Volumes",
		"/System",
		"/Library",
		"/Applications",
		"/bin",
		"/sbin",
		"/usr",
		"/etc",
		"/dev",
		"/private/etc",
	}
	if home != "" {
		exactForbidden = append(exactForbidden, filepath.Clean(home))
	}
	for _, f := range exactForbidden {
		if cleanPath == f {
			return true
		}
	}
	prefixForbidden := []string{
		"/System/",
		"/Library/",
		"/Applications/",
		"/bin/",
		"/sbin/",
		"/usr/",
		"/etc/",
		"/dev/",
		"/private/etc/",
	}
	for _, p := range prefixForbidden {
		if strings.HasPrefix(cleanPath, p) {
			return true
		}
	}
	// Reject /Volumes/<vol> mount roots themselves.
	if strings.HasPrefix(cleanPath, "/Volumes/") {
		rest := strings.TrimPrefix(cleanPath, "/Volumes/")
		if !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}

// expandTrustedSystemPrefix expands ONLY macOS root-owned /tmp -> /private/tmp
// and /var -> /private/var symlinks after verifying via Lstat(Uid==0) + Readlink.
func expandTrustedSystemPrefix(cleanPath string) (string, error) {
	type alias struct {
		prefix   string
		expected string
		canon    string
	}
	aliases := []alias{
		{prefix: "/tmp", expected: "private/tmp", canon: "/private/tmp"},
		{prefix: "/var", expected: "private/var", canon: "/private/var"},
	}
	for _, a := range aliases {
		if cleanPath == a.prefix || strings.HasPrefix(cleanPath, a.prefix+"/") {
			var st unix.Stat_t
			if err := unix.Lstat(a.prefix, &st); err != nil {
				return "", NewError(CodeInvalidOutDir, fmt.Sprintf("cannot lstat %s", a.prefix), err)
			}
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				if st.Uid != 0 {
					return "", NewError(CodeUnsafePath, fmt.Sprintf("system prefix %s is non-root symlink", a.prefix), nil)
				}
				target, err := os.Readlink(a.prefix)
				if err != nil {
					return "", NewError(CodeUnsafePath, fmt.Sprintf("cannot readlink %s", a.prefix), err)
				}
				if target != a.expected && target != a.canon {
					return "", NewError(CodeUnsafePath, fmt.Sprintf("unexpected symlink target %q for %s", target, a.prefix), nil)
				}
				return a.canon + strings.TrimPrefix(cleanPath, a.prefix), nil
			}
			return cleanPath, nil
		}
	}
	return cleanPath, nil
}

// CanonicalizeOutDir validates --out-dir cleanly BEFORE owned-FD traversal:
// refuses dangerous roots, rejects --out-dir itself being a symlink, expands
// only verified root-owned /tmp and /var prefixes, and revalidates exclusions.
func CanonicalizeOutDir(raw string) (string, error) {
	if err := ValidateCredentials(); err != nil {
		return "", err
	}
	if raw == "" || !filepath.IsAbs(raw) || filepath.Clean(raw) != raw {
		return "", NewError(CodeInvalidOutDir, "--out-dir must be a clean absolute path", nil)
	}
	if strings.ContainsAny(raw, "\x00\n\r") {
		return "", NewError(CodeInvalidOutDir, "--out-dir contains control characters", nil)
	}
	if isDangerousRoot(raw) {
		return "", NewError(CodeInvalidOutDir, fmt.Sprintf("refusing dangerous --out-dir %q", raw), nil)
	}
	var leafSt unix.Stat_t
	if err := unix.Lstat(raw, &leafSt); err == nil {
		if leafSt.Mode&unix.S_IFMT == unix.S_IFLNK {
			return "", NewError(CodeUnsafePath, fmt.Sprintf("--out-dir %q must not be a symlink", raw), nil)
		}
	}
	expanded, err := expandTrustedSystemPrefix(raw)
	if err != nil {
		return "", err
	}
	expanded = filepath.Clean(expanded)
	if isDangerousRoot(expanded) {
		return "", NewError(CodeInvalidOutDir, fmt.Sprintf("refusing dangerous canonical --out-dir %q", expanded), nil)
	}
	return expanded, nil
}

func checkExactDirCustody(fd int, path string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("fstat %s", path), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return NewError(CodeUnsafePath, fmt.Sprintf("%s is not a directory", path), nil)
	}
	if st.Uid != uint32(os.Getuid()) {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s is not owned by current user", path), nil)
	}
	if st.Mode&0o7777 != 0o700 {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s mode %04o != 0700", path, st.Mode&0o7777), nil)
	}
	return nil
}

func checkExactFileCustody(st unix.Stat_t, name string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return NewError(CodeUnsafePath, fmt.Sprintf("%s is not a regular file", name), nil)
	}
	if st.Uid != uint32(os.Getuid()) {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s is not owned by current user", name), nil)
	}
	if st.Mode&0o7777 != 0o600 {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s mode %04o != 0600", name, st.Mode&0o7777), nil)
	}
	if st.Nlink != 1 {
		return NewError(CodeUnsafePath, fmt.Sprintf("%s has unexpected link count %d", name, st.Nlink), nil)
	}
	return nil
}

// walkAndOpenOutDir traverses EVERY path component from pinned "/" via
// Openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC). Missing components are
// created with 0700 ONLY when create == true (for user-owned leaf hierarchy).
func walkAndOpenOutDir(canonOutDir string, create bool) (int, error) {
	if !strings.HasPrefix(canonOutDir, "/") {
		return -1, NewError(CodeInvalidOutDir, "canonical path must be absolute", nil)
	}
	parts := strings.Split(strings.TrimPrefix(canonOutDir, "/"), "/")
	if len(parts) == 0 {
		return -1, NewError(CodeInvalidOutDir, "empty canonical path", nil)
	}

	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, NewError(CodeStorageError, "open root directory", err)
	}
	curPath := ""

	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(curFD)
			return -1, NewError(CodeInvalidOutDir, "invalid path component", nil)
		}
		curPath = curPath + "/" + part
		isLeaf := i == len(parts)-1
		nextFD, openErr := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		createdNow := false
		if openErr != nil {
			if errors.Is(openErr, unix.ELOOP) {
				_ = unix.Close(curFD)
				return -1, NewError(CodeUnsafePath, fmt.Sprintf("symlink ancestor or leaf refused at %s", curPath), openErr)
			}
			if errors.Is(openErr, unix.ENOTDIR) {
				_ = unix.Close(curFD)
				return -1, NewError(CodeUnsafePath, fmt.Sprintf("non-directory component at %s", curPath), openErr)
			}
			if errors.Is(openErr, unix.ENOENT) && create {
				// Only create inside an existing directory owned by current UID or /private/tmp.
				var parentSt unix.Stat_t
				if fErr := unix.Fstat(curFD, &parentSt); fErr != nil {
					_ = unix.Close(curFD)
					return -1, NewError(CodeStorageError, "fstat parent", fErr)
				}
				if mkErr := unix.Mkdirat(curFD, part, 0o700); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
					_ = unix.Close(curFD)
					return -1, NewError(CodeStorageError, fmt.Sprintf("mkdirat %s", curPath), mkErr)
				}
				createdNow = true
				nextFD, openErr = unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if openErr != nil {
					_ = unix.Close(curFD)
					if errors.Is(openErr, unix.ELOOP) {
						return -1, NewError(CodeUnsafePath, fmt.Sprintf("symlink race at %s", curPath), openErr)
					}
					return -1, NewError(CodeStorageError, fmt.Sprintf("openat %s", curPath), openErr)
				}
				if err := unix.Fchmod(nextFD, 0o700); err != nil {
					_ = unix.Close(nextFD)
					_ = unix.Close(curFD)
					return -1, NewError(CodeStorageError, fmt.Sprintf("fchmod 0700 %s", curPath), err)
				}
			} else {
				_ = unix.Close(curFD)
				if errors.Is(openErr, unix.ENOENT) {
					return -1, NewError(CodeSeriesNotFound, fmt.Sprintf("directory %s does not exist", curPath), openErr)
				}
				return -1, NewError(CodeStorageError, fmt.Sprintf("openat %s", curPath), openErr)
			}
		}
		_ = unix.Close(curFD)
		curFD = nextFD
		if isLeaf || createdNow {
			if err := checkExactDirCustody(curFD, curPath); err != nil {
				_ = unix.Close(curFD)
				return -1, err
			}
		}
	}
	return curFD, nil
}

// OpenRootAndLock opens ONLY the canonical output root and stable series.lock
// and acquires LOCK_EX|LOCK_NB BEFORE creating frames/, .tmp/, or writing state.
func OpenRootAndLock(rawOutDir string, create bool) (*DirStore, error) {
	canon, err := CanonicalizeOutDir(rawOutDir)
	if err != nil {
		return nil, err
	}
	outFD, err := walkAndOpenOutDir(canon, create)
	if err != nil {
		return nil, err
	}
	store := &DirStore{
		OutDir:   canon,
		outFD:    outFD,
		lockFD:   -1,
		framesFD: -1,
		tmpFD:    -1,
	}

	// Open or create stable, non-inherited series.lock (NEVER unlinked).
	lockFD, created, err := openLockFile(outFD)
	if err != nil {
		store.Close()
		return nil, err
	}
	store.lockFD = lockFD
	if created {
		if err := unix.Fchmod(lockFD, 0o600); err != nil {
			store.Close()
			return nil, NewError(CodeStorageError, "fchmod series.lock", err)
		}
		_ = unix.Fsync(outFD)
	}
	var st unix.Stat_t
	if err := unix.Fstat(lockFD, &st); err != nil {
		store.Close()
		return nil, NewError(CodeStorageError, "fstat series.lock", err)
	}
	if err := checkExactFileCustody(st, "series.lock"); err != nil {
		store.Close()
		return nil, err
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		store.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, NewError(CodeSeriesAlreadyRunning, "series.lock is held by an active capture or series", nil)
		}
		return nil, NewError(CodeStorageError, "flock series.lock", err)
	}
	store.locked = true
	return store, nil
}

func openLockFile(outFD int) (fd int, created bool, err error) {
	fd, err = unix.Openat(outFD, "series.lock", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err == nil {
		return fd, true, nil
	}
	if !errors.Is(err, unix.EEXIST) {
		if errors.Is(err, unix.ELOOP) {
			return -1, false, NewError(CodeUnsafePath, "series.lock must not be a symlink", err)
		}
		return -1, false, NewError(CodeStorageError, "open series.lock", err)
	}
	fd, err = unix.Openat(outFD, "series.lock", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, false, NewError(CodeUnsafePath, "series.lock must not be a symlink", err)
		}
		return -1, false, NewError(CodeStorageError, "open existing series.lock", err)
	}
	return fd, false, nil
}

// OpenRootReadOnly opens an existing canonical output directory without creating
// subdirectories or mutating files (used by series status / series stop).
func OpenRootReadOnly(rawOutDir string) (*DirStore, error) {
	canon, err := CanonicalizeOutDir(rawOutDir)
	if err != nil {
		return nil, err
	}
	outFD, err := walkAndOpenOutDir(canon, false)
	if err != nil {
		return nil, err
	}
	return &DirStore{
		OutDir:   canon,
		outFD:    outFD,
		lockFD:   -1,
		framesFD: -1,
		tmpFD:    -1,
	}, nil
}

// ProbeLock checks whether series.lock is currently held by another process
// without holding the lock across return. Returns held=true if locked elsewhere.
func (s *DirStore) ProbeLock() (held bool, err error) {
	fd, err := unix.Openat(s.outFD, "series.lock", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return false, NewError(CodeUnsafePath, "series.lock must not be a symlink", err)
		}
		return false, NewError(CodeStorageError, "open series.lock for probe", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, NewError(CodeStorageError, "fstat series.lock", err)
	}
	if err := checkExactFileCustody(st, "series.lock"); err != nil {
		return false, err
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return true, nil
		}
		return false, NewError(CodeStorageError, "probe flock series.lock", err)
	}
	_ = unix.Flock(fd, unix.LOCK_UN)
	return false, nil
}

func openOwnedSubdir(parentFD int, name string) (int, error) {
	created := false
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, NewError(CodeUnsafePath, fmt.Sprintf("%s must not be a symlink", name), err)
		}
		if !errors.Is(err, unix.ENOENT) {
			return -1, NewError(CodeStorageError, fmt.Sprintf("openat %s", name), err)
		}
		if mkErr := unix.Mkdirat(parentFD, name, 0o700); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return -1, NewError(CodeStorageError, fmt.Sprintf("mkdirat %s", name), mkErr)
		}
		created = true
		fd, err = unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return -1, NewError(CodeUnsafePath, fmt.Sprintf("symlink race at %s", name), err)
			}
			return -1, NewError(CodeStorageError, fmt.Sprintf("openat created %s", name), err)
		}
		if err := unix.Fchmod(fd, 0o700); err != nil {
			_ = unix.Close(fd)
			return -1, NewError(CodeStorageError, fmt.Sprintf("fchmod 0700 %s", name), err)
		}
	}
	if err := checkExactDirCustody(fd, name); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if created {
		_ = unix.Fsync(parentFD)
	}
	return fd, nil
}

// InitSubdirsAndReconcile MUST only be called while holding series.lock.
// It initializes frames/ and .tmp/ (0700) and reconciles interrupted writes:
//  1. Removes all leftover files in .tmp/ (dropping any crashed Linkat Nlink==2 alias to 1).
//  2. Removes incomplete half-pairs and uncommitted complete pairs strictly newer than latest.json.
//  3. Finishes interrupted over-cap pruning against ret while preserving committed latest.json.
func (s *DirStore) InitSubdirsAndReconcile(ret RetentionConfig) error {
	if !s.locked {
		return NewError(CodeStorageError, "InitSubdirsAndReconcile requires series.lock", nil)
	}
	if s.framesFD < 0 {
		fd, err := openOwnedSubdir(s.outFD, "frames")
		if err != nil {
			return err
		}
		s.framesFD = fd
	}
	if s.tmpFD < 0 {
		fd, err := openOwnedSubdir(s.outFD, ".tmp")
		if err != nil {
			return err
		}
		s.tmpFD = fd
	}
	return s.Reconcile(ret)
}

func readDirNamesFromFD(dirFD int) ([]string, error) {
	dupFD, err := unix.Openat(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), "dir")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	return names, nil
}

type framePair struct {
	seriesID     string
	seq          int64
	idTime       time.Time
	fullName     string
	previewName  string
	fullBytes    int64
	previewBytes int64
	mtimeNano    int64
	hasFull      bool
	hasPreview   bool
}

func (p framePair) totalBytes() int64 { return p.fullBytes + p.previewBytes }

func (p framePair) complete() bool { return p.hasFull && p.hasPreview }

func compareFramePairs(a, b framePair) int {
	if !a.idTime.Equal(b.idTime) {
		if a.idTime.Before(b.idTime) {
			return -1
		}
		return 1
	}
	if a.seriesID == b.seriesID {
		if a.seq < b.seq {
			return -1
		}
		if a.seq > b.seq {
			return 1
		}
		return 0
	}
	if a.mtimeNano != b.mtimeNano {
		if a.mtimeNano < b.mtimeNano {
			return -1
		}
		return 1
	}
	return strings.Compare(a.seriesID, b.seriesID)
}

func (s *DirStore) scanFramePairs() ([]framePair, error) {
	names, err := readDirNamesFromFD(s.framesFD)
	if err != nil {
		return nil, NewError(CodeStorageError, "readdir frames", err)
	}
	type key struct {
		sid string
		seq int64
	}
	byKey := map[key]*framePair{}
	for _, name := range names {
		m := frameFilePattern.FindStringSubmatch(name)
		if m == nil {
			// Never touch unrecognized files in frames/.
			continue
		}
		sid := m[1]
		seq, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil || seq <= 0 {
			continue
		}
		kind := m[3]
		var st unix.Stat_t
		if err := unix.Fstatat(s.framesFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Getuid()) {
			continue
		}
		k := key{sid: sid, seq: seq}
		p := byKey[k]
		if p == nil {
			idT, _ := ParseSeriesIDTime(sid)
			p = &framePair{seriesID: sid, seq: seq, idTime: idT}
			byKey[k] = p
		}
		mt := st.Mtim.Nano()
		if mt > p.mtimeNano {
			p.mtimeNano = mt
		}
		if kind == "full" {
			p.fullName = name
			p.fullBytes = st.Size
			p.hasFull = true
		} else {
			p.previewName = name
			p.previewBytes = st.Size
			p.hasPreview = true
		}
	}
	out := make([]framePair, 0, len(byKey))
	for _, p := range byKey {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		return compareFramePairs(out[i], out[j]) < 0
	})
	return out, nil
}

func (s *DirStore) Reconcile(ret RetentionConfig) error {
	// 1. Clean all regular/temporary files in .tmp/ first so any crashed
	// Linkat-before-Unlinkat alias drops frames/* back to Nlink==1.
	tmpNames, err := readDirNamesFromFD(s.tmpFD)
	if err != nil {
		return NewError(CodeStorageError, "readdir .tmp", err)
	}
	tmpChanged := false
	for _, name := range tmpNames {
		var st unix.Stat_t
		if err := unix.Fstatat(s.tmpFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == uint32(os.Getuid()) {
			_ = unix.Unlinkat(s.tmpFD, name, 0)
			tmpChanged = true
		}
	}
	if tmpChanged {
		_ = unix.Fsync(s.tmpFD)
	}

	// 2. Load committed latest.json and optional series.json.
	latest, latestErr := s.ReadLatest()
	if latestErr != nil && !errors.Is(latestErr, os.ErrNotExist) {
		var ce *Error
		if errors.As(latestErr, &ce) && (ce.Code == CodeUnsafePath || ce.Code == CodeUnsafePermissions) {
			return latestErr
		}
		latest = nil
	}
	prevSeries, _ := s.ReadSeries()

	// 3. Reconcile incomplete half-pairs and uncommitted newer pairs in frames/.
	pairs, err := s.scanFramePairs()
	if err != nil {
		return err
	}
	framesChanged := false
	var committed []framePair
	for _, p := range pairs {
		isLatest := latest != nil && p.seriesID == latest.SeriesID && p.seq == latest.Seq
		if !p.complete() {
			if isLatest {
				continue
			}
			if p.hasFull {
				_ = unix.Unlinkat(s.framesFD, p.fullName, 0)
				framesChanged = true
			}
			if p.hasPreview {
				_ = unix.Unlinkat(s.framesFD, p.previewName, 0)
				framesChanged = true
			}
			continue
		}
		// Detect complete pair written before crash prior to latest.json commit.
		uncommitted := false
		if latest == nil {
			uncommitted = true
		} else if p.seriesID == latest.SeriesID && p.seq > latest.Seq {
			uncommitted = true
		} else if prevSeries != nil && p.seriesID == prevSeries.SeriesID && p.seriesID != latest.SeriesID && p.seq > prevSeries.LastSeq {
			uncommitted = true
		} else if strings.HasPrefix(p.seriesID, "snap-") && p.seriesID != latest.SeriesID {
			if latestT, ok := ParseSeriesIDTime(latest.SeriesID); ok && p.idTime.After(latestT) {
				uncommitted = true
			}
		}
		if uncommitted && !isLatest {
			_ = unix.Unlinkat(s.framesFD, p.fullName, 0)
			_ = unix.Unlinkat(s.framesFD, p.previewName, 0)
			framesChanged = true
			continue
		}
		committed = append(committed, p)
	}

	// 4. Finish interrupted over-cap pruning while preserving committed latest.json
	// and newest min_retain complete pairs globally.
	if ret.MinRetain >= 1 && ret.MaxFrames >= ret.MinRetain && ret.MaxBytes >= MinMaxBytes {
		protectSID := ""
		var protectSeq int64
		if latest != nil {
			protectSID = latest.SeriesID
			protectSeq = latest.Seq
		}
		plan := planRetention(committed, nil, ret, protectSID, protectSeq)
		for _, del := range plan.toDelete {
			_ = unix.Unlinkat(s.framesFD, del.fullName, 0)
			_ = unix.Unlinkat(s.framesFD, del.previewName, 0)
			framesChanged = true
		}
	}
	if framesChanged {
		_ = unix.Fsync(s.framesFD)
	}
	return nil
}

type retentionPlan struct {
	toDelete       []framePair
	retainedCount  int
	retainedBytes  int64
	retainedMinSeq int64
	warning        string
}

func planRetention(existing []framePair, adding *framePair, ret RetentionConfig, protectSID string, protectSeq int64) retentionPlan {
	all := make([]framePair, 0, len(existing)+1)
	for _, p := range existing {
		if p.complete() {
			all = append(all, p)
		}
	}
	if adding != nil {
		all = append(all, *adding)
	}
	sort.Slice(all, func(i, j int) bool {
		return compareFramePairs(all[i], all[j]) < 0
	})

	totalPairs := len(all)
	var totalBytes int64
	for _, p := range all {
		totalBytes += p.totalBytes()
	}

	deleted := make([]bool, len(all))
	var toDelete []framePair
	for i := 0; i < len(all); i++ {
		if totalPairs <= ret.MaxFrames && totalBytes <= ret.MaxBytes {
			break
		}
		if totalPairs <= ret.MinRetain {
			break
		}
		p := all[i]
		if p.seriesID == protectSID && p.seq == protectSeq {
			continue
		}
		deleted[i] = true
		toDelete = append(toDelete, p)
		totalPairs--
		totalBytes -= p.totalBytes()
	}

	var minSeq int64
	for i, p := range all {
		if deleted[i] {
			continue
		}
		if p.seriesID == protectSID {
			if minSeq == 0 || p.seq < minSeq {
				minSeq = p.seq
			}
		}
	}
	if minSeq == 0 && protectSeq > 0 {
		minSeq = protectSeq
	}

	warning := ""
	if totalBytes > ret.MaxBytes {
		warning = RetentionWarningMinRetainExceedsMaxBytes
	}
	return retentionPlan{
		toDelete:       toDelete,
		retainedCount:  totalPairs,
		retainedBytes:  totalBytes,
		retainedMinSeq: minSeq,
		warning:        warning,
	}
}

func randomTempName(prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf(".%s-%s", prefix, hex.EncodeToString(buf[:])), nil
}

func (s *DirStore) writeTempFile(prefix string, data []byte) (string, error) {
	name, err := randomTempName(prefix)
	if err != nil {
		return "", NewError(CodeStorageError, "generate temp filename", err)
	}
	fd, err := unix.Openat(s.tmpFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", NewError(CodeStorageError, "create temp file", err)
	}
	f := os.NewFile(uintptr(fd), name)
	cleanup := true
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(s.tmpFD, name, 0)
		}
	}()
	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = f.Close()
		return "", NewError(CodeStorageError, "fchmod temp file", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", NewError(CodeStorageError, "write temp file", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", NewError(CodeStorageError, "fsync temp file", err)
	}
	if err := f.Close(); err != nil {
		return "", NewError(CodeStorageError, "close temp file", err)
	}
	cleanup = false
	return name, nil
}

func checkOptionalExistingManifestLeaf(outFD int, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(outFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return NewError(CodeStorageError, fmt.Sprintf("fstatat %s", name), err)
	}
	return checkExactFileCustody(st, name)
}

func (s *DirStore) WriteAtomicJSON(name string, v any) error {
	if !s.locked {
		return NewError(CodeStorageError, "WriteAtomicJSON requires series.lock", nil)
	}
	if err := checkOptionalExistingManifestLeaf(s.outFD, name); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("marshal %s", name), err)
	}
	data = append(data, '\n')
	tmpName, err := s.writeTempFile("manifest", data)
	if err != nil {
		return err
	}
	if err := unix.Renameat(s.tmpFD, tmpName, s.outFD, name); err != nil {
		_ = unix.Unlinkat(s.tmpFD, tmpName, 0)
		return NewError(CodeStorageError, fmt.Sprintf("renameat %s", name), err)
	}
	if err := unix.Fsync(s.outFD); err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("fsync out dir after %s", name), err)
	}
	return nil
}

func (s *DirStore) readOwnedJSON(name string, dst any) error {
	fd, err := unix.Openat(s.outFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return NewError(CodeUnsafePath, fmt.Sprintf("%s must not be a symlink", name), err)
		}
		return NewError(CodeStorageError, fmt.Sprintf("open %s", name), err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("fstat %s", name), err)
	}
	if err := checkExactFileCustody(st, name); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("read %s", name), err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("decode %s", name), err)
	}
	return nil
}

func (s *DirStore) ReadLatest() (*LatestManifest, error) {
	var m LatestManifest
	if err := s.readOwnedJSON("latest.json", &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *DirStore) ReadSeries() (*SeriesManifest, error) {
	var m SeriesManifest
	if err := s.readOwnedJSON("series.json", &m); err != nil {
		return nil, err
	}
	return &m, nil
}

type PublishResult struct {
	Latest   LatestManifest
	Pruned   int64
	Warning  string
}

// PlanAndPublishFramePair runs the unified retention planner BEFORE commit,
// refuses --strict-max-bytes overflow prior to writing, exclusively links both
// JPEGs into frames/ via Linkat+Unlinkat, fsyncs frames/, publishes latest.json
// LAST, and executes excess oldest-pair pruning.
func (s *DirStore) PlanAndPublishFramePair(
	ret RetentionConfig,
	seriesID string,
	seq int64,
	ts time.Time,
	fullJPEG []byte,
	previewJPEG []byte,
	meta LatestManifest,
) (PublishResult, error) {
	var out PublishResult
	if !s.locked {
		return out, NewError(CodeStorageError, "publish requires series.lock", nil)
	}
	fullName := fmt.Sprintf("%s-%06d-full.jpg", seriesID, seq)
	previewName := fmt.Sprintf("%s-%06d-preview.jpg", seriesID, seq)
	idT, _ := ParseSeriesIDTime(seriesID)
	adding := framePair{
		seriesID:     seriesID,
		seq:          seq,
		idTime:       idT,
		fullName:     fullName,
		previewName:  previewName,
		fullBytes:    int64(len(fullJPEG)),
		previewBytes: int64(len(previewJPEG)),
		mtimeNano:    ts.UTC().UnixNano(),
		hasFull:      true,
		hasPreview:   true,
	}

	existing, err := s.scanFramePairs()
	if err != nil {
		return out, err
	}
	plan := planRetention(existing, &adding, ret, seriesID, seq)
	if ret.StrictMaxBytes && plan.retainedBytes > ret.MaxBytes {
		return out, NewError(CodeMaxBytesExceeded, fmt.Sprintf("projected retained bytes (%d) exceed --max-bytes (%d) under --strict-max-bytes", plan.retainedBytes, ret.MaxBytes), nil)
	}

	tmpFull, err := s.writeTempFile("full", fullJPEG)
	if err != nil {
		return out, err
	}
	tmpPreview, err := s.writeTempFile("prev", previewJPEG)
	if err != nil {
		_ = unix.Unlinkat(s.tmpFD, tmpFull, 0)
		return out, err
	}

	// Exclusive publication into frames/ via Linkat (atomically fails EEXIST, never overwrites).
	if err := unix.Linkat(s.tmpFD, tmpFull, s.framesFD, fullName, 0); err != nil {
		_ = unix.Unlinkat(s.tmpFD, tmpFull, 0)
		_ = unix.Unlinkat(s.tmpFD, tmpPreview, 0)
		return out, NewError(CodeStorageError, fmt.Sprintf("exclusive linkat %s", fullName), err)
	}
	if err := unix.Linkat(s.tmpFD, tmpPreview, s.framesFD, previewName, 0); err != nil {
		_ = unix.Unlinkat(s.framesFD, fullName, 0)
		_ = unix.Unlinkat(s.tmpFD, tmpFull, 0)
		_ = unix.Unlinkat(s.tmpFD, tmpPreview, 0)
		return out, NewError(CodeStorageError, fmt.Sprintf("exclusive linkat %s", previewName), err)
	}
	_ = unix.Unlinkat(s.tmpFD, tmpFull, 0)
	_ = unix.Unlinkat(s.tmpFD, tmpPreview, 0)
	if err := unix.Fsync(s.framesFD); err != nil {
		return out, NewError(CodeStorageError, "fsync frames dir", err)
	}

	meta.Schema = SchemaLatest
	meta.SeriesID = seriesID
	meta.Seq = seq
	meta.TS = ts.UTC().Format(time.RFC3339Nano)
	meta.FullPath = filepath.Join(s.OutDir, "frames", fullName)
	meta.PreviewPath = filepath.Join(s.OutDir, "frames", previewName)
	meta.FullBytes = int64(len(fullJPEG))
	meta.PreviewBytes = int64(len(previewJPEG))
	meta.RetainedMinSeq = plan.retainedMinSeq
	meta.RetainedCount = plan.retainedCount
	meta.RetainedBytes = plan.retainedBytes
	meta.RetentionWarning = plan.warning

	// Publish latest.json LAST after frame pair is durable on disk.
	if err := s.WriteAtomicJSON("latest.json", meta); err != nil {
		return out, err
	}

	// Prune oldest excess pairs after latest.json commits.
	var pruned int64
	if len(plan.toDelete) > 0 {
		for _, del := range plan.toDelete {
			_ = unix.Unlinkat(s.framesFD, del.fullName, 0)
			_ = unix.Unlinkat(s.framesFD, del.previewName, 0)
			pruned++
		}
		_ = unix.Fsync(s.framesFD)
	}

	out.Latest = meta
	out.Pruned = pruned
	out.Warning = plan.warning
	return out, nil
}
