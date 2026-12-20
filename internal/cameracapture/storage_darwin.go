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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var provenTempPattern = regexp.MustCompile(`^\.(full|prev|diff|manifest)-[0-9a-f]{16}$`)

// Test-only white-box fault/clock hooks (always nil in production binaries).
var (
	afterStageManifestForTest  func()
	afterRenameLatestForTest   func(name string) error
	beforePruneUnlinkForTest   func(name string) error
	rollbackFailForTest        func() error
	nowForDeadlineCheckForTest func() time.Time
)

func deadlineNow() time.Time {
	if nowForDeadlineCheckForTest != nil {
		return nowForDeadlineCheckForTest()
	}
	return time.Now()
}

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

func checkIntermediateDir(fd int, path string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return NewError(CodeStorageError, fmt.Sprintf("fstat %s", path), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return NewError(CodeUnsafePath, fmt.Sprintf("%s is not a directory", path), nil)
	}
	return nil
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
// Openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC), fstat-verifying every
// intermediate directory and distinguishing newly created dirs from EEXIST.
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
	if err := checkIntermediateDir(curFD, "/"); err != nil {
		_ = unix.Close(curFD)
		return -1, err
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
				mkErr := unix.Mkdirat(curFD, part, 0o700)
				if mkErr == nil {
					createdNow = true
				} else if !errors.Is(mkErr, unix.EEXIST) {
					_ = unix.Close(curFD)
					return -1, NewError(CodeStorageError, fmt.Sprintf("mkdirat %s", curPath), mkErr)
				}
				nextFD, openErr = unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if openErr != nil {
					_ = unix.Close(curFD)
					if errors.Is(openErr, unix.ELOOP) {
						return -1, NewError(CodeUnsafePath, fmt.Sprintf("symlink race at %s", curPath), openErr)
					}
					return -1, NewError(CodeStorageError, fmt.Sprintf("openat %s", curPath), openErr)
				}
				// Apply Fchmod ONLY when our Mkdirat actually created the directory.
				if createdNow {
					if err := unix.Fchmod(nextFD, 0o700); err != nil {
						_ = unix.Close(nextFD)
						_ = unix.Close(curFD)
						return -1, NewError(CodeStorageError, fmt.Sprintf("fchmod 0700 %s", curPath), err)
					}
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
		} else {
			if err := checkIntermediateDir(curFD, curPath); err != nil {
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
		if err := unix.Fsync(outFD); err != nil {
			store.Close()
			return nil, NewError(CodeStorageError, "fsync out dir after series.lock", err)
		}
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
	var st unix.Stat_t
	if sErr := unix.Fstatat(outFD, "series.lock", &st, unix.AT_SYMLINK_NOFOLLOW); sErr != nil {
		return -1, false, NewError(CodeStorageError, "fstatat series.lock", sErr)
	}
	if cErr := checkExactFileCustody(st, "series.lock"); cErr != nil {
		return -1, false, cErr
	}
	fd, err = unix.Openat(outFD, "series.lock", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, false, NewError(CodeUnsafePath, "series.lock must not be a symlink", err)
		}
		return -1, false, NewError(CodeStorageError, "open existing series.lock", err)
	}
	return fd, false, nil
}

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

func (s *DirStore) ProbeLock() (held bool, err error) {
	var st unix.Stat_t
	if err := unix.Fstatat(s.outFD, "series.lock", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, NewError(CodeStorageError, "fstatat series.lock", err)
	}
	if err := checkExactFileCustody(st, "series.lock"); err != nil {
		return false, err
	}
	fd, err := unix.Openat(s.outFD, "series.lock", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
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
	var fSt unix.Stat_t
	if err := unix.Fstat(fd, &fSt); err != nil {
		return false, NewError(CodeStorageError, "fstat series.lock", err)
	}
	if err := checkExactFileCustody(fSt, "series.lock"); err != nil {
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

func (s *DirStore) ProbeControlSocket() (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(s.outFD, controlSockName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, NewError(CodeStorageError, "fstatat control.sock", err)
	}
	if err := checkExactSocketCustody(st, controlSockName); err != nil {
		return false, err
	}
	return true, nil
}

func (s *DirStore) HasControlSocket() bool {
	ok, err := s.ProbeControlSocket()
	return err == nil && ok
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
		mkErr := unix.Mkdirat(parentFD, name, 0o700)
		if mkErr == nil {
			created = true
		} else if !errors.Is(mkErr, unix.EEXIST) {
			return -1, NewError(CodeStorageError, fmt.Sprintf("mkdirat %s", name), mkErr)
		}
		fd, err = unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return -1, NewError(CodeUnsafePath, fmt.Sprintf("symlink race at %s", name), err)
			}
			return -1, NewError(CodeStorageError, fmt.Sprintf("openat created %s", name), err)
		}
		if created {
			if err := unix.Fchmod(fd, 0o700); err != nil {
				_ = unix.Close(fd)
				return -1, NewError(CodeStorageError, fmt.Sprintf("fchmod 0700 %s", name), err)
			}
		}
	}
	if err := checkExactDirCustody(fd, name); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if created {
		if err := unix.Fsync(parentFD); err != nil {
			_ = unix.Close(fd)
			return -1, NewError(CodeStorageError, fmt.Sprintf("fsync parent after %s", name), err)
		}
	}
	return fd, nil
}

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
	diffName     string
	fullBytes    int64
	previewBytes int64
	diffBytes    int64
	hasFull      bool
	hasPreview   bool
	hasDiff      bool
}

func (p framePair) totalBytes() int64 { return p.fullBytes + p.previewBytes + p.diffBytes }
func (p framePair) complete() bool    { return p.hasFull && p.hasPreview }

// compareFramePairs enforces ONE consistent, strictly transitive total order
// across all frame pairs: (idTime, seriesID, seq).
func compareFramePairs(a, b framePair) int {
	if !a.idTime.Equal(b.idTime) {
		if a.idTime.Before(b.idTime) {
			return -1
		}
		return 1
	}
	if cmp := strings.Compare(a.seriesID, b.seriesID); cmp != 0 {
		return cmp
	}
	if a.seq < b.seq {
		return -1
	}
	if a.seq > b.seq {
		return 1
	}
	return 0
}

func (s *DirStore) scanFramePairsStrict() ([]framePair, error) {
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
			// Preserve unrecognized operator files untouched.
			continue
		}
		sid := m[1]
		seq, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil || seq <= 0 || m[2] != fmt.Sprintf("%06d", seq) {
			// Require exact canonical %06d formatting so zero-padded aliases
			// like 0000002-diff.jpg never collapse onto 000002-diff.jpg.
			continue
		}
		kind := m[3]
		var st unix.Stat_t
		if err := unix.Fstatat(s.framesFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, NewError(CodeStorageError, fmt.Sprintf("fstatat frame %s", name), err)
		}
		if err := checkExactFileCustody(st, "frames/"+name); err != nil {
			return nil, err
		}
		k := key{sid: sid, seq: seq}
		p := byKey[k]
		if p == nil {
			idT, _ := ParseSeriesIDTime(sid)
			p = &framePair{seriesID: sid, seq: seq, idTime: idT}
			byKey[k] = p
		}
		switch kind {
		case "full":
			p.fullName = name
			p.fullBytes = st.Size
			p.hasFull = true
		case "preview":
			p.previewName = name
			p.previewBytes = st.Size
			p.hasPreview = true
		case "diff":
			p.diffName = name
			p.diffBytes = st.Size
			p.hasDiff = true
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

func unlinkIfExists(dirFD int, name string) (bool, error) {
	err := unix.Unlinkat(dirFD, name, 0)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return false, NewError(CodeStorageError, fmt.Sprintf("unlinkat %s", name), err)
}

func canonicalFramePairNames(seriesID string, seq int64) (string, string) {
	return fmt.Sprintf("%s-%06d-full.jpg", seriesID, seq), fmt.Sprintf("%s-%06d-preview.jpg", seriesID, seq)
}

func canonicalDiffOverlayName(seriesID string, seq int64) string {
	return fmt.Sprintf("%s-%06d-diff.jpg", seriesID, seq)
}

func isValidSeriesState(st SeriesState) bool {
	switch st {
	case StateStarting, StateRunning, StateStopping, StateStopped, StateCompleted, StateError:
		return true
	default:
		return false
	}
}

func validateLatestManifest(outDir string, m *LatestManifest) error {
	if m == nil {
		return NewError(CodeStorageError, "nil latest.json manifest", nil)
	}
	if m.Schema != SchemaLatest || !seriesIDPattern.MatchString(m.SeriesID) || m.Seq < 1 {
		return NewError(CodeStorageError, "latest.json failed schema/identity validation; refusing destructive recovery", nil)
	}
	wantFullName, wantPrevName := canonicalFramePairNames(m.SeriesID, m.Seq)
	wantFull := filepath.Join(outDir, "frames", wantFullName)
	wantPrev := filepath.Join(outDir, "frames", wantPrevName)
	if m.FullPath != wantFull || m.PreviewPath != wantPrev {
		return NewError(CodeStorageError, fmt.Sprintf("latest.json paths (%q, %q) do not match canonical pair for (%s, %d)", m.FullPath, m.PreviewPath, m.SeriesID, m.Seq), nil)
	}
	if m.DiffOverlayPath != "" {
		wantDiff := filepath.Join(outDir, "frames", canonicalDiffOverlayName(m.SeriesID, m.Seq))
		if m.DiffOverlayPath != wantDiff {
			return NewError(CodeStorageError, fmt.Sprintf("latest.json diff_overlay_path %q does not match canonical %q", m.DiffOverlayPath, wantDiff), nil)
		}
	}
	if m.DiffBBox != nil {
		b := m.DiffBBox
		if m.PreviewWidth <= 0 || m.PreviewWidth > MaxImageDimension || m.PreviewHeight <= 0 || m.PreviewHeight > MaxImageDimension {
			return NewError(CodeStorageError, fmt.Sprintf("latest.json diff_bbox requires bounded positive preview dimensions, got %dx%d", m.PreviewWidth, m.PreviewHeight), nil)
		}
		// Overflow-safe subtraction bounds check (never b.X+b.W).
		if b.X < 0 || b.X >= m.PreviewWidth || b.W <= 0 || b.W > m.PreviewWidth-b.X ||
			b.Y < 0 || b.Y >= m.PreviewHeight || b.H <= 0 || b.H > m.PreviewHeight-b.Y {
			return NewError(CodeStorageError, fmt.Sprintf("latest.json diff_bbox %+v out of preview bounds %dx%d", *b, m.PreviewWidth, m.PreviewHeight), nil)
		}
	}
	return nil
}

func isValidSeriesMode(mode SeriesMode) bool {
	switch mode {
	case "", ModePeriodic, ModeManual:
		return true
	default:
		return false
	}
}

func validateSeriesManifest(m *SeriesManifest) error {
	if m == nil {
		return NewError(CodeStorageError, "nil series.json manifest", nil)
	}
	if m.Schema != SchemaSeries || !seriesIDPattern.MatchString(m.SeriesID) || !isValidSeriesState(m.State) || !isValidSeriesMode(m.Mode) {
		return NewError(CodeStorageError, "series.json failed schema/identity/state/mode validation", nil)
	}
	return nil
}

func (s *DirStore) readOwnedJSONFromFD(dirFD int, name string, dst any) error {
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return os.ErrNotExist
			}
			return NewError(CodeStorageError, fmt.Sprintf("fstatat %s", name), err)
		}
		// On APFS, a concurrent atomic Renameat can briefly expose Nlink==0 at Fstatat;
		// retry if corroborated by a subsequent inode replacement, never relaxing mode/type/UID.
		if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == uint32(os.Getuid()) && st.Mode&0o7777 == 0o600 && st.Nlink == 0 {
			var curSt unix.Stat_t
			if curErr := unix.Fstatat(dirFD, name, &curSt, unix.AT_SYMLINK_NOFOLLOW); curErr == nil && (curSt.Dev != st.Dev || curSt.Ino != st.Ino) && attempt+1 < maxAttempts {
				continue
			}
		}
		// Reject non-regular files (e.g. FIFO, symlink, dir) BEFORE opening so reads never block.
		if err := checkExactFileCustody(st, name); err != nil {
			return err
		}
		fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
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
		var fSt unix.Stat_t
		if err := unix.Fstat(fd, &fSt); err != nil {
			_ = f.Close()
			return NewError(CodeStorageError, fmt.Sprintf("fstat %s", name), err)
		}
		// Check for benign concurrent atomic rename replacement BEFORE Nlink==1 failure:
		// a supervisor Renameat can replace name between Fstatat/Openat/Fstat, leaving
		// the opened old inode with Nlink==0 or a different (Dev, Ino) than st.
		if fSt.Dev != st.Dev || fSt.Ino != st.Ino {
			_ = f.Close()
			if attempt+1 < maxAttempts {
				continue
			}
			return NewError(CodeUnsafePath, fmt.Sprintf("%s identity changed during open", name), nil)
		}
		if fSt.Mode&unix.S_IFMT == unix.S_IFREG && fSt.Uid == uint32(os.Getuid()) && fSt.Mode&0o7777 == 0o600 && fSt.Nlink == 0 {
			var curSt unix.Stat_t
			curErr := unix.Fstatat(dirFD, name, &curSt, unix.AT_SYMLINK_NOFOLLOW)
			_ = f.Close()
			if curErr == nil && (curSt.Dev != fSt.Dev || curSt.Ino != fSt.Ino) && attempt+1 < maxAttempts {
				continue
			}
			return NewError(CodeUnsafePath, fmt.Sprintf("%s unlinked during read (Nlink=0)", name), nil)
		}
		if err := checkExactFileCustody(fSt, name); err != nil {
			_ = f.Close()
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(f, MaxManifestJSONBytes+1))
		_ = f.Close()
		if err != nil {
			return NewError(CodeStorageError, fmt.Sprintf("read %s", name), err)
		}
		if len(raw) > MaxManifestJSONBytes {
			return NewError(CodeStorageError, fmt.Sprintf("%s exceeds maximum JSON size (%d bytes)", name, MaxManifestJSONBytes), nil)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return NewError(CodeStorageError, fmt.Sprintf("decode %s", name), err)
		}
		return nil
	}
	return NewError(CodeUnsafePath, fmt.Sprintf("%s identity changed during open", name), nil)
}

// Reconcile performs strictly non-destructive crash recovery under series.lock
// (ordered atomic writes with zero app-level WAL):
//  1. Fails closed on ANY unreadable, unsafe, or inconsistent latest.json/series.json
//     (NEVER destroys committed history).
//  2. Cleans ONLY proven .tmp/ staging files (dropping crashed Linkat Nlink==2 aliases back to 1)
//     while preserving any unrecognized files in .tmp/ and frames/.
//  3. Strictly verifies custody (0600, uid, Nlink==1) of all recognized frames/ and removes
//     ONLY incomplete half-pairs not referenced by latest.json. Complete frame pairs are
//     NEVER deleted during Reconcile; oldest excess pairs are pruned idempotently by
//     PlanAndPublishFramePair upon publication.
func (s *DirStore) Reconcile(_ RetentionConfig) error {
	// 1. Load & strictly validate committed latest.json; fail closed on ANY non-ENOENT error!
	latest, latestErr := s.ReadLatest()
	if latestErr != nil {
		if !errors.Is(latestErr, os.ErrNotExist) {
			return latestErr
		}
		latest = nil
	} else if err := validateLatestManifest(s.OutDir, latest); err != nil {
		return err
	}

	// Strictly validate series.json if present (do not discard read/custody/schema/state errors).
	if ser, sErr := s.ReadSeries(); sErr != nil {
		if !errors.Is(sErr, os.ErrNotExist) {
			return sErr
		}
	} else if err := validateSeriesManifest(ser); err != nil {
		return err
	}

	// Verify EVERY canonical sibling referenced by latest.json exists with valid
	// regular-file/UID/0600 custody STRICTLY BEFORE unlinking any .tmp/ or frames/
	// files (Nlink >= 1 here since a crashed .tmp/ Linkat alias may still hold Nlink==2;
	// strict Nlink==1 is enforced in step 3 after step 2 drops proven .tmp/ aliases).
	if latest != nil {
		wantFullName, wantPrevName := canonicalFramePairNames(latest.SeriesID, latest.Seq)
		reqNames := []string{wantFullName, wantPrevName}
		if latest.DiffOverlayPath != "" {
			reqNames = append(reqNames, canonicalDiffOverlayName(latest.SeriesID, latest.Seq))
		}
		for _, rname := range reqNames {
			var st unix.Stat_t
			if err := unix.Fstatat(s.framesFD, rname, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					return NewError(CodeStorageError, fmt.Sprintf("latest.json references missing sibling frames/%s; refusing recovery", rname), err)
				}
				return NewError(CodeStorageError, fmt.Sprintf("fstatat latest sibling frames/%s", rname), err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG {
				return NewError(CodeUnsafePath, fmt.Sprintf("frames/%s is not a regular file", rname), nil)
			}
			if st.Uid != uint32(os.Getuid()) {
				return NewError(CodeUnsafePermissions, fmt.Sprintf("frames/%s is not owned by current user", rname), nil)
			}
			if st.Mode&0o7777 != 0o600 {
				return NewError(CodeUnsafePermissions, fmt.Sprintf("frames/%s mode %04o != 0600", rname, st.Mode&0o7777), nil)
			}
			if st.Nlink < 1 {
				return NewError(CodeUnsafePath, fmt.Sprintf("frames/%s has invalid link count %d", rname, st.Nlink), nil)
			}
		}
	}

	// 2. Remove ONLY proven staging files in .tmp/ (drops crashed Linkat Nlink==2 back to 1).
	tmpNames, err := readDirNamesFromFD(s.tmpFD)
	if err != nil {
		return NewError(CodeStorageError, "readdir .tmp", err)
	}
	tmpChanged := false
	for _, name := range tmpNames {
		if !provenTempPattern.MatchString(name) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(s.tmpFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return NewError(CodeStorageError, fmt.Sprintf("fstatat .tmp/%s", name), err)
		}
		if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == uint32(os.Getuid()) {
			removed, uErr := unlinkIfExists(s.tmpFD, name)
			if uErr != nil {
				return uErr
			}
			tmpChanged = tmpChanged || removed
		}
	}
	if tmpChanged {
		if err := unix.Fsync(s.tmpFD); err != nil {
			return NewError(CodeStorageError, "fsync .tmp during reconcile", err)
		}
	}

	// 3. Strict custody scan of frames/ (now all crashed Linkat aliases are dropped to Nlink==1)
	// and removal of ONLY incomplete half-pairs not referenced by latest.json.
	pairs, err := s.scanFramePairsStrict()
	if err != nil {
		return err
	}
	// Fail closed BEFORE any cleanup mutation if latest.json references an
	// incomplete frame set (e.g., overlay-only or half-pair), preserving its
	// remaining files and preventing a subsequent publish from stranding orphans.
	if latest != nil {
		for _, p := range pairs {
			if p.seriesID == latest.SeriesID && p.seq == latest.Seq {
				if !p.complete() || (latest.DiffOverlayPath != "" && !p.hasDiff) {
					return NewError(CodeStorageError, "latest.json references an incomplete frame set; refusing recovery", nil)
				}
			}
		}
	}
	framesChanged := false
	for _, p := range pairs {
		isLatest := latest != nil && p.seriesID == latest.SeriesID && p.seq == latest.Seq
		if !p.complete() {
			if isLatest {
				continue
			}
			if p.hasFull {
				if removed, uErr := unlinkIfExists(s.framesFD, p.fullName); uErr != nil {
					return uErr
				} else if removed {
					framesChanged = true
				}
			}
			if p.hasPreview {
				if removed, uErr := unlinkIfExists(s.framesFD, p.previewName); uErr != nil {
					return uErr
				} else if removed {
					framesChanged = true
				}
			}
			if p.hasDiff {
				if removed, uErr := unlinkIfExists(s.framesFD, p.diffName); uErr != nil {
					return uErr
				} else if removed {
					framesChanged = true
				}
			}
		}
	}
	if framesChanged {
		if err := unix.Fsync(s.framesFD); err != nil {
			return NewError(CodeStorageError, "fsync frames during reconcile", err)
		}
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

	// Explicitly protect the union of {incoming pair} and {newest global min_retain pairs}
	// so even under clock rollback the newest global min_retain set is never pruned.
	protected := make([]bool, len(all))
	if ret.MinRetain > 0 {
		startKeep := len(all) - ret.MinRetain
		if startKeep < 0 {
			startKeep = 0
		}
		for i := startKeep; i < len(all); i++ {
			protected[i] = true
		}
	}
	for i, p := range all {
		if p.seriesID == protectSID && p.seq == protectSeq {
			protected[i] = true
		}
	}

	deleted := make([]bool, len(all))
	var toDelete []framePair
	for i := 0; i < len(all); i++ {
		if totalPairs <= ret.MaxFrames && totalBytes <= ret.MaxBytes {
			break
		}
		if protected[i] {
			continue
		}
		if totalPairs <= ret.MinRetain {
			break
		}
		p := all[i]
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

func (s *DirStore) writeTempFile(prefix string, data []byte) (resName string, retErr error) {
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
			if _, uErr := unlinkIfExists(s.tmpFD, name); uErr != nil {
				retErr = errors.Join(retErr, uErr)
			}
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
	_, _, err := s.writeAtomicJSONCommit(name, v, time.Time{})
	return err
}

// writeAtomicJSONCommit stages v in .tmp/, revalidates any non-zero deadline
// strictly BEFORE Renameat, tracks pre-rename expiry independently of temp
// cleanup errors, tracks successful Renameat independently of outFD fsync,
// and propagates cleanup errors.
func (s *DirStore) writeAtomicJSONCommit(name string, v any, deadline time.Time) (renamed bool, expired bool, err error) {
	if !s.locked {
		return false, false, NewError(CodeStorageError, "WriteAtomicJSON requires series.lock", nil)
	}
	if err := checkOptionalExistingManifestLeaf(s.outFD, name); err != nil {
		return false, false, err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return false, false, NewError(CodeStorageError, fmt.Sprintf("marshal %s", name), err)
	}
	data = append(data, '\n')
	if len(data) > MaxManifestJSONBytes {
		return false, false, NewError(CodeStorageError, fmt.Sprintf("%s exceeds maximum JSON size (%d bytes)", name, MaxManifestJSONBytes), nil)
	}
	tmpName, err := s.writeTempFile("manifest", data)
	if err != nil {
		return false, false, err
	}
	if afterStageManifestForTest != nil {
		afterStageManifestForTest()
	}
	// Recheck absolute deadline strictly BEFORE atomic Renameat visibility point.
	if !deadline.IsZero() && !deadlineNow().Before(deadline) {
		if _, uErr := unlinkIfExists(s.tmpFD, tmpName); uErr != nil {
			return false, true, NewError(CodeStorageError, fmt.Sprintf("cleanup expired temp %s", name), uErr)
		}
		return false, true, NewError(CodeCaptureTimeout, fmt.Sprintf("series duration expired before %s rename", name), nil)
	}
	if err := unix.Renameat(s.tmpFD, tmpName, s.outFD, name); err != nil {
		_, uErr := unlinkIfExists(s.tmpFD, tmpName)
		return false, false, NewError(CodeStorageError, fmt.Sprintf("renameat %s", name), errors.Join(err, uErr))
	}
	// Visible replacement succeeded; track renamed=true even if outFD fsync fails.
	if afterRenameLatestForTest != nil {
		if fErr := afterRenameLatestForTest(name); fErr != nil {
			return true, false, fErr
		}
	}
	if err := unix.Fsync(s.outFD); err != nil {
		return true, false, NewError(CodeStorageError, fmt.Sprintf("fsync out dir after %s", name), err)
	}
	return true, false, nil
}

func (s *DirStore) ReadLatest() (*LatestManifest, error) {
	var m LatestManifest
	if err := s.readOwnedJSONFromFD(s.outFD, "latest.json", &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *DirStore) ReadSeries() (*SeriesManifest, error) {
	var m SeriesManifest
	if err := s.readOwnedJSONFromFD(s.outFD, "series.json", &m); err != nil {
		return nil, err
	}
	return &m, nil
}

type PublishResult struct {
	Committed bool
	Latest    LatestManifest
	Pruned    int64
	Warning   string
}

func (s *DirStore) PlanAndPublishFramePair(
	ret RetentionConfig,
	seriesID string,
	seq int64,
	ts time.Time,
	deadline time.Time,
	fullJPEG []byte,
	previewJPEG []byte,
	diffJPEG []byte,
	meta LatestManifest,
) (PublishResult, error) {
	var out PublishResult
	if !s.locked {
		return out, NewError(CodeStorageError, "publish requires series.lock", nil)
	}
	if !deadline.IsZero() && !deadlineNow().Before(deadline) {
		return out, NewError(CodeCaptureTimeout, "series duration expired before publication", nil)
	}
	fullName, previewName := canonicalFramePairNames(seriesID, seq)
	hasDiff := len(diffJPEG) > 0
	diffName := ""
	if hasDiff {
		diffName = canonicalDiffOverlayName(seriesID, seq)
	}
	idT, _ := ParseSeriesIDTime(seriesID)
	adding := framePair{
		seriesID:     seriesID,
		seq:          seq,
		idTime:       idT,
		fullName:     fullName,
		previewName:  previewName,
		diffName:     diffName,
		fullBytes:    int64(len(fullJPEG)),
		previewBytes: int64(len(previewJPEG)),
		diffBytes:    int64(len(diffJPEG)),
		hasFull:      true,
		hasPreview:   true,
		hasDiff:      hasDiff,
	}

	existing, err := s.scanFramePairsStrict()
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
		_, uErr := unlinkIfExists(s.tmpFD, tmpFull)
		return out, NewError(CodeStorageError, "stage preview temp file", errors.Join(err, uErr))
	}
	tmpDiff := ""
	if hasDiff {
		tmpDiff, err = s.writeTempFile("diff", diffJPEG)
		if err != nil {
			_, u1 := unlinkIfExists(s.tmpFD, tmpFull)
			_, u2 := unlinkIfExists(s.tmpFD, tmpPreview)
			return out, NewError(CodeStorageError, "stage diff overlay temp file", errors.Join(err, u1, u2))
		}
	}

	// Exclusive publication into frames/ via Linkat (atomically fails EEXIST, never overwrites).
	if err := unix.Linkat(s.tmpFD, tmpFull, s.framesFD, fullName, 0); err != nil {
		_, u1 := unlinkIfExists(s.tmpFD, tmpFull)
		_, u2 := unlinkIfExists(s.tmpFD, tmpPreview)
		var u3 error
		if hasDiff {
			_, u3 = unlinkIfExists(s.tmpFD, tmpDiff)
		}
		return out, NewError(CodeStorageError, fmt.Sprintf("exclusive linkat %s", fullName), errors.Join(err, u1, u2, u3))
	}
	if err := unix.Linkat(s.tmpFD, tmpPreview, s.framesFD, previewName, 0); err != nil {
		_, uf := unlinkIfExists(s.framesFD, fullName)
		_, u1 := unlinkIfExists(s.tmpFD, tmpFull)
		_, u2 := unlinkIfExists(s.tmpFD, tmpPreview)
		var u3 error
		if hasDiff {
			_, u3 = unlinkIfExists(s.tmpFD, tmpDiff)
		}
		return out, NewError(CodeStorageError, fmt.Sprintf("exclusive linkat %s", previewName), errors.Join(err, uf, u1, u2, u3))
	}
	if hasDiff {
		if err := unix.Linkat(s.tmpFD, tmpDiff, s.framesFD, diffName, 0); err != nil {
			_, uf := unlinkIfExists(s.framesFD, fullName)
			_, up := unlinkIfExists(s.framesFD, previewName)
			_, u1 := unlinkIfExists(s.tmpFD, tmpFull)
			_, u2 := unlinkIfExists(s.tmpFD, tmpPreview)
			_, u3 := unlinkIfExists(s.tmpFD, tmpDiff)
			return out, NewError(CodeStorageError, fmt.Sprintf("exclusive linkat %s", diffName), errors.Join(err, uf, up, u1, u2, u3))
		}
	}
	if _, err := unlinkIfExists(s.tmpFD, tmpFull); err != nil {
		return out, err
	}
	if _, err := unlinkIfExists(s.tmpFD, tmpPreview); err != nil {
		return out, err
	}
	if hasDiff {
		if _, err := unlinkIfExists(s.tmpFD, tmpDiff); err != nil {
			return out, err
		}
	}
	// Verify final Nlink==1 custody on all published frame files strictly BEFORE committing latest.json.
	checkNames := []string{fullName, previewName}
	if hasDiff {
		checkNames = append(checkNames, diffName)
	}
	for _, fname := range checkNames {
		var st unix.Stat_t
		if err := unix.Fstatat(s.framesFD, fname, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return out, NewError(CodeStorageError, fmt.Sprintf("fstatat published %s", fname), err)
		}
		if err := checkExactFileCustody(st, "frames/"+fname); err != nil {
			return out, err
		}
	}
	if err := unix.Fsync(s.framesFD); err != nil {
		return out, NewError(CodeStorageError, "fsync frames dir", err)
	}

	rollbackExpiredPair := func(priorErr error) error {
		_, uf := unlinkIfExists(s.framesFD, fullName)
		_, up := unlinkIfExists(s.framesFD, previewName)
		var ud error
		if hasDiff {
			_, ud = unlinkIfExists(s.framesFD, diffName)
		}
		fsErr := unix.Fsync(s.framesFD)
		var injErr error
		if rollbackFailForTest != nil {
			injErr = rollbackFailForTest()
		}
		rbErr := errors.Join(uf, up, ud, fsErr, injErr)
		if priorErr != nil && ErrorCodeOf(priorErr) != CodeCaptureTimeout {
			// Preserve & prioritize prior storage failure joined with any rollback error.
			return NewError(CodeStorageError, priorErr.Error(), errors.Join(priorErr, rbErr))
		}
		if rbErr != nil {
			// Prioritize storage failure over ordinary expiry so supervisor never exits 0.
			return NewError(CodeStorageError, "rollback after deadline expiry failed", rbErr)
		}
		return NewError(CodeCaptureTimeout, "series duration expired before latest.json commit", nil)
	}

	// Revalidate deadline strictly BEFORE staging & renaming latest.json.
	if !deadline.IsZero() && !deadlineNow().Before(deadline) {
		return out, rollbackExpiredPair(nil)
	}

	meta.Schema = SchemaLatest
	meta.SeriesID = seriesID
	meta.Seq = seq
	meta.TS = ts.UTC().Format(time.RFC3339Nano)
	meta.FullPath = filepath.Join(s.OutDir, "frames", fullName)
	meta.PreviewPath = filepath.Join(s.OutDir, "frames", previewName)
	meta.FullBytes = int64(len(fullJPEG))
	meta.PreviewBytes = int64(len(previewJPEG))
	if hasDiff {
		meta.DiffOverlayPath = filepath.Join(s.OutDir, "frames", diffName)
		meta.DiffOverlayBytes = int64(len(diffJPEG))
	} else {
		meta.DiffOverlayPath = ""
		meta.DiffOverlayBytes = 0
	}
	meta.RetainedMinSeq = plan.retainedMinSeq
	meta.RetainedCount = plan.retainedCount
	meta.RetainedBytes = plan.retainedBytes
	meta.RetentionWarning = plan.warning

	// Publish latest.json LAST after all frame siblings are durable on disk;
	// writeAtomicJSONCommit tracks pre-rename expiry independently of cleanup
	// errors and reports renamed=true immediately on successful Renameat.
	renamed, expired, commitErr := s.writeAtomicJSONCommit("latest.json", meta, deadline)
	if renamed {
		out.Committed = true
		out.Latest = meta
		out.Warning = plan.warning
	}
	if commitErr != nil {
		if !renamed && expired {
			return out, rollbackExpiredPair(commitErr)
		}
		return out, commitErr
	}

	// Ordered, idempotent sibling deletion of oldest excess sets after latest.json commits,
	// accounting only for completed deletions.
	if len(plan.toDelete) > 0 {
		for _, del := range plan.toDelete {
			if beforePruneUnlinkForTest != nil {
				if pErr := beforePruneUnlinkForTest(del.fullName); pErr != nil {
					return out, pErr
				}
			}
			r1, uErr := unlinkIfExists(s.framesFD, del.fullName)
			if uErr != nil {
				return out, uErr
			}
			r2, uErr := unlinkIfExists(s.framesFD, del.previewName)
			if uErr != nil {
				return out, uErr
			}
			r3 := false
			if del.hasDiff {
				r3, uErr = unlinkIfExists(s.framesFD, del.diffName)
				if uErr != nil {
					return out, uErr
				}
			}
			if r1 || r2 || r3 {
				out.Pruned++
			}
		}
		if err := unix.Fsync(s.framesFD); err != nil {
			return out, NewError(CodeStorageError, "fsync frames dir after prune", err)
		}
	}
	return out, nil
}
