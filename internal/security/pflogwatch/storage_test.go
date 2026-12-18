//go:build darwin

package pflogwatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func makeTestDropLine(t *testing.T, runID string, gen, seq uint64, iface string) []byte {
	t.Helper()
	sp := uint16(54321)
	dp := uint16(443)
	rec := DropRecord{
		Schema:   SchemaPFDropsV1,
		RunID:    runID,
		Gen:      gen,
		Seq:      seq,
		TS:       "2026-12-18T12:00:00.000000Z",
		TSSource: "kernel",
		Iface:    iface,
		Dir:      "in",
		Action:   "block",
		AF:       "ipv4",
		Proto:    "tcp",
		Src:      "10.1.0.2",
		Dst:      "1.1.1.1",
		Sport:    &sp,
		Dport:    &dp,
		RuleNR:   7,
		Ruleset:  "anchor/block",
		Reason:   "match",
	}
	b, err := marshalRecordLine(rec)
	if err != nil {
		t.Fatalf("marshalRecordLine: %v", err)
	}
	return b
}

func makeTestHealthJSON(t *testing.T, runID string, activeGen uint64) []byte {
	t.Helper()
	b, err := json.Marshal(HealthSnapshot{
		Schema:    SchemaPFHealthV1,
		RunID:     runID,
		State:     "running",
		StartedAt: "2026-12-18T12:00:00.000000Z",
		UpdatedAt: "2026-12-18T12:00:00.000000Z",
		Iface:     "pflog0",
		ActiveGen: activeGen,
	})
	if err != nil {
		t.Fatalf("marshal health: %v", err)
	}
	return append(b, '\n')
}

func makeTrustedTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	return dir
}

func writeTestFixtureFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if mode == 0o640 {
		_ = os.Chown(path, -1, os.Getegid())
	}
}

func TestRotatingWriterCustodyAndPreflightZeroMutation(t *testing.T) {
	// 1. Sticky /private/tmp and /tmp as final --out-dir must be refused.
	for _, p := range []string{"/tmp", "/private/tmp"} {
		_, err := OpenRotatingWriter(StorageConfig{OutDir: p, MaxBytes: MinMaxBytes})
		if ErrorCodeOf(err) != CodeUnsafePermissions {
			t.Fatalf("OutDir=%s got code=%q err=%v, want %q", p, ErrorCodeOf(err), err, CodeUnsafePermissions)
		}
	}

	// 2. Group/world-writable final output directory must be refused.
	gwDir := makeTrustedTestDir(t)
	if err := os.Chmod(gwDir, 0o775); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: gwDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("0775 dir got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeUnsafePermissions)
	}

	// 3. Symlink intermediate directory must be refused.
	realDir := makeTrustedTestDir(t)
	linkDir := filepath.Join(t.TempDir(), "sym-out")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: linkDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeUnsafePath {
		t.Fatalf("symlink dir got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeUnsafePath)
	}

	// 4. Preflight zero-mutation tests for all 6 leaves (symlink, FIFO, hardlink, wrong mode).
	for _, leaf := range []string{ActiveLogName, BackupLogName, StageLogName, HealthFileName, HealthStageName, LockFileName} {
		dir := makeTrustedTestDir(t)
		target := filepath.Join(dir, "decoy")
		writeTestFixtureFile(t, target, []byte("x"), 0o600)
		if err := os.Symlink(target, filepath.Join(dir, leaf)); err != nil {
			t.Fatalf("symlink %s: %v", leaf, err)
		}
		if _, err := OpenRotatingWriter(StorageConfig{OutDir: dir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeUnsafePath {
			t.Fatalf("symlink leaf %s got code=%q err=%v, want %q", leaf, ErrorCodeOf(err), err, CodeUnsafePath)
		}
		if leaf != LockFileName {
			if _, statErr := os.Lstat(filepath.Join(dir, LockFileName)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("preflight mutated directory by creating lock file when %s was a symlink", leaf)
			}
		}
	}

	// FIFO at ActiveLogName refused without blocking and without creating lock.
	fifoDir := makeTrustedTestDir(t)
	if err := unix.Mkfifo(filepath.Join(fifoDir, ActiveLogName), 0o640); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: fifoDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeUnsafePath {
		t.Fatalf("fifo active got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeUnsafePath)
	}
	if _, err := os.Lstat(filepath.Join(fifoDir, LockFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight created lock file despite FIFO active leaf")
	}

	// Hardlink (nlink == 2) refused.
	hlDir := makeTrustedTestDir(t)
	line := makeTestDropLine(t, "pflog-run1", 1, 1, "utun233")
	activePath := filepath.Join(hlDir, ActiveLogName)
	writeTestFixtureFile(t, activePath, line, 0o640)
	if err := os.Link(activePath, filepath.Join(hlDir, "extra-link")); err != nil {
		t.Fatalf("link: %v", err)
	}
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: hlDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("hardlink active got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeUnsafePermissions)
	}

	// Wrong mode (0644 world-readable) refused.
	modeDir := makeTrustedTestDir(t)
	writeTestFixtureFile(t, filepath.Join(modeDir, ActiveLogName), line, 0o644)
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: modeDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("0644 active got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeUnsafePermissions)
	}

	// 5. Full content/schema validation across ALL leaves (including alien middle records,
	//    non-monotonic 2,3,2 generations, invalid JSON right after schema prefix, and non-empty 0600 stages)
	//    MUST fail closed BEFORE lock creation AND preserve files byte-for-byte untouched!
	alienPayload := []byte("{\"schema\":\"alien/v1\"}\n")
	gen1Line := makeTestDropLine(t, "pflog-run1", 1, 1, "utun233")
	gen2Line := makeTestDropLine(t, "pflog-run1", 2, 1, "utun233")
	gen3Line := makeTestDropLine(t, "pflog-run1", 3, 1, "utun233")
	middleAlienStage := bytes.Join([][]byte{gen2Line, alienPayload, gen2Line}, nil)
	nonMonoStage := bytes.Join([][]byte{gen2Line, gen3Line, gen2Line}, nil)
	trailingByteStage := append(append([]byte(nil), bytes.TrimSuffix(gen2Line, []byte{'\n'})...), 'x', '\n')
	trailingTruncStage := append(append([]byte(nil), bytes.TrimSuffix(gen2Line, []byte{'\n'})...), []byte(`{"trunc`+"\n")...)
	trailingByteHealth := append(bytes.TrimSuffix(makeTestHealthJSON(t, "pflog-h", 1), []byte{'\n'}), 'x', '\n')
	badHealthPrefix := []byte(`{"schema":"mac-bastion.pf-drops-health/v1",NOT_VALID_JSON`)
	closedBadHealthObj := []byte(`{"schema":"mac-bastion.pf-drops-health/v1","active_gen":"bad"}`)
	closedZeroGenDrop := []byte(`{"schema":"mac-bastion.pf-drops/v1","gen":0}`)
	invalidUTF8Drop := append([]byte(`{"schema":"mac-bastion.pf-drops/v1","run_id":"`), 0xff)
	surrogateUTF8Drop := append([]byte(`{"schema":"mac-bastion.pf-drops/v1","run_id":"`), 0xed, 0xa0)
	badDropPrefix := []byte(`{"schema":"mac-bastion.pf-drops/v1",NOT_VALID_JSON`)

	for _, tc := range []struct {
		label string
		name  string
		mode  os.FileMode
		data  []byte
		setup func(dir string)
	}{
		{"alien_active", ActiveLogName, 0o640, alienPayload, nil},
		{"alien_backup", BackupLogName, 0o640, alienPayload, nil},
		{"alien_health", HealthFileName, 0o640, alienPayload, nil},
		{"trailing_byte_health", HealthFileName, 0o640, trailingByteHealth, nil},
		{"alien_health_stage_0640", HealthStageName, 0o640, alienPayload, nil},
		{"bad_prefix_health_stage_0640", HealthStageName, 0o640, badHealthPrefix, nil},
		{"closed_bad_health_stage_0640", HealthStageName, 0o640, closedBadHealthObj, nil},
		{"bad_prefix_active_0640", ActiveLogName, 0o640, badDropPrefix, nil},
		{"closed_zero_gen_active_0640", ActiveLogName, 0o640, closedZeroGenDrop, nil},
		{"invalid_utf8_0xff_active_0640", ActiveLogName, 0o640, invalidUTF8Drop, nil},
		{"surrogate_utf8_active_0640", ActiveLogName, 0o640, surrogateUTF8Drop, nil},
		{"nonempty_health_stage_0600", HealthStageName, 0o600, makeTestHealthJSON(t, "pflog-h", 1), nil},
		{"nonempty_drop_stage_0600_valid", StageLogName, 0o600, gen1Line, func(dir string) {
			writeTestFixtureFile(t, filepath.Join(dir, ActiveLogName), gen3Line, 0o640)
			writeTestFixtureFile(t, filepath.Join(dir, BackupLogName), gen2Line, 0o640)
		}},
		{"alien_drop_stage_0640", StageLogName, 0o640, alienPayload, nil},
		{"trailing_byte_stage_0640", StageLogName, 0o640, trailingByteStage, func(dir string) {
			writeTestFixtureFile(t, filepath.Join(dir, ActiveLogName), gen3Line, 0o640)
			writeTestFixtureFile(t, filepath.Join(dir, BackupLogName), gen1Line, 0o640)
		}},
		{"trailing_trunc_stage_0640", StageLogName, 0o640, trailingTruncStage, func(dir string) {
			writeTestFixtureFile(t, filepath.Join(dir, ActiveLogName), gen3Line, 0o640)
			writeTestFixtureFile(t, filepath.Join(dir, BackupLogName), gen1Line, 0o640)
		}},
		{"middle_alien_drop_stage_0640", StageLogName, 0o640, middleAlienStage, func(dir string) {
			writeTestFixtureFile(t, filepath.Join(dir, ActiveLogName), gen3Line, 0o640)
			writeTestFixtureFile(t, filepath.Join(dir, BackupLogName), gen1Line, 0o640)
		}},
		{"non_monotonic_232_stage_0640", StageLogName, 0o640, nonMonoStage, func(dir string) {
			writeTestFixtureFile(t, filepath.Join(dir, ActiveLogName), gen3Line, 0o640)
			writeTestFixtureFile(t, filepath.Join(dir, BackupLogName), gen1Line, 0o640)
		}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := makeTrustedTestDir(t)
			if tc.setup != nil {
				tc.setup(dir)
			}
			p := filepath.Join(dir, tc.name)
			writeTestFixtureFile(t, p, tc.data, tc.mode)
			if _, err := OpenRotatingWriter(StorageConfig{OutDir: dir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
				t.Fatalf("%s got code=%q err=%v, want %q", tc.label, ErrorCodeOf(err), err, CodeStorageError)
			}
			if _, err := os.Lstat(filepath.Join(dir, LockFileName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s preflight created lock file", tc.label)
			}
			got, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Fatalf("%s was mutated or unlinked: err=%v", tc.label, err)
			}
		})
	}

	// 6. Strict torn-JSON prefix validator: every byte prefix 1..len-1 of real DropRecord & HealthSnapshot
	//    (and genuine truncated UTF-8 multi-byte rune at EOF) passes, while invalid syntax, mistyped values,
	//    closed invalid objects, unknown keys, invalid UTF-8 (0xff/surrogates), or trailing garbage are rejected.
	realDrop := bytes.TrimSuffix(makeTestDropLine(t, "pflog-prefix-test", 4, 9, "utun233"), []byte{'\n'})
	for i := 1; i < len(realDrop); i++ {
		if !isValidTornJSONPrefix(realDrop[:i], MaxRecordBytes, dropRecordJSONPrefix, dropAllowedKeys, validateClosedDropTail) {
			t.Fatalf("real DropRecord prefix[:%d] erroneously rejected: %q", i, realDrop[:i])
		}
	}
	realHealth := bytes.TrimSuffix(makeTestHealthJSON(t, "pflog-prefix-test", 4), []byte{'\n'})
	for i := 1; i < len(realHealth); i++ {
		if !isValidTornJSONPrefix(realHealth[:i], MaxHealthBytes, healthRecordJSONPrefix, healthAllowedKeys, nil) {
			t.Fatalf("real HealthSnapshot prefix[:%d] erroneously rejected: %q", i, realHealth[:i])
		}
	}
	// Genuine truncated UTF-8 sequence at EOF (first 2 bytes of 3-byte '€' U+20AC = E2 82 AC) MUST pass.
	validTruncUTF8 := append([]byte(`{"schema":"mac-bastion.pf-drops/v1","run_id":"`), 0xe2, 0x82)
	if !isValidTornJSONPrefix(validTruncUTF8, MaxRecordBytes, dropRecordJSONPrefix, dropAllowedKeys, validateClosedDropTail) {
		t.Fatalf("genuine truncated UTF-8 prefix erroneously rejected")
	}
	for _, bad := range [][]byte{
		[]byte(`{"schema":"mac-bastion.pf-drops-health/v1",NOT_VALID_JSON`),
		[]byte(`{"schema":"mac-bastion.pf-drops-health/v1","alien_key":1`),
		[]byte(`{"schema":"mac-bastion.pf-drops-health/v1","active_gen":"bad"}`),
		[]byte(`{"schema":"mac-bastion.pf-drops-health/v1","active_gen":"bad`),
		[]byte(`{"schema":"mac-bastion.pf-drops-health/v1","bpf_stats_ok":truex`),
		[]byte(`{"schema":"mac-bastion.pf-drops-health/v1","active_gen":123abc`),
		append([]byte(`{"schema":"mac-bastion.pf-drops-health/v1","last_error":"`), 0xff),
		append([]byte(`{"schema":"mac-bastion.pf-drops-health/v1","last_error":"`), 0xed, 0xa0),
		append(append([]byte(nil), realHealth...), 'x'),
	} {
		if isValidTornJSONPrefix(bad, MaxHealthBytes, healthRecordJSONPrefix, healthAllowedKeys, nil) {
			t.Fatalf("invalid health prefix erroneously accepted: %q", bad)
		}
	}
	if isValidTornJSONPrefix(closedZeroGenDrop, MaxRecordBytes, dropRecordJSONPrefix, dropAllowedKeys, validateClosedDropTail) {
		t.Fatalf("closed zero-gen drop object erroneously accepted as torn prefix")
	}

	// 7. Empty --group resolves strictly to exact caller EGID; 0640 requires exact targetGID; 0600 keeps Darwin dirGID allowance.
	egid, err := resolveGroupGID("")
	if err != nil || egid != unix.Getegid() {
		t.Fatalf("resolveGroupGID(\"\") got %d err=%v, want exact egid %d", egid, err, unix.Getegid())
	}
	if err := checkLeafGID(LockFileName, 0o600, 999999, 0, 20); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("0600 alien gid got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeUnsafePermissions)
	}
	if err := checkLeafGID(LockFileName, 0o600, 0, 0, 20); err != nil {
		t.Fatalf("0600 dirGID allowance rejected valid dirGID: %v", err)
	}
	if err := checkLeafGID(ActiveLogName, 0o640, 0, 0, 20); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("0640 wrong target gid got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeUnsafePermissions)
	}

	// 8. Oversized ActiveLogName (> MaxBytes) refused before lock creation or mutation.
	bigDir := makeTrustedTestDir(t)
	bigBuf := bytes.Repeat(line, int(MinMaxBytes)/len(line)+2)
	writeTestFixtureFile(t, filepath.Join(bigDir, ActiveLogName), bigBuf, 0o640)
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: bigDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("oversized active got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeStorageError)
	}
	if _, err := os.Lstat(filepath.Join(bigDir, LockFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oversized preflight created lock file")
	}

	// 9. Real Darwin extended ACL write-grant refusal on directory AND on leaf file.
	aclDir := makeTrustedTestDir(t)
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow add_file", aclDir).CombinedOutput(); err == nil {
		t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", aclDir).Run() })
		if _, oErr := OpenRotatingWriter(StorageConfig{OutDir: aclDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(oErr) != CodeUnsafePermissions {
			t.Fatalf("dir with extended write ACL got code=%q err=%v, want %q", ErrorCodeOf(oErr), oErr, CodeUnsafePermissions)
		}
		_ = exec.Command("/bin/chmod", "-N", aclDir).Run()
		leafPath := filepath.Join(aclDir, ActiveLogName)
		writeTestFixtureFile(t, leafPath, line, 0o640)
		if out2, err2 := exec.Command("/bin/chmod", "+a", "everyone allow write", leafPath).CombinedOutput(); err2 == nil {
			t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", leafPath).Run() })
			if _, oErr := OpenRotatingWriter(StorageConfig{OutDir: aclDir, MaxBytes: MinMaxBytes}); ErrorCodeOf(oErr) != CodeUnsafePermissions {
				t.Fatalf("file with extended write ACL got code=%q err=%v, want %q", ErrorCodeOf(oErr), oErr, CodeUnsafePermissions)
			}
		} else {
			t.Logf("chmod +a on file skipped: %v (%s)", err2, out2)
		}
	} else {
		t.Logf("chmod +a on dir skipped: %v (%s)", err, out)
	}

	// 10. Single-instance lock (EWOULDBLOCK -> CodeAlreadyRunning, exit 2), using caller's real group name.
	okDir := makeTrustedTestDir(t)
	curGrpName := ""
	if g, gErr := user.LookupGroupId(strconv.Itoa(os.Getegid())); gErr == nil && g.Name != "" {
		curGrpName = g.Name
	}
	w1, err := OpenRotatingWriter(StorageConfig{OutDir: okDir, Group: curGrpName, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("OpenRotatingWriter(w1): %v", err)
	}
	defer w1.Close()
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: okDir, Group: curGrpName, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeAlreadyRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("second instance got code=%q exit=%d err=%v, want already_running/2", ErrorCodeOf(err), ExitCodeOf(err), err)
	}
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: makeTrustedTestDir(t), Group: "nonexistent-group-dir187", MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeInvalidArgs {
		t.Fatalf("unknown group got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeInvalidArgs)
	}
}

func TestRotatingWriterTornTailAndAppendRollback(t *testing.T) {
	// 1. Torn partial second line truncated cleanly on open, preserving line 1.
	dir1 := makeTrustedTestDir(t)
	line1 := makeTestDropLine(t, "pflog-run1", 3, 1, "utun233")
	torn := append(append([]byte(nil), line1...), []byte(`{"schema":"mac-bastion.pf-drops/v1","run_id":"torn`)...)
	writeTestFixtureFile(t, filepath.Join(dir1, ActiveLogName), torn, 0o640)
	w1, err := OpenRotatingWriter(StorageConfig{OutDir: dir1, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("open torn tail: %v", err)
	}
	if w1.Size() != int64(len(line1)) || w1.ActiveGen() != 3 {
		t.Fatalf("torn recovery mismatch: size=%d gen=%d, want size=%d gen=3", w1.Size(), w1.ActiveGen(), len(line1))
	}
	got1, _ := os.ReadFile(filepath.Join(dir1, ActiveLogName))
	if !bytes.Equal(got1, line1) {
		t.Fatalf("truncated active file mismatch")
	}

	// 2. Injected mid-write failure rolls back strictly to verified pre-write size.
	line2 := makeTestDropLine(t, "pflog-run1", 3, 2, "utun233")
	calls := 0
	w1.writeHook = func(fd int, p []byte) (int, error) {
		calls++
		if calls == 1 {
			return unix.Write(fd, p[:len(p)/2])
		}
		return 0, unix.ENOSPC
	}
	pub, rot, aErr := w1.Append(line2, 3)
	if pub || rot || ErrorCodeOf(aErr) != CodeStorageError {
		t.Fatalf("injected write fault got pub=%v rot=%v err=%v", pub, rot, aErr)
	}
	w1.writeHook = nil
	afterFault, _ := os.ReadFile(filepath.Join(dir1, ActiveLogName))
	if !bytes.Equal(afterFault, line1) || w1.Size() != int64(len(line1)) {
		t.Fatalf("append rollback left dirty bytes: len=%d want %d", len(afterFault), len(line1))
	}

	// 3. External size tampering before Append must be refused without writing.
	f, err := os.OpenFile(filepath.Join(dir1, ActiveLogName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("open external: %v", err)
	}
	_, _ = f.Write([]byte("X"))
	_ = f.Close()
	if pub, _, err := w1.Append(line2, 3); pub || ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("external size tamper got pub=%v code=%q err=%v", pub, ErrorCodeOf(err), err)
	}
	_ = w1.Close()

	// 4. Torn first-line prefix truncated cleanly to 0 bytes.
	dir2 := makeTrustedTestDir(t)
	writeTestFixtureFile(t, filepath.Join(dir2, ActiveLogName), []byte(`{"schema":"mac-bastion.pf-drops/v1","run_id":"partial`), 0o640)
	w2, err := OpenRotatingWriter(StorageConfig{OutDir: dir2, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("open torn first prefix: %v", err)
	}
	if w2.Size() != 0 || w2.ActiveGen() != 1 {
		t.Fatalf("torn first recovery mismatch: size=%d gen=%d", w2.Size(), w2.ActiveGen())
	}
	_ = w2.Close()

	// 5. >512B corrupt non-LF tail refused fail-closed.
	dir3 := makeTrustedTestDir(t)
	badTail := append(append([]byte(nil), line1...), bytes.Repeat([]byte("a"), MaxRecordBytes+10)...)
	writeTestFixtureFile(t, filepath.Join(dir3, ActiveLogName), badTail, 0o640)
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: dir3, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf(">512B torn tail got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeStorageError)
	}
}

func TestRotatingWriterRenameSwapConcurrentReaderAndCrossRestartRecovery(t *testing.T) {
	// 1. Concurrent reader during RENAME_SWAP rotations: 0 ENOENT, 0 partial lines, verified non-zero reads across rotations.
	dir := makeTrustedTestDir(t)
	w, err := OpenRotatingWriter(StorageConfig{OutDir: dir, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	var (
		stopReader    atomic.Bool
		observedReads atomic.Int64
		seenGen1      atomic.Bool
		seenGen2Plus  atomic.Bool
	)
	readerErrCh := make(chan error, 1)
	activePath := filepath.Join(dir, ActiveLogName)
	go func() {
		for !stopReader.Load() {
			raw, rErr := os.ReadFile(activePath)
			if rErr != nil {
				readerErrCh <- fmt.Errorf("reader saw error during RENAME_SWAP: %w", rErr)
				return
			}
			observedReads.Add(1)
			lines := bytes.Split(raw, []byte{'\n'})
			if len(raw) > 0 && len(lines[len(lines)-1]) != 0 {
				readerErrCh <- fmt.Errorf("reader saw non-LF partial tail (%d B)", len(lines[len(lines)-1]))
				return
			}
			for _, ln := range lines {
				if len(ln) == 0 {
					continue
				}
				var rec DropRecord
				if uErr := json.Unmarshal(ln, &rec); uErr != nil {
					readerErrCh <- fmt.Errorf("reader saw corrupt JSON line: %w", uErr)
					return
				}
				if rec.Schema != SchemaPFDropsV1 || rec.Gen == 0 {
					readerErrCh <- fmt.Errorf("reader saw invalid record: %+v", rec)
					return
				}
				if rec.Gen == 1 {
					seenGen1.Store(true)
				}
				if rec.Gen >= 2 {
					seenGen2Plus.Store(true)
				}
			}
			time.Sleep(100 * time.Microsecond)
		}
		readerErrCh <- nil
	}()

	var seq uint64
	for w.Rotations() < 2 {
		seq++
		gen := w.ActiveGen()
		line := makeTestDropLine(t, "pflog-swap-test", gen, seq, "utun233")
		if w.WillRotate(len(line)) {
			waitDeadline := time.Now().Add(2 * time.Second)
			for w.ActiveGen() == 1 && !seenGen1.Load() && time.Now().Before(waitDeadline) {
				select {
				case rErr := <-readerErrCh:
					t.Fatalf("reader failed before rotation: %v", rErr)
				default:
					time.Sleep(500 * time.Microsecond)
				}
			}
			gen++
			line = makeTestDropLine(t, "pflog-swap-test", gen, seq, "utun233")
		}
		pub, _, aErr := w.Append(line, gen)
		if aErr != nil || !pub {
			stopReader.Store(true)
			t.Fatalf("Append seq=%d failed: pub=%v err=%v", seq, pub, aErr)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for !seenGen2Plus.Load() && time.Now().Before(deadline) {
		time.Sleep(500 * time.Microsecond)
	}
	stopReader.Store(true)
	if rErr := <-readerErrCh; rErr != nil {
		t.Fatal(rErr)
	}
	if observedReads.Load() < 5 || !seenGen1.Load() || !seenGen2Plus.Load() {
		t.Fatalf("concurrent reader did not observe rotations: reads=%d gen1=%v gen2+=%v", observedReads.Load(), seenGen1.Load(), seenGen2Plus.Load())
	}
	if w.ActiveGen() != 3 || w.Rotations() != 2 {
		t.Fatalf("post-rotation state mismatch: gen=%d rotations=%d", w.ActiveGen(), w.Rotations())
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// 2. Authentic cross-restart Case A (runA fills gen=1 -> restart into runB -> runB writes seq=1 gen=2
	//    and crashes right after RENAME_SWAP -> restart into runC recovers BOTH complete generations byte-for-byte!).
	dirA := makeTrustedTestDir(t)
	wRunA, err := OpenRotatingWriter(StorageConfig{OutDir: dirA, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("open runA: %v", err)
	}
	var (
		seqA         uint64
		expectedRunA bytes.Buffer
	)
	for {
		nextLine := makeTestDropLine(t, "pflog-runA", 1, seqA+1, "utun233")
		if wRunA.WillRotate(len(nextLine)) {
			break
		}
		seqA++
		if pub, _, err := wRunA.Append(nextLine, 1); err != nil || !pub {
			t.Fatalf("runA fill gen1: %v", err)
		}
		expectedRunA.Write(nextLine)
	}
	if err := wRunA.Close(); err != nil {
		t.Fatalf("close runA: %v", err)
	}

	wRunB, err := OpenRotatingWriter(StorageConfig{OutDir: dirA, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("open runB: %v", err)
	}
	if wRunB.ActiveGen() != 1 {
		t.Fatalf("runB ActiveGen=%d, want 1", wRunB.ActiveGen())
	}
	wRunB.afterSwapHook = func() error { return errors.New("simulated runB crash right after RENAME_SWAP") }
	triggerRunB := makeTestDropLine(t, "pflog-runB", 2, 1, "utun233")
	pub, rot, swapErr := wRunB.Append(triggerRunB, 2)
	if !pub || rot || swapErr == nil {
		t.Fatalf("runB post-swap crash got pub=%v rot=%v err=%v, want true false err", pub, rot, swapErr)
	}
	_ = wRunB.Close()

	if _, err := os.Stat(filepath.Join(dirA, StageLogName)); err != nil {
		t.Fatalf("expected leftover stage file after runB post-swap crash: %v", err)
	}
	wRunC, err := OpenRotatingWriter(StorageConfig{OutDir: dirA, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("open runC recovery: %v", err)
	}
	if wRunC.ActiveGen() != 2 {
		t.Fatalf("runC recovered ActiveGen=%d, want 2", wRunC.ActiveGen())
	}
	_ = wRunC.Close()
	if _, err := os.Stat(filepath.Join(dirA, StageLogName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage file should have been renamed to backup on runC recovery")
	}
	bakRaw, err := os.ReadFile(filepath.Join(dirA, BackupLogName))
	if err != nil || !bytes.Equal(bakRaw, expectedRunA.Bytes()) {
		t.Fatalf("recovered backup did NOT match complete runA generation byte-for-byte: err=%v got=%dB want=%dB", err, len(bakRaw), expectedRunA.Len())
	}
	actRaw, err := os.ReadFile(filepath.Join(dirA, ActiveLogName))
	if err != nil || !bytes.Equal(actRaw, triggerRunB) {
		t.Fatalf("active gen=2 runB seq=1 record lost: err=%v", err)
	}

	// 3. Cross-restart Case B (pre-swap stage with gen > active.Gen): unlinked cleanly.
	dirB := makeTrustedTestDir(t)
	writeTestFixtureFile(t, filepath.Join(dirB, ActiveLogName), makeTestDropLine(t, "pflog-runA", 2, 1, "utun233"), 0o640)
	writeTestFixtureFile(t, filepath.Join(dirB, StageLogName), makeTestDropLine(t, "pflog-runA", 3, 2, "utun233"), 0o640)
	wB, err := OpenRotatingWriter(StorageConfig{OutDir: dirB, MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("reopen pre-swap stage: %v", err)
	}
	_ = wB.Close()
	if _, err := os.Stat(filepath.Join(dirB, StageLogName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pre-swap stage should have been unlinked")
	}

	// 4. Cross-restart Case C (ambiguous 0640 stage with same gen as active): FAIL CLOSED & preserve stage untouched!
	dirC := makeTrustedTestDir(t)
	sameLine := makeTestDropLine(t, "pflog-runA", 2, 1, "utun233")
	writeTestFixtureFile(t, filepath.Join(dirC, ActiveLogName), sameLine, 0o640)
	writeTestFixtureFile(t, filepath.Join(dirC, StageLogName), sameLine, 0o640)
	if _, err := OpenRotatingWriter(StorageConfig{OutDir: dirC, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("ambiguous same-gen stage got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeStorageError)
	}
	gotStageC, err := os.ReadFile(filepath.Join(dirC, StageLogName))
	if err != nil || !bytes.Equal(gotStageC, sameLine) {
		t.Fatalf("ambiguous stage file was mutated or deleted: err=%v", err)
	}

	// 5. Non-empty 0640 stage with missing OR empty active MUST fail closed preserving stage & health stage untouched!
	for _, createEmptyActive := range []bool{false, true} {
		dirU := makeTrustedTestDir(t)
		stageBytes := makeTestDropLine(t, "pflog-runA", 1, 1, "utun233")
		hStageBytes := makeTestHealthJSON(t, "pflog-runA", 1)
		writeTestFixtureFile(t, filepath.Join(dirU, StageLogName), stageBytes, 0o640)
		writeTestFixtureFile(t, filepath.Join(dirU, HealthStageName), hStageBytes, 0o640)
		if createEmptyActive {
			writeTestFixtureFile(t, filepath.Join(dirU, ActiveLogName), nil, 0o640)
		}
		if _, err := OpenRotatingWriter(StorageConfig{OutDir: dirU, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
			t.Fatalf("unclassifiable 0640 stage (emptyActive=%v) got code=%q err=%v, want %q", createEmptyActive, ErrorCodeOf(err), err, CodeStorageError)
		}
		if got, err := os.ReadFile(filepath.Join(dirU, StageLogName)); err != nil || !bytes.Equal(got, stageBytes) {
			t.Fatalf("unclassifiable 0640 stage was mutated/deleted: err=%v", err)
		}
		if got, err := os.ReadFile(filepath.Join(dirU, HealthStageName)); err != nil || !bytes.Equal(got, hStageBytes) {
			t.Fatalf("health stage was prematurely unlinked on refusal: err=%v", err)
		}
	}

	// 6. Standalone NO-STAGE backup-ordering regression fixtures (backup.Gen == active.Gen and backup.Gen > active.Gen),
	//    ensuring independent backup-vs-active validation holds even when StageLogName is absent!
	for _, tc := range []struct {
		name      string
		activeGen uint64
		backupGen uint64
	}{
		{"nostage_backup_eq_active", 2, 2},
		{"nostage_backup_gt_active", 2, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dirNS := makeTrustedTestDir(t)
			actBytes := append(makeTestDropLine(t, "pflog-ns", tc.activeGen, 1, "utun233"), []byte(`{"schema":"mac-bastion.pf-drops/v1","run_id":"x`)...)
			bakBytes := makeTestDropLine(t, "pflog-ns", tc.backupGen, 1, "utun233")
			hBytes := makeTestHealthJSON(t, "pflog-ns", tc.activeGen)
			writeTestFixtureFile(t, filepath.Join(dirNS, ActiveLogName), actBytes, 0o640)
			writeTestFixtureFile(t, filepath.Join(dirNS, BackupLogName), bakBytes, 0o640)
			writeTestFixtureFile(t, filepath.Join(dirNS, HealthStageName), hBytes, 0o640)
			if _, err := OpenRotatingWriter(StorageConfig{OutDir: dirNS, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
				t.Fatalf("%s got code=%q err=%v, want %q", tc.name, ErrorCodeOf(err), err, CodeStorageError)
			}
			for _, f := range []struct {
				name string
				want []byte
			}{
				{ActiveLogName, actBytes},
				{BackupLogName, bakBytes},
				{HealthStageName, hBytes},
			} {
				got, err := os.ReadFile(filepath.Join(dirNS, f.name))
				if err != nil || !bytes.Equal(got, f.want) {
					t.Fatalf("%s mutated %s on refusal (err=%v)", tc.name, f.name, err)
				}
			}
		})
	}

	// 7. Combined 3-file conflict fixtures (with valid torn tail & valid HealthStageName):
	//    MUST fail closed BEFORE ANY cleanup, rename, or truncation, preserving ALL 4 files byte-for-byte!
	for _, tc := range []struct {
		name      string
		activeGen uint64
		stageGen  uint64
		backupGen uint64
	}{
		{"active2_stage1_backup2", 2, 1, 2},
		{"active3_stage1_backup2", 3, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dirX := makeTrustedTestDir(t)
			activeBytes := append(makeTestDropLine(t, "pflog-runX", tc.activeGen, 1, "utun233"), []byte(`{"schema":"mac-bastion.pf-drops/v1","run_id":"x`)...)
			stageBytes := makeTestDropLine(t, "pflog-runX", tc.stageGen, 1, "utun233")
			backupBytes := makeTestDropLine(t, "pflog-runX", tc.backupGen, 1, "utun233")
			hStageBytes := makeTestHealthJSON(t, "pflog-runX", tc.activeGen)
			writeTestFixtureFile(t, filepath.Join(dirX, ActiveLogName), activeBytes, 0o640)
			writeTestFixtureFile(t, filepath.Join(dirX, StageLogName), stageBytes, 0o640)
			writeTestFixtureFile(t, filepath.Join(dirX, BackupLogName), backupBytes, 0o640)
			writeTestFixtureFile(t, filepath.Join(dirX, HealthStageName), hStageBytes, 0o640)
			if _, err := OpenRotatingWriter(StorageConfig{OutDir: dirX, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
				t.Fatalf("%s got code=%q err=%v, want %q", tc.name, ErrorCodeOf(err), err, CodeStorageError)
			}
			for _, f := range []struct {
				name string
				want []byte
			}{
				{ActiveLogName, activeBytes},
				{StageLogName, stageBytes},
				{BackupLogName, backupBytes},
				{HealthStageName, hStageBytes},
			} {
				got, err := os.ReadFile(filepath.Join(dirX, f.name))
				if err != nil || !bytes.Equal(got, f.want) {
					t.Fatalf("%s mutated %s on refusal (err=%v, len=%d want %d)", tc.name, f.name, err, len(got), len(f.want))
				}
			}
		})
	}

	// 8. Mandatory F_FULLFSYNC barriers propagate ENOTSUP/EINVAL as storage errors without silent fallback,
	//    preserving exact pre-swap (published=false) vs post-swap (published=true) semantics!
	for _, faultCall := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("fullsync_enotsup_call_%d", faultCall), func(t *testing.T) {
			dirF := makeTrustedTestDir(t)
			wF, err := OpenRotatingWriter(StorageConfig{OutDir: dirF, MaxBytes: MinMaxBytes})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer wF.Close()

			var pre uint64
			for {
				ln := makeTestDropLine(t, "pflog-sync", 1, pre+1, "utun233")
				if wF.WillRotate(len(ln)) {
					break
				}
				pre++
				if pub, _, aErr := wF.Append(ln, 1); aErr != nil || !pub {
					t.Fatalf("fill: %v", aErr)
				}
			}
			syncCalls := 0
			wF.fullSyncHook = func(fd int) error {
				syncCalls++
				if syncCalls == faultCall {
					if faultCall == 2 {
						return unix.EINVAL
					}
					return unix.ENOTSUP
				}
				return fullSyncFD(fd, nil)
			}
			trig := makeTestDropLine(t, "pflog-sync", 2, pre+1, "utun233")
			pub, rot, fErr := wF.Append(trig, 2)
			if ErrorCodeOf(fErr) != CodeStorageError {
				t.Fatalf("call %d expected storage_error on F_FULLFSYNC fault, got pub=%v rot=%v err=%v", faultCall, pub, rot, fErr)
			}
			if faultCall < 3 {
				if pub || rot {
					t.Fatalf("pre-swap F_FULLFSYNC fault %d got pub=%v rot=%v, want false false", faultCall, pub, rot)
				}
				if _, sErr := os.Stat(filepath.Join(dirF, StageLogName)); !errors.Is(sErr, os.ErrNotExist) {
					t.Fatalf("pre-swap F_FULLFSYNC fault %d leaked stage file", faultCall)
				}
			} else {
				if !pub || !rot {
					t.Fatalf("post-swap dir F_FULLFSYNC fault got pub=%v rot=%v, want true true", pub, rot)
				}
				gotAct, _ := os.ReadFile(filepath.Join(dirF, ActiveLogName))
				if !bytes.Equal(gotAct, trig) {
					t.Fatalf("post-swap dir F_FULLFSYNC fault lost published record")
				}
			}
		})
	}

	// 9. Complete valid 0640 HealthStageName recovery (crash after writeAll+Fsync before Renameat):
	//    unlinks HealthStageName cleanly while preserving existing HealthFileName byte-for-byte!
	t.Run("complete_valid_health_stage_recovery", func(t *testing.T) {
		dirH := makeTrustedTestDir(t)
		existingHealth := makeTestHealthJSON(t, "pflog-old", 1)
		stagedHealth := makeTestHealthJSON(t, "pflog-new", 2)
		writeTestFixtureFile(t, filepath.Join(dirH, HealthFileName), existingHealth, 0o640)
		writeTestFixtureFile(t, filepath.Join(dirH, HealthStageName), stagedHealth, 0o640)
		wH, err := OpenRotatingWriter(StorageConfig{OutDir: dirH, MaxBytes: MinMaxBytes})
		if err != nil {
			t.Fatalf("open with complete valid health stage failed: %v", err)
		}
		_ = wH.Close()
		if _, err := os.Stat(filepath.Join(dirH, HealthStageName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("complete valid health stage was not cleaned up")
		}
		gotH, err := os.ReadFile(filepath.Join(dirH, HealthFileName))
		if err != nil || !bytes.Equal(gotH, existingHealth) {
			t.Fatalf("existing HealthFileName was mutated during health-stage cleanup: err=%v", err)
		}
	})

	// 10. Generation exhaustion (MaxUint64) refused fail-closed on both startup recovery and rotation.
	t.Run("generation_maxuint64_exhaustion_refused", func(t *testing.T) {
		dirM := makeTrustedTestDir(t)
		maxLine := makeTestDropLine(t, "pflog-max", math.MaxUint64, 1, "utun233")
		writeTestFixtureFile(t, filepath.Join(dirM, BackupLogName), maxLine, 0o640)
		if _, err := OpenRotatingWriter(StorageConfig{OutDir: dirM, MaxBytes: MinMaxBytes}); ErrorCodeOf(err) != CodeStorageError {
			t.Fatalf("MaxUint64 backup with missing active got code=%q err=%v, want %q", ErrorCodeOf(err), err, CodeStorageError)
		}
		gotBak, err := os.ReadFile(filepath.Join(dirM, BackupLogName))
		if err != nil || !bytes.Equal(gotBak, maxLine) {
			t.Fatalf("MaxUint64 backup mutated on refusal: err=%v", err)
		}

		// Rotation at activeGen == MaxUint64 must also fail closed without wraparound.
		dirM2 := makeTrustedTestDir(t)
		wM, err := OpenRotatingWriter(StorageConfig{OutDir: dirM2, MaxBytes: MinMaxBytes})
		if err != nil {
			t.Fatalf("open dirM2: %v", err)
		}
		defer wM.Close()
		wM.activeGen = math.MaxUint64
		var seqM uint64
		for {
			ln := makeTestDropLine(t, "pflog-max", math.MaxUint64, seqM+1, "utun233")
			if wM.WillRotate(len(ln)) {
				break
			}
			seqM++
			if pub, _, aErr := wM.Append(ln, math.MaxUint64); aErr != nil || !pub {
				t.Fatalf("fill max gen: %v", aErr)
			}
		}
		trig := makeTestDropLine(t, "pflog-max", 1, seqM+1, "utun233")
		if pub, rot, aErr := wM.Append(trig, 1); pub || rot || ErrorCodeOf(aErr) != CodeStorageError {
			t.Fatalf("MaxUint64 rotation got pub=%v rot=%v err=%v, want false false storage_error", pub, rot, aErr)
		}
	})
}
