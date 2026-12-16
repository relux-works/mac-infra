//go:build darwin

package cameracapture

import (
	"bytes"
	"encoding/json"
	"errors"
	"image/color"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCanonicalTempParentAndOwnedFDs(t *testing.T) {
	base := shortTempDir(t)
	// Pass /tmp/... alias explicitly to verify canonical /private/tmp expansion.
	rel, err := filepath.Rel("/tmp", base)
	if err != nil {
		t.Fatalf("rel: %v", err)
	}
	outPath := filepath.Join("/tmp", rel, "cam-out")
	store, err := OpenRootAndLock(outPath, true)
	if err != nil {
		t.Fatalf("OpenRootAndLock: %v", err)
	}
	defer store.Close()

	if !strings.HasPrefix(store.OutDir, "/private/tmp/") {
		t.Fatalf("expected canonical /private/tmp prefix, got %q", store.OutDir)
	}
	if err := store.InitSubdirsAndReconcile(RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}); err != nil {
		t.Fatalf("InitSubdirsAndReconcile: %v", err)
	}
	for _, sub := range []string{"", "frames", ".tmp"} {
		p := filepath.Join(store.OutDir, sub)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("lstat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s perm=%04o, want 0700", p, fi.Mode().Perm())
		}
	}
	lockFI, err := os.Lstat(filepath.Join(store.OutDir, "series.lock"))
	if err != nil || lockFI.Mode().Perm() != 0o600 {
		t.Fatalf("series.lock stat=%v err=%v", lockFI, err)
	}
}

func TestRefuseOutDirSymlinkAndUserSymlinkAncestor(t *testing.T) {
	base := shortTempDir(t)
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symLeaf := filepath.Join(base, "sym-leaf")
	if err := os.Symlink(realDir, symLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRootAndLock(symLeaf, true); ErrorCodeOf(err) != CodeUnsafePath || ExitCodeOf(err) != 2 {
		t.Fatalf("symlink leaf got %v, want unsafe_path/2", err)
	}
	nestedUnderSym := filepath.Join(symLeaf, "nested")
	if _, err := OpenRootAndLock(nestedUnderSym, true); ErrorCodeOf(err) != CodeUnsafePath || ExitCodeOf(err) != 2 {
		t.Fatalf("user symlink ancestor got %v, want unsafe_path/2", err)
	}
}

func TestRefuseDangerousRootAndLooseModes(t *testing.T) {
	home, _ := os.UserHomeDir()
	for _, bad := range []string{"/", "/tmp", "/private/tmp", "/System/Library/x", "/usr/local/x", home, "relative/path", "/tmp/../etc/foo"} {
		if _, err := CanonicalizeOutDir(bad); ErrorCodeOf(err) != CodeInvalidOutDir || ExitCodeOf(err) != 2 {
			t.Fatalf("bad root %q got %v, want invalid_out_dir/2", bad, err)
		}
	}

	base := shortTempDir(t)
	loose := filepath.Join(base, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRootAndLock(loose, true); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("0750 dir got %v, want unsafe_permissions", err)
	}

	// Special bit (sticky) must also be refused by exact 0o7777 check.
	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o700|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRootAndLock(sticky, true); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("sticky 1700 dir got %v, want unsafe_permissions", err)
	}
}

func TestRefuseControlSocketPathTooLong(t *testing.T) {
	// Exact boundary: Darwin sun_path is 104 bytes including NUL -> 103 OK, 104 refused.
	suffixLen := len("/" + controlSockName) // 13 bytes ("/control.sock")
	prefix := "/private/tmp/"               // 13 bytes
	okDir := prefix + strings.Repeat("a", MaxDarwinSunPath-1-len(prefix)-suffixLen)
	if len(filepath.Join(okDir, controlSockName)) != MaxDarwinSunPath-1 {
		t.Fatalf("boundary math bug: got %d", len(filepath.Join(okDir, controlSockName)))
	}
	if _, err := ControlSocketPath(okDir); err != nil {
		t.Fatalf("103-byte control socket path should pass: %v", err)
	}
	tooLongDir := okDir + "b"
	if len(filepath.Join(tooLongDir, controlSockName)) != MaxDarwinSunPath {
		t.Fatalf("boundary math bug: got %d", len(filepath.Join(tooLongDir, controlSockName)))
	}
	if _, err := ControlSocketPath(tooLongDir); ErrorCodeOf(err) != CodeControlSocketPathTooLong || ExitCodeOf(err) != 2 {
		t.Fatalf("104-byte socket path got %v, want control_socket_path_too_long/2", err)
	}
}

func TestRefuseLockContentionBeforeSubdirMutation(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "lock-first")
	s1, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatalf("s1 lock: %v", err)
	}
	defer s1.Close()

	// Note: s1 has NOT created frames/ or .tmp/ yet.
	if _, err := OpenRootAndLock(outDir, true); ErrorCodeOf(err) != CodeSeriesAlreadyRunning || ExitCodeOf(err) != 2 {
		t.Fatalf("contending lock got %v, want series_already_running/2", err)
	}
	for _, sub := range []string{"frames", ".tmp"} {
		if _, err := os.Lstat(filepath.Join(outDir, sub)); !os.IsNotExist(err) {
			t.Fatalf("contending caller mutated %s before lock admission", sub)
		}
	}
}

func TestRefuseUnsafeExistingManifestLeaf(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "unsafe-leaf")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.InitSubdirsAndReconcile(RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}); err != nil {
		t.Fatal(err)
	}
	// Plant a symlink at latest.json -> must be refused before replacement.
	if err := os.Symlink("/private/tmp/other", filepath.Join(store.OutDir, "latest.json")); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteAtomicJSON("latest.json", LatestManifest{Schema: SchemaLatest}); ErrorCodeOf(err) != CodeUnsafePath {
		t.Fatalf("symlink latest.json got %v, want unsafe_path", err)
	}
}

func TestAtomicFramePairAndLatestLast(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "pub")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}

	full := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 120, G: 80, B: 40, A: 255}), 85)
	prev := encodeJPEG(t, makeSolidImage(32, 24, color.RGBA{R: 120, G: 80, B: 40, A: 255}), 85)
	sid, _ := GenerateID("s", time.Now().UTC())
	pub, err := store.PlanAndPublishFramePair(ret, sid, 1, time.Now().UTC(), time.Time{}, full, prev, nil, LatestManifest{Device: "Cam0", Width: 64, Height: 48, PreviewWidth: 32, PreviewHeight: 24})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	latest, err := store.ReadLatest()
	if err != nil {
		t.Fatalf("ReadLatest: %v", err)
	}
	if latest.SeriesID != sid || latest.Seq != 1 || latest.FullPath != pub.Latest.FullPath {
		t.Fatalf("latest mismatch: %+v", latest)
	}
	for _, p := range []string{latest.FullPath, latest.PreviewPath, filepath.Join(store.OutDir, "latest.json")} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("artifact %s mode=%v err=%v", p, fi, err)
		}
	}
}

func TestImmutableExclusiveCrossSeriesFilenames(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "imm")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	jpg := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 50, G: 60, B: 70, A: 255}), 85)
	now := time.Now().UTC()
	sid1, _ := GenerateID("s", now)
	sid2, _ := GenerateID("s", now)
	if sid1 == sid2 {
		t.Fatal("generated colliding series IDs")
	}
	if _, err := store.PlanAndPublishFramePair(ret, sid1, 1, now, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"}); err != nil {
		t.Fatal(err)
	}
	// Attempting to republish identical (sid1, 1) must fail closed via exclusive Linkat (EEXIST).
	if _, err := store.PlanAndPublishFramePair(ret, sid1, 1, now, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"}); err == nil {
		t.Fatal("expected exclusive Linkat EEXIST refusal on duplicate (series_id, seq)")
	}
	// Distinct sid2 with seq=1 succeeds without overwriting sid1.
	if _, err := store.PlanAndPublishFramePair(ret, sid2, 1, now.Add(time.Second), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"}); err != nil {
		t.Fatalf("sid2 publish failed: %v", err)
	}
}

func TestReconcileOrphansAndHalfPairsUnderLock(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "reconcile")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	jpg := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 80, G: 80, B: 80, A: 255}), 85)
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	sid := "s-20261216T100000Z-0123456789abcdef"

	// Publish committed seq=1.
	pub, err := store.PlanAndPublishFramePair(ret, sid, 1, t0, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate crash leaving:
	// (a) proven .tmp staging alias hard-linked to frames/ seq=1 (Nlink==2)
	tmpAlias := filepath.Join(store.OutDir, ".tmp", ".full-0123456789abcdef")
	if err := os.Link(pub.Latest.FullPath, tmpAlias); err != nil {
		t.Fatal(err)
	}
	// (b) incomplete half-pair seq=2 (only full)
	halfFull := filepath.Join(store.OutDir, "frames", sid+"-000002-full.jpg")
	if err := os.WriteFile(halfFull, jpg, 0o600); err != nil {
		t.Fatal(err)
	}
	// (c) complete pair seq=3 on disk: Option B Reconcile is strictly non-destructive on
	// complete pairs (so committed history is NEVER destroyed by recovery heuristics).
	compFull := filepath.Join(store.OutDir, "frames", sid+"-000003-full.jpg")
	compPrev := filepath.Join(store.OutDir, "frames", sid+"-000003-preview.jpg")
	if err := os.WriteFile(compFull, jpg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(compPrev, jpg, 0o600); err != nil {
		t.Fatal(err)
	}
	// (d) unrecognized files in BOTH frames/ and .tmp/ that MUST be preserved untouched
	unrecFrame := filepath.Join(store.OutDir, "frames", "operator-note.txt")
	if err := os.WriteFile(unrecFrame, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	unrecTmp := filepath.Join(store.OutDir, ".tmp", "operator-note.tmp")
	if err := os.WriteFile(unrecTmp, []byte("keep-tmp"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := store.Reconcile(ret); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, gone := range []string{tmpAlias, halfFull} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected reconciled staging/half-pair removed: %s", gone)
		}
	}
	for _, kept := range []string{pub.Latest.FullPath, pub.Latest.PreviewPath, compFull, compPrev, unrecFrame, unrecTmp} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected artifact kept: %s (%v)", kept, err)
		}
	}
}

func requireTypedCode(t *testing.T, err error, wantCode Code, wantExit int) {
	t.Helper()
	var ce *Error
	if err == nil || !errors.As(err, &ce) {
		t.Fatalf("expected concrete *Error(%s), got %T (%v)", wantCode, err, err)
	}
	if ce.Code != wantCode || ce.ExitCode() != wantExit {
		t.Fatalf("got code=%s exit=%d (%v), want %s/%d", ce.Code, ce.ExitCode(), err, wantCode, wantExit)
	}
}

func TestReconcilePreservesFramesOnCorruptLatestJSON(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "corrupt-latest")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	jpg := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 70, G: 80, B: 90, A: 255}), 85)
	sid := "s-20261216T100000Z-0123456789abcdef"
	p1, err := store.PlanAndPublishFramePair(ret, sid, 1, time.Now().UTC(), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := store.PlanAndPublishFramePair(ret, sid, 2, time.Now().UTC().Add(time.Second), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}

	// Verify ErrorCodeOf(nil) == "" so negative assertions can never falsely pass on nil!
	if got := ErrorCodeOf(nil); got != "" {
		t.Fatalf("ErrorCodeOf(nil) = %q, want empty", got)
	}

	// 1. Corrupt JSON latest.json -> Reconcile MUST fail closed with concrete *Error storage_error/1 and preserve frames!
	if err := os.WriteFile(filepath.Join(store.OutDir, "latest.json"), []byte("{not-valid-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireTypedCode(t, store.Reconcile(ret), CodeStorageError, 1)
	for _, kept := range []string{p1.Latest.FullPath, p1.Latest.PreviewPath, p2.Latest.FullPath, p2.Latest.PreviewPath} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("corrupt latest.json recovery destroyed committed frame %s: %v", kept, err)
		}
	}

	// 2. Valid JSON but missing required schema/identity fields -> MUST fail closed & preserve frames.
	if err := os.WriteFile(filepath.Join(store.OutDir, "latest.json"), []byte(`{"schema":"wrong","series_id":"","seq":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	requireTypedCode(t, store.Reconcile(ret), CodeStorageError, 1)
	if _, err := os.Lstat(p2.Latest.FullPath); err != nil {
		t.Fatalf("invalid-schema latest.json destroyed committed frame: %v", err)
	}

	// 3. Inconsistent latest.json (seq=1 pointing at seq=2's paths) -> MUST fail closed and NEVER delete frames!
	inconsistentLatest := p1.Latest
	inconsistentLatest.FullPath = p2.Latest.FullPath
	inconsistentLatest.PreviewPath = p2.Latest.PreviewPath
	badLatBytes, _ := json.Marshal(inconsistentLatest)
	if err := os.WriteFile(filepath.Join(store.OutDir, "latest.json"), badLatBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	requireTypedCode(t, store.Reconcile(ret), CodeStorageError, 1)
	for _, kept := range []string{p1.Latest.FullPath, p2.Latest.FullPath} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("inconsistent latest.json destroyed committed artifact %s: %v", kept, err)
		}
	}

	// 4. Valid latest.json (seq=2) retaining seq=1, even with tightened policy on Reconcile:
	// MUST preserve committed seq=1 beside latest=seq=2 without deleting history!
	goodLatBytes, _ := json.Marshal(p2.Latest)
	if err := os.WriteFile(filepath.Join(store.OutDir, "latest.json"), goodLatBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	tight := RetentionConfig{MaxFrames: 1, MaxBytes: MinMaxBytes, MinRetain: 1}
	if err := store.Reconcile(tight); err != nil {
		t.Fatalf("Reconcile with tightened policy: %v", err)
	}
	for _, kept := range []string{p1.Latest.FullPath, p2.Latest.FullPath} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("Reconcile pruned committed frame %s prematurely before capture: %v", kept, err)
		}
	}
}

func TestReconcileNonDestructiveAcrossSeriesAndIdempotentPrune(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "mixed-recover")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	jpg := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 60, G: 70, B: 80, A: 255}), 85)
	sidA := "s-20261216T100000000000Z-000000000000000a"
	sidB := "snap-20261216T100001000000Z-000000000000000b"
	sidC := "snap-20261216T100002000000Z-000000000000000c"
	tA := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	tB := time.Date(2026, 12, 16, 10, 0, 1, 0, time.UTC)
	tC := time.Date(2026, 12, 16, 10, 0, 2, 0, time.UTC)

	// Series A commits seq 1 and seq 2, with stale series.json.last_seq=1.
	pA1, err := store.PlanAndPublishFramePair(ret, sidA, 1, tA, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	pA2, err := store.PlanAndPublishFramePair(ret, sidA, 2, tA.Add(time.Millisecond), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteAtomicJSON("series.json", SeriesManifest{
		Schema:   SchemaSeries,
		SeriesID: sidA,
		State:    StateStopped,
		LastSeq:  1,
	}); err != nil {
		t.Fatal(err)
	}
	// Later Snap B commits latest.json -> B:1.
	pB1, err := store.PlanAndPublishFramePair(ret, sidB, 1, tB, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	// Option B Reconcile MUST preserve A:1, A:2, AND B:1 (strictly non-destructive on complete pairs).
	if err := store.Reconcile(ret); err != nil {
		t.Fatalf("Reconcile mixed series: %v", err)
	}
	for _, kept := range []string{pA1.Latest.FullPath, pA2.Latest.FullPath, pB1.Latest.FullPath} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("mixed-series reconcile deleted committed frame %s: %v", kept, err)
		}
	}

	// Next publish under max_frames=min_retain=1 MUST idempotently prune ALL older excess pairs
	// (A:1, A:2, B:1) and leave ONLY C:1 cleanly!
	retOne := RetentionConfig{MaxFrames: 1, MaxBytes: 1 << 20, MinRetain: 1}
	pC1, err := store.PlanAndPublishFramePair(retOne, sidC, 1, tC, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatalf("publish under max_frames=min_retain=1: %v", err)
	}
	if !pC1.Committed || pC1.Pruned != 3 || pC1.Latest.RetainedCount != 1 {
		t.Fatalf("expected Committed=true Pruned=3 RetainedCount=1, got %+v", pC1)
	}
	for _, gone := range []string{pA1.Latest.FullPath, pA2.Latest.FullPath, pB1.Latest.FullPath} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected old pair pruned idempotently: %s", gone)
		}
	}
	if _, err := os.Lstat(pC1.Latest.FullPath); err != nil {
		t.Fatalf("expected newest C:1 kept: %v", err)
	}

	// Verify readOwnedJSONFromFD survives concurrent atomic WriteAtomicJSON replacements
	// (corroborating Nlink==0 / inode-change bounded retry without spurious unsafe_path).
	roStore, err := OpenRootReadOnly(store.OutDir)
	if err != nil {
		t.Fatal(err)
	}
	defer roStore.Close()
	var wg sync.WaitGroup
	stopWrite := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stopWrite:
				return
			default:
				_ = store.WriteAtomicJSON("series.json", SeriesManifest{
					Schema:   SchemaSeries,
					SeriesID: sidA,
					State:    StateRunning,
					LastSeq:  int64(i + 1),
				})
			}
		}
	}()
	for i := 0; i < 40; i++ {
		if _, rErr := roStore.ReadSeries(); rErr != nil {
			close(stopWrite)
			wg.Wait()
			t.Fatalf("concurrent atomic rename caused spurious ReadSeries error at iter %d: %v", i, rErr)
		}
	}
	close(stopWrite)
	wg.Wait()
}

func TestCompareFramePairsTransitiveEqualSecondAndReorderedMtime(t *testing.T) {
	tSame := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	items := []framePair{
		{seriesID: "s-20261216T100000Z-000000000000000b", seq: 1, idTime: tSame},
		{seriesID: "s-20261216T100000Z-000000000000000a", seq: 2, idTime: tSame},
		{seriesID: "s-20261216T100000Z-000000000000000a", seq: 1, idTime: tSame},
	}
	// Verify strict transitivity and antisymmetry over every triple.
	for i := range items {
		for j := range items {
			cIJ := compareFramePairs(items[i], items[j])
			cJI := compareFramePairs(items[j], items[i])
			if cIJ != -cJI {
				t.Fatalf("antisymmetry violated for (%d,%d): %d vs %d", i, j, cIJ, cJI)
			}
			for k := range items {
				cJK := compareFramePairs(items[j], items[k])
				cIK := compareFramePairs(items[i], items[k])
				if cIJ < 0 && cJK < 0 && !(cIK < 0) {
					t.Fatalf("transitivity violated: %v < %v < %v but cmp(i,k)=%d", items[i], items[j], items[k], cIK)
				}
			}
		}
	}
	sort.Slice(items, func(i, j int) bool { return compareFramePairs(items[i], items[j]) < 0 })
	if items[0].seriesID != "s-20261216T100000Z-000000000000000a" || items[0].seq != 1 || items[1].seq != 2 || items[2].seriesID != "s-20261216T100000Z-000000000000000b" {
		t.Fatalf("unexpected sorted order: %+v", items)
	}
}

func TestReadOwnedJSONRefusesFIFOWithoutBlockingAndFrameModeCustody(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "fifo-test")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}

	// Plant a FIFO (named pipe) at latest.json -> ReadLatest MUST fail closed
	// immediately with unsafe_path instead of blocking for a writer!
	fifoPath := filepath.Join(store.OutDir, "latest.json")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	start := time.Now()
	if _, err := store.ReadLatest(); ErrorCodeOf(err) != CodeUnsafePath {
		t.Fatalf("FIFO latest.json got %v, want unsafe_path", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("FIFO check took %s (should reject immediately without blocking)", elapsed)
	}
	_ = os.Remove(fifoPath)

	// Recognized frame file with loose permissions (0644) MUST fail custody check in Reconcile.
	badFrame := filepath.Join(store.OutDir, "frames", "s-20261216T100000Z-0123456789abcdef-000001-full.jpg")
	if err := os.WriteFile(badFrame, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badFrame, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ret); ErrorCodeOf(err) != CodeUnsafePermissions {
		t.Fatalf("0644 frame file got %v, want unsafe_permissions", err)
	}
}

func TestRetentionPrunesOldestChronologicallyAcrossSeries(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "ret-chrono")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 2, MaxBytes: 1 << 20, MinRetain: 1}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	jpg := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 90, G: 90, B: 90, A: 255}), 85)
	oldSID := "s-20261216T090000Z-0000000000000001"
	newSID := "s-20261216T100000Z-0000000000000002"
	tOld := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	// Older series with high seq=99, then newer series with seq=1 and seq=2.
	pOld, err := store.PlanAndPublishFramePair(ret, oldSID, 99, tOld, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	pNew1, err := store.PlanAndPublishFramePair(ret, newSID, 1, tNew, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	pNew2, err := store.PlanAndPublishFramePair(ret, newSID, 2, tNew.Add(time.Second), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	// MaxFrames=2 -> older series seq=99 MUST be pruned, newer seq=1 and seq=2 MUST survive.
	if _, err := os.Lstat(pOld.Latest.FullPath); !os.IsNotExist(err) {
		t.Fatalf("expected older series seq=99 pruned")
	}
	for _, keep := range []string{pNew1.Latest.FullPath, pNew2.Latest.FullPath} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("expected newer pair kept: %s (%v)", keep, err)
		}
	}
	if pNew2.Latest.RetainedMinSeq != 1 || pNew2.Latest.RetainedCount != 2 {
		t.Fatalf("unexpected retention metadata: %+v", pNew2.Latest)
	}
}

func TestRetentionMinRetainPrecedenceWarns(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "ret-warn")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	jpg := encodeJPEG(t, makeSolidImage(128, 128, color.RGBA{R: 120, G: 40, B: 200, A: 255}), 95)
	// MaxBytes = 4096 (smaller than 3 pairs), MinRetain = 3 -> keeps 3 pairs and emits warning.
	ret := RetentionConfig{MaxFrames: 5, MaxBytes: MinMaxBytes, MinRetain: 3, StrictMaxBytes: false}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	sid := "s-20261216T100000Z-0000000000000003"
	now := time.Now().UTC()
	var last PublishResult
	for seq := int64(1); seq <= 4; seq++ {
		var err error
		last, err = store.PlanAndPublishFramePair(ret, sid, seq, now.Add(time.Duration(seq)*time.Second), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
		if err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
	}
	if last.Latest.RetainedCount != 3 || last.Latest.RetainedMinSeq != 2 {
		t.Fatalf("expected rolling min_retain=3 (min_seq=2), got %+v", last.Latest)
	}
	if last.Warning != RetentionWarningMinRetainExceedsMaxBytes || last.Latest.RetentionWarning != RetentionWarningMinRetainExceedsMaxBytes {
		t.Fatalf("expected %s warning, got %q / %q", RetentionWarningMinRetainExceedsMaxBytes, last.Warning, last.Latest.RetentionWarning)
	}

	// Clock rollback test: incoming pair sorts BEFORE two existing newer pairs with min_retain=2.
	// Union {incoming} U {newest 2 global} MUST ALL be protected (zero deletions of newest 2)!
	tFuture1 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	tFuture2 := time.Date(2027, 1, 1, 10, 0, 1, 0, time.UTC)
	tRollback := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	existing := []framePair{
		{seriesID: "s-20270101T100000Z-0000000000000001", seq: 1, idTime: tFuture1, fullBytes: 3000, previewBytes: 3000, hasFull: true, hasPreview: true},
		{seriesID: "s-20270101T100001Z-0000000000000002", seq: 1, idTime: tFuture2, fullBytes: 3000, previewBytes: 3000, hasFull: true, hasPreview: true},
	}
	incoming := framePair{
		seriesID: "s-20260101T100000Z-0000000000000003", seq: 1, idTime: tRollback, fullBytes: 3000, previewBytes: 3000, hasFull: true, hasPreview: true,
	}
	rbPlan := planRetention(existing, &incoming, RetentionConfig{MaxFrames: 5, MaxBytes: MinMaxBytes, MinRetain: 2}, incoming.seriesID, incoming.seq)
	if len(rbPlan.toDelete) != 0 || rbPlan.retainedCount != 3 {
		t.Fatalf("clock rollback pruned newest global min_retain pair: toDelete=%+v retained=%d", rbPlan.toDelete, rbPlan.retainedCount)
	}
}

func TestRefuseMaxFramesLessThanMinRetain(t *testing.T) {
	err := ValidateRetentionConfig(RetentionConfig{MaxFrames: 5, MaxBytes: 1 << 20, MinRetain: 10})
	if ErrorCodeOf(err) != CodeRetentionPolicyConflict || ExitCodeOf(err) != 2 {
		t.Fatalf("got %v, want retention_policy_conflict/2", err)
	}
}

func TestStrictMaxBytesRefusesBeforePublish(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "ret-strict")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// Create a JPEG pair larger than 4096 bytes.
	img := makePatchedImage(256, 256, color.RGBA{R: 10, G: 20, B: 30, A: 255}, color.RGBA{R: 240, G: 220, B: 10, A: 255}, makeSolidImage(100, 100, color.RGBA{}).Bounds())
	jpg := encodeJPEG(t, img, 95)
	if int64(len(jpg)*2) <= MinMaxBytes {
		t.Fatalf("expected pair > %d bytes, got %d", MinMaxBytes, len(jpg)*2)
	}
	ret := RetentionConfig{MaxFrames: 5, MaxBytes: MinMaxBytes, MinRetain: 1, StrictMaxBytes: true}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	sid := "s-20261216T100000Z-0000000000000004"
	_, err = store.PlanAndPublishFramePair(ret, sid, 1, time.Now().UTC(), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if ErrorCodeOf(err) != CodeMaxBytesExceeded || ExitCodeOf(err) != 1 {
		t.Fatalf("strict overflow got %v, want max_bytes_exceeded/1", err)
	}
	// Verify ZERO files were published to frames/ or latest.json.
	if _, err := os.Lstat(filepath.Join(store.OutDir, "latest.json")); !os.IsNotExist(err) {
		t.Fatal("strict overflow should not have written latest.json")
	}
}

func TestReaderDetectsStalePrunedFrameRelativeToSeries(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "stale-reader")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 2, MaxBytes: 1 << 20, MinRetain: 2}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}
	jpg := encodeJPEG(t, makeSolidImage(32, 32, color.RGBA{R: 50, G: 50, B: 50, A: 255}), 85)
	sid := "s-20261216T100000Z-0000000000000005"
	now := time.Now().UTC()
	p1, err := store.PlanAndPublishFramePair(ret, sid, 1, now, time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PlanAndPublishFramePair(ret, sid, 2, now.Add(time.Second), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PlanAndPublishFramePair(ret, sid, 3, now.Add(2*time.Second), time.Time{}, jpg, jpg, nil, LatestManifest{Device: "Cam"}); err != nil {
		t.Fatal(err)
	}
	// Reader holding seq=1 path observes ENOENT and re-reads latest.json showing retained_min_seq=2 for sid.
	if _, err := os.Open(p1.Latest.FullPath); !os.IsNotExist(err) {
		t.Fatalf("expected ENOENT for pruned seq=1, got %v", err)
	}
	latest, err := store.ReadLatest()
	if err != nil {
		t.Fatal(err)
	}
	if latest.SeriesID != sid || latest.RetainedMinSeq != 2 || p1.Latest.Seq >= latest.RetainedMinSeq {
		t.Fatalf("expected stale detection via retained_min_seq=2 for %s, got %+v", sid, latest)
	}
}

func TestDiffOverlayAtomicPublishRetentionPruningAndReconcile(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "diff-storage")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ret := RetentionConfig{MaxFrames: 2, MaxBytes: 1 << 20, MinRetain: 1}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}

	fullJPG := encodeJPEG(t, makeSolidImage(64, 48, color.RGBA{R: 120, G: 80, B: 40, A: 255}), 85)
	prevJPG := encodeJPEG(t, makeSolidImage(32, 24, color.RGBA{R: 120, G: 80, B: 40, A: 255}), 85)
	diffJPG := encodeJPEG(t, makeSolidImage(32, 24, color.RGBA{R: 40, G: 26, B: 13, A: 255}), 85)
	sid := "s-20261216T120000000000Z-1122334455667788"
	now := time.Now().UTC()

	// 1. Publish seq=1 WITH diff overlay: verify 0600 custody, clean preview untouched,
	//    canonical diff_overlay_path + diff_overlay_bytes + diff_bbox in latest.json,
	//    and retained_bytes == full + preview + diff.
	bbox1 := &DiffBBox{X: 0, Y: 0, W: 8, H: 6}
	p1, err := store.PlanAndPublishFramePair(ret, sid, 1, now, time.Time{}, fullJPG, prevJPG, diffJPG, LatestManifest{
		Device:        "Cam0",
		Width:         64,
		Height:        48,
		PreviewWidth:  32,
		PreviewHeight: 24,
		Changed:       true,
		DiffScore:     0.5,
		DiffBBox:      bbox1,
	})
	if err != nil {
		t.Fatalf("publish seq=1 with diff overlay: %v", err)
	}
	wantDiffPath := filepath.Join(store.OutDir, "frames", sid+"-000001-diff.jpg")
	if p1.Latest.DiffOverlayPath != wantDiffPath || p1.Latest.DiffOverlayBytes != int64(len(diffJPG)) {
		t.Fatalf("unexpected diff overlay metadata: %+v", p1.Latest)
	}
	wantBytes1 := int64(len(fullJPG) + len(prevJPG) + len(diffJPG))
	if p1.Latest.RetainedBytes != wantBytes1 {
		t.Fatalf("retained_bytes=%d, want full+preview+diff=%d", p1.Latest.RetainedBytes, wantBytes1)
	}
	var stDiff unix.Stat_t
	if err := unix.Lstat(wantDiffPath, &stDiff); err != nil {
		t.Fatalf("lstat diff.jpg: %v", err)
	}
	if stDiff.Mode&0o7777 != 0o600 || stDiff.Nlink != 1 {
		t.Fatalf("diff.jpg custody mode=%04o nlink=%d, want 0600/1", stDiff.Mode&0o7777, stDiff.Nlink)
	}
	gotPrevBytes, err := os.ReadFile(p1.Latest.PreviewPath)
	if err != nil || !bytes.Equal(gotPrevBytes, prevJPG) {
		t.Fatalf("clean preview.jpg altered or unreadable: err=%v", err)
	}

	// 2. Publish seq=2 WITHOUT diff overlay: verify diff_overlay_path/bytes omitted from JSON.
	p2, err := store.PlanAndPublishFramePair(ret, sid, 2, now.Add(time.Second), time.Time{}, fullJPG, prevJPG, nil, LatestManifest{
		Device:        "Cam0",
		Width:         64,
		Height:        48,
		PreviewWidth:  32,
		PreviewHeight: 24,
	})
	if err != nil {
		t.Fatalf("publish seq=2 without diff overlay: %v", err)
	}
	rawLatest, err := os.ReadFile(filepath.Join(store.OutDir, "latest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rawLatest, &rawMap); err != nil {
		t.Fatal(err)
	}
	for _, omitted := range []string{"diff_overlay_path", "diff_overlay_bytes", "diff_bbox", "diff_warning"} {
		if _, exists := rawMap[omitted]; exists {
			t.Fatalf("latest.json should omit %q when absent: %s", omitted, string(rawLatest))
		}
	}
	wantBytes12 := wantBytes1 + int64(len(fullJPG)+len(prevJPG))
	if p2.Latest.RetainedBytes != wantBytes12 {
		t.Fatalf("retained_bytes after seq=2: got %d, want %d", p2.Latest.RetainedBytes, wantBytes12)
	}

	// 3. --strict-max-bytes MUST include incoming diffJPEG bytes and refuse BEFORE staging/committing!
	strictRet := RetentionConfig{
		MaxFrames:      2,
		MaxBytes:       int64(len(fullJPG)+len(prevJPG)) + 1, // fits full+preview, overflows once diffJPG is included!
		MinRetain:      1,
		StrictMaxBytes: true,
	}
	if strictRet.MaxBytes < MinMaxBytes {
		// Pad diffJPG so full+preview+diff crosses MinMaxBytes cleanly.
		padDiff := append(append([]byte{}, diffJPG...), make([]byte, int(MinMaxBytes))...)
		strictRet.MaxBytes = MinMaxBytes
		if _, err := store.PlanAndPublishFramePair(strictRet, sid, 9, now.Add(9*time.Second), time.Time{}, fullJPG, prevJPG, padDiff, LatestManifest{
			Device: "Cam0", Width: 64, Height: 48, PreviewWidth: 32, PreviewHeight: 24,
		}); ErrorCodeOf(err) != CodeMaxBytesExceeded {
			t.Fatalf("strict-max-bytes with diff overlay got %v, want max_bytes_exceeded", err)
		}
		if _, err := os.Lstat(filepath.Join(store.OutDir, "frames", sid+"-000009-diff.jpg")); !os.IsNotExist(err) {
			t.Fatalf("strict overflow left diff.jpg on disk")
		}
	}

	// 4. Publish seq=3 (MaxFrames=2): MUST evict seq=1 removing full.jpg, preview.jpg, AND diff.jpg with 0 orphans!
	p3, err := store.PlanAndPublishFramePair(ret, sid, 3, now.Add(2*time.Second), time.Time{}, fullJPG, prevJPG, diffJPG, LatestManifest{
		Device: "Cam0", Width: 64, Height: 48, PreviewWidth: 32, PreviewHeight: 24, Changed: true, DiffBBox: bbox1,
	})
	if err != nil {
		t.Fatalf("publish seq=3: %v", err)
	}
	if p3.Pruned != 1 {
		t.Fatalf("expected 1 pruned set, got %d", p3.Pruned)
	}
	for _, oldPath := range []string{p1.Latest.FullPath, p1.Latest.PreviewPath, p1.Latest.DiffOverlayPath} {
		if _, err := os.Lstat(oldPath); !os.IsNotExist(err) {
			t.Fatalf("pruned seq=1 left orphan artifact %s (err=%v)", oldPath, err)
		}
	}
	wantBytes23 := int64(len(fullJPG)+len(prevJPG)) + int64(len(fullJPG)+len(prevJPG)+len(diffJPG))
	if p3.Latest.RetainedBytes != wantBytes23 {
		t.Fatalf("retained_bytes after pruning seq=1: got %d, want %d", p3.Latest.RetainedBytes, wantBytes23)
	}

	// 5. Simulate mid-prune crash orphan -diff.jpg + non-canonical zero-padded alias on OVERLAY-FREE seq=2
	//    + crashed .tmp/.diff-<16hex>:
	//    Reconcile MUST clean proven .tmp/.diff-* and canonical orphan -diff.jpg while preserving complete seq=2 & seq=3,
	//    and scanFramePairsStrict MUST NOT collapse non-canonical 0000002-diff.jpg onto overlay-free seq=2!
	orphanDiff := filepath.Join(store.OutDir, "frames", sid+"-000099-diff.jpg")
	if err := os.WriteFile(orphanDiff, diffJPG, 0o600); err != nil {
		t.Fatal(err)
	}
	nonCanonAlias := filepath.Join(store.OutDir, "frames", sid+"-0000002-diff.jpg")
	if err := os.WriteFile(nonCanonAlias, diffJPG, 0o600); err != nil {
		t.Fatal(err)
	}
	tmpDiff := filepath.Join(store.OutDir, ".tmp", ".diff-abcdef0123456789")
	if err := os.WriteFile(tmpDiff, diffJPG, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ret); err != nil {
		t.Fatalf("Reconcile with orphan diff.jpg and .tmp/.diff: %v", err)
	}
	if _, err := os.Lstat(orphanDiff); !os.IsNotExist(err) {
		t.Fatalf("Reconcile did not remove orphan %s", orphanDiff)
	}
	if _, err := os.Lstat(tmpDiff); !os.IsNotExist(err) {
		t.Fatalf("Reconcile did not remove proven temp %s", tmpDiff)
	}
	pairsAfter, err := store.scanFramePairsStrict()
	if err != nil {
		t.Fatalf("scanFramePairsStrict after Reconcile: %v", err)
	}
	foundSeq2 := false
	for _, p := range pairsAfter {
		if p.seriesID == sid && p.seq == 2 {
			foundSeq2 = true
			if p.hasDiff || p.diffBytes != 0 || p.diffName != "" {
				t.Fatalf("non-canonical 0000002-diff.jpg collapsed onto overlay-free seq=2: %+v", p)
			}
		}
	}
	if !foundSeq2 {
		t.Fatalf("seq=2 missing from scanFramePairsStrict: %+v", pairsAfter)
	}
	// Complete seq=3 (full, preview, diff) and unrecognized non-canonical alias MUST remain intact;
	// remove non-canonical test file afterward so strict directory checks stay clean.
	for _, keep := range []string{p3.Latest.FullPath, p3.Latest.PreviewPath, p3.Latest.DiffOverlayPath, nonCanonAlias} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("Reconcile damaged file %s: %v", keep, err)
		}
	}
	_ = os.Remove(nonCanonAlias)

	// 6. Pre-rename expiry rollback MUST remove full, preview, AND diff.jpg even when
	//    manifest-temp unlink ALSO fails (Gate-1 P1-5 closure: deterministic post-staging clock jump!).
	tmpDirPath := filepath.Join(store.OutDir, ".tmp")
	fixedNow := now.Add(3 * time.Second)
	fixedDeadline := fixedNow.Add(10 * time.Second)
	hookFired := false
	nowForDeadlineCheckForTest = func() time.Time { return fixedNow }
	afterStageManifestForTest = func() {
		hookFired = true
		// Advance test clock past deadline strictly AFTER manifest temp staging,
		// and make .tmp read-only so unlinkIfExists fails with EACCES.
		fixedNow = fixedDeadline.Add(time.Second)
		_ = os.Chmod(tmpDirPath, 0o500)
	}
	defer func() {
		afterStageManifestForTest = nil
		nowForDeadlineCheckForTest = nil
		_ = os.Chmod(tmpDirPath, 0o700)
	}()
	pubExp, expErr := store.PlanAndPublishFramePair(ret, sid, 4, now.Add(3*time.Second), fixedDeadline, fullJPG, prevJPG, diffJPG, LatestManifest{
		Device: "Cam0", Width: 64, Height: 48, PreviewWidth: 32, PreviewHeight: 24,
	})
	afterStageManifestForTest = nil
	nowForDeadlineCheckForTest = nil
	_ = os.Chmod(tmpDirPath, 0o700)
	if !hookFired {
		t.Fatal("afterStageManifestForTest was not exercised")
	}
	if pubExp.Committed || ErrorCodeOf(expErr) != CodeStorageError || !strings.Contains(expErr.Error(), "cleanup expired temp") {
		t.Fatalf("pre-rename expiry with temp-unlink failure: committed=%t err=%v, want committed=false storage_error(cleanup expired temp)", pubExp.Committed, expErr)
	}
	// All three newly linked seq=4 siblings MUST be rolled back cleanly!
	for _, suf := range []string{"-000004-full.jpg", "-000004-preview.jpg", "-000004-diff.jpg"} {
		if _, err := os.Lstat(filepath.Join(store.OutDir, "frames", sid+suf)); !os.IsNotExist(err) {
			t.Fatalf("pre-rename expiry rollback leaked sibling frames/%s%s (err=%v)", sid, suf, err)
		}
	}
	// Prior latest.json (seq=3) MUST remain intact and valid!
	afterExpLatest, err := store.ReadLatest()
	if err != nil || afterExpLatest.Seq != 3 {
		t.Fatalf("latest.json damaged after pre-rename expiry rollback: latest=%+v err=%v", afterExpLatest, err)
	}
	// Clean the leftover staged manifest temp via Reconcile.
	if err := store.Reconcile(ret); err != nil {
		t.Fatalf("Reconcile after simulated temp-unlink fault: %v", err)
	}

	// 7. Incomplete referenced latest.json set (overlay-only AND all-siblings-missing) MUST fail closed
	//    STRICTLY BEFORE any .tmp/ or frames/ unlink while preserving both .tmp staging and remaining files!
	if err := os.Remove(p3.Latest.FullPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p3.Latest.PreviewPath); err != nil {
		t.Fatal(err)
	}
	tmpCanary := filepath.Join(store.OutDir, ".tmp", ".diff-0123456789abcdef")
	if err := os.WriteFile(tmpCanary, diffJPG, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ret); ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("overlay-only latest.json set: Reconcile got %v, want storage_error", err)
	}
	if _, err := os.Lstat(tmpCanary); err != nil {
		t.Fatalf("Reconcile unlinked .tmp canary before failing closed on incomplete latest: %v", err)
	}
	if _, err := os.Lstat(p3.Latest.DiffOverlayPath); err != nil {
		t.Fatalf("Reconcile deleted remaining overlay of incomplete latest set: %v", err)
	}
	// Also test ALL referenced siblings missing -> MUST still fail closed and preserve .tmp canary!
	if err := os.Remove(p3.Latest.DiffOverlayPath); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ret); ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("all-missing latest.json set: Reconcile got %v, want storage_error", err)
	}
	if _, err := os.Lstat(tmpCanary); err != nil {
		t.Fatalf("Reconcile unlinked .tmp canary before failing closed on all-missing latest: %v", err)
	}
}

func TestRefuseTamperedDiffOverlayOrBBoxInLatestManifest(t *testing.T) {
	base := shortTempDir(t)
	outDir := filepath.Join(base, "tampered-latest")
	store, err := OpenRootAndLock(outDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ret := RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 1}
	if err := store.InitSubdirsAndReconcile(ret); err != nil {
		t.Fatal(err)
	}

	jpg := encodeJPEG(t, makeSolidImage(32, 24, color.RGBA{R: 70, G: 70, B: 70, A: 255}), 85)
	sid := "s-20261216T120000000000Z-aabbccddeeff0011"
	pub, err := store.PlanAndPublishFramePair(ret, sid, 1, time.Now().UTC(), time.Time{}, jpg, jpg, nil, LatestManifest{
		Device: "Cam", Width: 32, Height: 24, PreviewWidth: 32, PreviewHeight: 24,
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		mutate func(*LatestManifest)
	}{
		{
			name:   "non_canonical_diff_overlay_path",
			mutate: func(m *LatestManifest) { m.DiffOverlayPath = "/private/tmp/evil-diff.jpg" },
		},
		{
			name:   "wrong_seq_diff_overlay_path",
			mutate: func(m *LatestManifest) { m.DiffOverlayPath = filepath.Join(store.OutDir, "frames", sid+"-000002-diff.jpg") },
		},
		{
			name:   "bbox_signed_int_overflow",
			mutate: func(m *LatestManifest) { m.DiffBBox = &DiffBBox{X: 1, Y: 0, W: math.MaxInt, H: 10} },
		},
		{
			name:   "bbox_out_of_bounds_x",
			mutate: func(m *LatestManifest) { m.DiffBBox = &DiffBBox{X: 30, Y: 0, W: 5, H: 10} },
		},
		{
			name:   "bbox_zero_width",
			mutate: func(m *LatestManifest) { m.DiffBBox = &DiffBBox{X: 0, Y: 0, W: 0, H: 10} },
		},
		{
			name:   "bbox_negative_y",
			mutate: func(m *LatestManifest) { m.DiffBBox = &DiffBBox{X: 0, Y: -1, W: 10, H: 10} },
		},
		{
			name: "bbox_zero_preview_dims",
			mutate: func(m *LatestManifest) {
				m.PreviewWidth = 0
				m.DiffBBox = &DiffBBox{X: 0, Y: 0, W: 1, H: 1}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := pub.Latest
			tc.mutate(&bad)
			if err := store.WriteAtomicJSON("latest.json", bad); err != nil {
				t.Fatal(err)
			}
			if err := store.Reconcile(ret); ErrorCodeOf(err) != CodeStorageError {
				t.Fatalf("%s: Reconcile got %v, want storage_error", tc.name, err)
			}
			// Committed frames MUST remain intact (fail-closed, non-destructive).
			if _, err := os.Lstat(pub.Latest.FullPath); err != nil {
				t.Fatalf("%s: committed frame damaged: %v", tc.name, err)
			}
		})
	}
}
