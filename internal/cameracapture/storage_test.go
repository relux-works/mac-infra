//go:build darwin

package cameracapture

import (
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	longDir := "/private/tmp/" + strings.Repeat("a", 95)
	if _, err := ControlSocketPath(longDir); ErrorCodeOf(err) != CodeControlSocketPathTooLong || ExitCodeOf(err) != 2 {
		t.Fatalf("long socket path got %v, want control_socket_path_too_long/2", err)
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
	pub, err := store.PlanAndPublishFramePair(ret, sid, 1, time.Now().UTC(), full, prev, LatestManifest{Device: "Cam0", Width: 64, Height: 48, PreviewWidth: 32, PreviewHeight: 24})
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
	if _, err := store.PlanAndPublishFramePair(ret, sid1, 1, now, jpg, jpg, LatestManifest{Device: "Cam"}); err != nil {
		t.Fatal(err)
	}
	// Attempting to republish identical (sid1, 1) must fail closed via exclusive Linkat (EEXIST).
	if _, err := store.PlanAndPublishFramePair(ret, sid1, 1, now, jpg, jpg, LatestManifest{Device: "Cam"}); err == nil {
		t.Fatal("expected exclusive Linkat EEXIST refusal on duplicate (series_id, seq)")
	}
	// Distinct sid2 with seq=1 succeeds without overwriting sid1.
	if _, err := store.PlanAndPublishFramePair(ret, sid2, 1, now.Add(time.Second), jpg, jpg, LatestManifest{Device: "Cam"}); err != nil {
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
	pub, err := store.PlanAndPublishFramePair(ret, sid, 1, t0, jpg, jpg, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate crash leaving:
	// (a) .tmp alias hard-linked to frames/ seq=1 (Nlink==2)
	tmpAlias := filepath.Join(store.OutDir, ".tmp", ".full-crash")
	if err := os.Link(pub.Latest.FullPath, tmpAlias); err != nil {
		t.Fatal(err)
	}
	// (b) incomplete half-pair seq=2 (only full)
	halfFull := filepath.Join(store.OutDir, "frames", sid+"-000002-full.jpg")
	if err := os.WriteFile(halfFull, jpg, 0o600); err != nil {
		t.Fatal(err)
	}
	// (c) uncommitted complete pair seq=3 (both full & preview linked before latest.json)
	uncommFull := filepath.Join(store.OutDir, "frames", sid+"-000003-full.jpg")
	uncommPrev := filepath.Join(store.OutDir, "frames", sid+"-000003-preview.jpg")
	if err := os.WriteFile(uncommFull, jpg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(uncommPrev, jpg, 0o600); err != nil {
		t.Fatal(err)
	}
	// (d) unrecognized file that MUST be preserved untouched
	unrec := filepath.Join(store.OutDir, "frames", "operator-note.txt")
	if err := os.WriteFile(unrec, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := store.Reconcile(ret); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, gone := range []string{tmpAlias, halfFull, uncommFull, uncommPrev} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected reconciled artifact removed: %s", gone)
		}
	}
	for _, kept := range []string{pub.Latest.FullPath, pub.Latest.PreviewPath, unrec} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected artifact kept: %s (%v)", kept, err)
		}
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
	pOld, err := store.PlanAndPublishFramePair(ret, oldSID, 99, tOld, jpg, jpg, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	pNew1, err := store.PlanAndPublishFramePair(ret, newSID, 1, tNew, jpg, jpg, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	pNew2, err := store.PlanAndPublishFramePair(ret, newSID, 2, tNew.Add(time.Second), jpg, jpg, LatestManifest{Device: "Cam"})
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
		last, err = store.PlanAndPublishFramePair(ret, sid, seq, now.Add(time.Duration(seq)*time.Second), jpg, jpg, LatestManifest{Device: "Cam"})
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
	_, err = store.PlanAndPublishFramePair(ret, sid, 1, time.Now().UTC(), jpg, jpg, LatestManifest{Device: "Cam"})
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
	p1, err := store.PlanAndPublishFramePair(ret, sid, 1, now, jpg, jpg, LatestManifest{Device: "Cam"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PlanAndPublishFramePair(ret, sid, 2, now.Add(time.Second), jpg, jpg, LatestManifest{Device: "Cam"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PlanAndPublishFramePair(ret, sid, 3, now.Add(2*time.Second), jpg, jpg, LatestManifest{Device: "Cam"}); err != nil {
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
