//go:build darwin

package cameracapture

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"math"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStaticDiffExplicitZeroDisablesFiltering(t *testing.T) {
	tr := NewDiffTracker(DiffConfig{MinDiff: 0.0, MinDiffSet: true})
	img := makeSolidImage(64, 64, color.RGBA{R: 100, G: 100, B: 100, A: 255})
	t0 := time.Now()

	d1 := tr.Evaluate(img, t0)
	if !d1.Emit || !d1.Changed || d1.DiffScore != 1.0 || d1.DiffBBox != nil || d1.Warning != "" {
		t.Fatalf("first frame: %+v", d1)
	}
	tr.CommitEmitted(img, d1, t0)

	// Identical second frame MUST still emit and omit diff_bbox when min_diff == 0.0.
	d2 := tr.Evaluate(img, t0.Add(time.Second))
	if !d2.Emit || !d2.Changed || d2.DiffScore != 0.0 || d2.DiffBBox != nil || d2.Warning != "" {
		t.Fatalf("second frame with min_diff=0: %+v", d2)
	}
	tr.CommitEmitted(img, d2, t0.Add(time.Second))

	// Even with min_diff == 0, invalid nil or typed-nil preview MUST fail-open with DiffWarningEvalFailed.
	dBad := tr.Evaluate(nil, t0.Add(2*time.Second))
	if !dBad.Emit || !dBad.Changed || dBad.DiffBBox != nil || dBad.Warning != DiffWarningEvalFailed {
		t.Fatalf("nil preview with min_diff=0: %+v", dBad)
	}
	tr.CommitEmitted(nil, dBad, t0.Add(2*time.Second))

	var typedNil *image.RGBA
	dTypedNil := tr.Evaluate(typedNil, t0.Add(2500*time.Millisecond))
	if !dTypedNil.Emit || !dTypedNil.Changed || dTypedNil.DiffBBox != nil || dTypedNil.Warning != DiffWarningEvalFailed {
		t.Fatalf("typed-nil preview with min_diff=0: %+v", dTypedNil)
	}
	tr.CommitEmitted(typedNil, dTypedNil, t0.Add(2500*time.Millisecond))

	// Next valid frame cleanly reacquires baseline with no warning and no bbox.
	dRec := tr.Evaluate(img, t0.Add(3*time.Second))
	if !dRec.Emit || !dRec.Changed || dRec.DiffBBox != nil || dRec.Warning != "" {
		t.Fatalf("baseline reacquisition with min_diff=0: %+v", dRec)
	}
}

func TestStaticDiffGlobalAndTileRearmAndMaxSkip(t *testing.T) {
	bg := color.RGBA{R: 20, G: 20, B: 20, A: 255}
	ledRed := color.RGBA{R: 255, G: 0, B: 0, A: 255}
	ledGreen := color.RGBA{R: 0, G: 255, B: 0, A: 255}

	baseImg := makeSolidImage(64, 64, bg)
	// Change a single 8x8 tile (1/64th of image = 1.56% area -> tiny global MAD, huge tile R delta!).
	changed1 := makePatchedImage(64, 64, bg, ledRed, image.Rect(0, 0, 8, 8))
	changed2 := makePatchedImage(64, 64, bg, ledGreen, image.Rect(0, 0, 8, 8))

	score, mad, tile := ComputeDiff(baseImg, changed1)
	if mad >= 0.02 || tile < 0.8 || score != tile {
		t.Fatalf("expected tiny global MAD (<0.02) and high tile delta (>0.8), got mad=%.4f tile=%.4f score=%.4f", mad, tile, score)
	}

	tr := NewDiffTracker(DiffConfig{MinDiff: 0.05, MinDiffSet: true, MaxSkipInterval: 10 * time.Second, MaxSkipIntervalSet: true})
	t0 := time.Now()

	// Frame 1: always emit baseline (changed=true -> arms 1 confirmation frame, omits diff_bbox).
	d1 := tr.Evaluate(baseImg, t0)
	if !d1.Emit || !d1.Changed || d1.DiffBBox != nil {
		t.Fatalf("d1=%+v", d1)
	}
	tr.CommitEmitted(baseImg, d1, t0)

	// Frame 2: static confirmation after changed Frame 1 -> forced_confirm=true, disarms, omits diff_bbox.
	d1c := tr.Evaluate(baseImg, t0.Add(1*time.Second))
	if !d1c.Emit || d1c.Changed || !d1c.ForcedConfirm || d1c.DiffBBox != nil {
		t.Fatalf("expected startup confirmation frame without bbox, got %+v", d1c)
	}
	tr.CommitEmitted(baseImg, d1c, t0.Add(1*time.Second))

	// Frame 3: static after confirmation disarmed -> skipped.
	d2 := tr.Evaluate(baseImg, t0.Add(2*time.Second))
	if d2.Emit {
		t.Fatalf("expected static skip, got %+v", d2)
	}

	// Frame 3: single-tile LED fault -> emits changed=true, exact diff_bbox (0,0,8,8), arms N+1.
	d3 := tr.Evaluate(changed1, t0.Add(4*time.Second))
	if !d3.Emit || !d3.Changed || d3.DiffBBox == nil || *d3.DiffBBox != (DiffBBox{X: 0, Y: 0, W: 8, H: 8}) {
		t.Fatalf("expected tile fault emission with bbox (0,0,8,8), got %+v", d3)
	}
	tr.CommitEmitted(changed1, d3, t0.Add(4*time.Second))

	// Frame 4 (N+1): STILL changing (red -> green) -> forced_confirm=true AND changed=true -> MUST REARM for N+2!
	d4 := tr.Evaluate(changed2, t0.Add(6*time.Second))
	if !d4.Emit || !d4.Changed || !d4.ForcedConfirm || d4.DiffBBox == nil || *d4.DiffBBox != (DiffBBox{X: 0, Y: 0, W: 8, H: 8}) {
		t.Fatalf("expected changed N+1 with bbox and rearm, got %+v", d4)
	}
	tr.CommitEmitted(changed2, d4, t0.Add(6*time.Second))

	// Frame 5 (N+2): static green -> MUST still emit forced confirmation (changed=false, forced_confirm=true, bbox nil) and disarm!
	d5 := tr.Evaluate(changed2, t0.Add(8*time.Second))
	if !d5.Emit || d5.Changed || !d5.ForcedConfirm || d5.DiffBBox != nil {
		t.Fatalf("expected rearmed static confirmation N+2 without bbox, got %+v", d5)
	}
	tr.CommitEmitted(changed2, d5, t0.Add(8*time.Second))

	// Frame 6: static 2s after last emit -> skipped (confirmation disarmed).
	d6 := tr.Evaluate(changed2, t0.Add(10*time.Second))
	if d6.Emit {
		t.Fatalf("expected static skip after confirmation disarmed, got %+v", d6)
	}

	// Frame 7: static 10s after last emit (t0+8s -> t0+18s) -> forced_max_skip=true, omits diff_bbox!
	d7 := tr.Evaluate(changed2, t0.Add(18*time.Second))
	if !d7.Emit || d7.Changed || !d7.ForcedMaxSkip || d7.DiffBBox != nil {
		t.Fatalf("expected max-skip forced emission without bbox, got %+v", d7)
	}
}

func TestRefuseInvalidMinDiffAndMaxSkipBounds(t *testing.T) {
	dir := shortTempDir(t)
	fake := writeExecScript(t, dir, "fake-ff", "exit 0")
	base := SeriesConfig{
		Capture: CaptureConfig{
			OutDir:         dir + "/out",
			FPS:            30,
			WarmupFrames:   0,
			PreviewWidth:   640,
			JPEGQuality:    85,
			CaptureTimeout: 5 * time.Second,
			FFmpegPath:     fake,
			Retention:      RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
		},
		Interval: 2 * time.Second,
		Duration: 10 * time.Second,
		Diff:     DiffConfig{MinDiff: 0.0, MinDiffSet: true},
	}

	// Short duration < 120s MUST succeed when explicit min_diff == 0.0.
	cOK := base
	if err := ValidateSeriesConfig(&cOK); err != nil {
		t.Fatalf("short duration with explicit min_diff=0 should pass: %v", err)
	}
	// Short duration with min_diff > 0 and unset max_skip clamps default cleanly to duration (10s).
	cClamp := base
	cClamp.Diff.MinDiff = 0.05
	if err := ValidateSeriesConfig(&cClamp); err != nil {
		t.Fatalf("short duration with min_diff>0 default max_skip should clamp: %v", err)
	}
	if cClamp.Diff.MaxSkipInterval != 10*time.Second {
		t.Fatalf("expected clamped max_skip=10s, got %s", cClamp.Diff.MaxSkipInterval)
	}

	for _, bad := range []float64{-0.1, 1.1, math.NaN(), math.Inf(1)} {
		c := base
		c.Diff.MinDiff = bad
		if err := ValidateSeriesConfig(&c); ErrorCodeOf(err) != CodeInvalidArgs || ExitCodeOf(err) != 2 {
			t.Fatalf("min_diff=%v got %v, want invalid_args/2", bad, err)
		}
	}
	cSmallSkip := base
	cSmallSkip.Diff.MinDiff = 0.05
	cSmallSkip.Diff.MaxSkipInterval = 1 * time.Second
	cSmallSkip.Diff.MaxSkipIntervalSet = true
	if err := ValidateSeriesConfig(&cSmallSkip); ErrorCodeOf(err) != CodeInvalidArgs {
		t.Fatalf("max_skip < interval got %v, want invalid_args", err)
	}
	cBigSkip := base
	cBigSkip.Diff.MinDiff = 0.05
	cBigSkip.Diff.MaxSkipInterval = 20 * time.Second
	cBigSkip.Diff.MaxSkipIntervalSet = true
	if err := ValidateSeriesConfig(&cBigSkip); ErrorCodeOf(err) != CodeInvalidArgs {
		t.Fatalf("max_skip > duration got %v, want invalid_args", err)
	}
}

func TestRefuseMissingMinDiffAndDiffOverlayWithZeroMinDiff(t *testing.T) {
	dir := shortTempDir(t)
	fake := writeExecScript(t, dir, "fake-ff", "exit 0")
	base := SeriesConfig{
		Capture: CaptureConfig{
			OutDir:         dir + "/out",
			FPS:            30,
			WarmupFrames:   0,
			PreviewWidth:   640,
			JPEGQuality:    85,
			CaptureTimeout: 5 * time.Second,
			FFmpegPath:     fake,
			Retention:      RetentionConfig{MaxFrames: 10, MaxBytes: 1 << 20, MinRetain: 2},
		},
		Interval: 2 * time.Second,
		Duration: 10 * time.Second,
	}

	// 1. Omitted MinDiffSet -> invalid_args (exit 2) in shared validator.
	cMissing := base
	if err := ValidateSeriesConfig(&cMissing); ErrorCodeOf(err) != CodeInvalidArgs || ExitCodeOf(err) != 2 {
		t.Fatalf("omitted MinDiffSet got %v, want invalid_args/2", err)
	}

	// 2. Explicit MinDiff == 0 with DiffOverlay == true -> invalid_args (exit 2).
	cBadOverlay := base
	cBadOverlay.Diff = DiffConfig{MinDiff: 0.0, MinDiffSet: true, DiffOverlay: true}
	if err := ValidateSeriesConfig(&cBadOverlay); ErrorCodeOf(err) != CodeInvalidArgs || ExitCodeOf(err) != 2 {
		t.Fatalf("diff-overlay with min-diff=0 got %v, want invalid_args/2", err)
	}

	// 3. Explicit MinDiff > 0 with DiffOverlay == true -> valid.
	cGoodOverlay := base
	cGoodOverlay.Diff = DiffConfig{MinDiff: 0.02, MinDiffSet: true, DiffOverlay: true}
	if err := ValidateSeriesConfig(&cGoodOverlay); err != nil {
		t.Fatalf("diff-overlay with min-diff>0 should pass: %v", err)
	}

	// 4. Supervisor JSON config decode path MUST also enforce both guards fail-closed (exit 2).
	for _, tc := range []struct {
		name string
		cfg  SeriesConfig
	}{
		{"supervisor_missing_min_diff", cMissing},
		{"supervisor_overlay_with_zero_min_diff", cBadOverlay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawCfg, err := json.Marshal(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			readyR, readyW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			cfgR, cfgW, err := os.Pipe()
			if err != nil {
				_ = readyR.Close()
				_ = readyW.Close()
				t.Fatal(err)
			}
			if _, err := cfgW.Write(rawCfg); err != nil {
				t.Fatal(err)
			}
			_ = cfgW.Close()

			// Pass duplicated descriptors so RunSupervisorWithStderr owns and closes
			// its own FDs without racing Go finalizers on readyW/cfgR.
			readyDup, err := unix.Dup(int(readyW.Fd()))
			if err != nil {
				_ = readyR.Close()
				_ = readyW.Close()
				_ = cfgR.Close()
				t.Fatal(err)
			}
			cfgDup, err := unix.Dup(int(cfgR.Fd()))
			if err != nil {
				_ = unix.Close(readyDup)
				_ = readyR.Close()
				_ = readyW.Close()
				_ = cfgR.Close()
				t.Fatal(err)
			}
			_ = readyW.Close()
			_ = cfgR.Close()

			var warnBuf bytes.Buffer
			exitCode := RunSupervisorWithStderr(readyDup, cfgDup, &warnBuf)
			var reply ReadinessReply
			decErr := json.NewDecoder(readyR).Decode(&reply)
			_ = readyR.Close()
			if exitCode != 2 {
				t.Fatalf("%s supervisor exit=%d, want 2", tc.name, exitCode)
			}
			if decErr != nil || reply.OK || reply.Code != CodeInvalidArgs {
				t.Fatalf("%s supervisor reply=%+v err=%v, want ok=false code=invalid_args", tc.name, reply, decErr)
			}
		})
	}
}

func TestDiffBBoxGeometryExactAndNonMultipleOf8(t *testing.T) {
	bg := color.RGBA{R: 30, G: 30, B: 30, A: 255}
	fg := color.RGBA{R: 230, G: 40, B: 40, A: 255}

	// Non-multiple-of-8 dimensions: 100x75 partitioned into 8x8 tiles.
	// Tile (tc=7, tr=7): x=[87,100), y=[65,75) -> w=13, h=10, x+w=100, y+h=75.
	base := makeSolidImage(100, 75, bg)
	singleTile := makePatchedImage(100, 75, bg, fg, image.Rect(87, 65, 100, 75))
	score, mad, tile, bbox, mask, warn, _ := ComputeDiffWithTiles(base, singleTile, 0.05)
	if warn != "" || score != tile || mad > tile {
		t.Fatalf("single tile 100x75: score=%v mad=%v tile=%v warn=%q", score, mad, tile, warn)
	}
	wantSingle := DiffBBox{X: 87, Y: 65, W: 13, H: 10}
	if bbox == nil || *bbox != wantSingle {
		t.Fatalf("single tile bbox=%+v, want %+v", bbox, wantSingle)
	}
	if bbox.X < 0 || bbox.Y < 0 || bbox.W <= 0 || bbox.H <= 0 || bbox.X+bbox.W > 100 || bbox.Y+bbox.H > 75 {
		t.Fatalf("bbox out of preview bounds: %+v", *bbox)
	}
	changedCount := 0
	for _, c := range mask.Changed {
		if c {
			changedCount++
		}
	}
	if changedCount != 1 || !mask.Changed[7*8+7] {
		t.Fatalf("expected exactly 1 changed tile at (7,7), count=%d", changedCount)
	}

	// Union of two non-adjacent tiles on 100x75:
	// (tc=1, tr=2): x=[12,25), y=[18,28)
	// (tc=4, tr=5): x=[50,62), y=[46,56)
	// Union: x=[12,62) w=50, y=[18,56) h=38.
	multi := makePatchedImage(100, 75, bg, fg, image.Rect(12, 18, 25, 28))
	for y := 46; y < 56; y++ {
		for x := 50; x < 62; x++ {
			multi.SetRGBA(x, y, fg)
		}
	}
	_, _, _, bbox2, mask2, warn2, _ := ComputeDiffWithTiles(base, multi, 0.05)
	wantUnion := DiffBBox{X: 12, Y: 18, W: 50, H: 38}
	if warn2 != "" || bbox2 == nil || *bbox2 != wantUnion {
		t.Fatalf("union bbox=%+v warn=%q, want %+v", bbox2, warn2, wantUnion)
	}
	if !mask2.Changed[2*8+1] || !mask2.Changed[5*8+4] {
		t.Fatalf("expected tiles (1,2) and (4,5) marked changed")
	}

	// Exact integer accumulation closure of Gate-1 uniform 64x64 gray 51 -> 102 counterexample:
	// (102-51)/255 = 51/255 = 0.2 EXACT. Test below, at, and above 0.2!
	g51 := makeSolidImage(64, 64, color.RGBA{R: 51, G: 51, B: 51, A: 255})
	g102 := makeSolidImage(64, 64, color.RGBA{R: 102, G: 102, B: 102, A: 255})
	for _, tc := range []struct {
		name      string
		thresh    float64
		wantCount int
		wantBBox  bool
	}{
		{"below_ulp", math.Nextafter(0.2, 0), 64, true},
		{"exact_0.2", 0.2, 64, true},
		{"above_ulp", math.Nextafter(0.2, 1), 0, false},
	} {
		s, m, td, bb, mk, w, _ := ComputeDiffWithTiles(g51, g102, tc.thresh)
		if w != "" {
			t.Fatalf("%s unexpected warn=%q", tc.name, w)
		}
		if s != 0.2 || m != 0.2 || td != 0.2 || m > td {
			t.Fatalf("%s expected exact 0.2 across score/mad/tile, got score=%.17g mad=%.17g tile=%.17g", tc.name, s, m, td)
		}
		cnt := 0
		for _, c := range mk.Changed {
			if c {
				cnt++
			}
		}
		if cnt != tc.wantCount {
			t.Fatalf("%s changed tiles=%d, want %d", tc.name, cnt, tc.wantCount)
		}
		if tc.wantBBox && (bb == nil || *bb != (DiffBBox{X: 0, Y: 0, W: 64, H: 64})) {
			t.Fatalf("%s bbox=%+v, want full 64x64", tc.name, bb)
		}
		if !tc.wantBBox && bb != nil {
			t.Fatalf("%s expected nil bbox above threshold, got %+v", tc.name, bb)
		}
	}
}

func TestDiffOverlayPixelExactAndCleanPreviewPreserved(t *testing.T) {
	// Distinct non-zero RGB static background and distinct RGB changed patch on non-multiple-of-8 100x75.
	staticCol := color.RGBA{R: 150, G: 120, B: 90, A: 255}
	changedCol := color.RGBA{R: 241, G: 173, B: 47, A: 255}

	prev := makeSolidImage(100, 75, staticCol)
	// Patch exact tile (tc=2, tr=3): x=[25,37), y=[28,37).
	curr := makePatchedImage(100, 75, staticCol, changedCol, image.Rect(25, 28, 37, 37))
	// Snapshot clean preview bytes BEFORE overlay render to prove zero mutation.
	cleanSnap := append([]byte(nil), curr.Pix...)

	_, _, _, bbox, mask, warn, _ := ComputeDiffWithTiles(prev, curr, 0.05)
	if warn != "" || bbox == nil || *bbox != (DiffBBox{X: 25, Y: 28, W: 12, H: 9}) {
		t.Fatalf("unexpected diff setup: bbox=%+v warn=%q", bbox, warn)
	}

	overlay, err := RenderDiffOverlayImage(curr, mask)
	if err != nil {
		t.Fatalf("RenderDiffOverlayImage: %v", err)
	}
	// 1. Clean preview image buffer MUST remain 100% untouched.
	if !bytes.Equal(curr.Pix, cleanSnap) {
		t.Fatal("RenderDiffOverlayImage mutated input preview image buffer")
	}

	// 2. Verify EVERY pixel of pre-encode overlay buffer:
	//    - Inside changed tile [25,37)x[28,37): 100% bit-exact unmodified RGB (zero tinting, zero box lines).
	//    - Outside changed tile: dimmed to independently calculated ~33.2% RGB:
	//      (150*85+128)>>8 = 50, (120*85+128)>>8 = 40, (90*85+128)>>8 = 30.
	wantStatic := color.RGBA{R: 50, G: 40, B: 30, A: 255}
	for y := 0; y < 75; y++ {
		for x := 0; x < 100; x++ {
			got := overlay.RGBAAt(x, y)
			inChanged := x >= 25 && x < 37 && y >= 28 && y < 37
			if inChanged {
				if got != changedCol {
					t.Fatalf("changed pixel (%d,%d) got %+v, want bit-exact %+v", x, y, got, changedCol)
				}
			} else {
				if got != wantStatic {
					t.Fatalf("static pixel (%d,%d) got %+v, want dimmed %+v", x, y, got, wantStatic)
				}
			}
		}
	}

	// 3. Verify JPEG encoding produces a valid bounded JPEG with matching dimensions.
	rawJPEG, err := EncodeDiffOverlayJPEG(curr, mask, 85)
	if err != nil {
		t.Fatalf("EncodeDiffOverlayJPEG: %v", err)
	}
	_, jw, jh, err := DecodeBoundedJPEG(rawJPEG)
	if err != nil || jw != 100 || jh != 75 {
		t.Fatalf("decoded overlay JPEG: %dx%d err=%v", jw, jh, err)
	}
}

func TestDiffFailOpenDimensionChangeAndEvalFallback(t *testing.T) {
	tr := NewDiffTracker(DiffConfig{MinDiff: 0.05, MinDiffSet: true, MaxSkipInterval: 30 * time.Second, MaxSkipIntervalSet: true})
	t0 := time.Now()

	imgA := makeSolidImage(64, 64, color.RGBA{R: 50, G: 50, B: 50, A: 255})
	imgB := makeSolidImage(100, 75, color.RGBA{R: 80, G: 80, B: 80, A: 255})
	imgBChanged := makePatchedImage(100, 75, color.RGBA{R: 80, G: 80, B: 80, A: 255}, color.RGBA{R: 255, G: 0, B: 0, A: 255}, image.Rect(0, 0, 12, 9))

	// Frame 1: establish 64x64 baseline (arms pendingConfirm=true).
	d1 := tr.Evaluate(imgA, t0)
	if !d1.Emit || !d1.Changed || d1.Warning != "" || d1.DiffBBox != nil {
		t.Fatalf("frame 1: %+v", d1)
	}
	tr.CommitEmitted(imgA, d1, t0)

	// Frame 2: sudden dimension change 64x64 -> 100x75 MUST fail-open with diff_dimension_mismatch,
	// emit frame without diff_bbox, preserve ForcedConfirm=true, and reset baseline to 100x75 on commit.
	d2 := tr.Evaluate(imgB, t0.Add(time.Second))
	if !d2.Emit || !d2.Changed || !d2.ForcedConfirm || d2.DiffBBox != nil || d2.Warning != DiffWarningDimensionMismatch {
		t.Fatalf("dimension mismatch fail-open: %+v", d2)
	}
	tr.CommitEmitted(imgB, d2, t0.Add(time.Second))

	// Frame 3: same 100x75 dimensions with a tile change MUST compare normally with zero warning and exact bbox!
	d3 := tr.Evaluate(imgBChanged, t0.Add(2*time.Second))
	if !d3.Emit || !d3.Changed || !d3.ForcedConfirm || d3.Warning != "" || d3.DiffBBox == nil || *d3.DiffBBox != (DiffBBox{X: 0, Y: 0, W: 12, H: 9}) {
		t.Fatalf("post-reset normal compare failed: %+v", d3)
	}
	tr.CommitEmitted(imgBChanged, d3, t0.Add(2*time.Second))

	// Frame 4: invalid nil preview MUST fail-open with diff_eval_failed, preserve ForcedConfirm=true,
	// omit diff_bbox, and reset baseline to nil on commit!
	d4 := tr.Evaluate(nil, t0.Add(3*time.Second))
	if !d4.Emit || !d4.Changed || !d4.ForcedConfirm || d4.DiffBBox != nil || d4.Warning != DiffWarningEvalFailed {
		t.Fatalf("nil preview fail-open: %+v", d4)
	}
	tr.CommitEmitted(nil, d4, t0.Add(3*time.Second))

	// Frame 5: typed-nil (*image.RGBA)(nil) and invalid 0x0 image MUST both fail-open
	// without panicking and MUST NOT overwrite baseline with invalid bounds.
	var typedNil *image.RGBA
	dTyped := tr.Evaluate(typedNil, t0.Add(3500*time.Millisecond))
	if !dTyped.Emit || !dTyped.Changed || !dTyped.ForcedConfirm || dTyped.DiffBBox != nil || dTyped.Warning != DiffWarningEvalFailed {
		t.Fatalf("typed-nil preview fail-open: %+v", dTyped)
	}
	tr.CommitEmitted(typedNil, dTyped, t0.Add(3500*time.Millisecond))
	if _, err := RenderDiffOverlayImage(typedNil, DiffTileMask{Width: 1, Height: 1, Cols: 1, Rows: 1, Changed: []bool{true}}); err == nil {
		t.Fatal("RenderDiffOverlayImage must reject typed-nil image without panicking")
	}

	zeroImg := image.NewRGBA(image.Rect(0, 0, 0, 0))
	d5 := tr.Evaluate(zeroImg, t0.Add(4*time.Second))
	if !d5.Emit || !d5.Changed || !d5.ForcedConfirm || d5.DiffBBox != nil || d5.Warning != DiffWarningEvalFailed {
		t.Fatalf("zero-bounds preview fail-open: %+v", d5)
	}
	tr.CommitEmitted(zeroImg, d5, t0.Add(4*time.Second))

	// Frame 6: valid frame after invalid baseline reset -> baseline reacquisition:
	// Emit=true, Changed=true, ForcedConfirm=true (preserved!), Warning="", DiffBBox=nil.
	d6 := tr.Evaluate(imgB, t0.Add(5*time.Second))
	if !d6.Emit || !d6.Changed || !d6.ForcedConfirm || d6.Warning != "" || d6.DiffBBox != nil {
		t.Fatalf("baseline reacquisition after eval error: %+v", d6)
	}
	tr.CommitEmitted(imgB, d6, t0.Add(5*time.Second))

	// Frame 7: static confirmation against newly reacquired 100x75 baseline -> ForcedConfirm=true, Changed=false, disarms.
	d7 := tr.Evaluate(imgB, t0.Add(6*time.Second))
	if !d7.Emit || d7.Changed || !d7.ForcedConfirm || d7.Warning != "" || d7.DiffBBox != nil {
		t.Fatalf("static confirm after reacquisition: %+v", d7)
	}
	tr.CommitEmitted(imgB, d7, t0.Add(6*time.Second))

	// Frame 8: static after disarm -> skipped cleanly!
	d8 := tr.Evaluate(imgB, t0.Add(7*time.Second))
	if d8.Emit {
		t.Fatalf("expected skip after reacquisition confirmation disarmed, got %+v", d8)
	}
}
