package cameracapture

import (
	"image"
	"image/color"
	"math"
	"testing"
	"time"
)

func TestStaticDiffOffByDefault(t *testing.T) {
	tr := NewDiffTracker(DiffConfig{MinDiff: DefaultMinDiff})
	img := makeSolidImage(64, 64, color.RGBA{R: 100, G: 100, B: 100, A: 255})
	t0 := time.Now()

	d1 := tr.Evaluate(img, t0)
	if !d1.Emit || !d1.Changed || d1.DiffScore != 1.0 {
		t.Fatalf("first frame: %+v", d1)
	}
	tr.CommitEmitted(img, d1, t0)

	// Identical second frame MUST still emit when min_diff == 0.0.
	d2 := tr.Evaluate(img, t0.Add(time.Second))
	if !d2.Emit || !d2.Changed || d2.DiffScore != 0.0 {
		t.Fatalf("second frame with min_diff=0: %+v", d2)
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

	tr := NewDiffTracker(DiffConfig{MinDiff: 0.05, MaxSkipInterval: 10 * time.Second, MaxSkipIntervalSet: true})
	t0 := time.Now()

	// Frame 1: always emit baseline (changed=true -> arms 1 confirmation frame).
	d1 := tr.Evaluate(baseImg, t0)
	if !d1.Emit || !d1.Changed {
		t.Fatalf("d1=%+v", d1)
	}
	tr.CommitEmitted(baseImg, d1, t0)

	// Frame 2: static confirmation after changed Frame 1 -> forced_confirm=true, disarms.
	d1c := tr.Evaluate(baseImg, t0.Add(1*time.Second))
	if !d1c.Emit || d1c.Changed || !d1c.ForcedConfirm {
		t.Fatalf("expected startup confirmation frame, got %+v", d1c)
	}
	tr.CommitEmitted(baseImg, d1c, t0.Add(1*time.Second))

	// Frame 3: static after confirmation disarmed -> skipped.
	d2 := tr.Evaluate(baseImg, t0.Add(2*time.Second))
	if d2.Emit {
		t.Fatalf("expected static skip, got %+v", d2)
	}

	// Frame 3: single-tile LED fault -> emits changed=true and arms confirmation for N+1.
	d3 := tr.Evaluate(changed1, t0.Add(4*time.Second))
	if !d3.Emit || !d3.Changed {
		t.Fatalf("expected tile fault emission, got %+v", d3)
	}
	tr.CommitEmitted(changed1, d3, t0.Add(4*time.Second))

	// Frame 4 (N+1): STILL changing (red -> green) -> forced_confirm=true AND changed=true -> MUST REARM for N+2!
	d4 := tr.Evaluate(changed2, t0.Add(6*time.Second))
	if !d4.Emit || !d4.Changed || !d4.ForcedConfirm {
		t.Fatalf("expected changed N+1 with rearm, got %+v", d4)
	}
	tr.CommitEmitted(changed2, d4, t0.Add(6*time.Second))

	// Frame 5 (N+2): static green -> MUST still emit forced confirmation (changed=false, forced_confirm=true) and disarm!
	d5 := tr.Evaluate(changed2, t0.Add(8*time.Second))
	if !d5.Emit || d5.Changed || !d5.ForcedConfirm {
		t.Fatalf("expected rearmed static confirmation N+2, got %+v", d5)
	}
	tr.CommitEmitted(changed2, d5, t0.Add(8*time.Second))

	// Frame 6: static 2s after last emit -> skipped (confirmation disarmed).
	d6 := tr.Evaluate(changed2, t0.Add(10*time.Second))
	if d6.Emit {
		t.Fatalf("expected static skip after confirmation disarmed, got %+v", d6)
	}

	// Frame 7: static 10s after last emit (t0+8s -> t0+18s) -> forced_max_skip=true!
	d7 := tr.Evaluate(changed2, t0.Add(18*time.Second))
	if !d7.Emit || d7.Changed || !d7.ForcedMaxSkip {
		t.Fatalf("expected max-skip forced emission, got %+v", d7)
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
	}

	// Short duration < 120s MUST succeed when min_diff == 0.0.
	cOK := base
	if err := ValidateSeriesConfig(&cOK); err != nil {
		t.Fatalf("short duration with min_diff=0 should pass: %v", err)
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
