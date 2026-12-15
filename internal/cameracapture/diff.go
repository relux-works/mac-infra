package cameracapture

import (
	"image"
	"math"
	"time"
)

type DiffDecision struct {
	Emit          bool
	Changed       bool
	DiffScore     float64
	GlobalMAD     float64
	MaxTileDelta  float64
	ForcedConfirm bool
	ForcedMaxSkip bool
}

// ComputeDiff computes global normalized RGB MAD and max min(8,W) x min(8,H)
// tile RGB/Rec.601-luma delta between prev and curr, returning diffScore =
// max(globalMAD, maxTileDelta) in [0.0, 1.0]. Dimension changes score 1.0.
func ComputeDiff(prev, curr image.Image) (diffScore, globalMAD, maxTileDelta float64) {
	if prev == nil || curr == nil {
		return 1.0, 1.0, 1.0
	}
	pb := prev.Bounds()
	cb := curr.Bounds()
	w, h := cb.Dx(), cb.Dy()
	if w <= 0 || h <= 0 || pb.Dx() != w || pb.Dy() != h {
		return 1.0, 1.0, 1.0
	}

	cols := min(8, w)
	rows := min(8, h)
	var globalSum float64
	totalPixels := float64(w * h)

	for tr := 0; tr < rows; tr++ {
		y0 := tr * h / rows
		y1 := (tr + 1) * h / rows
		for tc := 0; tc < cols; tc++ {
			x0 := tc * w / cols
			x1 := (tc + 1) * w / cols
			var sumR, sumG, sumB, sumY float64
			tilePixels := float64((x1 - x0) * (y1 - y0))
			if tilePixels <= 0 {
				continue
			}
			for y := y0; y < y1; y++ {
				for x := x0; x < x1; x++ {
					pr16, pg16, pb16, _ := prev.At(pb.Min.X+x, pb.Min.Y+y).RGBA()
					cr16, cg16, cb16, _ := curr.At(cb.Min.X+x, cb.Min.Y+y).RGBA()

					pr := float64(pr16) / 65535.0
					pg := float64(pg16) / 65535.0
					pbl := float64(pb16) / 65535.0
					cr := float64(cr16) / 65535.0
					cg := float64(cg16) / 65535.0
					cbl := float64(cb16) / 65535.0

					dr := math.Abs(cr - pr)
					dg := math.Abs(cg - pg)
					db := math.Abs(cbl - pbl)
					dy := math.Abs((0.299*cr + 0.587*cg + 0.114*cbl) - (0.299*pr + 0.587*pg + 0.114*pbl))

					sumR += dr
					sumG += dg
					sumB += db
					sumY += dy
					globalSum += (dr + dg + db) / 3.0
				}
			}
			tileDelta := max(sumY/tilePixels, max(sumR/tilePixels, max(sumG/tilePixels, sumB/tilePixels)))
			if tileDelta > maxTileDelta {
				maxTileDelta = tileDelta
			}
		}
	}

	globalMAD = globalSum / totalPixels
	diffScore = max(globalMAD, maxTileDelta)
	if diffScore > 1.0 {
		diffScore = 1.0
	}
	return diffScore, globalMAD, maxTileDelta
}

type DiffTracker struct {
	minDiff         float64
	maxSkipInterval time.Duration
	baseline        image.Image
	lastEmittedAt   time.Time
	pendingConfirm  bool
}

func NewDiffTracker(cfg DiffConfig) *DiffTracker {
	return &DiffTracker{
		minDiff:         cfg.MinDiff,
		maxSkipInterval: cfg.MaxSkipInterval,
	}
}

// Evaluate scores curr against the last emitted baseline (even on forced
// emissions), applies --min-diff / forced N+1 confirmation / --max-skip-interval,
// and updates baseline & pendingConfirm ONLY when CommitEmitted is called.
func (d *DiffTracker) Evaluate(curr image.Image, now time.Time) DiffDecision {
	if d.baseline == nil {
		return DiffDecision{
			Emit:         true,
			Changed:      true,
			DiffScore:    1.0,
			GlobalMAD:    1.0,
			MaxTileDelta: 1.0,
		}
	}
	score, mad, tile := ComputeDiff(d.baseline, curr)
	if d.minDiff == 0 {
		return DiffDecision{
			Emit:         true,
			Changed:      true,
			DiffScore:    score,
			GlobalMAD:    mad,
			MaxTileDelta: tile,
		}
	}

	changed := score >= d.minDiff
	if changed {
		return DiffDecision{
			Emit:          true,
			Changed:       true,
			DiffScore:     score,
			GlobalMAD:     mad,
			MaxTileDelta:  tile,
			ForcedConfirm: d.pendingConfirm,
		}
	}
	if d.pendingConfirm {
		return DiffDecision{
			Emit:          true,
			Changed:       false,
			DiffScore:     score,
			GlobalMAD:     mad,
			MaxTileDelta:  tile,
			ForcedConfirm: true,
		}
	}
	if d.maxSkipInterval > 0 && now.Sub(d.lastEmittedAt) >= d.maxSkipInterval {
		return DiffDecision{
			Emit:          true,
			Changed:       false,
			DiffScore:     score,
			GlobalMAD:     mad,
			MaxTileDelta:  tile,
			ForcedMaxSkip: true,
		}
	}
	return DiffDecision{
		Emit:         false,
		Changed:      false,
		DiffScore:    score,
		GlobalMAD:    mad,
		MaxTileDelta: tile,
	}
}

func (d *DiffTracker) CommitEmitted(curr image.Image, dec DiffDecision, now time.Time) {
	d.baseline = curr
	d.lastEmittedAt = now
	if d.minDiff > 0 {
		// Rearm confirmation strictly from whether THIS emitted frame changed
		// (so if forced N+1 also changed, N+2 is forced to confirm stability).
		d.pendingConfirm = dec.Changed
	}
}
