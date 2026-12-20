package cameracapture

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"reflect"
	"time"
)

type DiffTileMask struct {
	Width   int
	Height  int
	Cols    int
	Rows    int
	Changed []bool // len == Cols*Rows, row-major tr*Cols+tc
}

func (m DiffTileMask) HasChanged() bool {
	for _, c := range m.Changed {
		if c {
			return true
		}
	}
	return false
}

type DiffDecision struct {
	Emit          bool
	Changed       bool
	DiffScore     float64
	GlobalMAD     float64
	MaxTileDelta  float64
	DiffBBox      *DiffBBox
	TileMask      DiffTileMask
	Warning       string
	WarningDetail string
	ForcedConfirm bool
	ForcedMaxSkip bool
}

func (d DiffDecision) HasChangedTiles() bool {
	return d.DiffBBox != nil && d.TileMask.HasChanged()
}

func isValidImage(img image.Image) bool {
	if img == nil {
		return false
	}
	if v := reflect.ValueOf(img); v.Kind() == reflect.Ptr && v.IsNil() {
		return false
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	return w > 0 && h > 0 && w <= MaxImageDimension && h <= MaxImageDimension && int64(w)*int64(h) <= MaxImagePixels
}

func absDiffU32(a, b uint32) uint64 {
	if a >= b {
		return uint64(a - b)
	}
	return uint64(b - a)
}

func absDiffU64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

// ComputeDiffWithTiles computes global normalized RGB MAD and per-tile
// min(8,W) x min(8,H) RGB/Rec.601-luma deltas between prev and curr using exact
// integer accumulation and single normalization so globalMAD <= maxTileDelta
// ALWAYS holds without floating-point drift. When minDiff > 0, it also computes
// the changed-tile mask (tileDelta >= minDiff) and exact preview-pixel DiffBBox.
func ComputeDiffWithTiles(prev, curr image.Image, minDiff float64) (diffScore, globalMAD, maxTileDelta float64, bbox *DiffBBox, mask DiffTileMask, warning string, detail string) {
	if !isValidImage(curr) || !isValidImage(prev) {
		return 1.0, 1.0, 1.0, nil, DiffTileMask{}, DiffWarningEvalFailed, "preview image is nil or has invalid dimensions"
	}
	pb := prev.Bounds()
	cb := curr.Bounds()
	w, h := cb.Dx(), cb.Dy()
	if pb.Dx() != w || pb.Dy() != h {
		return 1.0, 1.0, 1.0, nil, DiffTileMask{}, DiffWarningDimensionMismatch, fmt.Sprintf("preview dimensions changed from %dx%d to %dx%d", pb.Dx(), pb.Dy(), w, h)
	}

	cols := min(8, w)
	rows := min(8, h)
	mask = DiffTileMask{
		Width:  w,
		Height: h,
		Cols:   cols,
		Rows:   rows,
	}
	if minDiff > 0 {
		mask.Changed = make([]bool, cols*rows)
	}

	var globalSum uint64
	totalPixels := uint64(w) * uint64(h)
	hasChanged := false
	minX, minY := w, h
	maxX, maxY := 0, 0

	for tr := 0; tr < rows; tr++ {
		y0 := tr * h / rows
		y1 := (tr + 1) * h / rows
		for tc := 0; tc < cols; tc++ {
			x0 := tc * w / cols
			x1 := (tc + 1) * w / cols
			tilePixels := uint64(x1-x0) * uint64(y1-y0)
			if tilePixels == 0 {
				continue
			}
			var sumR, sumG, sumB, sumY uint64
			for y := y0; y < y1; y++ {
				for x := x0; x < x1; x++ {
					pr16, pg16, pb16, _ := prev.At(pb.Min.X+x, pb.Min.Y+y).RGBA()
					cr16, cg16, cb16, _ := curr.At(cb.Min.X+x, cb.Min.Y+y).RGBA()

					dr := absDiffU32(cr16, pr16)
					dg := absDiffU32(cg16, pg16)
					db := absDiffU32(cb16, pb16)

					// Exact integer 1000x Rec.601 luma delta: max 65535000 per pixel.
					py := 299*uint64(pr16) + 587*uint64(pg16) + 114*uint64(pb16)
					cy := 299*uint64(cr16) + 587*uint64(cg16) + 114*uint64(cb16)
					dy := absDiffU64(cy, py)

					sumR += dr
					sumG += dg
					sumB += db
					sumY += dy
					globalSum += dr + dg + db
				}
			}
			denRGB := float64(tilePixels) * 65535.0
			denY := float64(tilePixels) * 65535000.0
			tileR := float64(sumR) / denRGB
			tileG := float64(sumG) / denRGB
			tileB := float64(sumB) / denRGB
			tileY := float64(sumY) / denY
			tileDelta := max(tileY, max(tileR, max(tileG, tileB)))
			if tileDelta > 1.0 {
				tileDelta = 1.0
			}
			if tileDelta > maxTileDelta {
				maxTileDelta = tileDelta
			}
			if minDiff > 0 && tileDelta >= minDiff {
				mask.Changed[tr*cols+tc] = true
				hasChanged = true
				if x0 < minX {
					minX = x0
				}
				if y0 < minY {
					minY = y0
				}
				if x1 > maxX {
					maxX = x1
				}
				if y1 > maxY {
					maxY = y1
				}
			}
		}
	}

	globalMAD = float64(globalSum) / (float64(totalPixels) * 3.0 * 65535.0)
	if globalMAD > 1.0 {
		globalMAD = 1.0
	}
	// Enforce mathematical invariant globalMAD <= maxTileDelta against any
	// sub-ULP rounding at uniform-frame thresholds.
	if globalMAD > maxTileDelta {
		globalMAD = maxTileDelta
	}
	diffScore = maxTileDelta

	if minDiff > 0 && hasChanged {
		bbox = &DiffBBox{
			X: minX,
			Y: minY,
			W: maxX - minX,
			H: maxY - minY,
		}
	}
	return diffScore, globalMAD, maxTileDelta, bbox, mask, "", ""
}

// ComputeDiff computes global normalized RGB MAD and max min(8,W) x min(8,H)
// tile RGB/Rec.601-luma delta between prev and curr, returning diffScore =
// maxTileDelta in [0.0, 1.0]. Dimension changes or invalid images score 1.0.
func ComputeDiff(prev, curr image.Image) (diffScore, globalMAD, maxTileDelta float64) {
	score, mad, tile, _, _, _, _ := ComputeDiffWithTiles(prev, curr, 0)
	return score, mad, tile
}

// RenderDiffOverlayImage renders a pure-Go deterministic diff overlay directly
// from preview (never mutating preview): static tiles are dimmed to 85/256
// (~33.2% brightness), while changed tiles preserve 100% bit-exact unmodified
// RGB with zero color tinting or drawn bounding boxes.
func RenderDiffOverlayImage(preview image.Image, mask DiffTileMask) (*image.RGBA, error) {
	if !isValidImage(preview) {
		return nil, NewError(CodeFrameDecodeFailed, "overlay preview image is nil or invalid", nil)
	}
	b := preview.Bounds()
	w, h := b.Dx(), b.Dy()
	if w != mask.Width || h != mask.Height {
		return nil, NewError(CodeFrameDecodeFailed, fmt.Sprintf("overlay mask dimensions %dx%d != preview %dx%d", mask.Width, mask.Height, w, h), nil)
	}
	cols := min(8, w)
	rows := min(8, h)
	if mask.Cols != cols || mask.Rows != rows || len(mask.Changed) != cols*rows {
		return nil, NewError(CodeFrameDecodeFailed, "overlay tile mask dimensions invalid", nil)
	}
	if !mask.HasChanged() {
		return nil, NewError(CodeFrameDecodeFailed, "overlay tile mask has no changed tiles", nil)
	}

	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	rgbaSrc, isRGBA := preview.(*image.RGBA)

	for tr := 0; tr < rows; tr++ {
		y0 := tr * h / rows
		y1 := (tr + 1) * h / rows
		for tc := 0; tc < cols; tc++ {
			x0 := tc * w / cols
			x1 := (tc + 1) * w / cols
			changed := mask.Changed[tr*cols+tc]
			for y := y0; y < y1; y++ {
				dstRow := dst.PixOffset(0, y)
				if isRGBA {
					srcRow := rgbaSrc.PixOffset(b.Min.X, b.Min.Y+y)
					for x := x0; x < x1; x++ {
						si := srcRow + x*4
						di := dstRow + x*4
						r := rgbaSrc.Pix[si+0]
						g := rgbaSrc.Pix[si+1]
						bl := rgbaSrc.Pix[si+2]
						if !changed {
							r = uint8((uint16(r)*DiffOverlayDimFactorNum + DiffOverlayDimFactorDen/2) >> 8)
							g = uint8((uint16(g)*DiffOverlayDimFactorNum + DiffOverlayDimFactorDen/2) >> 8)
							bl = uint8((uint16(bl)*DiffOverlayDimFactorNum + DiffOverlayDimFactorDen/2) >> 8)
						}
						dst.Pix[di+0] = r
						dst.Pix[di+1] = g
						dst.Pix[di+2] = bl
						dst.Pix[di+3] = 255
					}
					continue
				}
				for x := x0; x < x1; x++ {
					r16, g16, b16, _ := preview.At(b.Min.X+x, b.Min.Y+y).RGBA()
					r := uint8(r16 >> 8)
					g := uint8(g16 >> 8)
					bl := uint8(b16 >> 8)
					if !changed {
						r = uint8((uint16(r)*DiffOverlayDimFactorNum + DiffOverlayDimFactorDen/2) >> 8)
						g = uint8((uint16(g)*DiffOverlayDimFactorNum + DiffOverlayDimFactorDen/2) >> 8)
						bl = uint8((uint16(bl)*DiffOverlayDimFactorNum + DiffOverlayDimFactorDen/2) >> 8)
					}
					dst.SetRGBA(x, y, color.RGBA{R: r, G: g, B: bl, A: 255})
				}
			}
		}
	}
	return dst, nil
}

// EncodeDiffOverlayJPEG renders and JPEG-encodes the diff overlay image.
func EncodeDiffOverlayJPEG(preview image.Image, mask DiffTileMask, quality int) ([]byte, error) {
	if quality < 1 || quality > 100 {
		return nil, NewError(CodeInvalidArgs, "overlay JPEG quality must be in 1..100", nil)
	}
	img, err := RenderDiffOverlayImage(preview, mask)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, NewError(CodeFrameDecodeFailed, "encode diff overlay JPEG", err)
	}
	return out.Bytes(), nil
}

type DiffTracker struct {
	manual          bool
	minDiff         float64
	maxSkipInterval time.Duration
	hasEmitted      bool
	baseline        image.Image
	lastEmittedAt   time.Time
	pendingConfirm  bool
}

func NewDiffTracker(cfg DiffConfig) *DiffTracker {
	return NewDiffTrackerForMode(cfg, false)
}

func NewDiffTrackerForMode(cfg DiffConfig, manual bool) *DiffTracker {
	return &DiffTracker{
		manual:          manual,
		minDiff:         cfg.MinDiff,
		maxSkipInterval: cfg.MaxSkipInterval,
	}
}

// Evaluate validates curr before baseline access, scores curr against the last
// emitted baseline (even on forced emissions), applies --min-diff / forced N+1
// confirmation / --max-skip-interval (periodic mode) or always-emit semantics
// (manual mode), fails open on eval errors or dimension mismatch, and updates
// baseline & pendingConfirm ONLY in CommitEmitted.
func (d *DiffTracker) Evaluate(curr image.Image, now time.Time) DiffDecision {
	wasPending := !d.manual && d.minDiff > 0 && d.pendingConfirm

	// Validate curr BEFORE baseline access (applies to both minDiff==0 and minDiff>0).
	if !isValidImage(curr) {
		return DiffDecision{
			Emit:          true,
			Changed:       true,
			DiffScore:     1.0,
			GlobalMAD:     1.0,
			MaxTileDelta:  1.0,
			ForcedConfirm: wasPending,
			Warning:       DiffWarningEvalFailed,
			WarningDetail: "preview image is nil or has invalid dimensions",
		}
	}

	// First frame (seq 1) or baseline reacquisition after a prior diff_eval_failed reset.
	if d.baseline == nil {
		return DiffDecision{
			Emit:          true,
			Changed:       true,
			DiffScore:     1.0,
			GlobalMAD:     1.0,
			MaxTileDelta:  1.0,
			ForcedConfirm: d.hasEmitted && wasPending,
		}
	}

	score, mad, tile, bbox, mask, warn, warnDetail := ComputeDiffWithTiles(d.baseline, curr, d.minDiff)
	if warn != "" {
		return DiffDecision{
			Emit:          true,
			Changed:       true,
			DiffScore:     1.0,
			GlobalMAD:     1.0,
			MaxTileDelta:  1.0,
			ForcedConfirm: wasPending,
			Warning:       warn,
			WarningDetail: warnDetail,
		}
	}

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
			DiffBBox:      bbox,
			TileMask:      mask,
			ForcedConfirm: wasPending,
		}
	}
	if d.manual {
		return DiffDecision{
			Emit:         true,
			Changed:      false,
			DiffScore:    score,
			GlobalMAD:    mad,
			MaxTileDelta: tile,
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
	d.hasEmitted = true
	if isValidImage(curr) {
		d.baseline = curr
	} else {
		d.baseline = nil
	}
	d.lastEmittedAt = now
	if !d.manual && d.minDiff > 0 {
		// Rearm confirmation strictly from whether THIS emitted frame changed
		// (so if forced N+1 also changed, N+2 is forced to confirm stability).
		d.pendingConfirm = dec.Changed
	}
}
