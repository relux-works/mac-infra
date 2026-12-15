package cameracapture

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"strconv"
)

const ExposureLumaSwingMax = 0.15

type CapturedFrame struct {
	FullJPEG      []byte
	PreviewJPEG   []byte
	FullImage     image.Image
	PreviewImage  image.Image
	Width         int
	Height        int
	PreviewWidth  int
	PreviewHeight int
	PixelFormat   string
	MeanLuma      float64
	MaxLuma       float64
}

// SplitJPEGFrames extracts exactly expected complete JPEG images from a raw
// image2pipe MJPEG stream using marker-aware framing (SOI .. segments .. SOS
// entropy scan with 0xFF00 byte-stuffing & RST0..7 .. EOI). Rejects leading or
// trailing garbage, truncated frames, or frame count mismatches.
func SplitJPEGFrames(data []byte, expected int) ([][]byte, error) {
	if expected < 1 {
		return nil, NewError(CodeInvalidArgs, "expected JPEG count must be >= 1", nil)
	}
	frames := make([][]byte, 0, expected)
	pos := 0
	n := len(data)

	for pos < n {
		if pos+2 > n || data[pos] != 0xFF || data[pos+1] != 0xD8 {
			return nil, NewError(CodeFrameDecodeFailed, fmt.Sprintf("missing JPEG SOI marker at offset %d", pos), nil)
		}
		start := pos
		pos += 2
		foundEOI := false

		for pos < n {
			if data[pos] != 0xFF {
				return nil, NewError(CodeFrameDecodeFailed, fmt.Sprintf("corrupt JPEG marker alignment at offset %d", pos), nil)
			}
			for pos < n && data[pos] == 0xFF {
				pos++
			}
			if pos >= n {
				return nil, NewError(CodeFrameDecodeFailed, "truncated JPEG marker", nil)
			}
			marker := data[pos]
			pos++

			if marker == 0xD9 { // EOI
				foundEOI = true
				frames = append(frames, data[start:pos])
				break
			}
			if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) || marker == 0xD8 {
				// Standalone marker (TEM, RST0..7)
				continue
			}
			if pos+2 > n {
				return nil, NewError(CodeFrameDecodeFailed, "truncated JPEG segment length", nil)
			}
			segLen := int(data[pos])<<8 | int(data[pos+1])
			if segLen < 2 || pos+segLen > n {
				return nil, NewError(CodeFrameDecodeFailed, "invalid JPEG segment length", nil)
			}
			pos += segLen

			if marker == 0xDA { // SOS: scan entropy-coded data until next non-stuffed/non-RST marker
				for pos < n {
					if data[pos] != 0xFF {
						pos++
						continue
					}
					markerStart := pos
					for pos < n && data[pos] == 0xFF {
						pos++
					}
					if pos >= n {
						return nil, NewError(CodeFrameDecodeFailed, "truncated JPEG entropy scan", nil)
					}
					b := data[pos]
					if b == 0x00 || (b >= 0xD0 && b <= 0xD7) {
						pos++
						continue
					}
					// Back up so the outer marker loop consumes 0xFF <b..>.
					pos = markerStart
					break
				}
			}
		}

		if !foundEOI {
			return nil, NewError(CodeFrameDecodeFailed, "truncated JPEG frame missing EOI", nil)
		}
		if len(frames) > expected {
			return nil, NewError(CodeFrameDecodeFailed, fmt.Sprintf("unexpected extra JPEG frames (got > %d)", expected), nil)
		}
	}

	if len(frames) != expected {
		return nil, NewError(CodeFrameDecodeFailed, fmt.Sprintf("expected %d JPEG frame(s), got %d", expected, len(frames)), nil)
	}
	return frames, nil
}

// DecodeBoundedJPEG validates image dimensions and total pixel count BEFORE
// allocating full decoded pixel buffers.
func DecodeBoundedJPEG(raw []byte) (image.Image, int, int, error) {
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, 0, NewError(CodeFrameDecodeFailed, "invalid JPEG header", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxImageDimension || cfg.Height > MaxImageDimension || int64(cfg.Width)*int64(cfg.Height) > MaxImagePixels {
		return nil, 0, 0, NewError(CodeFrameDecodeFailed, fmt.Sprintf("JPEG dimensions %dx%d exceed safe bounds", cfg.Width, cfg.Height), nil)
	}
	img, err := jpeg.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, 0, NewError(CodeFrameDecodeFailed, "JPEG decode failed", err)
	}
	b := img.Bounds()
	return img, b.Dx(), b.Dy(), nil
}

// MeanAndMaxLuma returns Rec.601 mean and max luminance normalized to [0.0, 1.0].
func MeanAndMaxLuma(img image.Image) (meanLuma float64, maxLuma float64) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return 0, 0
	}
	var sum float64
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r16, g16, b16, _ := img.At(x, y).RGBA()
			r := float64(r16) / 65535.0
			g := float64(g16) / 65535.0
			bl := float64(b16) / 65535.0
			yVal := 0.299*r + 0.587*g + 0.114*bl
			sum += yVal
			if yVal > maxLuma {
				maxLuma = yVal
			}
		}
	}
	return sum / float64(w*h), maxLuma
}

// DownscalePreview downscales img cleanly in pure Go using box-area averaging
// to at most maxWidth while preserving aspect ratio (never upscaling).
func DownscalePreview(img image.Image, maxWidth int, quality int) ([]byte, image.Image, int, int, error) {
	b := img.Bounds()
	sw, sh := b.Dx(), b.Dy()
	if sw <= 0 || sh <= 0 {
		return nil, nil, 0, 0, NewError(CodeFrameDecodeFailed, "empty image for preview", nil)
	}
	dw, dh := sw, sh
	if maxWidth > 0 && sw > maxWidth {
		dw = maxWidth
		dh = int(math.Round(float64(sh) * float64(dw) / float64(sw)))
		if dh < 1 {
			dh = 1
		}
	}

	var dst *image.RGBA
	if dw == sw && dh == sh {
		dst = image.NewRGBA(image.Rect(0, 0, dw, dh))
		for y := 0; y < dh; y++ {
			for x := 0; x < dw; x++ {
				dst.Set(x, y, img.At(b.Min.X+x, b.Min.Y+y))
			}
		}
	} else {
		dst = image.NewRGBA(image.Rect(0, 0, dw, dh))
		for dy := 0; dy < dh; dy++ {
			sy0 := dy * sh / dh
			sy1 := (dy + 1) * sh / dh
			if sy1 <= sy0 {
				sy1 = sy0 + 1
			}
			for dx := 0; dx < dw; dx++ {
				sx0 := dx * sw / dw
				sx1 := (dx + 1) * sw / dw
				if sx1 <= sx0 {
					sx1 = sx0 + 1
				}
				var rSum, gSum, bSum uint64
				var cnt uint64
				for sy := sy0; sy < sy1; sy++ {
					for sx := sx0; sx < sx1; sx++ {
						r16, g16, b16, _ := img.At(b.Min.X+sx, b.Min.Y+sy).RGBA()
						rSum += uint64(r16 >> 8)
						gSum += uint64(g16 >> 8)
						bSum += uint64(b16 >> 8)
						cnt++
					}
				}
				dst.SetRGBA(dx, dy, color.RGBA{
					R: uint8(rSum / cnt),
					G: uint8(gSum / cnt),
					B: uint8(bSum / cnt),
					A: 255,
				})
			}
		}
	}

	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: quality}); err != nil {
		return nil, nil, 0, 0, NewError(CodeFrameDecodeFailed, "encode preview JPEG", err)
	}
	return out.Bytes(), dst, dw, dh, nil
}

func jpegQualityToFFmpegQ(quality int) string {
	// Map 1..100 JPEG quality to FFmpeg MJPEG -q:v (2=best..31=lowest).
	if quality >= 95 {
		return "2"
	}
	if quality <= 10 {
		return "28"
	}
	q := int(math.Round(31.0 - (float64(quality)/100.0)*29.0))
	if q < 2 {
		q = 2
	}
	if q > 31 {
		q = 31
	}
	return strconv.Itoa(q)
}

// BuildFFmpegCaptureArgs constructs exact AVFoundation capture arguments:
//   - input options (-framerate, -video_size, -pixel_format) BEFORE -i
//   - -loglevel debug for verbatim '<name>' opened identity verification
//   - post-filter -frames:v 2 for readiness tail pair (warmup>=1), -frames:v 1 otherwise
//   - zero output scaling and zero filesystem paths (pipe:1 only)
func BuildFFmpegCaptureArgs(cfg CaptureConfig, inputTarget string, warmup int, tailPair bool) ([]string, int) {
	args := []string{"-hide_banner", "-loglevel", "debug", "-f", "avfoundation"}
	if cfg.FPS > 0 {
		args = append(args, "-framerate", strconv.Itoa(cfg.FPS))
	}
	if cfg.Size != "" {
		args = append(args, "-video_size", cfg.Size)
	}
	if cfg.PixelFormat != "" {
		args = append(args, "-pixel_format", cfg.PixelFormat)
	}
	args = append(args, "-i", inputTarget)

	expectedFrames := 1
	if warmup >= 1 {
		if tailPair {
			expectedFrames = 2
			args = append(args,
				"-vf", fmt.Sprintf("select=gte(n\\,%d)", warmup-1),
				"-fps_mode", "passthrough",
				"-frames:v", "2",
			)
		} else {
			args = append(args,
				"-vf", fmt.Sprintf("select=eq(n\\,%d)", warmup),
				"-fps_mode", "passthrough",
				"-frames:v", "1",
			)
		}
	} else {
		args = append(args, "-frames:v", "1")
	}
	args = append(args, "-f", "image2pipe", "-vcodec", "mjpeg", "-q:v", jpegQualityToFFmpegQ(cfg.JPEGQuality), "pipe:1")
	return args, expectedFrames
}

// CaptureSingleShot executes a bounded single-shot AVFoundation capture over
// pipe:1, verifies actual opened camera identity, format negotiation, JPEG
// framing, dimensions, exposure stability, and renders the preview in Go.
func CaptureSingleShot(ctx context.Context, cfg CaptureConfig, inv DeviceInventory, dev CameraDevice, readiness bool) (CapturedFrame, error) {
	warmup := cfg.WarmupFrames
	maxAttempts := 1
	if readiness && warmup >= 1 {
		maxAttempts = 2
	}
	inputTarget := FFmpegInputTarget(inv, dev)
	reqW, reqH, err := ParseSize(cfg.Size)
	if err != nil {
		return CapturedFrame{}, err
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return CapturedFrame{}, NewError(CodeCaptureTimeout, "capture deadline exceeded", ctx.Err())
		}
		tailPair := readiness && warmup >= 1
		args, expected := BuildFFmpegCaptureArgs(cfg, inputTarget, warmup, tailPair)
		diag := &avfCaptureDiagScanner{}
		res, runErr := RunProcessGroup(ctx, ProcSpec{
			Path:      cfg.FFmpegPath,
			Args:      args,
			Env:       BuildSanitizedEnv(nil),
			MaxStdout: MaxJPEGStreamBytes,
			MaxStderr: MaxFFmpegStderr,
			OnStderr:  diag.feedLine,
		})

		// Diagnostic precedence: explicit TCC denial first.
		if diag.tccDenied || DetectTCCDenial(string(res.Stderr)) {
			return CapturedFrame{}, NewError(CodeCameraPermissionDenied, "macOS TCC denied camera access", nil)
		}
		if res.TimedOut || (res.Canceled && ctx.Err() != nil) {
			return CapturedFrame{}, NewError(CodeCaptureTimeout, "ffmpeg capture timed out or canceled", runErr)
		}
		if res.ReadErr != nil {
			return CapturedFrame{}, NewError(CodeFFmpegFailed, "failed reading ffmpeg output pipes", res.ReadErr)
		}
		if res.StderrLineTruncated {
			return CapturedFrame{}, NewError(CodeDeviceIdentityMismatch, "ffmpeg emitted truncated diagnostic line; cannot verify identity", nil)
		}
		if runErr != nil {
			// Check if failure was due to audio/screen/explicit format refusal before generic ffmpeg_failed.
			if _, vErr := diag.verify(dev, cfg.Size, cfg.PixelFormat); vErr != nil {
				vc := ErrorCodeOf(vErr)
				if vc == CodeScreenCaptureForbidden || vc == CodeAudioDeviceForbidden ||
					(vc == CodeFormatMismatch && (diag.sizeRejected || diag.pixFmtRejected || diag.pixFmtOverride || diag.configFallback)) {
					return CapturedFrame{}, vErr
				}
			}
			return CapturedFrame{}, NewError(CodeFFmpegFailed, fmt.Sprintf("ffmpeg exited with code %d", res.ExitCode), runErr)
		}
		if res.StdoutTruncated {
			return CapturedFrame{}, NewError(CodeFrameDecodeFailed, "ffmpeg stdout exceeded maximum JPEG stream cap", nil)
		}

		openedInfo, vErr := diag.verify(dev, cfg.Size, cfg.PixelFormat)
		if vErr != nil {
			return CapturedFrame{}, vErr
		}

		rawFrames, splitErr := SplitJPEGFrames(res.Stdout, expected)
		if splitErr != nil {
			return CapturedFrame{}, splitErr
		}

		finalRaw := rawFrames[len(rawFrames)-1]
		finalImg, w, h, decErr := DecodeBoundedJPEG(finalRaw)
		if decErr != nil {
			return CapturedFrame{}, decErr
		}
		if cfg.Size != "" && (w != reqW || h != reqH) {
			return CapturedFrame{}, NewError(CodeFormatMismatch, fmt.Sprintf("captured frame dimensions %dx%d != requested --size %s", w, h, cfg.Size), nil)
		}

		meanCurr, maxCurr := MeanAndMaxLuma(finalImg)
		if !cfg.AllowDark && maxCurr == 0 {
			lastErr = NewError(CodeExposureUnstable, "captured all-zero black sensor frame", nil)
			if attempt < maxAttempts {
				warmup = min(warmup*2, MaxWarmupFrames)
				continue
			}
			return CapturedFrame{}, lastErr
		}

		if tailPair && len(rawFrames) == 2 {
			prevImg, pw, ph, pErr := DecodeBoundedJPEG(rawFrames[0])
			if pErr != nil {
				return CapturedFrame{}, pErr
			}
			if pw != w || ph != h {
				return CapturedFrame{}, NewError(CodeFrameDecodeFailed, fmt.Sprintf("warmup tail dimensions changed (%dx%d -> %dx%d)", pw, ph, w, h), nil)
			}
			meanPrev, maxPrev := MeanAndMaxLuma(prevImg)
			if !cfg.AllowDark && maxPrev == 0 {
				lastErr = NewError(CodeExposureUnstable, "captured all-zero black sensor frame in warmup tail", nil)
				if attempt < maxAttempts {
					warmup = min(warmup*2, MaxWarmupFrames)
					continue
				}
				return CapturedFrame{}, lastErr
			}
			if !cfg.AllowDark && math.Abs(meanCurr-meanPrev) > ExposureLumaSwingMax {
				lastErr = NewError(CodeExposureUnstable, fmt.Sprintf("exposure unstable across warmup tail (delta=%.4f > %.2f)", math.Abs(meanCurr-meanPrev), ExposureLumaSwingMax), nil)
				if attempt < maxAttempts {
					warmup = min(warmup*2, MaxWarmupFrames)
					continue
				}
				return CapturedFrame{}, lastErr
			}
		}

		previewJPEG, previewImg, prevW, prevH, prevErr := DownscalePreview(finalImg, cfg.PreviewWidth, cfg.JPEGQuality)
		if prevErr != nil {
			return CapturedFrame{}, prevErr
		}

		return CapturedFrame{
			FullJPEG:      finalRaw,
			PreviewJPEG:   previewJPEG,
			FullImage:     finalImg,
			PreviewImage:  previewImg,
			Width:         w,
			Height:        h,
			PreviewWidth:  prevW,
			PreviewHeight: prevH,
			PixelFormat:   openedInfo.PixelFormat,
			MeanLuma:      meanCurr,
			MaxLuma:       maxCurr,
		}, nil
	}
	return CapturedFrame{}, lastErr
}
