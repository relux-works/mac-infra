//go:build darwin

package cameracapture

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	// Allow StartSeries integration tests to spawn this test binary directly as
	// the detached `_supervise` process so supervisor runs under -race too.
	if len(os.Args) >= 6 && os.Args[1] == "_supervise" && os.Args[2] == "--readiness-fd" && os.Args[4] == "--config-fd" {
		os.Exit(RunSupervisor(3, 4))
	}
	os.Exit(m.Run())
}

// shortTempDir creates a private 0700 directory under /tmp with a short path so
// Darwin control.sock paths stay well below the 104-byte sun_path limit.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mcc-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func makeSolidImage(w, h int, c color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	return img
}

func makePatchedImage(w, h int, bg, patch color.RGBA, rect image.Rectangle) *image.RGBA {
	img := makeSolidImage(w, h, bg)
	for y := rect.Min.Y; y < rect.Max.Y && y < h; y++ {
		for x := rect.Min.X; x < rect.Max.X && x < w; x++ {
			if x >= 0 && y >= 0 {
				img.SetRGBA(x, y, patch)
			}
		}
	}
	return img
}

func encodeJPEG(t *testing.T, img image.Image, quality int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	return buf.Bytes()
}

func writeExecScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatalf("write script %s: %v", name, err)
	}
	return p
}
