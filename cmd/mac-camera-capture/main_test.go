package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/mac-infra/internal/cameracapture"
)

func TestMain(m *testing.M) {
	if len(os.Args) >= 6 && os.Args[1] == "_supervise" && os.Args[2] == "--readiness-fd" && os.Args[4] == "--config-fd" {
		os.Exit(cameracapture.RunSupervisor(3, 4))
	}
	os.Exit(m.Run())
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken stdout") }

func TestDevicesJSONCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.HasPrefix(out.String(), "mac-camera-capture ") {
		t.Fatalf("version: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mac-camera-capture devices") {
		t.Fatalf("help: code=%d out=%q", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"unknown-subcmd"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown cmd exit=%d, want 2", code)
	}

	dir, err := os.MkdirTemp("/tmp", "mcc-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	fake := filepath.Join(dir, "fake-ffmpeg")
	script := `#!/bin/sh
cat >&2 <<'EOF'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] OBSBOT Meet 2 StreamCamera
[AVFoundation indev @ 0x1] [1] Capture screen 0
[AVFoundation indev @ 0x1] AVFoundation audio devices:
[AVFoundation indev @ 0x1] [0] OBSBOT Meet 2 Microphone
EOF
exit 1
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code := run([]string{"devices", "--json", "--ffmpeg", fake}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("devices --json exit=%d err=%q", code, errBuf.String())
	}
	var payload struct {
		OK      bool `json:"ok"`
		Cameras []struct {
			Index int    `json:"index"`
			Name  string `json:"name"`
		} `json:"cameras"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal devices JSON: %v\n%s", err, out.String())
	}
	if !payload.OK || len(payload.Cameras) != 1 || payload.Cameras[0].Name != "OBSBOT Meet 2 StreamCamera" {
		t.Fatalf("unexpected cameras payload: %+v", payload)
	}

	// Refusal exit code 2 for screen capture selection via CLI.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"snap", "--json", "--ffmpeg", fake, "--device", "1", "--out-dir", filepath.Join(dir, "snap-out")}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "screen_capture_forbidden") {
		t.Fatalf("screen snap refusal: code=%d err=%q", code, errBuf.String())
	}

	// Refusal exit code 2 for unbounded duration (explicit --min-diff 0 isolates duration check).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"series", "start", "--json", "--ffmpeg", fake, "--min-diff", "0", "--duration", "0s", "--out-dir", filepath.Join(dir, "s-out")}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "invalid_args") || !strings.Contains(errBuf.String(), "--duration") {
		t.Fatalf("unbounded duration refusal: code=%d err=%q", code, errBuf.String())
	}
}

func TestCLIFlagErrorsJSONNonPositiveTimeoutsAndWriteFailure(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mcc-cli2-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	fake := filepath.Join(dir, "fake-ffmpeg")
	script := `#!/bin/sh
cat >&2 <<'EOF'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam
EOF
exit 1
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	// Unknown flag following --json MUST emit JSON invalid_args envelope and exit 2.
	var out, errBuf bytes.Buffer
	code := run([]string{"devices", "--json", "--no-such-flag"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("unknown flag after --json exit=%d, want 2", code)
	}
	var errPayload struct {
		OK   bool   `json:"ok"`
		Code string `json:"code"`
	}
	if err := json.Unmarshal(errBuf.Bytes(), &errPayload); err != nil || errPayload.OK || errPayload.Code != "invalid_args" {
		t.Fatalf("expected JSON invalid_args error on stderr, got %q (err=%v)", errBuf.String(), err)
	}

	// Explicit --timeout 0s on devices and series stop MUST fail closed as invalid_args (exit 2).
	errBuf.Reset()
	if code := run([]string{"devices", "--json", "--ffmpeg", fake, "--timeout", "0s"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) {
		t.Fatalf("devices --timeout 0s: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"series", "stop", "--json", "--out-dir", filepath.Join(dir, "s"), "--timeout", "0s"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) {
		t.Fatalf("series stop --timeout 0s: code=%d err=%q", code, errBuf.String())
	}

	// Failing stdout writer MUST return non-zero exit 1 instead of silently returning 0.
	errBuf.Reset()
	if code := run([]string{"devices", "--json", "--ffmpeg", fake}, failingWriter{}, &errBuf); code != 1 {
		t.Fatalf("stdout write failure exit=%d, want 1", code)
	}
	// Failing stdout on help and zero-arg usage MUST return exit 1.
	if code := run([]string{"help"}, failingWriter{}, &errBuf); code != 1 {
		t.Fatalf("help write failure exit=%d, want 1", code)
	}
	if code := run(nil, failingWriter{}, &errBuf); code != 1 {
		t.Fatalf("zero-arg usage write failure exit=%d, want 1", code)
	}
	// Standalone `--json` unknown command MUST emit JSON invalid_args and exit 2.
	errBuf.Reset()
	if code := run([]string{"--json"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) {
		t.Fatalf("standalone --json: code=%d err=%q", code, errBuf.String())
	}
	// `series --json` without subcommand MUST emit JSON invalid_args and exit 2.
	errBuf.Reset()
	if code := run([]string{"series", "--json"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) {
		t.Fatalf("series --json: code=%d err=%q", code, errBuf.String())
	}
	// Explicit nonpositive --hook-timeout without --on-frame MUST fail closed invalid_args/2 (explicit --min-diff 0 isolates hook-timeout check).
	errBuf.Reset()
	if code := run([]string{"series", "start", "--json", "--ffmpeg", fake, "--min-diff", "0", "--out-dir", filepath.Join(dir, "s-ht"), "--hook-timeout", "0s"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) || !strings.Contains(errBuf.String(), "--hook-timeout") {
		t.Fatalf("series start --hook-timeout 0s: code=%d err=%q", code, errBuf.String())
	}
	// Omitting --min-diff on series start MUST fail closed with exit 2 invalid_args (never silent 0.0 default).
	errBuf.Reset()
	if code := run([]string{"series", "start", "--json", "--ffmpeg", fake, "--out-dir", filepath.Join(dir, "s-nomd")}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) || !strings.Contains(errBuf.String(), "--min-diff") {
		t.Fatalf("series start without --min-diff: code=%d err=%q", code, errBuf.String())
	}
	// Passing --diff-overlay with explicit --min-diff 0 MUST fail closed with exit 2 invalid_args.
	errBuf.Reset()
	if code := run([]string{"series", "start", "--json", "--ffmpeg", fake, "--min-diff", "0", "--diff-overlay", "--out-dir", filepath.Join(dir, "s-badov")}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) || !strings.Contains(errBuf.String(), "--diff-overlay") {
		t.Fatalf("series start --min-diff 0 --diff-overlay: code=%d err=%q", code, errBuf.String())
	}
}

// TestZeroExternalRuntimeSurface enforces MB-CAM-001 across all non-test Go source
// files in cmd/mac-camera-capture and internal/cameracapture: zero imports, flags,
// environment reads, or wire tokens referencing Sanctuary, agent runtimes, or LLMs.
func TestZeroExternalRuntimeSurface(t *testing.T) {
	forbidden := []string{
		"sanctuary",
		"haligward",
		"archon",
		"curator",
		"voxloom",
		"anthropic",
		"openai",
		"gemini",
		"claude",
		"codex",
		"sh -c",
	}
	roots := []string{
		".",
		filepath.Join("..", "..", "internal", "cameracapture"),
	}
	fset := token.NewFileSet()
	checked := 0
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatalf("readdir %s: %v", root, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			p := filepath.Join(root, e.Name())
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			f, err := parser.ParseFile(fset, p, raw, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			for _, imp := range f.Imports {
				low := strings.ToLower(imp.Path.Value)
				for _, bad := range forbidden {
					if strings.Contains(low, bad) {
						t.Fatalf("%s imports forbidden token %q: %s", p, bad, imp.Path.Value)
					}
				}
			}
			lowSrc := strings.ToLower(string(raw))
			for _, bad := range forbidden {
				if strings.Contains(lowSrc, bad) {
					t.Fatalf("%s references forbidden external runtime/shell token %q", p, bad)
				}
			}
			checked++
		}
	}
	if checked < 8 {
		t.Fatalf("expected >= 8 production Go files checked, got %d", checked)
	}
}

func TestManualSeriesCLIRoundTripAndTextJSON(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mcc-mcli-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	mkImg := func(c color.RGBA, patch bool) []byte {
		img := image.NewRGBA(image.Rect(0, 0, 160, 90))
		for y := 0; y < 90; y++ {
			for x := 0; x < 160; x++ {
				px := c
				if patch && x < 16 && y < 16 {
					px = color.RGBA{R: 245, G: 20, B: 20, A: 255}
				}
				img.SetRGBA(x, y, px)
			}
		}
		var b bytes.Buffer
		if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 85}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	fBase := filepath.Join(dir, "base.jpg")
	fChg := filepath.Join(dir, "chg.jpg")
	if err := os.WriteFile(fBase, mkImg(color.RGBA{R: 40, G: 70, B: 130, A: 255}, false), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fChg, mkImg(color.RGBA{R: 40, G: 70, B: 130, A: 255}, true), 0o600); err != nil {
		t.Fatal(err)
	}
	ctr := filepath.Join(dir, "ctr")
	fake := filepath.Join(dir, "fake-ffmpeg")
	script := fmt.Sprintf(`#!/bin/sh
for a in "$@"; do
  if [ "$a" = "-list_devices" ]; then
    cat >&2 <<'INV'
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] Bench Cam 4K
INV
    exit 1
  fi
done
n=1
if [ -f %q ]; then n=$(($(cat %q) + 1)); fi
printf '%%d' "$n" > %q
echo "[in#0 @ 0x100] 'Bench Cam 4K' opened" >&2
echo "Input #0, avfoundation, from 'Bench Cam 4K:none':" >&2
echo "  Stream #0:0, 1, 1/1000000: Video: rawvideo, 1 reference frame, uyvy422, 160x90, 0/1, 1000k tbn" >&2
if [ "$n" -eq 1 ]; then /bin/cat %q; else /bin/cat %q; fi
exit 0
`, ctr, ctr, ctr, fBase, fChg)
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// Usage lists series <start|snap|status|stop>.
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "series <start|snap|status|stop>") {
		t.Fatalf("help missing series snap: code=%d out=%q", code, out.String())
	}

	// Refusal checks for --manual flag incompatibilities and series snap validation.
	outDir := filepath.Join(dir, "out")
	badCases := [][]string{
		{"series", "start", "--manual", "--interval", "5s", "--min-diff", "0", "--ffmpeg", fake, "--out-dir", outDir, "--json"},
		{"series", "start", "--manual", "--interval", "20s", "--min-diff", "0", "--ffmpeg", fake, "--out-dir", outDir, "--json"},
		{"series", "start", "--manual", "--max-skip-interval", "30s", "--min-diff", "0.05", "--ffmpeg", fake, "--out-dir", outDir, "--json"},
		{"series", "start", "--manual", "--min-diff", "0", "--diff-overlay", "--ffmpeg", fake, "--out-dir", outDir, "--json"},
		{"series", "start", "--manual", "--ffmpeg", fake, "--out-dir", outDir, "--json"},
		{"series", "start", "--manual", "--duration", "169h", "--min-diff", "0", "--ffmpeg", fake, "--out-dir", outDir, "--json"},
		{"series", "start", "--duration", "25h", "--min-diff", "0", "--ffmpeg", fake, "--out-dir", outDir, "--json"},
		{"series", "start", "--manual", "extra-pos", "--json"},
		{"series", "snap", "--out-dir", outDir, "--timeout", "0s", "--json"},
		{"series", "snap", "--out-dir", outDir, "extra-pos", "--json"},
	}
	for _, args := range badCases {
		out.Reset()
		errBuf.Reset()
		if code := run(args, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), `"invalid_args"`) {
			t.Fatalf("args %v: code=%d err=%q, want 2/invalid_args", args, code, errBuf.String())
		}
	}

	// writeError preserves committed + committed_seq in JSON and text output.
	errBuf.Reset()
	cErr := cameracapture.NewCommittedError(cameracapture.CodeStorageError, "manifest write failed", 2, nil)
	if code := writeError(&errBuf, true, cErr); code != 1 || !strings.Contains(errBuf.String(), `"committed":true`) || !strings.Contains(errBuf.String(), `"committed_seq":2`) {
		t.Fatalf("writeError JSON committed metadata: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := writeError(&errBuf, false, cErr); code != 1 || !strings.Contains(errBuf.String(), "committed_seq=2") {
		t.Fatalf("writeError text committed metadata: code=%d err=%q", code, errBuf.String())
	}

	// End-to-end CLI round-trip: series start --manual -> series snap --json (changed) -> series snap (text, static) -> failingWriter -> series status --json -> series stop --json.
	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"series", "start", "--manual", "--min-diff", "0.05", "--diff-overlay",
		"--duration", "30s", "--warmup-frames", "0", "--preview-width", "80",
		"--ffmpeg", fake, "--out-dir", outDir, "--json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("CLI series start --manual exit=%d err=%q", code, errBuf.String())
	}
	var startRep cameracapture.ReadinessReply
	if err := json.Unmarshal(out.Bytes(), &startRep); err != nil || !startRep.OK || startRep.Series == nil || startRep.Series.Mode != cameracapture.ModeManual {
		t.Fatalf("bad startRep: %+v err=%v raw=%s", startRep, err, out.String())
	}
	defer func() {
		var o, e bytes.Buffer
		_ = run([]string{"series", "stop", "--out-dir", outDir, "--series-id", startRep.SeriesID, "--json"}, &o, &e)
	}()

	// Snap #1 (--json, changed -> diff_bbox + diff_overlay_path).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"series", "snap", "--out-dir", outDir, "--series-id", startRep.SeriesID, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("CLI series snap #1 exit=%d err=%q", code, errBuf.String())
	}
	var snapPayload struct {
		OK       bool                          `json:"ok"`
		OutDir   string                        `json:"out_dir"`
		SeriesID string                        `json:"series_id"`
		Latest   *cameracapture.LatestManifest `json:"latest"`
		Series   *cameracapture.SeriesManifest `json:"series"`
	}
	if err := json.Unmarshal(out.Bytes(), &snapPayload); err != nil || !snapPayload.OK || snapPayload.Latest == nil || snapPayload.Latest.Seq != 2 || !snapPayload.Latest.Changed || snapPayload.Latest.DiffOverlayPath == "" || snapPayload.Series == nil || snapPayload.Series.Mode != cameracapture.ModeManual {
		t.Fatalf("bad CLI snap #1 payload: %+v err=%v raw=%s", snapPayload, err, out.String())
	}

	// Snap #2 (text output, static -> changed: false, no diff_overlay line).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"series", "snap", "--out-dir", outDir}, &out, &errBuf); code != 0 {
		t.Fatalf("CLI series snap #2 text exit=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "seq: 3\n") || !strings.Contains(out.String(), "changed: false\n") || strings.Contains(out.String(), "diff_overlay:") {
		t.Fatalf("unexpected CLI snap #2 text output:\n%s", out.String())
	}

	// Failing stdout on series snap MUST return exit 1.
	errBuf.Reset()
	if code := run([]string{"series", "snap", "--out-dir", outDir, "--json"}, failingWriter{}, &errBuf); code != 1 {
		t.Fatalf("series snap stdout write failure exit=%d, want 1", code)
	}

	// series status --json exposes mode: "manual".
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"series", "status", "--out-dir", outDir, "--json"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"mode": "manual"`) {
		t.Fatalf("CLI series status --json: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// series stop --json cleans up cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"series", "stop", "--out-dir", outDir, "--series-id", startRep.SeriesID, "--json"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"stopped"`) {
		t.Fatalf("CLI series stop --json: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
