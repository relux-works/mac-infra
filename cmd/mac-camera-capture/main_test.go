package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
