package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/relux-works/mac-infra/internal/cameracapture"
)

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

func wantsJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true" {
			return true
		}
	}
	return false
}

func parseFlags(fs *flag.FlagSet, args []string, stderr io.Writer) int {
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	err := fs.Parse(args)
	if err != nil {
		if wantsJSON(args) {
			return writeError(stderr, true, cameracapture.NewError(cameracapture.CodeInvalidArgs, strings.TrimSpace(buf.String()), nil))
		}
		if buf.Len() > 0 {
			if _, wErr := stderr.Write(buf.Bytes()); wErr != nil {
				return 1
			}
		}
		return 2
	}
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if err := printUsage(stdout); err != nil {
			return 1
		}
		return 2
	}
	switch args[0] {
	case "devices":
		return runDevices(args[1:], stdout, stderr)
	case "snap":
		return runSnap(args[1:], stdout, stderr)
	case "series":
		return runSeries(args[1:], stdout, stderr)
	case "_supervise":
		return runSupervise(args[1:], stderr)
	case "version":
		if _, err := fmt.Fprintf(stdout, "mac-camera-capture %s %s %s\n", Version, Commit, BuildDate); err != nil {
			return 1
		}
		return 0
	case "help", "--help", "-h":
		if err := printUsage(stdout); err != nil {
			return 1
		}
		return 0
	default:
		asJSON := wantsJSON(args)
		code := writeError(stderr, asJSON, cameracapture.NewError(cameracapture.CodeInvalidArgs, fmt.Sprintf("unknown command %q", args[0]), nil))
		if !asJSON {
			if err := printUsage(stderr); err != nil {
				return 1
			}
		}
		return code
	}
}

func printUsage(w io.Writer) error {
	lines := []string{
		"Usage:",
		"  mac-camera-capture devices [--json] [--ffmpeg PATH] [--timeout DUR]",
		"  mac-camera-capture snap [flags]",
		"  mac-camera-capture series <start|snap|status|stop> [flags]",
		"  mac-camera-capture version",
		"  mac-camera-capture help",
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(w io.Writer, v any) int {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintf(w, "{\"ok\":false,\"code\":\"storage_error\",\"error\":%q}\n", err.Error())
		return 1
	}
	if _, err := w.Write(append(raw, '\n')); err != nil {
		return 1
	}
	return 0
}

func writeError(w io.Writer, asJSON bool, err error) int {
	code := cameracapture.ErrorCodeOf(err)
	committed, committedSeq := cameracapture.CommittedInfoOf(err)
	var writeErr error
	if asJSON {
		payload := map[string]any{
			"ok":    false,
			"code":  code,
			"error": err.Error(),
		}
		if committed {
			payload["committed"] = true
			payload["committed_seq"] = committedSeq
		}
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			writeErr = mErr
		} else {
			_, writeErr = w.Write(append(raw, '\n'))
		}
	} else if committed {
		_, writeErr = fmt.Fprintf(w, "mac-camera-capture: %s (committed_seq=%d)\n", err.Error(), committedSeq)
	} else {
		_, writeErr = fmt.Fprintf(w, "mac-camera-capture: %s\n", err.Error())
	}
	if writeErr != nil {
		return 1
	}
	return cameracapture.ExitCodeOf(err)
}

func runDevices(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("devices", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	ffmpegPath := fs.String("ffmpeg", cameracapture.DefaultFFmpegPath, "clean absolute path to ffmpeg executable")
	timeout := fs.Duration("timeout", cameracapture.DefaultListTimeout, "enumeration timeout")
	if code := parseFlags(fs, args, stderr); code != 0 {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON || wantsJSON(args), cameracapture.NewError(cameracapture.CodeInvalidArgs, "devices takes no positional arguments", nil))
	}
	ctx, cancel := signalContext()
	defer cancel()
	inv, err := cameracapture.ListDevices(ctx, *ffmpegPath, *timeout)
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"ok":      true,
			"cameras": inv.Cameras,
		})
	}
	if len(inv.Cameras) == 0 {
		if _, err := fmt.Fprintln(stdout, "no video cameras found"); err != nil {
			return 1
		}
		return 0
	}
	for _, cam := range inv.Cameras {
		if _, err := fmt.Fprintf(stdout, "[%d] %s\n", cam.Index, cam.Name); err != nil {
			return 1
		}
	}
	return 0
}

func bindCommonCaptureFlags(fs *flag.FlagSet, cfg *cameracapture.CaptureConfig) {
	fs.StringVar(&cfg.Device, "device", "", "camera index or unique camera name")
	fs.StringVar(&cfg.Name, "name", "", "canonical state subdir name under ~/.local/state/mac-camera-capture/<name>")
	fs.StringVar(&cfg.OutDir, "out-dir", "", "explicit canonical output directory")
	fs.StringVar(&cfg.Size, "size", "", "optional capture resolution WxH (e.g. 3840x2160)")
	fs.IntVar(&cfg.FPS, "fps", 30, "camera input framerate (0 uses camera default)")
	fs.StringVar(&cfg.PixelFormat, "pixel-format", "", "optional AVFoundation input pixel format")
	fs.IntVar(&cfg.WarmupFrames, "warmup-frames", cameracapture.DefaultWarmupFrames, "frames to warm up before capture")
	fs.IntVar(&cfg.PreviewWidth, "preview-width", cameracapture.DefaultPreviewWidth, "maximum preview JPEG width")
	fs.IntVar(&cfg.JPEGQuality, "jpeg-quality", cameracapture.DefaultJPEGQuality, "JPEG encoding quality (1-100)")
	fs.DurationVar(&cfg.CaptureTimeout, "capture-timeout", cameracapture.DefaultCaptureTimeout, "per-capture timeout")
	fs.IntVar(&cfg.Retention.MaxFrames, "max-frames", cameracapture.DefaultMaxFrames, "maximum retained frame pairs")
	fs.Int64Var(&cfg.Retention.MaxBytes, "max-bytes", cameracapture.DefaultMaxBytes, "maximum retained bytes")
	fs.IntVar(&cfg.Retention.MinRetain, "min-retain", cameracapture.DefaultMinRetain, "minimum newest frame pairs preserved")
	fs.BoolVar(&cfg.Retention.StrictMaxBytes, "strict-max-bytes", false, "refuse publish before commit when min-retain exceeds max-bytes")
	fs.BoolVar(&cfg.AllowDark, "allow-dark", false, "allow all-black or high-swing exposure frames")
	fs.StringVar(&cfg.FFmpegPath, "ffmpeg", cameracapture.DefaultFFmpegPath, "clean absolute path to ffmpeg executable")
}

func runSnap(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("snap", flag.ContinueOnError)
	var cfg cameracapture.CaptureConfig
	bindCommonCaptureFlags(fs, &cfg)
	asJSON := fs.Bool("json", false, "output JSON")
	if code := parseFlags(fs, args, stderr); code != 0 {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON || wantsJSON(args), cameracapture.NewError(cameracapture.CodeInvalidArgs, "snap takes no positional arguments", nil))
	}
	ctx, cancel := signalContext()
	defer cancel()
	latest, err := cameracapture.Snap(ctx, cfg)
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"ok":     true,
			"latest": latest,
		})
	}
	if _, err := fmt.Fprintf(stdout, "series_id: %s\nseq: %d\ndevice: %s\nfull: %s (%dx%d)\npreview: %s (%dx%d)\n",
		latest.SeriesID, latest.Seq, latest.Device, latest.FullPath, latest.Width, latest.Height,
		latest.PreviewPath, latest.PreviewWidth, latest.PreviewHeight); err != nil {
		return 1
	}
	return 0
}

func runSeries(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return writeError(stderr, wantsJSON(args), cameracapture.NewError(cameracapture.CodeInvalidArgs, "series requires subcommand: start, snap, status, or stop", nil))
	}
	switch args[0] {
	case "start":
		return runSeriesStart(args[1:], stdout, stderr)
	case "snap":
		return runSeriesSnap(args[1:], stdout, stderr)
	case "status":
		return runSeriesStatus(args[1:], stdout, stderr)
	case "stop":
		return runSeriesStop(args[1:], stdout, stderr)
	default:
		return writeError(stderr, wantsJSON(args[1:]), cameracapture.NewError(cameracapture.CodeInvalidArgs, fmt.Sprintf("unknown series subcommand %q", args[0]), nil))
	}
}

func runSeriesStart(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("series start", flag.ContinueOnError)
	var cfg cameracapture.SeriesConfig
	bindCommonCaptureFlags(fs, &cfg.Capture)
	fs.BoolVar(&cfg.Manual, "manual", false, "start manual-shot series with zero periodic capture timer (trigger shots via series snap)")
	fs.DurationVar(&cfg.Interval, "interval", cameracapture.DefaultInterval, "capture interval (>= 1s; forbidden with --manual)")
	fs.DurationVar(&cfg.Duration, "duration", cameracapture.DefaultDuration, "bounded series duration (0 < duration <= 24h; up to 168h with --manual)")
	fs.Float64Var(&cfg.Diff.MinDiff, "min-diff", cameracapture.DefaultMinDiff, "required static diff threshold in [0.0, 1.0] (0 disables diff filtering)")
	fs.DurationVar(&cfg.Diff.MaxSkipInterval, "max-skip-interval", cameracapture.DefaultMaxSkipInterval, "maximum interval without emitting when --min-diff > 0 (forbidden with --manual)")
	fs.BoolVar(&cfg.Diff.DiffOverlay, "diff-overlay", false, "render sibling -diff.jpg highlighting changed 8x8 tiles (requires --min-diff > 0)")
	fs.StringVar(&cfg.Hook.Path, "on-frame", "", "clean absolute path to frame event hook executable")
	var hookArgs stringSliceFlag
	fs.Var(&hookArgs, "on-frame-arg", "literal argument passed to --on-frame executable (repeatable)")
	fs.DurationVar(&cfg.Hook.Timeout, "hook-timeout", cameracapture.DefaultHookTimeout, "per-hook invocation timeout")
	asJSON := fs.Bool("json", false, "output JSON")
	if code := parseFlags(fs, args, stderr); code != 0 {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON || wantsJSON(args), cameracapture.NewError(cameracapture.CodeInvalidArgs, "series start takes no positional arguments", nil))
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "interval":
			cfg.IntervalSet = true
		case "min-diff":
			cfg.Diff.MinDiffSet = true
		case "max-skip-interval":
			cfg.Diff.MaxSkipIntervalSet = true
		case "hook-timeout":
			cfg.Hook.TimeoutSet = true
		}
	})
	if cfg.Manual {
		if !cfg.IntervalSet {
			cfg.Interval = 0
		}
		if !cfg.Diff.MaxSkipIntervalSet {
			cfg.Diff.MaxSkipInterval = 0
		}
	}
	cfg.Hook.Args = []string(hookArgs)

	ctx, cancel := signalContext()
	defer cancel()
	reply, err := cameracapture.StartSeries(ctx, cfg, "")
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, reply)
	}
	if _, err := fmt.Fprintf(stdout, "series_id: %s\nstate: %s\npid: %d\nout_dir: %s\n", reply.SeriesID, reply.State, reply.PID, reply.OutDir); err != nil {
		return 1
	}
	if reply.Latest != nil {
		if _, err := fmt.Fprintf(stdout, "latest_seq: %d\nfull: %s\npreview: %s\n", reply.Latest.Seq, reply.Latest.FullPath, reply.Latest.PreviewPath); err != nil {
			return 1
		}
	}
	return 0
}

func runSeriesSnap(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("series snap", flag.ContinueOnError)
	var cfg cameracapture.SeriesSnapConfig
	fs.StringVar(&cfg.Name, "name", "", "canonical state subdir name")
	fs.StringVar(&cfg.OutDir, "out-dir", "", "explicit canonical output directory")
	fs.StringVar(&cfg.SeriesID, "series-id", "", "optional expected series_id")
	fs.DurationVar(&cfg.Timeout, "timeout", cameracapture.DefaultSeriesSnapTimeout, "maximum wait for manual capture RPC")
	asJSON := fs.Bool("json", false, "output JSON")
	if code := parseFlags(fs, args, stderr); code != 0 {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON || wantsJSON(args), cameracapture.NewError(cameracapture.CodeInvalidArgs, "series snap takes no positional arguments", nil))
	}
	ctx, cancel := signalContext()
	defer cancel()
	rep, err := cameracapture.SnapSeries(ctx, cfg)
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"ok":        true,
			"out_dir":   rep.OutDir,
			"series_id": rep.SeriesID,
			"latest":    rep.Latest,
			"series":    rep.Series,
		})
	}
	if _, err := fmt.Fprintf(stdout, "series_id: %s\nseq: %d\nchanged: %t\ndiff_score: %.6f\nfull: %s (%dx%d)\npreview: %s (%dx%d)\n",
		rep.SeriesID, rep.Latest.Seq, rep.Latest.Changed, rep.Latest.DiffScore,
		rep.Latest.FullPath, rep.Latest.Width, rep.Latest.Height,
		rep.Latest.PreviewPath, rep.Latest.PreviewWidth, rep.Latest.PreviewHeight); err != nil {
		return 1
	}
	if rep.Latest.DiffOverlayPath != "" {
		if _, err := fmt.Fprintf(stdout, "diff_overlay: %s\n", rep.Latest.DiffOverlayPath); err != nil {
			return 1
		}
	}
	return 0
}

func runSeriesStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("series status", flag.ContinueOnError)
	name := fs.String("name", "", "canonical state subdir name")
	outDir := fs.String("out-dir", "", "explicit canonical output directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if code := parseFlags(fs, args, stderr); code != 0 {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON || wantsJSON(args), cameracapture.NewError(cameracapture.CodeInvalidArgs, "series status takes no positional arguments", nil))
	}
	rep, err := cameracapture.StatusSeries(*name, *outDir)
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"ok":                true,
			"out_dir":           rep.OutDir,
			"running":           rep.Running,
			"capture_busy":      rep.CaptureBusy,
			"uncertain_cleanup": rep.UncertainCleanup,
			"series":            rep.Series,
			"latest":            rep.Latest,
		})
	}
	if _, err := fmt.Fprintf(stdout, "out_dir: %s\nrunning: %t\ncapture_busy: %t\nuncertain_cleanup: %t\n", rep.OutDir, rep.Running, rep.CaptureBusy, rep.UncertainCleanup); err != nil {
		return 1
	}
	if rep.Series != nil {
		if _, err := fmt.Fprintf(stdout, "series_id: %s\nstate: %s\nlast_seq: %d\n", rep.Series.SeriesID, rep.Series.State, rep.Series.LastSeq); err != nil {
			return 1
		}
	}
	return 0
}

func runSeriesStop(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("series stop", flag.ContinueOnError)
	var cfg cameracapture.StopConfig
	fs.StringVar(&cfg.Name, "name", "", "canonical state subdir name")
	fs.StringVar(&cfg.OutDir, "out-dir", "", "explicit canonical output directory")
	fs.StringVar(&cfg.SeriesID, "series-id", "", "expected series_id (defaults to recorded series.json)")
	fs.DurationVar(&cfg.Timeout, "timeout", cameracapture.DefaultStopTimeout, "maximum wait for graceful stop and lock release")
	asJSON := fs.Bool("json", false, "output JSON")
	if code := parseFlags(fs, args, stderr); code != 0 {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON || wantsJSON(args), cameracapture.NewError(cameracapture.CodeInvalidArgs, "series stop takes no positional arguments", nil))
	}
	ctx, cancel := signalContext()
	defer cancel()
	rep, err := cameracapture.StopSeries(ctx, cfg)
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"ok":              true,
			"out_dir":         rep.OutDir,
			"series_id":       rep.SeriesID,
			"state":           rep.State,
			"already_stopped": rep.AlreadyStopped,
			"series":          rep.Series,
		})
	}
	if _, err := fmt.Fprintf(stdout, "series_id: %s\nstate: %s\nalready_stopped: %t\n", rep.SeriesID, rep.State, rep.AlreadyStopped); err != nil {
		return 1
	}
	return 0
}

func runSupervise(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("_supervise", flag.ContinueOnError)
	fs.SetOutput(stderr)
	readyFD := fs.Int("readiness-fd", -1, "inherited readiness pipe fd")
	cfgFD := fs.Int("config-fd", -1, "inherited config pipe fd")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *readyFD < 3 || *cfgFD < 3 || *readyFD == *cfgFD {
		fmt.Fprintln(stderr, "invalid internal supervisor descriptors")
		return 2
	}
	return cameracapture.RunSupervisorWithStderr(*readyFD, *cfgFD, stderr)
}
