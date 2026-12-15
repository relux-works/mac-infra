package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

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

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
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
		fmt.Fprintf(stdout, "mac-camera-capture %s %s %s\n", Version, Commit, BuildDate)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		writeError(stderr, false, cameracapture.NewError(cameracapture.CodeInvalidArgs, fmt.Sprintf("unknown command %q", args[0]), nil))
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  mac-camera-capture devices [--json] [--ffmpeg PATH] [--timeout DUR]")
	fmt.Fprintln(w, "  mac-camera-capture snap [flags]")
	fmt.Fprintln(w, "  mac-camera-capture series <start|status|stop> [flags]")
	fmt.Fprintln(w, "  mac-camera-capture version")
	fmt.Fprintln(w, "  mac-camera-capture help")
}

func writeJSON(w io.Writer, v any) int {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(w, "{\"ok\":false,\"code\":\"storage_error\",\"error\":%q}\n", err.Error())
		return 1
	}
	_, _ = w.Write(append(raw, '\n'))
	return 0
}

func writeError(w io.Writer, asJSON bool, err error) int {
	code := cameracapture.ErrorCodeOf(err)
	if asJSON {
		payload := map[string]any{
			"ok":    false,
			"code":  code,
			"error": err.Error(),
		}
		raw, _ := json.Marshal(payload)
		_, _ = w.Write(append(raw, '\n'))
	} else {
		fmt.Fprintf(w, "mac-camera-capture: %s\n", err.Error())
	}
	return cameracapture.ExitCodeOf(err)
}

func runDevices(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("devices", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	ffmpegPath := fs.String("ffmpeg", cameracapture.DefaultFFmpegPath, "clean absolute path to ffmpeg executable")
	timeout := fs.Duration("timeout", cameracapture.DefaultListTimeout, "enumeration timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON, cameracapture.NewError(cameracapture.CodeInvalidArgs, "devices takes no positional arguments", nil))
	}
	inv, err := cameracapture.ListDevices(context.Background(), *ffmpegPath, *timeout)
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
		fmt.Fprintln(stdout, "no video cameras found")
		return 0
	}
	for _, cam := range inv.Cameras {
		fmt.Fprintf(stdout, "[%d] %s\n", cam.Index, cam.Name)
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
	fs.SetOutput(stderr)
	var cfg cameracapture.CaptureConfig
	bindCommonCaptureFlags(fs, &cfg)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON, cameracapture.NewError(cameracapture.CodeInvalidArgs, "snap takes no positional arguments", nil))
	}
	latest, err := cameracapture.Snap(context.Background(), cfg)
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, map[string]any{
			"ok":     true,
			"latest": latest,
		})
	}
	fmt.Fprintf(stdout, "series_id: %s\nseq: %d\ndevice: %s\nfull: %s (%dx%d)\npreview: %s (%dx%d)\n",
		latest.SeriesID, latest.Seq, latest.Device, latest.FullPath, latest.Width, latest.Height,
		latest.PreviewPath, latest.PreviewWidth, latest.PreviewHeight)
	return 0
}

func runSeries(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeError(stderr, false, cameracapture.NewError(cameracapture.CodeInvalidArgs, "series requires subcommand: start, status, or stop", nil))
		return 2
	}
	switch args[0] {
	case "start":
		return runSeriesStart(args[1:], stdout, stderr)
	case "status":
		return runSeriesStatus(args[1:], stdout, stderr)
	case "stop":
		return runSeriesStop(args[1:], stdout, stderr)
	default:
		return writeError(stderr, false, cameracapture.NewError(cameracapture.CodeInvalidArgs, fmt.Sprintf("unknown series subcommand %q", args[0]), nil))
	}
}

func runSeriesStart(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("series start", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg cameracapture.SeriesConfig
	bindCommonCaptureFlags(fs, &cfg.Capture)
	fs.DurationVar(&cfg.Interval, "interval", cameracapture.DefaultInterval, "capture interval (>= 1s)")
	fs.DurationVar(&cfg.Duration, "duration", cameracapture.DefaultDuration, "bounded series duration (0 < duration <= 24h)")
	fs.Float64Var(&cfg.Diff.MinDiff, "min-diff", cameracapture.DefaultMinDiff, "static diff threshold (0.0 disables filtering)")
	fs.DurationVar(&cfg.Diff.MaxSkipInterval, "max-skip-interval", cameracapture.DefaultMaxSkipInterval, "maximum interval without emitting when --min-diff > 0")
	fs.StringVar(&cfg.Hook.Path, "on-frame", "", "clean absolute path to frame event hook executable")
	var hookArgs stringSliceFlag
	fs.Var(&hookArgs, "on-frame-arg", "literal argument passed to --on-frame executable (repeatable)")
	fs.DurationVar(&cfg.Hook.Timeout, "hook-timeout", cameracapture.DefaultHookTimeout, "per-hook invocation timeout")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON, cameracapture.NewError(cameracapture.CodeInvalidArgs, "series start takes no positional arguments", nil))
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-skip-interval" {
			cfg.Diff.MaxSkipIntervalSet = true
		}
	})
	cfg.Hook.Args = []string(hookArgs)

	reply, err := cameracapture.StartSeries(context.Background(), cfg, "")
	if err != nil {
		return writeError(stderr, *asJSON, err)
	}
	if *asJSON {
		return writeJSON(stdout, reply)
	}
	fmt.Fprintf(stdout, "series_id: %s\nstate: %s\npid: %d\nout_dir: %s\n", reply.SeriesID, reply.State, reply.PID, reply.OutDir)
	if reply.Latest != nil {
		fmt.Fprintf(stdout, "latest_seq: %d\nfull: %s\npreview: %s\n", reply.Latest.Seq, reply.Latest.FullPath, reply.Latest.PreviewPath)
	}
	return 0
}

func runSeriesStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("series status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "canonical state subdir name")
	outDir := fs.String("out-dir", "", "explicit canonical output directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON, cameracapture.NewError(cameracapture.CodeInvalidArgs, "series status takes no positional arguments", nil))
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
			"uncertain_cleanup": rep.UncertainCleanup,
			"series":            rep.Series,
			"latest":            rep.Latest,
		})
	}
	fmt.Fprintf(stdout, "out_dir: %s\nrunning: %t\nuncertain_cleanup: %t\n", rep.OutDir, rep.Running, rep.UncertainCleanup)
	if rep.Series != nil {
		fmt.Fprintf(stdout, "series_id: %s\nstate: %s\nlast_seq: %d\n", rep.Series.SeriesID, rep.Series.State, rep.Series.LastSeq)
	}
	return 0
}

func runSeriesStop(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("series stop", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg cameracapture.StopConfig
	fs.StringVar(&cfg.Name, "name", "", "canonical state subdir name")
	fs.StringVar(&cfg.OutDir, "out-dir", "", "explicit canonical output directory")
	fs.StringVar(&cfg.SeriesID, "series-id", "", "expected series_id (defaults to recorded series.json)")
	fs.DurationVar(&cfg.Timeout, "timeout", cameracapture.DefaultStopTimeout, "maximum wait for graceful stop and lock release")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return writeError(stderr, *asJSON, cameracapture.NewError(cameracapture.CodeInvalidArgs, "series stop takes no positional arguments", nil))
	}
	rep, err := cameracapture.StopSeries(context.Background(), cfg)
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
	fmt.Fprintf(stdout, "series_id: %s\nstate: %s\nalready_stopped: %t\n", rep.SeriesID, rep.State, rep.AlreadyStopped)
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
	return cameracapture.RunSupervisor(*readyFD, *cfgFD)
}
