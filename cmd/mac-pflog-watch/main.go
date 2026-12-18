//go:build darwin

// Command mac-pflog-watch is a minimal, strictly read-only root BPF reader for
// Darwin pflog0..pflog15 that writes header-only PF drop metadata (zero packet
// payloads) to a custody-verified, burst-rate-limited, atomically rotating
// 0640 JSONL log and sibling coverage health snapshot.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/relux-works/mac-infra/internal/security/pflogwatch"
)

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

var (
	openBPF    = pflogwatch.OpenDarwinBPF
	openWriter = pflogwatch.OpenRotatingWriter
	runLoop    = pflogwatch.Run
)

const usage = `mac-pflog-watch run [flags]
mac-pflog-watch version
mac-pflog-watch help

Minimal read-only Darwin pflog header-only JSONL drop writer (zero packet payloads).
Writes fixed filenames inside --out-dir:
  relux-pf-drops.jsonl, relux-pf-drops.jsonl.1, relux-pf-drops.health.json, relux-pf-drops.lock

Exit codes: 0 success, 1 runtime/BPF/storage error, 2 usage/validation/custody/lock refusal.`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		if _, err := fmt.Fprintln(stdout, usage); err != nil {
			return 1
		}
		return 0
	case "version":
		if _, err := fmt.Fprintf(stdout, "mac-pflog-watch %s %s %s\n", Version, Commit, BuildDate); err != nil {
			return 1
		}
		return 0
	case "run":
		return runDaemon(args[1:], stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "invalid_args: unknown command %q\n%s\n", args[0], usage)
		return 2
	}
}

func runDaemon(args []string, stderr io.Writer) int {
	cfg := pflogwatch.DefaultConfig()
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.Iface, "iface", cfg.Iface, "pflog interface name (pflog0..pflog15)")
	fs.StringVar(&cfg.OutDir, "out-dir", cfg.OutDir, "trusted output directory for fixed drop log files")
	fs.StringVar(&cfg.Group, "group", cfg.Group, "group owner for 0640 log/health files (empty preserves EGID)")
	fs.Int64Var(&cfg.MaxBytes, "max-bytes", cfg.MaxBytes, "max bytes per JSONL generation [524288..5242880]")
	fs.Float64Var(&cfg.TunRatePerSec, "tun-rate-per-sec", cfg.TunRatePerSec, "reserved sustained rate for utun* interfaces")
	fs.IntVar(&cfg.TunBurst, "tun-burst", cfg.TunBurst, "reserved burst for utun* interfaces")
	fs.Float64Var(&cfg.OtherRatePerSec, "other-rate-per-sec", cfg.OtherRatePerSec, "sustained rate for non-tunnel interfaces")
	fs.IntVar(&cfg.OtherBurst, "other-burst", cfg.OtherBurst, "burst for non-tunnel interfaces")
	fs.Float64Var(&cfg.RatePerSec, "rate-per-sec", cfg.RatePerSec, "per-interface sustained rate cap")
	fs.IntVar(&cfg.Burst, "burst", cfg.Burst, "per-interface burst cap")
	fs.DurationVar(&cfg.ReadTimeout, "read-timeout", cfg.ReadTimeout, "BPF idle read timeout [50ms..1s]")
	fs.DurationVar(&cfg.HealthInterval, "health-interval", cfg.HealthInterval, "health snapshot refresh interval [1s..5m]")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "invalid_args: run takes no positional arguments")
		return 2
	}
	if err := pflogwatch.ValidateConfig(cfg); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return pflogwatch.ExitCodeOf(err)
	}

	writer, err := openWriter(pflogwatch.StorageConfig{
		OutDir:   cfg.OutDir,
		Group:    cfg.Group,
		MaxBytes: cfg.MaxBytes,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return pflogwatch.ExitCodeOf(err)
	}
	defer func() {
		if cErr := writer.Close(); cErr != nil {
			_, _ = fmt.Fprintf(stderr, "storage_error: close writer: %v\n", cErr)
		}
	}()

	reader, err := openBPF(cfg.Iface, cfg.ReadTimeout)
	if err != nil {
		nowTime := time.Now().UTC()
		now := nowTime.Format("2006-01-02T15:04:05.000000Z")
		runID, _ := pflogwatch.GenerateRunID(nowTime)
		_ = writer.WriteHealth(pflogwatch.HealthSnapshot{
			Schema:     pflogwatch.SchemaPFHealthV1,
			RunID:      runID,
			State:      "error",
			StartedAt:  now,
			UpdatedAt:  now,
			Iface:      cfg.Iface,
			ActiveGen:  writer.ActiveGen(),
			BPFStatsOK: false,
			LastError:  err.Error(),
		})
		_, _ = fmt.Fprintln(stderr, err)
		return pflogwatch.ExitCodeOf(err)
	}
	defer func() { _ = reader.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := runLoop(ctx, cfg, reader, writer, nil); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return pflogwatch.ExitCodeOf(err)
	}
	return 0
}
