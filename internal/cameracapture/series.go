//go:build darwin

package cameracapture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Test-only white-box hooks (always nil / default in production binaries).
var (
	encodeDiffOverlayFunc = func(preview image.Image, mask DiffTileMask, quality int) ([]byte, error) {
		return EncodeDiffOverlayJPEG(preview, mask, quality)
	}
	beforeCommitManifestForTest       func(state SeriesState, lastSeq int64) error
	afterCommitRunningManifestForTest func(seq int64)
)

func clampControlSnapTimeout(timeoutMS int64) (time.Duration, error) {
	if timeoutMS < 0 {
		return 0, NewError(CodeInvalidArgs, "control snap timeout_ms must be >= 0", nil)
	}
	if timeoutMS == 0 {
		return 0, nil
	}
	maxMS := MaxCaptureTimeout.Milliseconds()
	if timeoutMS > maxMS {
		return MaxCaptureTimeout, nil
	}
	return time.Duration(timeoutMS) * time.Millisecond, nil
}

func postCommitErrorCode(err error) Code {
	c := ErrorCodeOf(err)
	if !c.IsPostCommitError() {
		return CodeStorageError
	}
	return c
}

// Snap captures one verified single-shot frame pair, serialized against any
// active series or concurrent snap via series.lock (LOCK_EX|LOCK_NB).
func Snap(ctx context.Context, cfg CaptureConfig) (LatestManifest, error) {
	if err := ValidateCaptureConfig(&cfg); err != nil {
		return LatestManifest{}, err
	}
	store, err := OpenRootAndLock(cfg.OutDir, true)
	if err != nil {
		return LatestManifest{}, err
	}
	defer store.Close()

	if err := store.InitSubdirsAndReconcile(cfg.Retention); err != nil {
		return LatestManifest{}, err
	}

	inv, err := ListDevices(ctx, cfg.FFmpegPath, min(cfg.CaptureTimeout, DefaultListTimeout))
	if err != nil {
		return LatestManifest{}, err
	}
	dev, err := SelectCamera(inv, cfg.Device)
	if err != nil {
		return LatestManifest{}, err
	}

	capCtx, cancel := context.WithTimeout(ctx, cfg.CaptureTimeout)
	defer cancel()
	frame, err := CaptureSingleShot(capCtx, cfg, inv, dev, true)
	if err != nil {
		return LatestManifest{}, err
	}

	now := time.Now().UTC()
	snapID, err := GenerateID("snap", now)
	if err != nil {
		return LatestManifest{}, err
	}
	pub, err := store.PlanAndPublishFramePair(
		cfg.Retention,
		snapID,
		1,
		now,
		time.Time{},
		frame.FullJPEG,
		frame.PreviewJPEG,
		nil,
		LatestManifest{
			Device:        dev.Name,
			DeviceIndex:   dev.Index,
			Width:         frame.Width,
			Height:        frame.Height,
			PreviewWidth:  frame.PreviewWidth,
			PreviewHeight: frame.PreviewHeight,
			PixelFormat:   frame.PixelFormat,
			Changed:       true,
			DiffScore:     1.0,
			GlobalMAD:     1.0,
			MaxTileDelta:  1.0,
		},
	)
	if err != nil {
		return LatestManifest{}, err
	}
	return pub.Latest, nil
}

// StartSeries spawns a detached supervisor (_supervise) with Setsid: true and
// waits over a bounded readiness pipe until camera identity, first detached
// capture, atomic publication, and control.sock are verified live. Every
// unsuccessful path uses single-owner non-reaping kqueue wait + group termination
// strictly before the sole cmd.Wait() reap.
func StartSeries(ctx context.Context, cfg SeriesConfig, exePath string) (ReadinessReply, error) {
	if err := ValidateSeriesConfig(&cfg); err != nil {
		return ReadinessReply{}, err
	}
	if exePath == "" {
		p, err := os.Executable()
		if err != nil {
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "resolve executable path", err)
		}
		exePath = p
	}
	if err := ValidateExecutablePath(exePath, CodeSupervisorStartFailed, "supervisor executable"); err != nil {
		return ReadinessReply{}, err
	}

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return ReadinessReply{}, NewError(CodeInvalidArgs, "marshal series config", err)
	}

	readyR, readyW, err := os.Pipe()
	if err != nil {
		return ReadinessReply{}, NewError(CodeStorageError, "create readiness pipe", err)
	}
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		_ = readyR.Close()
		_ = readyW.Close()
		return ReadinessReply{}, NewError(CodeStorageError, "create config pipe", err)
	}

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_ = readyR.Close()
		_ = readyW.Close()
		_ = cfgR.Close()
		_ = cfgW.Close()
		return ReadinessReply{}, NewError(CodeStorageError, "open /dev/null", err)
	}

	cmd := exec.Command(exePath, "_supervise", "--readiness-fd", "3", "--config-fd", "4")
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.ExtraFiles = []*os.File{readyW, cfgR}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = os.Environ()

	if err := cmd.Start(); err != nil {
		_ = devNull.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		_ = cfgR.Close()
		_ = cfgW.Close()
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "start detached supervisor", err)
	}
	_ = devNull.Close()
	_ = readyW.Close()
	_ = cfgR.Close()

	cfgDone := make(chan error, 1)
	go func() {
		_, wErr := cfgW.Write(cfgBytes)
		cErr := cfgW.Close()
		cfgDone <- errors.Join(wErr, cErr)
	}()

	startTimeout := cfg.StartTimeout
	if startTimeout <= 0 {
		startTimeout = max(30*time.Second, cfg.Capture.CaptureTimeout+15*time.Second)
	}
	readCh := make(chan struct {
		line []byte
		err  error
	}, 1)
	go func() {
		br := bufio.NewReaderSize(io.LimitReader(readyR, 1<<20), 64*1024)
		line, rErr := br.ReadBytes('\n')
		_ = readyR.Close()
		readCh <- struct {
			line []byte
			err  error
		}{line: line, err: rErr}
	}()

	type readyOutcome struct {
		line []byte
		err  error
	}
	var gotReady bool
	var res readyOutcome
	var gotCfg bool
	var cfgErr error

	abortSupervisor := func(waitGrace time.Duration) error {
		_ = readyR.Close()
		_ = cfgW.Close()
		tErr := terminateAndReapSupervisor(cmd, waitGrace)
		if !gotReady {
			<-readCh
			gotReady = true
		}
		if !gotCfg {
			cfgErr = <-cfgDone
			gotCfg = true
		}
		return tErr
	}

	startDeadline := time.Now().Add(startTimeout)
	timer := time.NewTimer(startTimeout)
	defer timer.Stop()

	for !gotReady || !gotCfg {
		var rCh <-chan struct {
			line []byte
			err  error
		}
		if !gotReady {
			rCh = readCh
		}
		var cCh <-chan error
		if !gotCfg {
			cCh = cfgDone
		}
		select {
		case <-ctx.Done():
			tErr := abortSupervisor(200 * time.Millisecond)
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "series start canceled before readiness", errors.Join(ctx.Err(), tErr))
		case <-timer.C:
			tErr := abortSupervisor(200 * time.Millisecond)
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "detached supervisor timed out before readiness", tErr)
		case cErr := <-cCh:
			cfgErr = cErr
			gotCfg = true
		case r := <-rCh:
			res = readyOutcome{line: r.line, err: r.err}
			gotReady = true
			// If readiness already failed or sent non-OK/malformed reply, abort immediately
			// without waiting for a stalled config writer.
			if res.err != nil || len(res.line) == 0 || res.line[len(res.line)-1] != '\n' {
				tErr := abortSupervisor(5 * time.Second)
				if cfgErr != nil {
					return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "config delivery failed before readiness", errors.Join(cfgErr, tErr))
				}
				return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "detached supervisor closed readiness pipe without complete reply", errors.Join(res.err, tErr))
			}
			var peek ReadinessReply
			if err := json.Unmarshal(res.line, &peek); err != nil {
				tErr := abortSupervisor(5 * time.Second)
				return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "malformed supervisor readiness reply", errors.Join(err, tErr))
			}
			if !peek.OK {
				tErr := abortSupervisor(5 * time.Second)
				code := peek.Code
				if code == "" {
					code = CodeSupervisorStartFailed
				}
				return peek, NewError(code, peek.Error, tErr)
			}
		}
	}

	var reply ReadinessReply
	if err := json.Unmarshal(res.line, &reply); err != nil {
		tErr := terminateAndReapSupervisor(cmd, 5*time.Second)
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "malformed supervisor readiness reply", errors.Join(err, tErr))
	}
	// Validate complete correlated success envelope (including both nested manifests) before detaching.
	wantMode := ModePeriodic
	if cfg.Manual {
		wantMode = ModeManual
	}
	validSuccess := cfgErr == nil &&
		reply.OK &&
		seriesIDPattern.MatchString(reply.SeriesID) &&
		reply.State == StateRunning &&
		reply.PID == cmd.Process.Pid &&
		reply.OutDir == cfg.Capture.OutDir &&
		reply.Latest != nil &&
		reply.Latest.SeriesID == reply.SeriesID &&
		reply.Latest.Seq == 1 &&
		validateLatestManifest(cfg.Capture.OutDir, reply.Latest) == nil &&
		reply.Series != nil &&
		validateSeriesManifest(reply.Series) == nil &&
		reply.Series.SeriesID == reply.SeriesID &&
		reply.Series.Mode == wantMode &&
		reply.Series.State == StateRunning &&
		reply.Series.PID == cmd.Process.Pid &&
		reply.Series.LastSeq == 1
	if !validSuccess {
		tErr := terminateAndReapSupervisor(cmd, 5*time.Second)
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "incomplete or inconsistent supervisor readiness success envelope", errors.Join(cfgErr, tErr))
	}
	// Revalidate cancellation and absolute startTimeout strictly BEFORE detaching.
	if err := ctx.Err(); err != nil {
		tErr := terminateAndReapSupervisor(cmd, 200*time.Millisecond)
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "series start canceled before detach", errors.Join(err, tErr))
	}
	if !time.Now().Before(startDeadline) {
		tErr := terminateAndReapSupervisor(cmd, 200*time.Millisecond)
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "detached supervisor timed out before detach", tErr)
	}
	_ = cmd.Process.Release()
	return reply, nil
}

type procWaitState int

const (
	procWaitTimeout procWaitState = iota
	procWaitExited
	procWaitError
)

func boundedFinalReap(cmd *exec.Cmd, limit time.Duration) error {
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- procWaitFn(cmd)
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case wErr := <-waitCh:
		if wErr != nil {
			var ee *exec.ExitError
			if !errors.As(wErr, &ee) {
				return wErr
			}
		}
		return nil
	case <-timer.C:
		return fmt.Errorf("supervisor reap timed out after %s", limit)
	}
}

// terminateAndReapSupervisor applies the exact same non-reaping kqueue exit
// observation and single-owner -pgid signaling discipline as RunProcessGroup:
// NEVER calls cmd.Wait() concurrently with group signaling.
func terminateAndReapSupervisor(cmd *exec.Cmd, initialWait time.Duration) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	pid := cmd.Process.Pid
	var termErr error

	kq, kqErr := kqueueOpenFn()
	if kqErr != nil {
		termErr = errors.Join(termErr, kqErr)
		if tErr := procKillFn(-pid, syscall.SIGTERM); tErr != nil && !errors.Is(tErr, syscall.ESRCH) {
			termErr = errors.Join(termErr, tErr)
		}
		time.Sleep(200 * time.Millisecond)
		if kErr := procKillFn(-pid, syscall.SIGKILL); kErr != nil && !errors.Is(kErr, syscall.ESRCH) {
			termErr = errors.Join(termErr, kErr)
		}
		if wErr := boundedFinalReap(cmd, 5*time.Second); wErr != nil {
			termErr = errors.Join(termErr, wErr)
		}
		return termErr
	}
	unix.CloseOnExec(kq)
	defer unix.Close(kq)

	state := procWaitTimeout
	reg := []unix.Kevent_t{{
		Ident:  uint64(pid),
		Filter: unix.EVFILT_PROC,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT,
	}}
	if _, err := keventRetryDeadline(kq, reg, nil, time.Time{}); err != nil {
		if errors.Is(err, unix.ESRCH) {
			state = procWaitExited
		} else {
			termErr = errors.Join(termErr, err)
			if tErr := procKillFn(-pid, syscall.SIGTERM); tErr != nil && !errors.Is(tErr, syscall.ESRCH) {
				termErr = errors.Join(termErr, tErr)
			}
			time.Sleep(200 * time.Millisecond)
			if kErr := procKillFn(-pid, syscall.SIGKILL); kErr != nil && !errors.Is(kErr, syscall.ESRCH) {
				termErr = errors.Join(termErr, kErr)
			}
			if wErr := boundedFinalReap(cmd, 5*time.Second); wErr != nil {
				termErr = errors.Join(termErr, wErr)
			}
			return termErr
		}
	}

	if state != procWaitExited && initialWait > 0 {
		var wErr error
		state, wErr = waitProcExitStatus(kq, pid, initialWait)
		if wErr != nil {
			termErr = errors.Join(termErr, wErr)
		}
	}
	if state != procWaitExited {
		// Supervisor runs with Setsid: true so -pid targets its entire process group.
		if tErr := procKillFn(-pid, syscall.SIGTERM); tErr != nil && !errors.Is(tErr, syscall.ESRCH) {
			termErr = errors.Join(termErr, tErr)
		}
		var wErr error
		state, wErr = waitProcExitStatus(kq, pid, 2*time.Second)
		if wErr != nil {
			termErr = errors.Join(termErr, wErr)
		}
	}
	// Always finalize any remaining group members strictly BEFORE the sole reap.
	// Suppress XNU zombie-pgid EPERM ONLY when leader exit was explicitly confirmed.
	if kErr := procKillFn(-pid, syscall.SIGKILL); kErr != nil && !errors.Is(kErr, syscall.ESRCH) && !(state == procWaitExited && errors.Is(kErr, syscall.EPERM)) {
		termErr = errors.Join(termErr, kErr)
	}
	if state != procWaitExited {
		var wErr error
		state, wErr = waitProcExitStatus(kq, pid, 2*time.Second)
		if wErr != nil {
			termErr = errors.Join(termErr, wErr)
		}
		if state != procWaitExited {
			termErr = errors.Join(termErr, fmt.Errorf("supervisor pid %d exit not confirmed after SIGKILL", pid))
		}
	}
	// All -pid signaling has completed; perform the single final reap with bounded caller wait.
	if wErr := boundedFinalReap(cmd, 5*time.Second); wErr != nil {
		termErr = errors.Join(termErr, wErr)
	}
	return termErr
}

func waitProcExitStatus(kq int, pid int, grace time.Duration) (procWaitState, error) {
	if grace <= 0 {
		return procWaitTimeout, nil
	}
	deadline := time.Now().Add(grace)
	events := make([]unix.Kevent_t, 4)
	for {
		if !time.Now().Before(deadline) {
			return procWaitTimeout, nil
		}
		n, err := keventRetryDeadline(kq, nil, events, deadline)
		if err != nil {
			return procWaitError, err
		}
		if n == 0 {
			return procWaitTimeout, nil
		}
		for _, ev := range events[:n] {
			// Check EV_ERROR strictly BEFORE accepting EVFILT_PROC match.
			if ev.Flags&unix.EV_ERROR != 0 {
				if syscall.Errno(ev.Data) == syscall.ESRCH {
					return procWaitExited, nil
				}
				return procWaitError, syscall.Errno(ev.Data)
			}
			if ev.Filter == unix.EVFILT_PROC && int(ev.Ident) == pid {
				return procWaitExited, nil
			}
		}
	}
}

// RunSupervisor is the entrypoint for the detached `_supervise` child process.
func RunSupervisor(readinessFD, configFD int) int {
	return RunSupervisorWithStderr(readinessFD, configFD, os.Stderr)
}

// RunSupervisorWithStderr runs the detached `_supervise` child process with an
// explicit non-fatal warning writer (detached `_supervise` redirects stderr to
// /dev/null per MB-CAM-008, while manifests and hook events carry durable warning fields).
func RunSupervisorWithStderr(readinessFD, configFD int, warnOut io.Writer) int {
	unix.CloseOnExec(readinessFD)
	unix.CloseOnExec(configFD)

	readyFile := os.NewFile(uintptr(readinessFD), "readiness")
	cfgFile := os.NewFile(uintptr(configFD), "config")

	var readyOnce sync.Once
	var readyErr error
	sendReady := func(reply ReadinessReply) error {
		readyOnce.Do(func() {
			if readyFile == nil {
				readyErr = errors.New("nil readiness descriptor")
				return
			}
			raw, err := json.Marshal(reply)
			if err != nil {
				readyErr = err
				_ = readyFile.Close()
				return
			}
			raw = append(raw, '\n')
			_, wErr := readyFile.Write(raw)
			cErr := readyFile.Close()
			readyErr = errors.Join(wErr, cErr)
		})
		return readyErr
	}
	failReady := func(err error) int {
		code := ErrorCodeOf(err)
		_ = sendReady(ReadinessReply{OK: false, Code: code, Error: err.Error()})
		return ExitCodeOf(err)
	}

	rawCfg, err := io.ReadAll(io.LimitReader(cfgFile, 1<<20))
	_ = cfgFile.Close()
	if err != nil {
		return failReady(NewError(CodeSupervisorStartFailed, "read supervisor config", err))
	}
	var cfg SeriesConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return failReady(NewError(CodeInvalidArgs, "decode supervisor config", err))
	}
	if err := ValidateSeriesConfig(&cfg); err != nil {
		return failReady(err)
	}

	store, err := OpenRootAndLock(cfg.Capture.OutDir, true)
	if err != nil {
		return failReady(err)
	}
	defer store.Close()

	if err := store.InitSubdirsAndReconcile(cfg.Capture.Retention); err != nil {
		return failReady(err)
	}

	startMono := time.Now()
	startUTC := startMono.UTC()
	deadlineMono := startMono.Add(cfg.Duration)
	deadlineUTC := startUTC.Add(cfg.Duration)
	seriesID, err := GenerateID("s", startUTC)
	if err != nil {
		return failReady(err)
	}

	mode := ModePeriodic
	if cfg.Manual {
		mode = ModeManual
	}
	sup := &supervisor{
		cfg:          cfg,
		store:        store,
		seriesID:     seriesID,
		startMono:    startMono,
		deadline:     deadlineMono,
		warnOut:      warnOut,
		manualSnapCh: make(chan manualSnapReq),
		loopDone:     make(chan struct{}),
		manifest: SeriesManifest{
			Schema:            SchemaSeries,
			SeriesID:          seriesID,
			Mode:              mode,
			State:             StateStarting,
			PID:               os.Getpid(),
			StartedAt:         startUTC.Format(time.RFC3339Nano),
			UpdatedAt:         startUTC.Format(time.RFC3339Nano),
			DeadlineAt:        deadlineUTC.Format(time.RFC3339Nano),
			IntervalMS:        cfg.Interval.Milliseconds(),
			DurationMS:        cfg.Duration.Milliseconds(),
			WarmupFrames:      cfg.Capture.WarmupFrames,
			MinDiff:           cfg.Diff.MinDiff,
			MaxSkipIntervalMS: cfg.Diff.MaxSkipInterval.Milliseconds(),
			DiffOverlay:       cfg.Diff.DiffOverlay,
			MaxFrames:         cfg.Capture.Retention.MaxFrames,
			MaxBytes:          cfg.Capture.Retention.MaxBytes,
			MinRetain:         cfg.Capture.Retention.MinRetain,
			StrictMaxBytes:    cfg.Capture.Retention.StrictMaxBytes,
		},
	}
	// Derive lifetime context directly from the absolute series deadline.
	sup.lifeCtx, sup.lifeCancel = context.WithDeadline(context.Background(), deadlineMono)

	// Initialize hookWorker strictly BEFORE exposing control or signal handlers
	// so concurrent handlers never observe a nil or racing hookWorker assignment.
	sup.hookWorker = NewHookWorker(sup.lifeCtx, cfg.Hook, deadlineMono, sup.recordHookStats)

	if err := sup.commitManifest(); err != nil {
		sup.lifeCancel()
		sup.closeLoopDone()
		sup.hookWorker.Close()
		return failReady(err)
	}

	ctrl, err := ListenControlWithStopping(store.OutFD(), store.OutDir, sup.handleControl, sup.isStopping)
	if err != nil {
		sup.lifeCancel()
		sup.closeLoopDone()
		sup.hookWorker.Close()
		sup.setTerminalError(err)
		if mErr := sup.commitManifest(); mErr != nil {
			err = NewError(ErrorCodeOf(err), err.Error(), mErr)
		}
		return failReady(err)
	}
	sup.ctrl = ctrl

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sigStop := make(chan struct{})
	var sigWG sync.WaitGroup
	sigWG.Add(1)
	go func() {
		defer sigWG.Done()
		select {
		case <-sigCh:
			sup.requestStop(StateStopped, "", "")
		case <-sigStop:
		}
	}()

	stopSignals := func() {
		signal.Stop(sigCh)
		close(sigStop)
		sigWG.Wait()
	}

	finalize := func() int {
		sup.hookWorker.StopAccepting()
		sup.lifeCancel()
		// Always close loopDone outside locks and strictly BEFORE ctrl.Close() so any
		// pending manual snap handoff exits cleanly on every failure/stop/expiry path.
		sup.closeLoopDone()
		sup.hookWorker.Close()
		var ctrlErr error
		if sup.ctrl != nil {
			ctrlErr = sup.ctrl.Close()
		}
		stopSignals()
		finalErr := sup.writeFinalManifest()
		if ctrlErr != nil || finalErr != nil || sup.hasFatalErr() || sup.finalState() == StateError {
			return 1
		}
		return 0
	}
	failAfterFinalize := func(err error) int {
		finCode := finalize()
		rCode := failReady(err)
		if finCode != 0 && rCode == 0 {
			return finCode
		}
		return rCode
	}

	// Readiness: enumerate camera, verify unique non-screen identity, execute first detached capture.
	readyRem := time.Until(deadlineMono)
	if readyRem <= 0 {
		err := NewError(CodeCaptureTimeout, "series duration elapsed before readiness capture", nil)
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		return failAfterFinalize(err)
	}
	listCtx, listCancel := context.WithTimeout(sup.lifeCtx, min(DefaultListTimeout, readyRem))
	inv, err := ListDevices(listCtx, cfg.Capture.FFmpegPath, min(DefaultListTimeout, readyRem))
	listCancel()
	if err != nil {
		if sup.isStopping() {
			err = NewError(CodeCaptureTimeout, "series stopped during readiness", nil)
		} else {
			sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		}
		return failAfterFinalize(err)
	}
	dev, err := SelectCamera(inv, cfg.Capture.Device)
	if err != nil {
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		return failAfterFinalize(err)
	}
	sup.mu.Lock()
	sup.manifest.Device = dev
	sup.mu.Unlock()

	capTimeout := min(cfg.Capture.CaptureTimeout, time.Until(deadlineMono))
	if capTimeout <= 0 {
		err := NewError(CodeCaptureTimeout, "no remaining duration for readiness capture", nil)
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		return failAfterFinalize(err)
	}
	capCtx, capCancel := context.WithTimeout(sup.lifeCtx, capTimeout)
	firstFrame, err := CaptureSingleShot(capCtx, cfg.Capture, inv, dev, true)
	capCancel()
	if err != nil {
		if sup.isStopping() {
			err = NewError(CodeCaptureTimeout, "series stopped during readiness capture", nil)
		} else {
			sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		}
		return failAfterFinalize(err)
	}

	tracker := NewDiffTrackerForMode(cfg.Diff, cfg.Manual)

	// Serialize readiness admission, publication, running transition, readiness reply,
	// and initial hook enqueue under pubMu so stop cannot tear any of these steps.
	var readyCommitErr error
	var readyDeliveryErr error
	sup.pubMu.Lock()
	if sup.isStopping() {
		readyCommitErr = NewError(CodeCaptureTimeout, "series stopped before first publication", nil)
	} else if !time.Now().Before(deadlineMono) {
		readyCommitErr = NewError(CodeCaptureTimeout, "series duration expired before readiness publication", nil)
		sup.requestStopLocked(StateCompleted, "", "")
	} else {
		firstNow := time.Now()
		firstDec := tracker.Evaluate(firstFrame.PreviewImage, firstNow)
		if firstDec.Warning != "" {
			sup.logDiffWarning(1, firstDec.Warning, firstDec.WarningDetail)
		}
		pub1, pErr := store.PlanAndPublishFramePair(
			cfg.Capture.Retention,
			seriesID,
			1,
			firstNow,
			deadlineMono,
			firstFrame.FullJPEG,
			firstFrame.PreviewJPEG,
			nil,
			LatestManifest{
				Device:        dev.Name,
				DeviceIndex:   dev.Index,
				Width:         firstFrame.Width,
				Height:        firstFrame.Height,
				PreviewWidth:  firstFrame.PreviewWidth,
				PreviewHeight: firstFrame.PreviewHeight,
				PixelFormat:   firstFrame.PixelFormat,
				Changed:       firstDec.Changed,
				DiffScore:     firstDec.DiffScore,
				GlobalMAD:     firstDec.GlobalMAD,
				MaxTileDelta:  firstDec.MaxTileDelta,
				DiffWarning:   firstDec.Warning,
				ForcedConfirm: firstDec.ForcedConfirm,
				ForcedMaxSkip: firstDec.ForcedMaxSkip,
			},
		)
		if pErr != nil {
			if pub1.Committed {
				tracker.CommitEmitted(firstFrame.PreviewImage, firstDec, firstNow)
				sup.recordEmitted(1, pub1)
			}
			readyCommitErr = pErr
			if ErrorCodeOf(pErr) == CodeCaptureTimeout && !time.Now().Before(deadlineMono) {
				sup.requestStopLocked(StateCompleted, "", "")
			} else {
				sup.requestStopLocked(StateError, ErrorCodeOf(pErr), pErr.Error())
			}
		} else if !time.Now().Before(deadlineMono) {
			tracker.CommitEmitted(firstFrame.PreviewImage, firstDec, firstNow)
			sup.recordEmitted(1, pub1)
			readyCommitErr = NewError(CodeCaptureTimeout, "series duration expired before readiness delivery", nil)
			sup.requestStopLocked(StateCompleted, "", "")
		} else {
			tracker.CommitEmitted(firstFrame.PreviewImage, firstDec, firstNow)
			sup.markRunningLocked(pub1)
			if mErr := sup.commitManifest(); mErr != nil {
				readyCommitErr = mErr
				sup.requestStopLocked(StateError, ErrorCodeOf(mErr), mErr.Error())
			} else if !time.Now().Before(deadlineMono) {
				readyCommitErr = NewError(CodeCaptureTimeout, "series duration expired before readiness reply", nil)
				sup.requestStopLocked(StateCompleted, "", "")
			} else {
				snapMan := sup.snapshotManifest()
				latestCopy := pub1.Latest
				if rErr := sendReady(ReadinessReply{
					OK:       true,
					SeriesID: seriesID,
					State:    StateRunning,
					PID:      os.Getpid(),
					OutDir:   store.OutDir,
					Latest:   &latestCopy,
					Series:   &snapMan,
				}); rErr != nil {
					// Launcher abandoned the readiness pipe: stop cleanly instead of running orphaned.
					readyDeliveryErr = NewError(CodeSupervisorStartFailed, "launcher abandoned readiness pipe", rErr)
					sup.requestStopLocked(StateStopped, CodeSupervisorStartFailed, readyDeliveryErr.Error())
				} else if time.Now().Before(deadlineMono) {
					if err := sup.enqueueHookLocked(frameEventFromLatest(pub1.Latest)); err != nil {
						sup.requestStopLocked(StateError, ErrorCodeOf(err), err.Error())
					} else if cfg.Manual {
						sup.setManualReady()
					}
				} else {
					sup.requestStopLocked(StateCompleted, "", "")
				}
			}
		}
	}
	sup.pubMu.Unlock()

	if readyCommitErr != nil {
		return failAfterFinalize(readyCommitErr)
	}
	if readyDeliveryErr != nil {
		_ = finalize()
		return 1
	}

	// Manual-shot mode branches strictly BEFORE the periodic tick scheduler (cfg.Interval == 0)
	// and idles with zero periodic capture timer until series snap, series stop, signal, or deadline.
	if cfg.Manual {
		sup.runManualLoop(dev, tracker)
		return finalize()
	}

	// Monotonic absolute tick scheduler: start + k*interval (k = 1, 2, ...).
	nextSeq := int64(2)
	tickIndex := int64(1)
	for {
		if sup.isStopping() {
			break
		}
		now := time.Now()
		if !now.Before(deadlineMono) {
			sup.requestStop(StateCompleted, "", "")
			break
		}

		tickTime := startMono.Add(time.Duration(tickIndex) * cfg.Interval)
		if !tickTime.After(now) {
			missed := int64(now.Sub(tickTime)/cfg.Interval) + 1
			sup.addMissedTicks(missed)
			tickIndex += missed
			tickTime = startMono.Add(time.Duration(tickIndex) * cfg.Interval)
		}

		waitUntil := tickTime
		expiring := false
		if !tickTime.Before(deadlineMono) {
			waitUntil = deadlineMono
			expiring = true
		}

		timer := time.NewTimer(time.Until(waitUntil))
		select {
		case <-sup.lifeCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
		if sup.isStopping() {
			break
		}
		if expiring || !time.Now().Before(deadlineMono) {
			sup.requestStop(StateCompleted, "", "")
			break
		}
		tickIndex++

		rem := time.Until(deadlineMono)
		if rem <= 0 {
			sup.requestStop(StateCompleted, "", "")
			break
		}

		tCap := min(cfg.Capture.CaptureTimeout, rem)
		stepCtx, stepCancel := context.WithTimeout(sup.lifeCtx, tCap)
		curInv, lErr := ListDevices(stepCtx, cfg.Capture.FFmpegPath, min(DefaultListTimeout, tCap))
		var curDev CameraDevice
		if lErr == nil {
			// P0-1 closure: strictly exact verbatim localized name on subsequent ticks!
			curDev, lErr = SelectCameraExact(curInv, dev.Name)
		}
		var frame CapturedFrame
		if lErr == nil {
			frame, lErr = CaptureSingleShot(stepCtx, cfg.Capture, curInv, curDev, false)
		}
		stepCancel()

		if sup.isStopping() {
			break
		}
		if !time.Now().Before(deadlineMono) {
			sup.requestStop(StateCompleted, "", "")
			break
		}
		if lErr != nil {
			sup.recordCaptureError(lErr)
			if mErr := sup.commitManifest(); mErr != nil {
				sup.requestStop(StateError, ErrorCodeOf(mErr), mErr.Error())
				break
			}
			c := ErrorCodeOf(lErr)
			if c == CodeCameraPermissionDenied || c == CodeScreenCaptureForbidden || c == CodeAudioDeviceForbidden || c == CodeDeviceIdentityMismatch {
				sup.requestStop(StateError, c, lErr.Error())
				break
			}
			continue
		}

		// Evaluate diff and optional pure-Go diff overlay BEFORE acquiring pubMu so
		// control.sock stop never blocks behind CPU encoding; recheck stopping &
		// deadline strictly under pubMu before any publication, tracker commit, or hook.
		capNow := time.Now()
		dec := tracker.Evaluate(frame.PreviewImage, capNow)
		var diffJPEG []byte
		if dec.Emit && dec.Warning == "" && cfg.Diff.DiffOverlay && dec.HasChangedTiles() {
			var ovErr error
			diffJPEG, ovErr = encodeDiffOverlayFunc(frame.PreviewImage, dec.TileMask, cfg.Capture.JPEGQuality)
			if ovErr != nil {
				// Fail-open on overlay render/encode error: preserve DiffBBox, omit overlay path.
				dec.Warning = DiffWarningOverlayRenderFailed
				dec.WarningDetail = ovErr.Error()
				diffJPEG = nil
			}
		}

		// Serialize stopping/expiry recheck, publication, tracker commit, manifest commit, and enqueue.
		fatalBreak := false
		sup.pubMu.Lock()
		if sup.isStopping() {
			fatalBreak = true
		} else if !time.Now().Before(deadlineMono) {
			sup.requestStopLocked(StateCompleted, "", "")
			fatalBreak = true
		} else if !dec.Emit {
			sup.recordStaticSkip()
			if err := sup.commitManifest(); err != nil {
				sup.requestStopLocked(StateError, ErrorCodeOf(err), err.Error())
				fatalBreak = true
			}
		} else {
			if dec.Warning != "" {
				sup.logDiffWarning(nextSeq, dec.Warning, dec.WarningDetail)
			}
			pub, pubErr := store.PlanAndPublishFramePair(
				cfg.Capture.Retention,
				seriesID,
				nextSeq,
				capNow,
				deadlineMono,
				frame.FullJPEG,
				frame.PreviewJPEG,
				diffJPEG,
				LatestManifest{
					Device:        curDev.Name,
					DeviceIndex:   curDev.Index,
					Width:         frame.Width,
					Height:        frame.Height,
					PreviewWidth:  frame.PreviewWidth,
					PreviewHeight: frame.PreviewHeight,
					PixelFormat:   frame.PixelFormat,
					Changed:       dec.Changed,
					DiffScore:     dec.DiffScore,
					GlobalMAD:     dec.GlobalMAD,
					MaxTileDelta:  dec.MaxTileDelta,
					DiffBBox:      dec.DiffBBox,
					DiffWarning:   dec.Warning,
					ForcedConfirm: dec.ForcedConfirm,
					ForcedMaxSkip: dec.ForcedMaxSkip,
				},
			)
			if pubErr != nil {
				if pub.Committed {
					tracker.CommitEmitted(frame.PreviewImage, dec, capNow)
					sup.recordEmitted(nextSeq, pub)
					nextSeq++
				}
				if ErrorCodeOf(pubErr) == CodeCaptureTimeout && !time.Now().Before(deadlineMono) {
					sup.requestStopLocked(StateCompleted, "", "")
				} else {
					sup.requestStopLocked(StateError, ErrorCodeOf(pubErr), pubErr.Error())
				}
				fatalBreak = true
			} else {
				tracker.CommitEmitted(frame.PreviewImage, dec, capNow)
				sup.recordEmitted(nextSeq, pub)
				nextSeq++
				if err := sup.commitManifest(); err != nil {
					sup.requestStopLocked(StateError, ErrorCodeOf(err), err.Error())
					fatalBreak = true
				} else if time.Now().Before(deadlineMono) {
					if hErr := sup.enqueueHookLocked(frameEventFromLatest(pub.Latest)); hErr != nil {
						sup.requestStopLocked(StateError, ErrorCodeOf(hErr), hErr.Error())
						fatalBreak = true
					}
				} else {
					sup.requestStopLocked(StateCompleted, "", "")
					fatalBreak = true
				}
			}
		}
		sup.pubMu.Unlock()
		if fatalBreak {
			break
		}
	}

	return finalize()
}

type manualSnapReq struct {
	timeout time.Duration
	replyCh chan ControlResponse
}

type supervisor struct {
	cfg       SeriesConfig
	store     *DirStore
	seriesID  string
	startMono time.Time
	deadline  time.Time
	warnOut   io.Writer

	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	ctrl       *ControlServer
	hookWorker *HookWorker

	// Unbuffered handoff channel for manual series snap RPCs + one-shot completion gate.
	manualSnapCh      chan manualSnapReq
	loopDone          chan struct{}
	closeLoopDoneOnce sync.Once

	// Exact lock acquisition order: pubMu -> manifestMu -> mu.
	// Never perform I/O or channel waits under mu; never wait on channels/workers under any lock.
	pubMu sync.Mutex

	mu           sync.Mutex
	manifest     SeriesManifest
	stopping     bool
	manualReady  bool
	snapInFlight bool
	fatalErr     error
	terminalWant SeriesState
	terminalCode Code
	terminalMsg  string

	manifestMu sync.Mutex
}

func (s *supervisor) closeLoopDone() {
	s.closeLoopDoneOnce.Do(func() {
		if s.loopDone != nil {
			close(s.loopDone)
		}
	})
}

func (s *supervisor) setManualReady() {
	s.mu.Lock()
	s.manualReady = true
	s.mu.Unlock()
}

func (s *supervisor) clearSnapInFlight() {
	s.mu.Lock()
	s.snapInFlight = false
	s.mu.Unlock()
}

func (s *supervisor) runManualLoop(dev CameraDevice, tracker *DiffTracker) {
	defer s.closeLoopDone()
	nextSeq := int64(2)
	for {
		if s.isStopping() {
			return
		}
		if !deadlineNow().Before(s.deadline) {
			s.requestStop(StateCompleted, "", "")
			return
		}
		select {
		case <-s.lifeCtx.Done():
			s.pubMu.Lock()
			if !s.isStopping() && !deadlineNow().Before(s.deadline) {
				_ = s.requestStopLocked(StateCompleted, "", "")
			}
			s.pubMu.Unlock()
			return
		case mReq := <-s.manualSnapCh:
			if s.executeManualSnap(dev, tracker, &nextSeq, mReq) {
				return
			}
		}
	}
}

func (s *supervisor) executeManualSnap(dev CameraDevice, tracker *DiffTracker, nextSeq *int64, mReq manualSnapReq) (shouldExit bool) {
	replied := false
	replyAndClear := func(resp ControlResponse) {
		if replied {
			return
		}
		replied = true
		s.clearSnapInFlight()
		mReq.replyCh <- resp
	}
	defer func() {
		if !replied {
			snap := s.snapshotManifest()
			replyAndClear(ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     CodeStorageError,
				Error:    "manual snap terminated without explicit reply",
			})
		}
	}()

	if s.isStopping() {
		snap := s.snapshotManifest()
		replyAndClear(ControlResponse{
			OK:       false,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
			Code:     CodeSeriesNotRunning,
			Error:    "series stopped before manual snap capture",
		})
		return true
	}
	rem := s.deadline.Sub(deadlineNow())
	if rem <= 0 {
		s.requestStop(StateCompleted, "", "")
		snap := s.snapshotManifest()
		replyAndClear(ControlResponse{
			OK:       false,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
			Code:     CodeSeriesNotRunning,
			Error:    "series duration expired before manual snap capture",
		})
		return true
	}

	tCap := min(s.cfg.Capture.CaptureTimeout, rem)
	if mReq.timeout > 0 && mReq.timeout < tCap {
		tCap = mReq.timeout
	}
	stepCtx, stepCancel := context.WithTimeout(s.lifeCtx, tCap)
	curInv, lErr := ListDevices(stepCtx, s.cfg.Capture.FFmpegPath, min(DefaultListTimeout, tCap))
	var curDev CameraDevice
	if lErr == nil {
		curDev, lErr = SelectCameraExact(curInv, dev.Name)
	}
	var frame CapturedFrame
	if lErr == nil {
		frame, lErr = CaptureSingleShot(stepCtx, s.cfg.Capture, curInv, curDev, false)
	}
	stepCancel()

	if lErr != nil {
		s.pubMu.Lock()
		if s.isStopping() {
			snap := s.snapshotManifest()
			s.pubMu.Unlock()
			replyAndClear(ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     CodeSeriesNotRunning,
				Error:    "series stopped during manual snap capture",
			})
			return true
		}
		if !deadlineNow().Before(s.deadline) {
			stopErr := s.requestStopLocked(StateCompleted, "", "")
			snap := s.snapshotManifest()
			s.pubMu.Unlock()
			if stopErr != nil {
				replyAndClear(ControlResponse{
					OK:       false,
					SeriesID: s.seriesID,
					State:    snap.State,
					PID:      snap.PID,
					LastSeq:  snap.LastSeq,
					Code:     CodeStorageError,
					Error:    stopErr.Error(),
				})
			} else {
				replyAndClear(ControlResponse{
					OK:       false,
					SeriesID: s.seriesID,
					State:    snap.State,
					PID:      snap.PID,
					LastSeq:  snap.LastSeq,
					Code:     CodeSeriesNotRunning,
					Error:    "series duration expired during manual snap capture",
				})
			}
			return true
		}
		s.recordCaptureError(lErr)
		if mErr := s.commitManifest(); mErr != nil {
			_ = s.requestStopLocked(StateError, ErrorCodeOf(mErr), mErr.Error())
			snap := s.snapshotManifest()
			s.pubMu.Unlock()
			replyAndClear(ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     ErrorCodeOf(mErr),
				Error:    mErr.Error(),
			})
			return true
		}
		c := ErrorCodeOf(lErr)
		fatal := c == CodeCameraPermissionDenied || c == CodeScreenCaptureForbidden || c == CodeAudioDeviceForbidden || c == CodeDeviceIdentityMismatch
		if fatal {
			_ = s.requestStopLocked(StateError, c, lErr.Error())
		}
		snap := s.snapshotManifest()
		s.pubMu.Unlock()
		replyAndClear(ControlResponse{
			OK:       false,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
			Series:   &snap,
			Code:     c,
			Error:    lErr.Error(),
		})
		return fatal
	}

	if s.isStopping() {
		snap := s.snapshotManifest()
		replyAndClear(ControlResponse{
			OK:       false,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
			Code:     CodeSeriesNotRunning,
			Error:    "series stopped before manual snap diff",
		})
		return true
	}
	if !deadlineNow().Before(s.deadline) {
		s.requestStop(StateCompleted, "", "")
		snap := s.snapshotManifest()
		replyAndClear(ControlResponse{
			OK:       false,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
			Code:     CodeSeriesNotRunning,
			Error:    "series duration expired before manual snap diff",
		})
		return true
	}

	// Evaluate diff and optional pure-Go diff overlay BEFORE acquiring pubMu so
	// control.sock stop never blocks behind CPU encoding.
	capNow := time.Now()
	dec := tracker.Evaluate(frame.PreviewImage, capNow)
	var diffJPEG []byte
	if dec.Emit && dec.Warning == "" && s.cfg.Diff.DiffOverlay && dec.HasChangedTiles() {
		var ovErr error
		diffJPEG, ovErr = encodeDiffOverlayFunc(frame.PreviewImage, dec.TileMask, s.cfg.Capture.JPEGQuality)
		if ovErr != nil {
			dec.Warning = DiffWarningOverlayRenderFailed
			dec.WarningDetail = ovErr.Error()
			diffJPEG = nil
		}
	}

	s.pubMu.Lock()
	if s.isStopping() {
		snap := s.snapshotManifest()
		s.pubMu.Unlock()
		replyAndClear(ControlResponse{
			OK:       false,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
			Code:     CodeSeriesNotRunning,
			Error:    "series stopped before manual snap publication",
		})
		return true
	}
	if !deadlineNow().Before(s.deadline) {
		stopErr := s.requestStopLocked(StateCompleted, "", "")
		snap := s.snapshotManifest()
		s.pubMu.Unlock()
		if stopErr != nil {
			replyAndClear(ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     CodeStorageError,
				Error:    stopErr.Error(),
			})
		} else {
			replyAndClear(ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     CodeSeriesNotRunning,
				Error:    "series duration expired before manual snap publication",
			})
		}
		return true
	}

	seq := *nextSeq
	if dec.Warning != "" {
		s.logDiffWarning(seq, dec.Warning, dec.WarningDetail)
	}
	pub, pubErr := s.store.PlanAndPublishFramePair(
		s.cfg.Capture.Retention,
		s.seriesID,
		seq,
		capNow,
		s.deadline,
		frame.FullJPEG,
		frame.PreviewJPEG,
		diffJPEG,
		LatestManifest{
			Device:        curDev.Name,
			DeviceIndex:   curDev.Index,
			Width:         frame.Width,
			Height:        frame.Height,
			PreviewWidth:  frame.PreviewWidth,
			PreviewHeight: frame.PreviewHeight,
			PixelFormat:   frame.PixelFormat,
			Changed:       dec.Changed,
			DiffScore:     dec.DiffScore,
			GlobalMAD:     dec.GlobalMAD,
			MaxTileDelta:  dec.MaxTileDelta,
			DiffBBox:      dec.DiffBBox,
			DiffWarning:   dec.Warning,
			ForcedConfirm: false,
			ForcedMaxSkip: false,
		},
	)
	if pubErr != nil {
		if pub.Committed {
			tracker.CommitEmitted(frame.PreviewImage, dec, capNow)
			s.recordEmitted(seq, pub)
			*nextSeq = seq + 1
		}
		if ErrorCodeOf(pubErr) == CodeCaptureTimeout && !deadlineNow().Before(s.deadline) {
			stopErr := s.requestStopLocked(StateCompleted, "", "")
			snap := s.snapshotManifest()
			s.pubMu.Unlock()
			if pub.Committed {
				errMsg := pubErr.Error()
				if stopErr != nil {
					errMsg = fmt.Sprintf("%s; stopping manifest failed: %v", errMsg, stopErr)
				}
				replyAndClear(ControlResponse{
					OK:           false,
					SeriesID:     s.seriesID,
					State:        snap.State,
					PID:          snap.PID,
					LastSeq:      snap.LastSeq,
					Code:         postCommitErrorCode(pubErr),
					Error:        errMsg,
					Committed:    true,
					CommittedSeq: seq,
				})
			} else if stopErr != nil {
				replyAndClear(ControlResponse{
					OK:       false,
					SeriesID: s.seriesID,
					State:    snap.State,
					PID:      snap.PID,
					LastSeq:  snap.LastSeq,
					Code:     CodeStorageError,
					Error:    stopErr.Error(),
				})
			} else {
				replyAndClear(ControlResponse{
					OK:       false,
					SeriesID: s.seriesID,
					State:    snap.State,
					PID:      snap.PID,
					LastSeq:  snap.LastSeq,
					Code:     CodeSeriesNotRunning,
					Error:    "series duration expired before manual snap publication",
				})
			}
			return true
		}
		errCode := ErrorCodeOf(pubErr)
		if pub.Committed {
			errCode = postCommitErrorCode(pubErr)
		}
		_ = s.requestStopLocked(StateError, errCode, pubErr.Error())
		snap := s.snapshotManifest()
		s.pubMu.Unlock()
		resp := ControlResponse{
			OK:       false,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
			Code:     errCode,
			Error:    pubErr.Error(),
		}
		if pub.Committed {
			resp.Committed = true
			resp.CommittedSeq = seq
		}
		replyAndClear(resp)
		return true
	}

	tracker.CommitEmitted(frame.PreviewImage, dec, capNow)
	s.recordEmitted(seq, pub)
	*nextSeq = seq + 1
	if mErr := s.commitManifest(); mErr != nil {
		errCode := postCommitErrorCode(mErr)
		_ = s.requestStopLocked(StateError, errCode, mErr.Error())
		snap := s.snapshotManifest()
		s.pubMu.Unlock()
		replyAndClear(ControlResponse{
			OK:           false,
			SeriesID:     s.seriesID,
			State:        snap.State,
			PID:          snap.PID,
			LastSeq:      snap.LastSeq,
			Code:         errCode,
			Error:        mErr.Error(),
			Committed:    true,
			CommittedSeq: seq,
		})
		return true
	}

	if afterCommitRunningManifestForTest != nil {
		afterCommitRunningManifestForTest(seq)
	}
	expiredAfterCommit := !deadlineNow().Before(s.deadline)
	if !expiredAfterCommit {
		if hErr := s.enqueueHookLocked(frameEventFromLatest(pub.Latest)); hErr != nil {
			errCode := postCommitErrorCode(hErr)
			_ = s.requestStopLocked(StateError, errCode, hErr.Error())
			snap := s.snapshotManifest()
			s.pubMu.Unlock()
			replyAndClear(ControlResponse{
				OK:           false,
				SeriesID:     s.seriesID,
				State:        snap.State,
				PID:          snap.PID,
				LastSeq:      snap.LastSeq,
				Code:         errCode,
				Error:        hErr.Error(),
				Committed:    true,
				CommittedSeq: seq,
			})
			return true
		}
	} else {
		if stopErr := s.requestStopLocked(StateCompleted, "", ""); stopErr != nil {
			snap := s.snapshotManifest()
			s.pubMu.Unlock()
			replyAndClear(ControlResponse{
				OK:           false,
				SeriesID:     s.seriesID,
				State:        snap.State,
				PID:          snap.PID,
				LastSeq:      snap.LastSeq,
				Code:         CodeStorageError,
				Error:        stopErr.Error(),
				Committed:    true,
				CommittedSeq: seq,
			})
			return true
		}
	}

	snap := s.snapshotManifest()
	latestCopy := pub.Latest
	s.pubMu.Unlock()
	replyAndClear(ControlResponse{
		OK:       true,
		SeriesID: s.seriesID,
		State:    snap.State,
		PID:      snap.PID,
		LastSeq:  snap.LastSeq,
		Latest:   &latestCopy,
		Series:   &snap,
	})
	return expiredAfterCommit
}

func frameEventFromLatest(m LatestManifest) FrameEvent {
	var bboxCopy *DiffBBox
	if m.DiffBBox != nil {
		b := *m.DiffBBox
		bboxCopy = &b
	}
	return FrameEvent{
		Schema:          SchemaFrame,
		SeriesID:        m.SeriesID,
		Seq:             m.Seq,
		TS:              m.TS,
		FullPath:        m.FullPath,
		PreviewPath:     m.PreviewPath,
		DiffOverlayPath: m.DiffOverlayPath,
		Device:          m.Device,
		Changed:         m.Changed,
		DiffScore:       m.DiffScore,
		DiffBBox:        bboxCopy,
		DiffWarning:     m.DiffWarning,
		Width:           m.Width,
		Height:          m.Height,
		PreviewWidth:    m.PreviewWidth,
		PreviewHeight:   m.PreviewHeight,
	}
}

func (s *supervisor) logDiffWarning(seq int64, code, detail string) {
	if s.warnOut == nil || code == "" {
		return
	}
	_, _ = fmt.Fprintf(s.warnOut, "mac-camera-capture: warning: series_id=%s seq=%d code=%s detail=%s\n", s.seriesID, seq, code, detail)
}

func terminalPriority(s SeriesState) int {
	switch s {
	case StateError:
		return 3
	case StateStopped:
		return 2
	case StateCompleted:
		return 1
	default:
		return 0
	}
}

func (s *supervisor) isStopping() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopping
}

func (s *supervisor) hasFatalErr() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fatalErr != nil
}

func (s *supervisor) recordFatalErr(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.fatalErr == nil {
		s.fatalErr = err
	}
	s.stopping = true
	if terminalPriority(StateError) > terminalPriority(s.terminalWant) {
		s.terminalWant = StateError
	}
	if s.terminalCode == "" {
		s.terminalCode = ErrorCodeOf(err)
		s.terminalMsg = err.Error()
	}
	s.mu.Unlock()
}

func (s *supervisor) finalState() SeriesState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.manifest.State
}

func (s *supervisor) requestStop(want SeriesState, code Code, msg string) {
	s.pubMu.Lock()
	_ = s.requestStopLocked(want, code, msg)
	s.pubMu.Unlock()
}

func (s *supervisor) requestStopLocked(want SeriesState, code Code, msg string) error {
	// Close hook admission and drop pending work strictly at the serialized stop
	// transition BEFORE persisting stopping manifest so a finishing hook cannot pop new work.
	if s.hookWorker != nil {
		s.hookWorker.StopAccepting()
	}
	needPersistStopping := false
	s.mu.Lock()
	if !s.stopping {
		s.stopping = true
		if s.manifest.State == StateStarting || s.manifest.State == StateRunning {
			s.manifest.State = StateStopping
			s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			needPersistStopping = true
		}
	}
	if want == StateError && s.fatalErr == nil {
		s.fatalErr = NewError(code, msg, nil)
	}
	if terminalPriority(want) > terminalPriority(s.terminalWant) {
		s.terminalWant = want
		if code != "" {
			s.terminalCode = code
			s.terminalMsg = msg
		}
	} else if s.terminalCode == "" && code != "" {
		s.terminalCode = code
		s.terminalMsg = msg
	}
	s.mu.Unlock()

	var persistErr error
	if needPersistStopping {
		if mErr := s.commitManifest(); mErr != nil {
			s.recordFatalErr(mErr)
			persistErr = mErr
		}
	}
	s.lifeCancel()
	return persistErr
}

func (s *supervisor) markRunningLocked(pub PublishResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manifest.State = StateRunning
	s.manifest.FramesCaptured++
	s.manifest.FramesEmitted++
	s.manifest.LastSeq = 1
	s.manifest.RetentionPruned += pub.Pruned
	if pub.Warning != "" {
		s.manifest.RetentionWarnings++
		s.manifest.LastRetentionWarning = pub.Warning
	}
	if pub.Latest.DiffWarning != "" {
		s.manifest.DiffWarnings++
		s.manifest.LastDiffWarning = pub.Latest.DiffWarning
	}
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
}

func (s *supervisor) recordEmitted(seq int64, pub PublishResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manifest.FramesCaptured++
	s.manifest.FramesEmitted++
	s.manifest.LastSeq = seq
	s.manifest.RetentionPruned += pub.Pruned
	if pub.Warning != "" {
		s.manifest.RetentionWarnings++
		s.manifest.LastRetentionWarning = pub.Warning
	}
	if pub.Latest.DiffWarning != "" {
		s.manifest.DiffWarnings++
		s.manifest.LastDiffWarning = pub.Latest.DiffWarning
	}
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
}

func (s *supervisor) recordStaticSkip() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manifest.FramesCaptured++
	s.manifest.FramesSkippedStatic++
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
}

func (s *supervisor) recordCaptureError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manifest.CaptureErrors++
	s.manifest.LastErrorCode = ErrorCodeOf(err)
	s.manifest.LastError = err.Error()
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
}

func (s *supervisor) setTerminalError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopping = true
	s.terminalWant = StateError
	s.terminalCode = ErrorCodeOf(err)
	s.terminalMsg = err.Error()
	s.manifest.State = StateError
	s.manifest.LastErrorCode = s.terminalCode
	s.manifest.LastError = s.terminalMsg
	now := time.Now().UTC().Format(time.RFC3339Nano)
	s.manifest.UpdatedAt = now
	s.manifest.EndedAt = now
}

func (s *supervisor) addMissedTicks(n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manifest.TicksMissed += n
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
}

// enqueueHookLocked must be called strictly while holding s.pubMu.
func (s *supervisor) enqueueHookLocked(ev FrameEvent) error {
	_, overrun := s.hookWorker.EnqueueAndReport(ev)
	if !overrun {
		return nil
	}
	s.mu.Lock()
	s.manifest.HookOverruns++
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	stopping := s.stopping
	s.mu.Unlock()
	if stopping {
		return nil
	}
	return s.commitManifest()
}

// recordHookStats is called strictly from the asynchronous HookWorker goroutine
// (never while holding s.pubMu), so acquiring s.pubMu here serializes hook-stat
// persistence and fatal stop transitions cleanly against readiness/tick publication.
func (s *supervisor) recordHookStats(invocations, failures, overruns int64) {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.mu.Lock()
	s.manifest.HookInvocations += invocations
	s.manifest.HookFailures += failures
	s.manifest.HookOverruns += overruns
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	stopping := s.stopping
	s.mu.Unlock()
	if !stopping {
		if mErr := s.commitManifest(); mErr != nil {
			s.requestStopLocked(StateError, ErrorCodeOf(mErr), mErr.Error())
		}
	}
}

func (s *supervisor) snapshotManifest() SeriesManifest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.manifest
}

func (s *supervisor) commitManifest() error {
	s.manifestMu.Lock()
	defer s.manifestMu.Unlock()
	snap := s.snapshotManifest()
	if beforeCommitManifestForTest != nil {
		if err := beforeCommitManifestForTest(snap.State, snap.LastSeq); err != nil {
			return err
		}
	}
	return s.store.WriteAtomicJSON("series.json", snap)
}

func (s *supervisor) writeFinalManifest() error {
	s.mu.Lock()
	term := s.terminalWant
	if !term.IsTerminal() {
		term = StateStopped
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	s.manifest.State = term
	s.manifest.UpdatedAt = now
	s.manifest.EndedAt = now
	if s.terminalCode != "" {
		s.manifest.LastErrorCode = s.terminalCode
		s.manifest.LastError = s.terminalMsg
	}
	s.mu.Unlock()
	return s.commitManifest()
}

func (s *supervisor) handleControl(req ControlRequest) ControlResponse {
	switch req.Op {
	case "status":
		snap := s.snapshotManifest()
		return ControlResponse{
			OK:       true,
			SeriesID: snap.SeriesID,
			State:    snap.State,
			PID:      snap.PID,
			LastSeq:  snap.LastSeq,
		}
	case "stop":
		if req.SeriesID == "" || req.SeriesID != s.seriesID {
			return ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				Code:     CodeSeriesIDMismatch,
				Error:    fmt.Sprintf("active series_id is %q, not %q", s.seriesID, req.SeriesID),
			}
		}
		s.requestStop(StateStopped, "", "")
		snap := s.snapshotManifest()
		return ControlResponse{
			OK:       true,
			SeriesID: s.seriesID,
			State:    snap.State,
			PID:      os.Getpid(),
			LastSeq:  snap.LastSeq,
		}
	case "snap":
		if !s.cfg.Manual {
			snap := s.snapshotManifest()
			return ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     CodeNotManualSeries,
				Error:    "series snap is only supported on manual-mode series (started with --manual)",
			}
		}
		if req.SeriesID == "" || req.SeriesID != s.seriesID {
			snap := s.snapshotManifest()
			return ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     CodeSeriesIDMismatch,
				Error:    fmt.Sprintf("active series_id is %q, not %q", s.seriesID, req.SeriesID),
			}
		}
		reqTimeout, tErr := clampControlSnapTimeout(req.TimeoutMS)
		if tErr != nil {
			snap := s.snapshotManifest()
			return ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     ErrorCodeOf(tErr),
				Error:    tErr.Error(),
			}
		}

		s.mu.Lock()
		state := s.manifest.State
		pid := s.manifest.PID
		lastSeq := s.manifest.LastSeq
		if s.stopping || state == StateStopping || state.IsTerminal() || !deadlineNow().Before(s.deadline) {
			s.mu.Unlock()
			return ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    state,
				PID:      pid,
				LastSeq:  lastSeq,
				Code:     CodeSeriesNotRunning,
				Error:    fmt.Sprintf("series %q is not running (state=%s)", s.seriesID, state),
			}
		}
		if !s.manualReady || state != StateRunning || s.snapInFlight {
			s.mu.Unlock()
			return ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    state,
				PID:      pid,
				LastSeq:  lastSeq,
				Code:     CodeCaptureBusy,
				Error:    "manual series capture already in progress",
			}
		}
		s.snapInFlight = true
		s.mu.Unlock()

		mReq := manualSnapReq{
			timeout: reqTimeout,
			replyCh: make(chan ControlResponse, 1),
		}
		select {
		case s.manualSnapCh <- mReq:
			// Main loop accepted mReq via unbuffered rendezvous and now exclusively owns
			// clearing snapInFlight and delivering one settlement reply on mReq.replyCh.
		case <-s.loopDone:
			s.clearSnapInFlight()
			snap := s.snapshotManifest()
			return ControlResponse{
				OK:       false,
				SeriesID: s.seriesID,
				State:    snap.State,
				PID:      snap.PID,
				LastSeq:  snap.LastSeq,
				Code:     CodeSeriesNotRunning,
				Error:    "series stopped before manual snap could execute",
			}
		}
		return <-mReq.replyCh
	default:
		return ControlResponse{
			OK:    false,
			Code:  CodeInvalidArgs,
			Error: fmt.Sprintf("unknown control op %q", req.Op),
		}
	}
}

func reconcileLockAndSeriesCtx(ctx context.Context, store *DirStore, pinnedID *string, deadline time.Time) (bool, *SeriesManifest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var held bool
	var series *SeriesManifest
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return false, nil, NewError(CodeCaptureTimeout, "series snap canceled during lock probe", err)
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return false, nil, NewError(CodeCaptureTimeout, "series snap deadline expired during lock probe", nil)
		}
		sBefore, bErr := store.ReadSeries()
		if bErr != nil && !errors.Is(bErr, os.ErrNotExist) {
			return false, nil, bErr
		}
		if sBefore != nil {
			if err := validateSeriesManifest(sBefore); err != nil {
				return false, nil, err
			}
			// Pin the first validated manifest ID strictly BEFORE probing the lock; reject any differing ID.
			if pinnedID != nil {
				if *pinnedID == "" {
					*pinnedID = sBefore.SeriesID
				} else if sBefore.SeriesID != *pinnedID {
					return false, nil, NewError(CodeSeriesIDMismatch, fmt.Sprintf("active series_id is %q, not %q", sBefore.SeriesID, *pinnedID), nil)
				}
			}
		}
		var pErr error
		held, pErr = store.ProbeLock()
		if pErr != nil {
			return false, nil, pErr
		}
		sAfter, aErr := store.ReadSeries()
		if aErr != nil && !errors.Is(aErr, os.ErrNotExist) {
			return false, nil, aErr
		}
		if sAfter != nil {
			if err := validateSeriesManifest(sAfter); err != nil {
				return false, nil, err
			}
			if pinnedID != nil {
				if *pinnedID == "" {
					*pinnedID = sAfter.SeriesID
				} else if sAfter.SeriesID != *pinnedID {
					return false, nil, NewError(CodeSeriesIDMismatch, fmt.Sprintf("active series_id is %q, not %q", sAfter.SeriesID, *pinnedID), nil)
				}
			}
		}
		series = sAfter
		same := (sBefore == nil && sAfter == nil) || (sBefore != nil && sAfter != nil && sBefore.SeriesID == sAfter.SeriesID && sBefore.State == sAfter.State && sBefore.Mode == sAfter.Mode)
		if same {
			if err := ctx.Err(); err != nil {
				return false, nil, NewError(CodeCaptureTimeout, "series snap canceled after lock probe", err)
			}
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				return false, nil, NewError(CodeCaptureTimeout, "series snap deadline expired after lock probe", nil)
			}
			return held, series, nil
		}
		if attempt+1 < 3 {
			wait := 10 * time.Millisecond
			if !deadline.IsZero() {
				rem := time.Until(deadline)
				if rem <= 0 {
					return false, nil, NewError(CodeCaptureTimeout, "series snap deadline expired during lock reconciliation", nil)
				}
				if rem < wait {
					wait = rem
				}
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false, nil, NewError(CodeCaptureTimeout, "series snap canceled during lock reconciliation", ctx.Err())
			case <-timer.C:
			}
		}
	}
	return false, nil, NewError(CodeStorageError, "series.json changed concurrently during lock probe", nil)
}

func classifyNonActiveSeriesSnap(held bool, series *SeriesManifest, targetID string, hasSock bool) error {
	if !held {
		if series == nil {
			return NewError(CodeSeriesNotFound, "no series.json found in output directory", nil)
		}
		if targetID != "" && series.SeriesID != targetID {
			return NewError(CodeSeriesIDMismatch, fmt.Sprintf("recorded series_id is %q, not %q", series.SeriesID, targetID), nil)
		}
		if !series.State.IsTerminal() {
			return NewError(CodeUncertainCleanup, fmt.Sprintf("series %q lock is free while state is %q; supervisor died abnormally and child cleanup cannot be verified", series.SeriesID, series.State), nil)
		}
		return NewError(CodeSeriesNotRunning, fmt.Sprintf("series %q is not running (state=%s)", series.SeriesID, series.State), nil)
	}

	if series == nil {
		if targetID != "" {
			return NewError(CodeSeriesNotFound, "no series.json found in output directory", nil)
		}
		return NewError(CodeSeriesNotRunning, "series.lock is held without an active manual series", nil)
	}
	if targetID != "" && series.SeriesID != targetID {
		return NewError(CodeSeriesIDMismatch, fmt.Sprintf("active series_id is %q, not %q", series.SeriesID, targetID), nil)
	}
	if series.State == StateStopping || series.State.IsTerminal() {
		return NewError(CodeSeriesNotRunning, fmt.Sprintf("series %q is not running (state=%s)", series.SeriesID, series.State), nil)
	}
	if series.State == StateStarting {
		if series.Mode == ModeManual {
			return NewError(CodeCaptureBusy, "manual series readiness capture still in progress", nil)
		}
		// Never classify not_manual_series without live control listener verification.
		return NewError(CodeSeriesNotRunning, fmt.Sprintf("series %q control socket is not available during startup", series.SeriesID), nil)
	}
	if !hasSock {
		return NewError(CodeSeriesNotRunning, fmt.Sprintf("series %q control socket is not available", series.SeriesID), nil)
	}
	return NewError(CodeSeriesNotRunning, fmt.Sprintf("series %q is not running (state=%s)", series.SeriesID, series.State), nil)
}

// SnapSeries triggers a single on-demand capture on a running manual-mode series
// over 0600 control.sock, pinning target_series_id on the first validated manifest
// read, validating manifest/socket custody, refusing periodic/non-running/mismatched
// targets under one absolute RPC deadline, never auto-replaying indeterminate
// post-dispatch RPCs, and returning correlated latest + series manifests.
func SnapSeries(ctx context.Context, cfg SeriesSnapConfig) (SeriesSnapReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateCredentials(); err != nil {
		return SeriesSnapReport{}, err
	}
	if cfg.Timeout <= 0 {
		return SeriesSnapReport{}, NewError(CodeInvalidArgs, "--timeout must be > 0", nil)
	}
	canon, err := ResolveOutDirConfig(cfg.Name, cfg.OutDir)
	if err != nil {
		return SeriesSnapReport{}, err
	}
	store, err := OpenRootReadOnly(canon)
	if err != nil {
		return SeriesSnapReport{}, err
	}
	defer store.Close()

	if err := ctx.Err(); err != nil {
		return SeriesSnapReport{}, NewError(CodeCaptureTimeout, "series snap context already canceled", err)
	}
	deadline := time.Now().Add(cfg.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	// Pin targetID strictly on the first validated manifest read (or explicit --series-id).
	targetID := cfg.SeriesID
	held, series, err := reconcileLockAndSeriesCtx(ctx, store, &targetID, deadline)
	if err != nil {
		return SeriesSnapReport{}, err
	}
	hasSock, sockErr := store.ProbeControlSocket()
	if sockErr != nil {
		return SeriesSnapReport{}, sockErr
	}
	if !held || series == nil {
		return SeriesSnapReport{}, classifyNonActiveSeriesSnap(held, series, targetID, hasSock)
	}

	// If lock appeared held but control.sock is initially absent, reconcile lock, manifest,
	// and socket once more retaining targetID so disappearance never classifies from stale state.
	if !hasSock {
		held, series, err = reconcileLockAndSeriesCtx(ctx, store, &targetID, deadline)
		if err != nil {
			return SeriesSnapReport{}, err
		}
		hasSock, sockErr = store.ProbeControlSocket()
		if sockErr != nil {
			return SeriesSnapReport{}, sockErr
		}
		if !held || series == nil || !hasSock {
			return SeriesSnapReport{}, classifyNonActiveSeriesSnap(held, series, targetID, hasSock)
		}
	}

	if series.State == StateStopping || series.State.IsTerminal() {
		return SeriesSnapReport{}, classifyNonActiveSeriesSnap(true, series, targetID, hasSock)
	}

	if series.Mode != ModeManual {
		stResp, _, stErr := DialControlCtx(ctx, store.OutFD(), canon, ControlRequest{Op: "status", SeriesID: targetID}, deadline, CodeCaptureTimeout)
		if stErr == nil && stResp.OK {
			if stResp.SeriesID == "" {
				return SeriesSnapReport{}, NewError(CodeStorageError, "control status response missing series_id", nil)
			}
			if stResp.SeriesID != targetID {
				return SeriesSnapReport{}, NewError(CodeSeriesIDMismatch, fmt.Sprintf("active series_id is %q, not %q", stResp.SeriesID, targetID), nil)
			}
			if stResp.State == StateStopping || stResp.State.IsTerminal() {
				return SeriesSnapReport{}, NewError(CodeSeriesNotRunning, fmt.Sprintf("series %q is not running (state=%s)", targetID, stResp.State), nil)
			}
			if stResp.State != StateStarting && stResp.State != StateRunning {
				return SeriesSnapReport{}, NewError(CodeStorageError, fmt.Sprintf("control status response has invalid state %q", stResp.State), nil)
			}
			return SeriesSnapReport{}, NewError(CodeNotManualSeries, "series snap is only supported on manual-mode series (started with --manual)", nil)
		}
		if stErr != nil && !isTransientControlDisconnect(stErr) {
			return SeriesSnapReport{}, stErr
		}
		h2, s2, rErr := reconcileLockAndSeriesCtx(ctx, store, &targetID, deadline)
		if rErr != nil {
			return SeriesSnapReport{}, rErr
		}
		hs2, hsErr := store.ProbeControlSocket()
		if hsErr != nil {
			return SeriesSnapReport{}, hsErr
		}
		return SeriesSnapReport{}, classifyNonActiveSeriesSnap(h2, s2, targetID, hs2)
	}

	resp, dispatched, dErr := DialControlCtx(ctx, store.OutFD(), canon, ControlRequest{
		Op:       "snap",
		SeriesID: targetID,
	}, deadline, CodeCaptureTimeout)
	if dErr != nil {
		if !dispatched && isTransientControlDisconnect(dErr) {
			h2, s2, rErr := reconcileLockAndSeriesCtx(ctx, store, &targetID, deadline)
			if rErr != nil {
				return SeriesSnapReport{}, rErr
			}
			hs2, hsErr := store.ProbeControlSocket()
			if hsErr != nil {
				return SeriesSnapReport{}, hsErr
			}
			return SeriesSnapReport{}, classifyNonActiveSeriesSnap(h2, s2, targetID, hs2)
		}
		if dispatched {
			if ErrorCodeOf(dErr) == CodeCaptureTimeout {
				return SeriesSnapReport{}, NewError(CodeCaptureTimeout, "manual snap timed out after dispatch; supervisor capture or publication may still complete", dErr)
			}
			if isTransientControlDisconnect(dErr) {
				// Corroborate abnormal death ONLY within the caller's remaining absolute deadline;
				// never extend an exhausted RPC budget.
				if ctx.Err() == nil && time.Now().Before(deadline) {
					probeID := targetID
					h2, s2, rErr := reconcileLockAndSeriesCtx(ctx, store, &probeID, deadline)
					if rErr == nil && !h2 && s2 != nil && s2.SeriesID == targetID && !s2.State.IsTerminal() {
						return SeriesSnapReport{}, NewError(CodeUncertainCleanup, fmt.Sprintf("series %q lock is free while state is %q after control disconnect; supervisor died abnormally", s2.SeriesID, s2.State), dErr)
					}
				}
				return SeriesSnapReport{}, NewError(CodeStorageError, "control.sock disconnected after manual snap dispatch; supervisor capture or publication may still complete", dErr)
			}
		}
		return SeriesSnapReport{}, dErr
	}

	if !resp.OK {
		return SeriesSnapReport{}, validateControlErrorResponse(targetID, resp)
	}

	if resp.SeriesID != targetID ||
		resp.PID <= 0 ||
		resp.Latest == nil ||
		validateLatestManifest(canon, resp.Latest) != nil ||
		resp.Latest.SeriesID != targetID ||
		resp.Latest.Seq < 2 ||
		resp.Series == nil ||
		validateSeriesManifest(resp.Series) != nil ||
		resp.Series.SeriesID != targetID ||
		resp.Series.Mode != ModeManual ||
		resp.Series.PID != resp.PID ||
		resp.State != resp.Series.State ||
		(resp.State != StateRunning && resp.State != StateStopping) ||
		resp.Series.LastSeq != resp.Latest.Seq ||
		resp.LastSeq != resp.Latest.Seq {
		return SeriesSnapReport{}, NewError(CodeStorageError, "incomplete or inconsistent manual snap control response", nil)
	}

	return SeriesSnapReport{
		OutDir:   canon,
		SeriesID: resp.SeriesID,
		Latest:   resp.Latest,
		Series:   resp.Series,
	}, nil
}

func validateControlErrorResponse(targetID string, resp ControlResponse) error {
	code := resp.Code
	if code == "" || !code.IsValid() {
		return NewError(CodeStorageError, fmt.Sprintf("unregistered or missing control error code %q", resp.Code), nil)
	}
	if code == CodeUncertainCleanup {
		// uncertain_cleanup MUST be derived solely from corroborated local free-lock state, never peer claims.
		return NewError(CodeStorageError, "unexpected peer-supplied uncertain_cleanup control response", nil)
	}
	if code == CodeSeriesIDMismatch {
		if resp.SeriesID == "" || resp.Committed || resp.CommittedSeq != 0 {
			return NewError(CodeStorageError, "inconsistent series_id_mismatch control response", nil)
		}
		return NewError(CodeSeriesIDMismatch, resp.Error, nil)
	}
	if resp.SeriesID == "" || resp.SeriesID != targetID {
		return NewError(CodeStorageError, fmt.Sprintf("control error response series_id %q does not match target %q", resp.SeriesID, targetID), nil)
	}
	if resp.Committed {
		if resp.CommittedSeq < 2 ||
			(resp.LastSeq != 0 && resp.LastSeq != resp.CommittedSeq) ||
			(resp.Series != nil && resp.Series.LastSeq != resp.CommittedSeq) ||
			!code.IsPostCommitError() {
			return NewError(CodeStorageError, "inconsistent commitment metadata in manual snap error response", nil)
		}
		return NewCommittedError(code, resp.Error, resp.CommittedSeq, nil)
	}
	if resp.CommittedSeq != 0 {
		return NewError(CodeStorageError, "control error response set committed_seq without committed=true", nil)
	}
	return NewError(code, resp.Error, nil)
}

// StatusSeries inspects series.lock, control.sock, series.json, and latest.json
// read-only, reconciling transient startup transitions and distinguishing a
// brief snap lock holder from an active series supervisor.
func StatusSeries(name, outDir string) (StatusReport, error) {
	if err := ValidateCredentials(); err != nil {
		return StatusReport{}, err
	}
	canon, err := ResolveOutDirConfig(name, outDir)
	if err != nil {
		return StatusReport{}, err
	}
	store, err := OpenRootReadOnly(canon)
	if err != nil {
		if ErrorCodeOf(err) == CodeSeriesNotFound {
			return StatusReport{OutDir: canon, Running: false}, nil
		}
		return StatusReport{}, err
	}
	defer store.Close()

	var held bool
	var series *SeriesManifest
	stable := false
	for attempt := 0; attempt < 3; attempt++ {
		sBefore, bErr := store.ReadSeries()
		if bErr != nil && !errors.Is(bErr, os.ErrNotExist) {
			return StatusReport{}, bErr
		}
		var pErr error
		held, pErr = store.ProbeLock()
		if pErr != nil {
			return StatusReport{}, pErr
		}
		sAfter, aErr := store.ReadSeries()
		if aErr != nil && !errors.Is(aErr, os.ErrNotExist) {
			return StatusReport{}, aErr
		}
		series = sAfter
		same := (sBefore == nil && sAfter == nil) || (sBefore != nil && sAfter != nil && sBefore.SeriesID == sAfter.SeriesID && sBefore.State == sAfter.State)
		if same {
			stable = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !stable {
		return StatusReport{}, NewError(CodeStorageError, "series.json changed concurrently during status probe", nil)
	}

	latest, lErr := store.ReadLatest()
	if lErr != nil && !errors.Is(lErr, os.ErrNotExist) {
		return StatusReport{}, lErr
	}

	runningSeries := false
	captureBusy := false
	uncertain := false
	if held {
		liveControl := false
		if store.HasControlSocket() {
			if resp, dErr := DialControl(store.OutFD(), canon, ControlRequest{Op: "status"}, time.Now().Add(500*time.Millisecond)); dErr == nil && resp.OK {
				liveControl = true
			}
		}
		if liveControl {
			runningSeries = true
		} else if series != nil && (series.State == StateStarting || series.State == StateStopping) && !store.HasControlSocket() {
			// Brief startup or shutdown window before control.sock bind / after control.sock unlink.
			runningSeries = true
		} else {
			// Writer lock held without a live supervisor control listener -> concurrent snap.
			captureBusy = true
			if series != nil && !series.State.IsTerminal() {
				uncertain = true
			}
		}
	} else if series != nil && !series.State.IsTerminal() {
		uncertain = true
	}
	return StatusReport{
		OutDir:           canon,
		Running:          runningSeries,
		CaptureBusy:      captureBusy,
		UncertainCleanup: uncertain,
		Series:           series,
		Latest:           latest,
	}, nil
}

// StopSeries resolves targetSeriesID ONCE, sends stop(targetSeriesID) via
// control.sock under ONE shared absolute deadline, ALWAYS waits for observed
// series.lock release before returning success (enforcing expiry before accepting
// a late release), never mutates successor state, and reports uncertain_cleanup
// (exit 1) if series.lock is free while series.json remains non-terminal.
func StopSeries(ctx context.Context, cfg StopConfig) (StopReport, error) {
	if err := ValidateCredentials(); err != nil {
		return StopReport{}, err
	}
	if cfg.Timeout <= 0 {
		return StopReport{}, NewError(CodeInvalidArgs, "--timeout must be > 0", nil)
	}
	canon, err := ResolveOutDirConfig(cfg.Name, cfg.OutDir)
	if err != nil {
		return StopReport{}, err
	}
	store, err := OpenRootReadOnly(canon)
	if err != nil {
		return StopReport{}, err
	}
	defer store.Close()

	initialSeries, sErr := store.ReadSeries()
	if sErr != nil && !errors.Is(sErr, os.ErrNotExist) {
		return StopReport{}, sErr
	}

	targetID := cfg.SeriesID
	if targetID == "" {
		if initialSeries == nil || initialSeries.SeriesID == "" {
			return StopReport{}, NewError(CodeSeriesNotFound, "no series.json found in output directory", nil)
		}
		targetID = initialSeries.SeriesID
	}

	if err := ctx.Err(); err != nil {
		return StopReport{}, NewError(CodeStopTimeout, "stop context already canceled", err)
	}
	deadline := time.Now().Add(cfg.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	held, err := store.ProbeLock()
	if err != nil {
		return StopReport{}, err
	}
	if !held {
		if !time.Now().Before(deadline) {
			return StopReport{}, NewError(CodeStopTimeout, fmt.Sprintf("series %q lock probe completed after %s deadline", targetID, cfg.Timeout), nil)
		}
		return evaluateFreeLockAfterStop(store, canon, targetID, true)
	}

	stopAcked := false
	sendStopOnce := func() error {
		if err := ctx.Err(); err != nil {
			return NewError(CodeStopTimeout, "stop canceled before contacting control.sock", err)
		}
		if !time.Now().Before(deadline) {
			return NewError(CodeStopTimeout, "timed out before contacting control.sock", nil)
		}
		resp, dErr := DialControl(store.OutFD(), canon, ControlRequest{Op: "stop", SeriesID: targetID}, deadline)
		if dErr != nil {
			if isTransientControlDisconnect(dErr) {
				// Socket disappeared or refused while supervisor is shutting down -> keep polling lock.
				return nil
			}
			return dErr
		}
		if !resp.OK {
			if resp.Code == CodeSeriesIDMismatch {
				return NewError(CodeSeriesIDMismatch, resp.Error, nil)
			}
			return NewError(resp.Code, resp.Error, nil)
		}
		stopAcked = true
		return nil
	}

	if err := sendStopOnce(); err != nil {
		return StopReport{}, err
	}

	for {
		if !time.Now().Before(deadline) {
			return StopReport{}, NewError(CodeStopTimeout, fmt.Sprintf("series %q did not release series.lock within %s", targetID, cfg.Timeout), nil)
		}
		held, err := store.ProbeLock()
		if err != nil {
			return StopReport{}, err
		}
		if !held {
			if !time.Now().Before(deadline) {
				return StopReport{}, NewError(CodeStopTimeout, fmt.Sprintf("series %q lock release observed after %s deadline", targetID, cfg.Timeout), nil)
			}
			return evaluateFreeLockAfterStop(store, canon, targetID, false)
		}

		curSeries, rErr := store.ReadSeries()
		if rErr == nil && curSeries != nil && curSeries.SeriesID != "" && curSeries.SeriesID != targetID {
			return StopReport{}, NewError(CodeSeriesIDMismatch, fmt.Sprintf("successor series %q is now active (expected %q)", curSeries.SeriesID, targetID), nil)
		}

		if !stopAcked {
			if err := sendStopOnce(); err != nil {
				return StopReport{}, err
			}
		}

		rem := time.Until(deadline)
		if rem <= 0 {
			return StopReport{}, NewError(CodeStopTimeout, fmt.Sprintf("series %q did not release series.lock within %s", targetID, cfg.Timeout), nil)
		}
		sleep := min(25*time.Millisecond, rem)
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return StopReport{}, NewError(CodeStopTimeout, "stop canceled while waiting for series.lock release", ctx.Err())
		case <-timer.C:
		}
	}
}

func evaluateFreeLockAfterStop(store *DirStore, canon, targetID string, alreadyFree bool) (StopReport, error) {
	finalSeries, err := store.ReadSeries()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StopReport{}, NewError(CodeSeriesNotFound, "series.json missing after lock release", nil)
		}
		return StopReport{}, err
	}
	if finalSeries.SeriesID != targetID {
		return StopReport{}, NewError(CodeSeriesIDMismatch, fmt.Sprintf("recorded series_id is %q, not %q", finalSeries.SeriesID, targetID), nil)
	}
	if finalSeries.State.IsTerminal() {
		return StopReport{
			OutDir:         canon,
			SeriesID:       finalSeries.SeriesID,
			State:          finalSeries.State,
			AlreadyStopped: alreadyFree,
			Series:         finalSeries,
		}, nil
	}
	return StopReport{
		OutDir:   canon,
		SeriesID: finalSeries.SeriesID,
		State:    finalSeries.State,
		Series:   finalSeries,
	}, NewError(CodeUncertainCleanup, fmt.Sprintf("series %q lock is free while state is %q; supervisor died abnormally and child cleanup cannot be verified", finalSeries.SeriesID, finalSeries.State), nil)
}

func isTransientControlDisconnect(err error) bool {
	if err == nil {
		return false
	}
	var ce *Error
	if errors.As(err, &ce) {
		return false
	}
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, unix.ENOENT) ||
		errors.Is(err, unix.ECONNREFUSED) ||
		errors.Is(err, unix.EPIPE) ||
		errors.Is(err, unix.ECONNRESET) ||
		errors.Is(err, io.EOF)
}
