//go:build darwin

package cameracapture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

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
		frame.FullJPEG,
		frame.PreviewJPEG,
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
// unsuccessful path bounds exit wait and terminates+reaps any surviving supervisor.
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
	// Close parent copies of child-owned descriptors immediately.
	_ = devNull.Close()
	_ = readyW.Close()
	_ = cfgR.Close()

	// Deliver config JSON and close write end.
	go func() {
		_, _ = cfgW.Write(cfgBytes)
		_ = cfgW.Close()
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

	timer := time.NewTimer(startTimeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		_ = readyR.Close()
		terminateAndReapSupervisor(cmd, 200*time.Millisecond)
		<-readCh
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "series start canceled before readiness", ctx.Err())
	case <-timer.C:
		_ = readyR.Close()
		terminateAndReapSupervisor(cmd, 200*time.Millisecond)
		<-readCh
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "detached supervisor timed out before readiness", nil)
	case res := <-readCh:
		if len(res.line) == 0 || (res.err != nil && !errors.Is(res.err, io.EOF)) {
			terminateAndReapSupervisor(cmd, 5*time.Second)
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "detached supervisor closed readiness pipe without reply", res.err)
		}
		var reply ReadinessReply
		if err := json.Unmarshal(res.line, &reply); err != nil {
			terminateAndReapSupervisor(cmd, 5*time.Second)
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "malformed supervisor readiness reply", err)
		}
		if !reply.OK {
			terminateAndReapSupervisor(cmd, 5*time.Second)
			code := reply.Code
			if code == "" {
				code = CodeSupervisorStartFailed
			}
			return reply, NewError(code, reply.Error, nil)
		}
		// Readiness succeeded; detach cleanly from supervisor process.
		_ = cmd.Process.Release()
		return reply, nil
	}
}

func terminateAndReapSupervisor(cmd *exec.Cmd, initialWait time.Duration) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	if initialWait > 0 {
		select {
		case <-waitDone:
			return
		case <-time.After(initialWait):
		}
	}
	// Supervisor runs with Setsid: true, so -pid targets its process group.
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-waitDone:
		return
	case <-time.After(2 * time.Second):
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	<-waitDone
}

// RunSupervisor is the entrypoint for the detached `_supervise` child process.
func RunSupervisor(readinessFD, configFD int) int {
	// Immediately restore FD_CLOEXEC on inherited descriptors before any child spawn.
	unix.CloseOnExec(readinessFD)
	unix.CloseOnExec(configFD)

	readyFile := os.NewFile(uintptr(readinessFD), "readiness")
	cfgFile := os.NewFile(uintptr(configFD), "config")

	var readyOnce sync.Once
	sendReady := func(reply ReadinessReply) {
		readyOnce.Do(func() {
			if readyFile == nil {
				return
			}
			raw, err := json.Marshal(reply)
			if err == nil {
				raw = append(raw, '\n')
				_, _ = readyFile.Write(raw)
			}
			_ = readyFile.Close()
		})
	}
	failReady := func(err error) int {
		code := ErrorCodeOf(err)
		sendReady(ReadinessReply{OK: false, Code: code, Error: err.Error()})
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

	// Lock admission BEFORE child-directory creation or reconciliation.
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

	sup := &supervisor{
		cfg:       cfg,
		store:     store,
		seriesID:  seriesID,
		startMono: startMono,
		deadline:  deadlineMono,
		manifest: SeriesManifest{
			Schema:            SchemaSeries,
			SeriesID:          seriesID,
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
			MaxFrames:         cfg.Capture.Retention.MaxFrames,
			MaxBytes:          cfg.Capture.Retention.MaxBytes,
			MinRetain:         cfg.Capture.Retention.MinRetain,
			StrictMaxBytes:    cfg.Capture.Retention.StrictMaxBytes,
		},
	}
	sup.lifeCtx, sup.lifeCancel = context.WithCancel(context.Background())

	if err := sup.commitManifest(); err != nil {
		return failReady(err)
	}

	ctrl, err := ListenControl(store.OutFD(), store.OutDir, sup.handleControl)
	if err != nil {
		sup.setTerminalError(err)
		_ = sup.commitManifest()
		return failReady(err)
	}
	sup.ctrl = ctrl

	// Signal handler goroutine (tracked & joined before terminal commit).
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

	// Hook worker (started after readiness check passes or initialized now).
	sup.hookWorker = NewHookWorker(sup.lifeCtx, cfg.Hook, deadlineMono, sup.recordHookStats)

	// Unified shutdown helper: quiesces ALL goroutines, closes/unlinks control.sock,
	// writes final terminal series.json + fsync BEFORE releasing series.lock.
	finalize := func() {
		sup.lifeCancel()
		sup.hookWorker.Close()
		if sup.ctrl != nil {
			sup.ctrl.Close()
		}
		stopSignals()
		sup.writeFinalManifest()
	}

	// Readiness: enumerate camera, verify unique non-screen identity, execute first detached capture.
	readyRem := time.Until(deadlineMono)
	if readyRem <= 0 {
		err := NewError(CodeCaptureTimeout, "series duration elapsed before readiness capture", nil)
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		finalize()
		return failReady(err)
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
		finalize()
		return failReady(err)
	}
	dev, err := SelectCamera(inv, cfg.Capture.Device)
	if err != nil {
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		finalize()
		return failReady(err)
	}
	sup.mu.Lock()
	sup.manifest.Device = dev
	sup.mu.Unlock()

	capTimeout := min(cfg.Capture.CaptureTimeout, time.Until(deadlineMono))
	if capTimeout <= 0 {
		err := NewError(CodeCaptureTimeout, "no remaining duration for readiness capture", nil)
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		finalize()
		return failReady(err)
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
		finalize()
		return failReady(err)
	}

	if sup.isStopping() {
		err := NewError(CodeCaptureTimeout, "series stopped before first publication", nil)
		finalize()
		return failReady(err)
	}

	tracker := NewDiffTracker(cfg.Diff)
	firstNow := time.Now()
	firstDec := tracker.Evaluate(firstFrame.PreviewImage, firstNow)
	pub1, err := store.PlanAndPublishFramePair(
		cfg.Capture.Retention,
		seriesID,
		1,
		firstNow,
		firstFrame.FullJPEG,
		firstFrame.PreviewJPEG,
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
			ForcedConfirm: firstDec.ForcedConfirm,
			ForcedMaxSkip: firstDec.ForcedMaxSkip,
		},
	)
	if err != nil {
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		finalize()
		return failReady(err)
	}
	tracker.CommitEmitted(firstFrame.PreviewImage, firstDec, firstNow)

	// Transition starting -> running (guarded against stop during starting).
	if !sup.markRunning(pub1) {
		err := NewError(CodeCaptureTimeout, "series stopped during readiness transition", nil)
		finalize()
		return failReady(err)
	}
	if err := sup.commitManifest(); err != nil {
		sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
		finalize()
		return failReady(err)
	}

	// Send readiness ok:true BEFORE entering steady-state loop.
	snapMan := sup.snapshotManifest()
	latestCopy := pub1.Latest
	sendReady(ReadinessReply{
		OK:       true,
		SeriesID: seriesID,
		State:    StateRunning,
		PID:      os.Getpid(),
		OutDir:   store.OutDir,
		Latest:   &latestCopy,
		Series:   &snapMan,
	})

	// Enqueue first frame event if still running.
	if !sup.isStopping() {
		sup.hookWorker.Enqueue(frameEventFromLatest(pub1.Latest))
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
			// Skip missed ticks without burst catch-up.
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

		// Re-enumerate & capture bounded by remaining duration.
		tCap := min(cfg.Capture.CaptureTimeout, rem)
		stepCtx, stepCancel := context.WithTimeout(sup.lifeCtx, tCap)
		curInv, lErr := ListDevices(stepCtx, cfg.Capture.FFmpegPath, min(DefaultListTimeout, tCap))
		var curDev CameraDevice
		if lErr == nil {
			curDev, lErr = SelectCamera(curInv, dev.Name)
		}
		var frame CapturedFrame
		if lErr == nil {
			frame, lErr = CaptureSingleShot(stepCtx, cfg.Capture, curInv, curDev, false)
		}
		stepCancel()

		if sup.isStopping() {
			break
		}
		if lErr != nil {
			sup.recordCaptureError(lErr)
			_ = sup.commitManifest()
			// Fatal privacy/identity/TCC refusal terminates series cleanly in error state.
			if ErrorCodeOf(lErr) == CodeCameraPermissionDenied || ErrorCodeOf(lErr) == CodeScreenCaptureForbidden || ErrorCodeOf(lErr) == CodeAudioDeviceForbidden {
				sup.requestStop(StateError, ErrorCodeOf(lErr), lErr.Error())
				break
			}
			continue
		}

		capNow := time.Now()
		dec := tracker.Evaluate(frame.PreviewImage, capNow)
		if !dec.Emit {
			sup.recordStaticSkip()
			_ = sup.commitManifest()
			continue
		}

		if sup.isStopping() {
			break
		}

		pub, pubErr := store.PlanAndPublishFramePair(
			cfg.Capture.Retention,
			seriesID,
			nextSeq,
			capNow,
			frame.FullJPEG,
			frame.PreviewJPEG,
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
				ForcedConfirm: dec.ForcedConfirm,
				ForcedMaxSkip: dec.ForcedMaxSkip,
			},
		)
		if pubErr != nil {
			sup.requestStop(StateError, ErrorCodeOf(pubErr), pubErr.Error())
			break
		}
		tracker.CommitEmitted(frame.PreviewImage, dec, capNow)
		sup.recordEmitted(nextSeq, pub)
		nextSeq++
		if err := sup.commitManifest(); err != nil {
			sup.requestStop(StateError, ErrorCodeOf(err), err.Error())
			break
		}
		if !sup.isStopping() {
			sup.hookWorker.Enqueue(frameEventFromLatest(pub.Latest))
		}
	}

	finalize()
	return 0
}

type supervisor struct {
	cfg       SeriesConfig
	store     *DirStore
	seriesID  string
	startMono time.Time
	deadline  time.Time

	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	ctrl       *ControlServer
	hookWorker *HookWorker

	mu           sync.Mutex
	manifest     SeriesManifest
	stopping     bool
	terminalWant SeriesState
	terminalCode Code
	terminalMsg  string

	manifestMu sync.Mutex
}

func frameEventFromLatest(m LatestManifest) FrameEvent {
	return FrameEvent{
		Schema:        SchemaFrame,
		SeriesID:      m.SeriesID,
		Seq:           m.Seq,
		TS:            m.TS,
		FullPath:      m.FullPath,
		PreviewPath:   m.PreviewPath,
		Device:        m.Device,
		Changed:       m.Changed,
		DiffScore:     m.DiffScore,
		Width:         m.Width,
		Height:        m.Height,
		PreviewWidth:  m.PreviewWidth,
		PreviewHeight: m.PreviewHeight,
	}
}

func terminalPriority(s SeriesState) int {
	switch s {
	case StateStopped:
		return 3
	case StateCompleted:
		return 2
	case StateError:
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

func (s *supervisor) requestStop(want SeriesState, code Code, msg string) {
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

	if needPersistStopping {
		_ = s.commitManifest()
	}
	s.lifeCancel()
}

func (s *supervisor) markRunning(pub PublishResult) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return false
	}
	s.manifest.State = StateRunning
	s.manifest.FramesCaptured++
	s.manifest.FramesEmitted++
	s.manifest.LastSeq = 1
	s.manifest.RetentionPruned += pub.Pruned
	if pub.Warning != "" {
		s.manifest.RetentionWarnings++
		s.manifest.LastRetentionWarning = pub.Warning
	}
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return true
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

func (s *supervisor) recordHookStats(invocations, failures, overruns int64) {
	s.mu.Lock()
	s.manifest.HookInvocations += invocations
	s.manifest.HookFailures += failures
	s.manifest.HookOverruns += overruns
	s.manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	stopping := s.stopping
	s.mu.Unlock()
	if !stopping {
		_ = s.commitManifest()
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
	return s.store.WriteAtomicJSON("series.json", snap)
}

func (s *supervisor) writeFinalManifest() {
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
	_ = s.commitManifest()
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
		return ControlResponse{
			OK:       true,
			SeriesID: s.seriesID,
			State:    StateStopping,
			PID:      os.Getpid(),
		}
	default:
		return ControlResponse{
			OK:    false,
			Code:  CodeInvalidArgs,
			Error: fmt.Sprintf("unknown control op %q", req.Op),
		}
	}
}

// StatusSeries inspects series.lock, series.json, and latest.json read-only.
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

	held, err := store.ProbeLock()
	if err != nil {
		return StatusReport{}, err
	}
	series, sErr := store.ReadSeries()
	if sErr != nil && !errors.Is(sErr, os.ErrNotExist) {
		return StatusReport{}, sErr
	}
	latest, lErr := store.ReadLatest()
	if lErr != nil && !errors.Is(lErr, os.ErrNotExist) {
		return StatusReport{}, lErr
	}

	uncertain := false
	if !held && series != nil && !series.State.IsTerminal() {
		uncertain = true
	}
	return StatusReport{
		OutDir:           canon,
		Running:          held,
		UncertainCleanup: uncertain,
		Series:           series,
		Latest:           latest,
	}, nil
}

// StopSeries resolves targetSeriesID ONCE, sends stop(targetSeriesID) via
// control.sock, ALWAYS waits for observed series.lock release before returning
// success, never mutates successor state, and reports uncertain_cleanup (exit 1)
// if series.lock is free while series.json remains non-terminal.
func StopSeries(ctx context.Context, cfg StopConfig) (StopReport, error) {
	if err := ValidateCredentials(); err != nil {
		return StopReport{}, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultStopTimeout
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

	// Resolve targetSeriesID ONCE.
	targetID := cfg.SeriesID
	if targetID == "" {
		if initialSeries == nil || initialSeries.SeriesID == "" {
			return StopReport{}, NewError(CodeSeriesNotFound, "no series.json found in output directory", nil)
		}
		targetID = initialSeries.SeriesID
	}

	held, err := store.ProbeLock()
	if err != nil {
		return StopReport{}, err
	}
	if !held {
		return evaluateFreeLockAfterStop(store, canon, targetID, true)
	}

	deadline := time.Now().Add(cfg.Timeout)
	stopAcked := false
	sendStopOnce := func() error {
		rem := time.Until(deadline)
		if rem <= 0 {
			return NewError(CodeStopTimeout, "timed out before contacting control.sock", nil)
		}
		resp, dErr := DialControl(store.OutFD(), canon, ControlRequest{Op: "stop", SeriesID: targetID}, min(rem, 5*time.Second))
		if dErr != nil {
			// If socket vanished or refused while shutting down, continue bounded lock polling.
			var ce *Error
			if errors.As(dErr, &ce) && (ce.Code == CodeUnsafePath || ce.Code == CodeUnsafePermissions || ce.Code == CodeControlSocketPathTooLong) {
				return dErr
			}
			return nil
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

	// Bounded poll waiting for observed series.lock release while revalidating identity.
	for {
		held, err := store.ProbeLock()
		if err != nil {
			return StopReport{}, err
		}
		if !held {
			return evaluateFreeLockAfterStop(store, canon, targetID, false)
		}

		// Revalidate series_id while lock is held to avoid waiting on a successor.
		curSeries, rErr := store.ReadSeries()
		if rErr == nil && curSeries != nil && curSeries.SeriesID != "" && curSeries.SeriesID != targetID {
			return StopReport{}, NewError(CodeSeriesIDMismatch, fmt.Sprintf("successor series %q is now active (expected %q)", curSeries.SeriesID, targetID), nil)
		}

		if !stopAcked {
			if err := sendStopOnce(); err != nil {
				return StopReport{}, err
			}
		}

		if !time.Now().Before(deadline) {
			return StopReport{}, NewError(CodeStopTimeout, fmt.Sprintf("series %q did not release series.lock within %s", targetID, cfg.Timeout), nil)
		}

		select {
		case <-ctx.Done():
			return StopReport{}, NewError(CodeStopTimeout, "stop canceled while waiting for series.lock release", ctx.Err())
		case <-time.After(25 * time.Millisecond):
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
	// Lock is free while series.json is non-terminal -> abnormal supervisor death.
	// NEVER overwrite series.json or signal stale PIDs.
	return StopReport{
		OutDir:   canon,
		SeriesID: finalSeries.SeriesID,
		State:    finalSeries.State,
		Series:   finalSeries,
	}, NewError(CodeUncertainCleanup, fmt.Sprintf("series %q lock is free while state is %q; supervisor died abnormally and child cleanup cannot be verified", finalSeries.SeriesID, finalSeries.State), nil)
}
