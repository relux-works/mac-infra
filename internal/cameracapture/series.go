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

	stopAndDrainCfg := func(waitGrace time.Duration) error {
		_ = cfgW.Close()
		tErr := terminateAndReapSupervisor(cmd, waitGrace)
		<-cfgDone
		return tErr
	}
	abortSupervisor := func(waitGrace time.Duration) error {
		_ = readyR.Close()
		tErr := stopAndDrainCfg(waitGrace)
		<-readCh
		return tErr
	}

	timer := time.NewTimer(startTimeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		tErr := abortSupervisor(200 * time.Millisecond)
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "series start canceled before readiness", errors.Join(ctx.Err(), tErr))
	case <-timer.C:
		tErr := abortSupervisor(200 * time.Millisecond)
		return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "detached supervisor timed out before readiness", tErr)
	case res := <-readCh:
		// Require complete LF-terminated readiness JSON line (reject unterminated EOF).
		if res.err != nil || len(res.line) == 0 || res.line[len(res.line)-1] != '\n' {
			_ = cfgW.Close()
			tErr := terminateAndReapSupervisor(cmd, 5*time.Second)
			cfgErr := <-cfgDone
			if cfgErr != nil {
				return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "config delivery failed before readiness", errors.Join(cfgErr, tErr))
			}
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "detached supervisor closed readiness pipe without complete reply", errors.Join(res.err, tErr))
		}
		var reply ReadinessReply
		if err := json.Unmarshal(res.line, &reply); err != nil {
			tErr := stopAndDrainCfg(5 * time.Second)
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "malformed supervisor readiness reply", errors.Join(err, tErr))
		}
		if !reply.OK {
			tErr := stopAndDrainCfg(5 * time.Second)
			code := reply.Code
			if code == "" {
				code = CodeSupervisorStartFailed
			}
			return reply, NewError(code, reply.Error, tErr)
		}
		cfgErr := <-cfgDone
		// Validate complete success envelope before detaching.
		if cfgErr != nil || reply.SeriesID == "" || reply.State != StateRunning || reply.PID <= 0 || reply.OutDir == "" || reply.Latest == nil || reply.Latest.Seq != 1 || reply.Series == nil || reply.Series.SeriesID != reply.SeriesID {
			tErr := terminateAndReapSupervisor(cmd, 5*time.Second)
			return ReadinessReply{}, NewError(CodeSupervisorStartFailed, "incomplete supervisor readiness success envelope", errors.Join(cfgErr, tErr))
		}
		_ = cmd.Process.Release()
		return reply, nil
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
		_ = procKillFn(-pid, syscall.SIGTERM)
		time.Sleep(200 * time.Millisecond)
		if kErr := procKillFn(-pid, syscall.SIGKILL); kErr != nil && !errors.Is(kErr, syscall.ESRCH) {
			termErr = errors.Join(termErr, kErr)
		}
		if wErr := procWaitFn(cmd); wErr != nil {
			var ee *exec.ExitError
			if !errors.As(wErr, &ee) {
				termErr = errors.Join(termErr, wErr)
			}
		}
		return termErr
	}
	unix.CloseOnExec(kq)
	defer unix.Close(kq)

	exited := false
	reg := []unix.Kevent_t{{
		Ident:  uint64(pid),
		Filter: unix.EVFILT_PROC,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT,
	}}
	if _, err := keventRetry(kq, reg, nil, nil); err != nil {
		if errors.Is(err, unix.ESRCH) {
			exited = true
		} else {
			_ = procKillFn(-pid, syscall.SIGTERM)
			time.Sleep(200 * time.Millisecond)
			if kErr := procKillFn(-pid, syscall.SIGKILL); kErr != nil && !errors.Is(kErr, syscall.ESRCH) {
				termErr = errors.Join(termErr, kErr)
			}
			if wErr := procWaitFn(cmd); wErr != nil {
				var ee *exec.ExitError
				if !errors.As(wErr, &ee) {
					termErr = errors.Join(termErr, wErr)
				}
			}
			return termErr
		}
	}

	if !exited && initialWait > 0 {
		exited = waitProcExitBool(kq, pid, initialWait)
	}
	if !exited {
		// Supervisor runs with Setsid: true so -pid targets its entire process group.
		_ = procKillFn(-pid, syscall.SIGTERM)
		exited = waitProcExitBool(kq, pid, 2*time.Second)
	}
	// Always finalize any remaining group members strictly BEFORE the sole reap.
	// On Darwin XNU, kill(-pid, SIGKILL) against an already-exited zombie session
	// leader can return EPERM alongside ESRCH when no live group members remain.
	if kErr := procKillFn(-pid, syscall.SIGKILL); kErr != nil && !errors.Is(kErr, syscall.ESRCH) && !(exited && errors.Is(kErr, syscall.EPERM)) {
		termErr = errors.Join(termErr, kErr)
	}
	if !exited {
		_ = waitProcExitBool(kq, pid, 2*time.Second)
	}
	if wErr := procWaitFn(cmd); wErr != nil {
		var ee *exec.ExitError
		if !errors.As(wErr, &ee) {
			termErr = errors.Join(termErr, wErr)
		}
	}
	return termErr
}

func waitProcExitBool(kq int, pid int, grace time.Duration) bool {
	if grace <= 0 {
		return false
	}
	deadline := time.Now().Add(grace)
	events := make([]unix.Kevent_t, 4)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		ts := unix.NsecToTimespec(rem.Nanoseconds())
		n, err := keventRetry(kq, nil, events, &ts)
		if err != nil || n == 0 {
			return false
		}
		for _, ev := range events[:n] {
			if ev.Filter == unix.EVFILT_PROC && int(ev.Ident) == pid {
				return true
			}
			if ev.Flags&unix.EV_ERROR != 0 && syscall.Errno(ev.Data) == syscall.ESRCH {
				return true
			}
		}
	}
}

// RunSupervisor is the entrypoint for the detached `_supervise` child process.
func RunSupervisor(readinessFD, configFD int) int {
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
	// Derive lifetime context directly from the absolute series deadline.
	sup.lifeCtx, sup.lifeCancel = context.WithDeadline(context.Background(), deadlineMono)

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

	sup.hookWorker = NewHookWorker(sup.lifeCtx, cfg.Hook, deadlineMono, sup.recordHookStats)

	finalize := func() int {
		sup.lifeCancel()
		sup.hookWorker.Close()
		var ctrlErr error
		if sup.ctrl != nil {
			ctrlErr = sup.ctrl.Close()
		}
		stopSignals()
		finalErr := sup.writeFinalManifest()
		if ctrlErr != nil || finalErr != nil {
			return 1
		}
		if sup.finalState() == StateError {
			return 1
		}
		return 0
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

	tracker := NewDiffTracker(cfg.Diff)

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
		pub1, pErr := store.PlanAndPublishFramePair(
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
		if pErr != nil {
			readyCommitErr = pErr
			sup.requestStopLocked(StateError, ErrorCodeOf(pErr), pErr.Error())
		} else {
			tracker.CommitEmitted(firstFrame.PreviewImage, firstDec, firstNow)
			sup.markRunningLocked(pub1)
			if mErr := sup.commitManifest(); mErr != nil {
				readyCommitErr = mErr
				sup.requestStopLocked(StateError, ErrorCodeOf(mErr), mErr.Error())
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
				} else {
					sup.hookWorker.Enqueue(frameEventFromLatest(pub1.Latest))
				}
			}
		}
	}
	sup.pubMu.Unlock()

	if readyCommitErr != nil {
		finalize()
		return failReady(readyCommitErr)
	}
	if readyDeliveryErr != nil {
		finalize()
		return 1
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

		// Serialize expiry check, diff evaluation, publication, manifest commit, and enqueue.
		fatalBreak := false
		sup.pubMu.Lock()
		if sup.isStopping() {
			fatalBreak = true
		} else if !time.Now().Before(deadlineMono) {
			sup.requestStopLocked(StateCompleted, "", "")
			fatalBreak = true
		} else {
			capNow := time.Now()
			dec := tracker.Evaluate(frame.PreviewImage, capNow)
			if !dec.Emit {
				sup.recordStaticSkip()
				if err := sup.commitManifest(); err != nil {
					sup.requestStopLocked(StateError, ErrorCodeOf(err), err.Error())
					fatalBreak = true
				}
			} else {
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
					sup.requestStopLocked(StateError, ErrorCodeOf(pubErr), pubErr.Error())
					fatalBreak = true
				} else {
					tracker.CommitEmitted(frame.PreviewImage, dec, capNow)
					sup.recordEmitted(nextSeq, pub)
					nextSeq++
					if err := sup.commitManifest(); err != nil {
						sup.requestStopLocked(StateError, ErrorCodeOf(err), err.Error())
						fatalBreak = true
					} else {
						sup.hookWorker.Enqueue(frameEventFromLatest(pub.Latest))
					}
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

	// pubMu serializes stop transitions against readiness/tick publication,
	// manifest commitment, readiness reply, and hook enqueue.
	pubMu sync.Mutex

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

func (s *supervisor) finalState() SeriesState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.manifest.State
}

func (s *supervisor) requestStop(want SeriesState, code Code, msg string) {
	s.pubMu.Lock()
	s.requestStopLocked(want, code, msg)
	s.pubMu.Unlock()
}

func (s *supervisor) requestStopLocked(want SeriesState, code Code, msg string) {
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
	for attempt := 0; attempt < 2; attempt++ {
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
			break
		}
	}

	latest, lErr := store.ReadLatest()
	if lErr != nil && !errors.Is(lErr, os.ErrNotExist) {
		return StatusReport{}, lErr
	}

	runningSeries := false
	captureBusy := false
	if held {
		if (series != nil && !series.State.IsTerminal()) || store.HasControlSocket() {
			runningSeries = true
		} else {
			// Writer lock held without active series manifest/socket -> concurrent snap.
			captureBusy = true
		}
	}

	uncertain := false
	if !held && series != nil && !series.State.IsTerminal() {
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
			var ce *Error
			if errors.As(dErr, &ce) && (ce.Code == CodeUnsafePath || ce.Code == CodeUnsafePermissions || ce.Code == CodeControlSocketPathTooLong || ce.Code == CodeStopTimeout) {
				return dErr
			}
			// Socket disappeared or refused while supervisor is shutting down -> keep polling lock.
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
