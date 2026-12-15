//go:build darwin

package cameracapture

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	kqueueOpenFn = unix.Kqueue
	keventFn     = unix.Kevent
	procKillFn   = syscall.Kill
	procWaitFn   = func(cmd *exec.Cmd) error { return cmd.Wait() }
)

type ProcSpec struct {
	Path       string
	Args       []string
	Env        []string // MUST be non-nil when scrubbing environment
	Stdin      []byte
	MaxStdout  int
	MaxStderr  int
	GraceDelay time.Duration
	OnStderr   func(line string)
}

type ProcResult struct {
	Stdout              []byte
	Stderr              []byte
	StdoutTruncated     bool
	StderrTruncated     bool
	StderrLineTruncated bool
	StdinErr            error
	ReadErr             error
	ExitCode            int
	Signaled            bool
	TimedOut            bool
	Canceled            bool
	WaitErr             error
}

// RunProcessGroup executes a child in its own process group (Setpgid: true)
// without exec.CommandContext so ONE controller goroutine owns all -pgid
// signaling and the single final cmd.Wait() reap. Leader exit is observed via
// kqueue(EVFILT_PROC, NOTE_EXIT) WITHOUT premature reaping, pinning pgid in
// the kernel table until after every -pgid SIGTERM/SIGKILL has completed.
func RunProcessGroup(ctx context.Context, spec ProcSpec) (ProcResult, error) {
	var res ProcResult
	if spec.GraceDelay <= 0 {
		spec.GraceDelay = 1 * time.Second
	}
	if spec.MaxStdout <= 0 {
		spec.MaxStdout = MaxHookOutputBytes
	}
	if spec.MaxStderr <= 0 {
		spec.MaxStderr = MaxHookOutputBytes
	}
	if err := ctx.Err(); err != nil {
		res.Canceled = true
		res.TimedOut = errors.Is(err, context.DeadlineExceeded)
		return res, err
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		return res, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return res, err
	}
	var inR, inW *os.File
	if len(spec.Stdin) > 0 {
		inR, inW, err = os.Pipe()
		if err != nil {
			_ = outR.Close()
			_ = outW.Close()
			_ = errR.Close()
			_ = errW.Close()
			return res, err
		}
	}

	cmd := exec.Command(spec.Path, spec.Args...)
	if spec.Env != nil {
		cmd.Env = spec.Env
	}
	cmd.Stdout = outW
	cmd.Stderr = errW
	if inR != nil {
		cmd.Stdin = inR
	} else {
		devNull, dnErr := os.Open(os.DevNull)
		if dnErr == nil {
			cmd.Stdin = devNull
			defer devNull.Close()
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
		if inR != nil {
			_ = inR.Close()
			_ = inW.Close()
		}
		return res, err
	}
	// Close parent copies of child pipe ends immediately.
	_ = outW.Close()
	_ = errW.Close()
	if inR != nil {
		_ = inR.Close()
	}

	pgid := cmd.Process.Pid

	// Start bounded concurrent stdout/stderr drains and stdin writer immediately
	// so children never block on full OS pipe buffers.
	var ioWG sync.WaitGroup
	var outBuf, errBuf bytes.Buffer
	var outTrunc, errTrunc, errLineTrunc bool
	var outReadErr, errReadErr, stdinWriteErr error

	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		outTrunc, _, outReadErr = drainBounded(outR, &outBuf, spec.MaxStdout, nil)
		_ = outR.Close()
	}()
	go func() {
		defer ioWG.Done()
		errTrunc, errLineTrunc, errReadErr = drainBounded(errR, &errBuf, spec.MaxStderr, spec.OnStderr)
		_ = errR.Close()
	}()

	var stdinOnce sync.Once
	var stdinCloseErr error
	closeStdin := func() {
		stdinOnce.Do(func() {
			if inW != nil {
				stdinCloseErr = inW.Close()
			}
		})
	}
	if inW != nil {
		ioWG.Add(1)
		go func() {
			defer ioWG.Done()
			if _, wErr := inW.Write(spec.Stdin); wErr != nil {
				stdinWriteErr = wErr
			}
			closeStdin()
		}()
	}

	ioDone := make(chan struct{})
	go func() {
		ioWG.Wait()
		close(ioDone)
	}()

	// Helper to finish signaling, reap leader ONCE, and join all IO workers.
	finalizeAndReap := func(canceled bool, timedOut bool, setupErr error) (ProcResult, error) {
		closeStdin()
		// Reap leader ONCE strictly AFTER all -pgid signals have completed.
		waitErr := procWaitFn(cmd)

		// Wait briefly for IO goroutines to hit EOF after group termination;
		// if an escaped process outside -pgid still holds a pipe open, close
		// parent read ends to guarantee bounded goroutine join.
		select {
		case <-ioDone:
		case <-time.After(300 * time.Millisecond):
			_ = outR.Close()
			_ = errR.Close()
			<-ioDone
		}

		res.Stdout = outBuf.Bytes()
		res.Stderr = errBuf.Bytes()
		res.StdoutTruncated = outTrunc
		res.StderrTruncated = errTrunc
		res.StderrLineTruncated = errLineTrunc
		res.StdinErr = errors.Join(stdinWriteErr, stdinCloseErr)
		res.ReadErr = errors.Join(outReadErr, errReadErr)
		res.Canceled = canceled
		res.TimedOut = timedOut
		res.WaitErr = waitErr
		if waitErr == nil {
			res.ExitCode = 0
		} else {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				res.ExitCode = ee.ExitCode()
				if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
					res.Signaled = true
				}
			} else {
				res.ExitCode = -1
			}
		}
		if setupErr != nil {
			return res, setupErr
		}
		if canceled {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			return res, context.Canceled
		}
		return res, waitErr
	}

	// Open wakeup pipe + kqueue(EVFILT_PROC, NOTE_EXIT) with O_CLOEXEC.
	wakeR, wakeW, wakeErr := os.Pipe()
	if wakeErr != nil {
		terminateGroupBeforeReap(pgid, spec.GraceDelay, nil)
		return finalizeAndReap(true, false, wakeErr)
	}
	kq, kqErr := kqueueOpenFn()
	if kqErr != nil {
		_ = wakeR.Close()
		_ = wakeW.Close()
		terminateGroupBeforeReap(pgid, spec.GraceDelay, nil)
		return finalizeAndReap(true, false, kqErr)
	}
	unix.CloseOnExec(kq)

	stopWake := make(chan struct{})
	var wakeWG sync.WaitGroup
	wakeWG.Add(1)
	go func() {
		defer wakeWG.Done()
		select {
		case <-ctx.Done():
			closeStdin()
			_ = wakeW.Close()
		case <-stopWake:
			_ = wakeW.Close()
		}
	}()

	cleanupKqueue := func() {
		close(stopWake)
		wakeWG.Wait()
		_ = wakeR.Close()
		_ = unix.Close(kq)
	}

	// Register wakeup pipe read event first, then EVFILT_PROC NOTE_EXIT.
	wakeReg := []unix.Kevent_t{{
		Ident:  uint64(wakeR.Fd()),
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_ADD | unix.EV_CLEAR,
	}}
	if _, err := keventRetryDeadline(kq, wakeReg, nil, time.Time{}); err != nil {
		cleanupKqueue()
		terminateGroupBeforeReap(pgid, spec.GraceDelay, nil)
		return finalizeAndReap(true, false, err)
	}

	leaderExited := false
	procReg := []unix.Kevent_t{{
		Ident:  uint64(pgid),
		Filter: unix.EVFILT_PROC,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT,
	}}
	if _, err := keventRetryDeadline(kq, procReg, nil, time.Time{}); err != nil {
		if errors.Is(err, unix.ESRCH) {
			// Leader exited into zombie state before registration (still unreaped).
			leaderExited = true
		} else {
			cleanupKqueue()
			terminateGroupBeforeReap(pgid, spec.GraceDelay, nil)
			return finalizeAndReap(true, false, err)
		}
	}

	canceled := false
	timedOut := false
	if !leaderExited {
		events := make([]unix.Kevent_t, 4)
		for !leaderExited {
			if ctx.Err() != nil {
				canceled = true
				timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
				break
			}
			n, err := keventRetryDeadline(kq, nil, events, time.Time{})
			if err != nil {
				cleanupKqueue()
				terminateGroupBeforeReap(pgid, spec.GraceDelay, nil)
				return finalizeAndReap(true, false, err)
			}
			for _, ev := range events[:n] {
				if ev.Flags&unix.EV_ERROR != 0 {
					if syscall.Errno(ev.Data) == syscall.ESRCH {
						leaderExited = true
						break
					}
					cleanupKqueue()
					terminateGroupBeforeReap(pgid, spec.GraceDelay, syscall.Errno(ev.Data))
					return finalizeAndReap(true, false, syscall.Errno(ev.Data))
				}
				if ev.Filter == unix.EVFILT_PROC && int(ev.Ident) == pgid {
					leaderExited = true
				}
				if ev.Filter == unix.EVFILT_READ && ev.Ident == uint64(wakeR.Fd()) {
					if ctx.Err() != nil {
						canceled = true
						timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
					}
				}
			}
			if canceled {
				break
			}
		}
	}

	if canceled {
		// Leader is STILL unreaped -> pgid is pinned. Escalate SIGTERM -> grace -> SIGKILL.
		_ = procKillFn(-pgid, syscall.SIGTERM)
		if !leaderExited {
			waitProcExitWithGrace(kq, pgid, spec.GraceDelay)
		}
		_ = procKillFn(-pgid, syscall.SIGKILL)
	} else {
		// Normal leader exit: allow brief drain for buffered stdout/stderr, then
		// unconditionally finalize any lingering group members in -pgid BEFORE reaping.
		select {
		case <-ioDone:
		case <-ctx.Done():
			canceled = true
			timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		case <-time.After(250 * time.Millisecond):
		}
		_ = procKillFn(-pgid, syscall.SIGKILL)
	}

	cleanupKqueue()
	return finalizeAndReap(canceled, timedOut, nil)
}

func waitProcExitWithGrace(kq int, pgid int, grace time.Duration) {
	if grace <= 0 {
		return
	}
	deadline := time.Now().Add(grace)
	events := make([]unix.Kevent_t, 4)
	for {
		if !time.Now().Before(deadline) {
			return
		}
		n, err := keventRetryDeadline(kq, nil, events, deadline)
		if err != nil || n == 0 {
			return
		}
		for _, ev := range events[:n] {
			if ev.Flags&unix.EV_ERROR != 0 {
				return
			}
			if ev.Filter == unix.EVFILT_PROC && int(ev.Ident) == pgid {
				return
			}
		}
	}
}

func terminateGroupBeforeReap(pgid int, grace time.Duration, _ error) {
	_ = procKillFn(-pgid, syscall.SIGTERM)
	if grace > 200*time.Millisecond {
		grace = 200 * time.Millisecond
	}
	if grace > 0 {
		time.Sleep(grace)
	}
	_ = procKillFn(-pgid, syscall.SIGKILL)
}

// keventRetryDeadline retries kevent on EINTR while recomputing the remaining
// budget against deadline on every retry so repeated EINTR never extends wait time.
func keventRetryDeadline(kq int, changes, events []unix.Kevent_t, deadline time.Time) (int, error) {
	for {
		var tsPtr *unix.Timespec
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return 0, nil
			}
			ts := unix.NsecToTimespec(rem.Nanoseconds())
			tsPtr = &ts
		}
		n, err := keventFn(kq, changes, events, tsPtr)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return n, err
	}
}

// drainBounded reads r until EOF so child processes never block on full pipes.
// It stores at most maxBytes in dst, optionally scans lines for onLine, and
// returns (bufTruncated, lineTruncated, nonEOFErr).
func drainBounded(r io.Reader, dst *bytes.Buffer, maxBytes int, onLine func(string)) (bool, bool, error) {
	buf := make([]byte, 16*1024)
	var lineBuf []byte
	const maxLineScan = 8192
	truncated := false
	lineTruncated := false
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if dst.Len() < maxBytes {
				rem := maxBytes - dst.Len()
				if len(chunk) <= rem {
					_, _ = dst.Write(chunk)
				} else {
					_, _ = dst.Write(chunk[:rem])
					truncated = true
				}
			} else {
				truncated = true
			}
			if onLine != nil {
				for _, b := range chunk {
					if b == '\n' {
						onLine(string(bytes.TrimRight(lineBuf, "\r")))
						lineBuf = lineBuf[:0]
					} else if len(lineBuf) < maxLineScan {
						lineBuf = append(lineBuf, b)
					} else {
						lineTruncated = true
					}
				}
			}
		}
		if err != nil {
			if onLine != nil && len(lineBuf) > 0 {
				onLine(string(bytes.TrimRight(lineBuf, "\r")))
			}
			if errors.Is(err, io.EOF) {
				return truncated, lineTruncated, nil
			}
			return truncated, lineTruncated, err
		}
	}
}
