//go:build darwin

package cameracapture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const controlSockName = "control.sock"

// chdirSem serializes brief Fchdir(outFD) bind/dial operations with
// cancellation- and deadline-aware acquisition so in-process callers and
// -race tests never observe a mutated working directory or unbounded blocking.
var chdirSem = make(chan struct{}, 1)

func ControlSocketPath(canonOutDir string) (string, error) {
	p := filepath.Join(canonOutDir, controlSockName)
	if len(p) >= MaxDarwinSunPath {
		return "", NewError(CodeControlSocketPathTooLong, fmt.Sprintf("control socket path length %d >= %d (macOS sun_path limit)", len(p), MaxDarwinSunPath), nil)
	}
	return p, nil
}

func checkExactSocketCustody(st unix.Stat_t, name string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return NewError(CodeUnsafePath, fmt.Sprintf("%s is not a unix socket", name), nil)
	}
	if st.Uid != uint32(os.Getuid()) {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s is not owned by current user", name), nil)
	}
	if st.Mode&0o7777 != 0o600 {
		return NewError(CodeUnsafePermissions, fmt.Sprintf("%s mode %04o != 0600", name, st.Mode&0o7777), nil)
	}
	return nil
}

func unlinkSocketChecked(outFD int, dev int32, ino uint64) error {
	var st unix.Stat_t
	err := unix.Fstatat(outFD, controlSockName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return NewError(CodeStorageError, "fstatat control.sock during cleanup", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Getuid()) || st.Dev != dev || st.Ino != ino {
		return nil
	}
	if err := unix.Unlinkat(outFD, controlSockName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return NewError(CodeStorageError, "unlinkat control.sock", err)
	}
	return nil
}

func acquireChdir(ctx context.Context, deadline time.Time, timeoutCode Code) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return NewError(timeoutCode, "control operation canceled before working directory lock", err)
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return NewError(timeoutCode, "control deadline expired before working directory lock", nil)
	}
	select {
	case chdirSem <- struct{}{}:
		return nil
	default:
	}
	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			return NewError(timeoutCode, "control deadline expired waiting for working directory lock", nil)
		}
		timer := time.NewTimer(rem)
		defer timer.Stop()
		select {
		case chdirSem <- struct{}{}:
			return nil
		case <-ctx.Done():
			return NewError(timeoutCode, "control operation canceled waiting for working directory lock", ctx.Err())
		case <-timer.C:
			return NewError(timeoutCode, "control deadline expired waiting for working directory lock", nil)
		}
	}
	select {
	case chdirSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return NewError(timeoutCode, "control operation canceled waiting for working directory lock", ctx.Err())
	}
}

func withPinnedWorkingDirCtx(ctx context.Context, dirFD int, deadline time.Time, timeoutCode Code, fn func() error) error {
	if err := acquireChdir(ctx, deadline, timeoutCode); err != nil {
		return err
	}
	defer func() { <-chdirSem }()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return NewError(timeoutCode, "control operation canceled after working directory lock", err)
		}
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return NewError(timeoutCode, "control deadline expired after working directory lock", nil)
	}

	origWD, err := unix.Open(".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return NewError(CodeStorageError, "open original working directory", err)
	}
	defer func() {
		_ = unix.Fchdir(origWD)
		_ = unix.Close(origWD)
	}()

	if err := unix.Fchdir(dirFD); err != nil {
		return NewError(CodeStorageError, "fchdir to owned output directory", err)
	}
	return fn()
}

func withPinnedWorkingDir(dirFD int, fn func() error) error {
	return withPinnedWorkingDirCtx(context.Background(), dirFD, time.Time{}, CodeStorageError, fn)
}

type ControlHandler func(ControlRequest) ControlResponse

type ControlServer struct {
	outFD      int
	listener   *net.UnixListener
	sockDev    int32
	sockIno    uint64
	handler    ControlHandler
	isStopping func() bool

	closeOnce sync.Once
	closeErr  error
	acceptWG  sync.WaitGroup
	connWG    sync.WaitGroup
}

// ListenControl binds 0600 control.sock relative to a working directory pinned
// via Fchdir(outFD), disables Go's pathname auto-unlink, verifies exact 0600
// custody via Fchmodat + Fstatat, verifies same-UID LOCAL_PEERCRED on every
// accepted connection, and uses one identity-checked cleanup helper on ALL exits.
func ListenControl(outFD int, canonOutDir string, handler ControlHandler) (*ControlServer, error) {
	return ListenControlWithStopping(outFD, canonOutDir, handler, nil)
}

func ListenControlWithStopping(outFD int, canonOutDir string, handler ControlHandler, isStopping func() bool) (*ControlServer, error) {
	if _, err := ControlSocketPath(canonOutDir); err != nil {
		return nil, err
	}
	var staleSt unix.Stat_t
	if err := unix.Fstatat(outFD, controlSockName, &staleSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if err := checkExactSocketCustody(staleSt, controlSockName); err != nil {
			return nil, err
		}
		if err := unlinkSocketChecked(outFD, staleSt.Dev, staleSt.Ino); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, NewError(CodeStorageError, "fstatat control.sock", err)
	}

	var ul *net.UnixListener
	var sockSt unix.Stat_t
	err := withPinnedWorkingDir(outFD, func() error {
		ln, err := net.Listen("unix", controlSockName)
		if err != nil {
			return NewError(CodeStorageError, "bind control.sock", err)
		}
		unixLn, ok := ln.(*net.UnixListener)
		if !ok {
			_ = ln.Close()
			return NewError(CodeStorageError, "listener is not unix listener", nil)
		}
		unixLn.SetUnlinkOnClose(false)

		// Capture bound socket inode immediately so all error cleanups are identity-checked.
		var boundSt unix.Stat_t
		if err := unix.Fstatat(outFD, controlSockName, &boundSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unixLn.Close()
			return NewError(CodeStorageError, "fstatat newly bound control.sock (socket cleanup indeterminate)", err)
		}
		if err := unix.Fchmodat(outFD, controlSockName, 0o600, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unixLn.Close()
			uErr := unlinkSocketChecked(outFD, boundSt.Dev, boundSt.Ino)
			return NewError(CodeStorageError, "fchmodat control.sock 0600", errors.Join(err, uErr))
		}
		if err := unix.Fstatat(outFD, controlSockName, &sockSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unixLn.Close()
			uErr := unlinkSocketChecked(outFD, boundSt.Dev, boundSt.Ino)
			return NewError(CodeStorageError, "fstatat chmodded control.sock", errors.Join(err, uErr))
		}
		if err := checkExactSocketCustody(sockSt, controlSockName); err != nil || sockSt.Dev != boundSt.Dev || sockSt.Ino != boundSt.Ino {
			_ = unixLn.Close()
			uErr := unlinkSocketChecked(outFD, boundSt.Dev, boundSt.Ino)
			if err != nil {
				if uErr != nil {
					return NewError(ErrorCodeOf(err), err.Error(), uErr)
				}
				return err
			}
			return NewError(CodeUnsafePath, "control.sock inode changed during bind", uErr)
		}
		ul = unixLn
		return nil
	})
	if err != nil {
		return nil, err
	}

	srv := &ControlServer{
		outFD:      outFD,
		listener:   ul,
		sockDev:    sockSt.Dev,
		sockIno:    sockSt.Ino,
		handler:    handler,
		isStopping: isStopping,
	}
	srv.acceptWG.Add(1)
	go srv.acceptLoop()
	return srv, nil
}

func (s *ControlServer) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		var lnErr error
		if s.listener != nil {
			lnErr = s.listener.Close()
		}
		s.acceptWG.Wait()
		s.connWG.Wait()
		unlinkErr := unlinkSocketChecked(s.outFD, s.sockDev, s.sockIno)
		s.closeErr = errors.Join(lnErr, unlinkErr)
	})
	return s.closeErr
}

func verifySameUIDPeer(conn *net.UnixConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var credErr error
	var cred *unix.Xucred
	ctrlErr := rawConn.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	if credErr != nil {
		return credErr
	}
	if cred == nil || cred.Uid != uint32(os.Getuid()) {
		return NewError(CodeUnsafePermissions, "peer UID mismatch on control.sock", nil)
	}
	return nil
}

func marshalBoundedControlResponse(resp ControlResponse) ([]byte, error) {
	raw, err := json.Marshal(resp)
	if err == nil && len(raw)+1 <= MaxControlResponseLineSize {
		return append(raw, '\n'), nil
	}
	committed := resp.Committed
	committedSeq := resp.CommittedSeq
	if !committed && resp.OK && resp.Latest != nil && resp.Latest.Seq > 0 {
		committed = true
		committedSeq = resp.Latest.Seq
	}
	msg := fmt.Sprintf("control response exceeds %d-byte wire limit", MaxControlResponseLineSize)
	if err != nil {
		msg = fmt.Sprintf("marshal control response failed: %v", err)
	}
	fb := ControlResponse{
		OK:           false,
		SeriesID:     resp.SeriesID,
		State:        resp.State,
		PID:          resp.PID,
		LastSeq:      resp.LastSeq,
		Code:         CodeStorageError,
		Error:        msg,
		Committed:    committed,
		CommittedSeq: committedSeq,
	}
	fbRaw, fbErr := json.Marshal(fb)
	if fbErr != nil {
		return nil, fbErr
	}
	return append(fbRaw, '\n'), nil
}

func (s *ControlServer) acceptLoop() {
	defer s.acceptWG.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			return
		}
		s.connWG.Add(1)
		go func(c *net.UnixConn) {
			defer s.connWG.Done()
			defer c.Close()
			if err := verifySameUIDPeer(c); err != nil {
				return
			}
			if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return
			}
			line, err := readBoundedLineStrict(c, MaxControlRequestLineSize, CodeInvalidArgs)
			if err != nil {
				return
			}
			// Clear read deadline before running bounded handler (manual snap may take up to CaptureTimeout).
			if err := c.SetReadDeadline(time.Time{}); err != nil {
				return
			}
			var req ControlRequest
			var resp ControlResponse
			if err := json.Unmarshal(line, &req); err != nil {
				resp = ControlResponse{OK: false, Code: CodeInvalidArgs, Error: "invalid control JSON"}
			} else if s.handler != nil {
				resp = s.handler(req)
			} else {
				resp = ControlResponse{OK: false, Code: CodeStorageError, Error: "no handler"}
			}
			raw, err := marshalBoundedControlResponse(resp)
			if err != nil {
				return
			}
			writeDur := 5 * time.Second
			if s.isStopping != nil && s.isStopping() {
				writeDur = 500 * time.Millisecond
			}
			if err := c.SetWriteDeadline(time.Now().Add(writeDur)); err != nil {
				return
			}
			_, _ = c.Write(raw)
		}(conn)
	}
}

func readBoundedLineStrict(r io.Reader, limit int, limitErrCode Code) ([]byte, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, int64(limit+1)), limit+1)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(line) > limit {
		return nil, NewError(limitErrCode, fmt.Sprintf("control message exceeds maximum %d-byte line size", limit), nil)
	}
	if len(line) == 0 {
		return nil, io.EOF
	}
	if line[len(line)-1] != '\n' {
		return nil, NewError(limitErrCode, "incomplete control message missing LF terminator", io.ErrUnexpectedEOF)
	}
	return line, nil
}

// DialControl connects to control.sock relative to pinned outFD using ONE
// absolute deadline shared across dial and RPC read/write.
func DialControl(outFD int, canonOutDir string, req ControlRequest, deadline time.Time) (ControlResponse, error) {
	resp, _, err := DialControlCtx(context.Background(), outFD, canonOutDir, req, deadline, CodeStopTimeout)
	return resp, err
}

func remainingTimeoutMS(rem time.Duration) int64 {
	if rem <= 0 {
		return 0
	}
	if rem < time.Millisecond {
		return 1
	}
	return rem.Milliseconds()
}

// DialControlCtx connects to control.sock with cancellation- and deadline-aware
// directory locking, DialContext, connection deadline set before context.AfterFunc,
// strict LF framing, and explicit dispatched reporting so callers never replay
// indeterminate post-dispatch requests.
func DialControlCtx(ctx context.Context, outFD int, canonOutDir string, req ControlRequest, deadline time.Time, timeoutCode Code) (resp ControlResponse, dispatched bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeoutCode == "" {
		timeoutCode = CodeStopTimeout
	}
	if _, err := ControlSocketPath(canonOutDir); err != nil {
		return resp, false, err
	}
	if err := ctx.Err(); err != nil {
		return resp, false, NewError(timeoutCode, "control socket operation canceled", err)
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return resp, false, NewError(timeoutCode, "control socket deadline expired", nil)
	}
	var st unix.Stat_t
	if err := unix.Fstatat(outFD, controlSockName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return resp, false, os.ErrNotExist
		}
		return resp, false, NewError(CodeStorageError, "fstatat control.sock", err)
	}
	if err := checkExactSocketCustody(st, controlSockName); err != nil {
		return resp, false, err
	}

	var conn net.Conn
	err = withPinnedWorkingDirCtx(ctx, outFD, deadline, timeoutCode, func() error {
		now := time.Now()
		if !now.Before(deadline) {
			return NewError(timeoutCode, "control socket deadline expired before dial", nil)
		}
		dialDeadline := deadline
		if maxDial := now.Add(2 * time.Second); maxDial.Before(dialDeadline) {
			dialDeadline = maxDial
		}
		d := net.Dialer{Deadline: dialDeadline}
		c, err := d.DialContext(ctx, "unix", controlSockName)
		if err != nil {
			return err
		}
		conn = c
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return resp, false, NewError(timeoutCode, "control socket dial canceled", ctx.Err())
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return resp, false, NewError(timeoutCode, "control socket dial timed out", err)
		}
		return resp, false, err
	}
	defer conn.Close()

	if !time.Now().Before(deadline) {
		return resp, false, NewError(timeoutCode, "control socket deadline expired after dial", nil)
	}
	// Install ordinary connection deadline strictly BEFORE registering cancellation callback.
	if err := conn.SetDeadline(deadline); err != nil {
		return resp, false, NewError(CodeStorageError, "set control socket deadline", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		if err := conn.SetDeadline(time.Unix(1, 0)); err != nil {
			_ = conn.Close()
		}
	})
	defer stopCancel()

	if err := ctx.Err(); err != nil {
		return resp, false, NewError(timeoutCode, "control socket canceled before dispatch", err)
	}
	remNow := time.Until(deadline)
	if remNow <= 0 {
		return resp, false, NewError(timeoutCode, "control socket deadline expired before dispatch", nil)
	}
	// Populate remaining capture budget dynamically for manual snap requests right before dispatch.
	if req.Op == "snap" && req.TimeoutMS == 0 {
		req.TimeoutMS = remainingTimeoutMS(remNow)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return resp, false, NewError(CodeInvalidArgs, "marshal control request", err)
	}
	raw = append(raw, '\n')
	if len(raw) > MaxControlRequestLineSize {
		return resp, false, NewError(CodeInvalidArgs, fmt.Sprintf("control request exceeds %d-byte wire limit", MaxControlRequestLineSize), nil)
	}

	dispatched = true
	if _, err := conn.Write(raw); err != nil {
		if ctx.Err() != nil {
			return resp, true, NewError(timeoutCode, "control socket write canceled", ctx.Err())
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return resp, true, NewError(timeoutCode, "control socket write timed out", err)
		}
		return resp, true, err
	}
	line, err := readBoundedLineStrict(conn, MaxControlResponseLineSize, CodeStorageError)
	if err != nil {
		if ctx.Err() != nil {
			return resp, true, NewError(timeoutCode, "control socket read canceled", ctx.Err())
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return resp, true, NewError(timeoutCode, "control socket read timed out", err)
		}
		return resp, true, err
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return resp, true, NewError(CodeStorageError, "decode control response", err)
	}
	return resp, true, nil
}
