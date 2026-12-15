//go:build darwin

package cameracapture

import (
	"bufio"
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

// chdirMu serializes brief Fchdir(outFD) bind/dial operations so in-process
// callers and -race tests never observe a mutated process working directory.
var chdirMu sync.Mutex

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

func withPinnedWorkingDir(dirFD int, fn func() error) error {
	chdirMu.Lock()
	defer chdirMu.Unlock()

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

type ControlHandler func(ControlRequest) ControlResponse

type ControlServer struct {
	outFD    int
	listener *net.UnixListener
	sockDev  int32
	sockIno  uint64
	handler  ControlHandler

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
		outFD:    outFD,
		listener: ul,
		sockDev:  sockSt.Dev,
		sockIno:  sockSt.Ino,
		handler:  handler,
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
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			line, err := readBoundedLine(c, MaxControlLineSize)
			if err != nil {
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
			raw, err := json.Marshal(resp)
			if err != nil {
				return
			}
			raw = append(raw, '\n')
			_, _ = c.Write(raw)
		}(conn)
	}
}

func readBoundedLine(r io.Reader, limit int) ([]byte, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, int64(limit+1)), limit+1)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(line) > limit {
		return nil, NewError(CodeInvalidArgs, "control message exceeds maximum line size", nil)
	}
	if len(line) == 0 {
		return nil, io.EOF
	}
	return line, nil
}

// DialControl connects to control.sock relative to pinned outFD using ONE
// absolute deadline shared across dial and RPC read/write.
func DialControl(outFD int, canonOutDir string, req ControlRequest, deadline time.Time) (ControlResponse, error) {
	var resp ControlResponse
	if _, err := ControlSocketPath(canonOutDir); err != nil {
		return resp, err
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return resp, NewError(CodeStopTimeout, "control socket deadline expired", nil)
	}
	var st unix.Stat_t
	if err := unix.Fstatat(outFD, controlSockName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return resp, os.ErrNotExist
		}
		return resp, NewError(CodeStorageError, "fstatat control.sock", err)
	}
	if err := checkExactSocketCustody(st, controlSockName); err != nil {
		return resp, err
	}

	var conn net.Conn
	err := withPinnedWorkingDir(outFD, func() error {
		now := time.Now()
		if !now.Before(deadline) {
			return NewError(CodeStopTimeout, "control socket deadline expired before dial", nil)
		}
		dialDeadline := deadline
		if maxDial := now.Add(2 * time.Second); maxDial.Before(dialDeadline) {
			dialDeadline = maxDial
		}
		d := net.Dialer{Deadline: dialDeadline}
		c, err := d.Dial("unix", controlSockName)
		if err != nil {
			return err
		}
		conn = c
		return nil
	})
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return resp, NewError(CodeStopTimeout, "control socket dial timed out", err)
		}
		return resp, err
	}
	defer conn.Close()

	if !time.Now().Before(deadline) {
		return resp, NewError(CodeStopTimeout, "control socket deadline expired after dial", nil)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return resp, NewError(CodeStorageError, "set control socket deadline", err)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return resp, NewError(CodeInvalidArgs, "marshal control request", err)
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return resp, NewError(CodeStopTimeout, "control socket write timed out", err)
		}
		return resp, err
	}
	line, err := readBoundedLine(conn, MaxControlLineSize)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return resp, NewError(CodeStopTimeout, "control socket read timed out", err)
		}
		return resp, err
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return resp, NewError(CodeStorageError, "decode control response", err)
	}
	return resp, nil
}
