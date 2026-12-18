//go:build darwin

package pflogwatch

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// BPFStats mirrors kernel BIOCGSTATS counters (uint32 wrap-safe deltas handled by caller).
type BPFStats struct {
	Recv uint32
	Drop uint32
}

// BPFReader abstracts the Darwin BPF device for deterministic unit testing.
type BPFReader interface {
	BufferSize() int
	Read(buf []byte) (int, error)
	Stats() (BPFStats, error)
	Close() error
}

type darwinBPFReader struct {
	fd     int
	bufLen int
}

// OpenDarwinBPF acquires an available /dev/bpfN descriptor strictly read-only,
// verifies BIOCVERSION, configures BIOCSBLEN BEFORE BIOCSETIF, validates
// BIOCGDLT == DLT_PFLOG, configures BIOCIMMEDIATE + native BIOCSRTIMEOUT, and
// installs the exact header-only PFLOGDropFilter via BIOCSETF.
func OpenDarwinBPF(iface string, readTimeout time.Duration) (BPFReader, error) {
	if !canonicalPFLOGIfaceRe.MatchString(iface) {
		return nil, NewError(CodeInvalidArgs, fmt.Sprintf("invalid pflog interface %q", iface), nil)
	}
	if readTimeout < MinReadTimeout || readTimeout > MaxReadTimeout {
		return nil, NewError(CodeInvalidArgs, fmt.Sprintf("invalid read timeout %s", readTimeout), nil)
	}

	fd := -1
	var lastOpenErr error
	for i := 0; i < 256; i++ {
		path := fmt.Sprintf("/dev/bpf%d", i)
		f, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			fd = f
			break
		}
		if errors.Is(err, unix.EBUSY) {
			lastOpenErr = err
			continue
		}
		return nil, NewError(CodeBPFError, fmt.Sprintf("open %s", path), err)
	}
	if fd < 0 {
		return nil, NewError(CodeBPFError, "no available /dev/bpfN device", lastOpenErr)
	}
	cleanup := func() { _ = unix.Close(fd) }

	// 1. Verify kernel BPF version compatibility (Major == 1, Minor >= 1).
	var ver struct {
		Major uint16
		Minor uint16
	}
	if err := ioctlPtr(fd, unix.BIOCVERSION, unsafe.Pointer(&ver)); err != nil {
		cleanup()
		return nil, NewError(CodeBPFError, "BIOCVERSION", err)
	}
	if ver.Major != 1 || ver.Minor < 1 {
		cleanup()
		return nil, NewError(CodeBPFError, fmt.Sprintf("unsupported BPF version %d.%d", ver.Major, ver.Minor), nil)
	}

	// 2. Request bounded buffer length STRICTLY BEFORE BIOCSETIF (XNU returns EINVAL after attach).
	reqLen := uint32(RequestedBPFBufferSize)
	if err := ioctlPtr(fd, unix.BIOCSBLEN, unsafe.Pointer(&reqLen)); err != nil {
		cleanup()
		return nil, NewError(CodeBPFError, "BIOCSBLEN", err)
	}

	// 3. Bind to validated pflogN interface using a zeroed 32-byte Darwin ifreq.
	var ifr [32]byte
	copy(ifr[:16], iface)
	if err := ioctlPtr(fd, unix.BIOCSETIF, unsafe.Pointer(&ifr[0])); err != nil {
		cleanup()
		return nil, NewError(CodeBPFError, fmt.Sprintf("BIOCSETIF %s", iface), err)
	}

	// 4. Read back exact kernel buffer length after attachment and enforce bounds.
	var gotLen uint32
	if err := ioctlPtr(fd, unix.BIOCGBLEN, unsafe.Pointer(&gotLen)); err != nil {
		cleanup()
		return nil, NewError(CodeBPFError, "BIOCGBLEN", err)
	}
	if gotLen < MinBPFBufferSize || gotLen > MaxBPFBufferSize {
		cleanup()
		return nil, NewError(CodeBPFError, fmt.Sprintf("unexpected BPF buffer length %d outside [%d, %d]", gotLen, MinBPFBufferSize, MaxBPFBufferSize), nil)
	}

	// 5. Verify DLT == DLT_PFLOG (117) fail-closed.
	var dlt uint32
	if err := ioctlPtr(fd, unix.BIOCGDLT, unsafe.Pointer(&dlt)); err != nil {
		cleanup()
		return nil, NewError(CodeBPFError, "BIOCGDLT", err)
	}
	if dlt != unix.DLT_PFLOG {
		cleanup()
		return nil, NewError(CodeBPFError, fmt.Sprintf("interface %s DLT=%d, want DLT_PFLOG (%d)", iface, dlt, unix.DLT_PFLOG), nil)
	}

	// 6. Enable immediate delivery + bounded read timeout using native unix.Timeval.
	imm := uint32(1)
	if err := ioctlPtr(fd, unix.BIOCIMMEDIATE, unsafe.Pointer(&imm)); err != nil {
		cleanup()
		return nil, NewError(CodeBPFError, "BIOCIMMEDIATE", err)
	}
	tv := unix.NsecToTimeval(readTimeout.Nanoseconds())
	if err := ioctlPtr(fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
		cleanup()
		return nil, NewError(CodeBPFError, "BIOCSRTIMEOUT", err)
	}

	// 7. Install kernel-enforced header-only drop BPF program before any reads.
	insns := PFLOGDropFilter()
	prog := unix.BpfProgram{
		Len:   uint32(len(insns)),
		Insns: &insns[0],
	}
	if err := ioctlPtr(fd, unix.BIOCSETF, unsafe.Pointer(&prog)); err != nil {
		runtime.KeepAlive(insns)
		runtime.KeepAlive(&prog)
		cleanup()
		return nil, NewError(CodeBPFError, "BIOCSETF", err)
	}
	runtime.KeepAlive(insns)
	runtime.KeepAlive(&prog)

	return &darwinBPFReader{fd: fd, bufLen: int(gotLen)}, nil
}

func ioctlPtr(fd int, req uint, arg unsafe.Pointer) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

func (r *darwinBPFReader) BufferSize() int { return r.bufLen }

func (r *darwinBPFReader) Read(buf []byte) (int, error) {
	return unix.Read(r.fd, buf)
}

func (r *darwinBPFReader) Stats() (BPFStats, error) {
	var st unix.BpfStat
	if err := ioctlPtr(r.fd, unix.BIOCGSTATS, unsafe.Pointer(&st)); err != nil {
		return BPFStats{}, err
	}
	return BPFStats{Recv: st.Recv, Drop: st.Drop}, nil
}

func (r *darwinBPFReader) Close() error {
	if r.fd < 0 {
		return nil
	}
	fd := r.fd
	r.fd = -1
	return unix.Close(fd)
}

func isInterrupted(err error) bool {
	return errors.Is(err, syscall.EINTR) || errors.Is(err, unix.EINTR)
}
