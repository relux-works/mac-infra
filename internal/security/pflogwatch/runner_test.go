//go:build darwin

package pflogwatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeBPFReader struct {
	mu          sync.Mutex
	bufSize     int
	reads       [][]byte
	idx         int
	statsSeq    []BPFStats
	statsErrIdx map[int]error
	statsCalls  int
	onRead      func(call int)
	closed      bool
}

func (f *fakeBPFReader) BufferSize() int { return f.bufSize }

func (f *fakeBPFReader) Read(buf []byte) (int, error) {
	f.mu.Lock()
	call := f.idx
	var chunk []byte
	if f.idx < len(f.reads) {
		chunk = f.reads[f.idx]
		f.idx++
	}
	hook := f.onRead
	f.mu.Unlock()

	if hook != nil {
		hook(call)
	}
	if len(chunk) == 0 {
		return 0, nil
	}
	n := copy(buf, chunk)
	return n, nil
}

func (f *fakeBPFReader) Stats() (BPFStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := f.statsCalls
	f.statsCalls++
	if err, ok := f.statsErrIdx[call]; ok {
		return BPFStats{}, err
	}
	if call < len(f.statsSeq) {
		return f.statsSeq[call], nil
	}
	if len(f.statsSeq) > 0 {
		return f.statsSeq[len(f.statsSeq)-1], nil
	}
	return BPFStats{}, nil
}

func (f *fakeBPFReader) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func TestRunnerBusyLoopCancellationHealthFreshnessAndBPFStatsWrap(t *testing.T) {
	dir := makeTrustedTestDir(t)
	cfg := DefaultConfig()
	cfg.OutDir = dir
	cfg.Group = ""
	cfg.MaxBytes = MinMaxBytes
	cfg.HealthInterval = 2 * time.Second

	w, err := OpenRotatingWriter(StorageConfig{OutDir: dir, Group: "", MaxBytes: cfg.MaxBytes})
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	defer w.Close()

	// Build a valid BPF packet frame that produces a TCP drop on utun233.
	tcpSYN := []byte{0xD4, 0x31, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0}
	ip4 := buildIPv4(20, 40, 0, 6, [4]byte{10, 1, 0, 2}, [4]byte{1, 1, 1, 1}, tcpSYN)
	pkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "utun233", "", 7, 0xffffffff, ip4)
	frame := buildBPFFrame(1797610000, 1000, uint32(len(pkt)), uint32(len(pkt)), 18, pkt, false)

	// Fake clock advances 1 second per Read so HealthInterval (2s) fires DURING continuous busy reads!
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Stats sequence tests:
	// call 0 (startup): recv=0xfffffff0, drop=0xfffffffa
	// call 1 (busy health refresh at +2s): recv=0x00000005 (+21 wrapped!), drop=0x00000002 (+8 wrapped!)
	// call 2 (shutdown): injected error -> BPFStatsOK=false while preserving accumulated totals!
	reader := &fakeBPFReader{
		bufSize: 4096,
		reads:   [][]byte{frame, frame, frame, frame},
		statsSeq: []BPFStats{
			{Recv: 0xfffffff0, Drop: 0xfffffffa},
			{Recv: 0x00000005, Drop: 0x00000002},
		},
		statsErrIdx: map[int]error{
			2: errors.New("BIOCGSTATS transient failure"),
		},
		onRead: func(call int) {
			clockMu.Lock()
			curTime = curTime.Add(1 * time.Second)
			clockMu.Unlock()
			if call == 2 {
				// Cancel right during busy data stream (zero idle timeout reads!).
				cancel()
			}
		},
	}

	if err := Run(ctx, cfg, reader, w, nowFn); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	// Verify active log has exactly 2 emitted records (call 0, call 1; call 2 saw ctx cancelled before emission).
	rawLog, err := os.ReadFile(filepath.Join(dir, ActiveLogName))
	if err != nil {
		t.Fatalf("read active log: %v", err)
	}
	lines := bytes.Split(bytes.TrimSpace(rawLog), []byte{'\n'})
	if len(lines) != 2 {
		t.Fatalf("got %d emitted records, want 2:\n%s", len(lines), rawLog)
	}
	var rec1, rec2 DropRecord
	if err := json.Unmarshal(lines[0], &rec1); err != nil {
		t.Fatalf("unmarshal rec1: %v", err)
	}
	if err := json.Unmarshal(lines[1], &rec2); err != nil {
		t.Fatalf("unmarshal rec2: %v", err)
	}
	if rec1.Seq != 1 || rec2.Seq != 2 || rec1.Gen != 1 || rec2.Gen != 1 || rec1.RunID == "" || rec1.RunID != rec2.RunID {
		t.Fatalf("record seq/gen/run_id mismatch: rec1=%+v rec2=%+v", rec1, rec2)
	}

	// Verify final health snapshot recorded state="stopped", uint32 wrap-safe deltas, and BPFStatsOK=false.
	rawHealth, err := os.ReadFile(filepath.Join(dir, HealthFileName))
	if err != nil {
		t.Fatalf("read health: %v", err)
	}
	var health HealthSnapshot
	if err := json.Unmarshal(rawHealth, &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if health.Schema != SchemaPFHealthV1 || health.State != "stopped" || health.EmittedTotal != 2 || health.ActiveSeq != 2 {
		t.Fatalf("health state mismatch: %+v", health)
	}
	if health.BPFStatsOK {
		t.Fatalf("expected BPFStatsOK=false after stats error on final poll")
	}
	wantRecv := uint64(0xfffffff0) + 21
	wantDrop := uint64(0xfffffffa) + 8
	if health.KernelBPFRecv != wantRecv || health.KernelBPFDrop != wantDrop {
		t.Fatalf("uint32 wraparound stats mismatch: got recv=%d drop=%d, want recv=%d drop=%d",
			health.KernelBPFRecv, health.KernelBPFDrop, wantRecv, wantDrop)
	}
}

func TestRunnerPostSwapFaultStillCommitsLimiterAndSeqAndWritesErrorHealth(t *testing.T) {
	dir := makeTrustedTestDir(t)
	cfg := DefaultConfig()
	cfg.OutDir = dir
	cfg.Group = ""
	cfg.MaxBytes = MinMaxBytes

	w, err := OpenRotatingWriter(StorageConfig{OutDir: dir, Group: "", MaxBytes: cfg.MaxBytes})
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	defer w.Close()

	// Fill gen=1 right up to the rotation boundary so the very next record triggers RENAME_SWAP.
	var preSeq uint64
	for {
		ln := makeTestDropLine(t, "pflog-pre", 1, preSeq+1, "utun233")
		if w.WillRotate(len(ln)) {
			break
		}
		preSeq++
		if pub, _, aErr := w.Append(ln, 1); aErr != nil || !pub {
			t.Fatalf("pre-fill failed: %v", aErr)
		}
	}
	// Inject post-swap failure (record is live on disk, Step 5 fails).
	w.afterSwapHook = func() error { return errors.New("simulated post-swap failure") }

	tcpSYN := []byte{0xD4, 0x31, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0}
	ip4 := buildIPv4(20, 40, 0, 6, [4]byte{10, 1, 0, 2}, [4]byte{1, 1, 1, 1}, tcpSYN)
	pkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "utun233", "", 7, 0xffffffff, ip4)
	frame := buildBPFFrame(1797610000, 1000, uint32(len(pkt)), uint32(len(pkt)), 18, pkt, false)

	reader := &fakeBPFReader{
		bufSize:  4096,
		reads:    [][]byte{frame},
		statsSeq: []BPFStats{{Recv: 1, Drop: 0}, {Recv: 1, Drop: 0}},
	}

	err = Run(context.Background(), cfg, reader, w, nil)
	if ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("expected CodeStorageError after post-swap fault, got %v", err)
	}

	rawHealth, err := os.ReadFile(filepath.Join(dir, HealthFileName))
	if err != nil {
		t.Fatalf("read health: %v", err)
	}
	var health HealthSnapshot
	if err := json.Unmarshal(rawHealth, &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	// Crucial invariant: because published==true post-swap, ActiveSeq & EmittedTotal MUST be 1 and ActiveGen MUST be 2!
	if health.State != "error" || health.ActiveGen != 2 || health.ActiveSeq != 1 || health.EmittedTotal != 1 {
		t.Fatalf("post-swap health accounting mismatch: %+v", health)
	}
}
