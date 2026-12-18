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
	f.idx++
	var chunk []byte
	if call < len(f.reads) {
		chunk = f.reads[call]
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

	tcpSYN := []byte{0xD4, 0x31, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0}
	ip4 := buildIPv4(20, 40, 0, 6, [4]byte{10, 1, 0, 2}, [4]byte{1, 1, 1, 1}, tcpSYN)
	pkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "utun233", "", 7, 0xffffffff, ip4)
	frame := buildBPFFrame(1797610000, 1000, uint32(len(pkt)), uint32(len(pkt)), 18, pkt, false)

	// Part A: Busy continuous reads trigger periodic HealthInterval refresh & cancellation without idle reads.
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Stats sequence:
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
				cancel()
			}
		},
	}

	if err := Run(ctx, cfg, reader, w, nowFn); err != nil {
		t.Fatalf("Run (busy) failed: %v", err)
	}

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

	// Part B: Idle timeout reads (n == 0) refresh HealthInterval and honor cancellation cleanly.
	idleDir := makeTrustedTestDir(t)
	idleCfg := cfg
	idleCfg.OutDir = idleDir
	wIdle, err := OpenRotatingWriter(StorageConfig{OutDir: idleDir, Group: "", MaxBytes: idleCfg.MaxBytes})
	if err != nil {
		t.Fatalf("open idle writer: %v", err)
	}
	defer wIdle.Close()

	idleClock := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	var idleMu sync.Mutex
	idleNow := func() time.Time {
		idleMu.Lock()
		defer idleMu.Unlock()
		return idleClock
	}
	idleCtx, idleCancel := context.WithCancel(context.Background())
	defer idleCancel()

	idleReader := &fakeBPFReader{
		bufSize:  4096,
		statsSeq: []BPFStats{{Recv: 10, Drop: 1}, {Recv: 15, Drop: 2}, {Recv: 15, Drop: 2}},
		onRead: func(call int) {
			idleMu.Lock()
			idleClock = idleClock.Add(1 * time.Second)
			idleMu.Unlock()
			// call 0 (+1s), call 1 (+2s -> fires idle HealthInterval refresh!), call 2 (+3s -> cancel!)
			if call == 2 {
				idleCancel()
			}
		},
	}
	if err := Run(idleCtx, idleCfg, idleReader, wIdle, idleNow); err != nil {
		t.Fatalf("Run (idle) failed: %v", err)
	}
	if idleReader.statsCalls != 3 {
		t.Fatalf("expected 3 stats polls on idle path (start, +2s deadline, stop), got %d", idleReader.statsCalls)
	}
	idleHealthRaw, err := os.ReadFile(filepath.Join(idleDir, HealthFileName))
	if err != nil {
		t.Fatalf("read idle health: %v", err)
	}
	var idleHealth HealthSnapshot
	if err := json.Unmarshal(idleHealthRaw, &idleHealth); err != nil {
		t.Fatalf("unmarshal idle health: %v", err)
	}
	if idleHealth.State != "stopped" || !idleHealth.BPFStatsOK || idleHealth.KernelBPFRecv != 15 || idleHealth.KernelBPFDrop != 2 {
		t.Fatalf("idle health mismatch: %+v", idleHealth)
	}
}

func TestRunnerPostSwapFaultStillCommitsLimiterAndSeqAndWritesErrorHealth(t *testing.T) {
	dir := makeTrustedTestDir(t)
	cfg := DefaultConfig()
	cfg.OutDir = dir
	cfg.Group = ""
	cfg.MaxBytes = MinMaxBytes
	cfg.TunRatePerSec = 1
	cfg.TunBurst = 1
	cfg.RatePerSec = 1
	cfg.Burst = 1

	w, err := OpenRotatingWriter(StorageConfig{OutDir: dir, Group: "", MaxBytes: cfg.MaxBytes})
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	defer w.Close()

	tcpSYN := []byte{0xD4, 0x31, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0}
	ip4 := buildIPv4(20, 40, 0, 6, [4]byte{10, 1, 0, 2}, [4]byte{1, 1, 1, 1}, tcpSYN)
	pkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "utun233", "", 7, 0xffffffff, ip4)
	frame := buildBPFFrame(1797610000, 1000, uint32(len(pkt)), uint32(len(pkt)), 18, pkt, false)

	// Measure exact length of the live record produced by ParsePFLOGPacket + Run so
	// seq=1 fits cleanly in gen=1 and seq=2 is guaranteed to cross cfg.MaxBytes and rotate.
	probeRec, _, _ := ParsePFLOGPacket(time.Unix(1797610000, 1000000).UTC(), "kernel", pkt)
	probeRec.RunID = "pflog-20261218T120000000000Z-01234567"
	probeRec.Gen = 1
	probeRec.Seq = 1
	probeLine1, err := marshalRecordLine(probeRec)
	if err != nil {
		t.Fatalf("marshal probe1: %v", err)
	}
	probeRec.Seq = 2
	probeRec.Suppressed = 2
	probeLine2, err := marshalRecordLine(probeRec)
	if err != nil {
		t.Fatalf("marshal probe2: %v", err)
	}

	var preSeq uint64
	for w.Size()+int64(len(probeLine1)+len(probeLine2)) <= cfg.MaxBytes {
		preSeq++
		ln := makeTestDropLine(t, "pflog-pre", 1, preSeq, "utun233")
		if w.Size()+int64(len(ln)+len(probeLine1)) > cfg.MaxBytes {
			break
		}
		if pub, _, aErr := w.Append(ln, 1); aErr != nil || !pub {
			t.Fatalf("pre-fill failed: %v", aErr)
		}
	}
	// If remaining room still fits both probeLine1 and probeLine2, pad one shorter record.
	if w.Size()+int64(len(probeLine1)+len(probeLine2)) <= cfg.MaxBytes {
		if pub, _, aErr := w.Append(probeLine1, 1); aErr != nil || !pub {
			t.Fatalf("pad fill failed: %v", aErr)
		}
	}
	if w.Size()+int64(len(probeLine1)) > cfg.MaxBytes || w.Size()+int64(len(probeLine1)+len(probeLine2)) <= cfg.MaxBytes {
		t.Fatalf("pre-fill boundary miscalculated: size=%d len1=%d len2=%d max=%d", w.Size(), len(probeLine1), len(probeLine2), cfg.MaxBytes)
	}
	w.afterSwapHook = func() error { return errors.New("simulated post-swap failure") }

	// Read 0 at t=0: admits seq=1 (drains Burst=1), then suppresses 2 more drops in the same batch (pending suppressed=2).
	// Read 1 at t=+1s: admits seq=2 (carrying suppressed=2!) which triggers RENAME_SWAP + post-swap hook fault!
	var batch0 []byte
	batch0 = append(batch0, buildBPFFrame(1797610000, 1000, uint32(len(pkt)), uint32(len(pkt)), 18, pkt, true)...)
	batch0 = append(batch0, buildBPFFrame(1797610000, 2000, uint32(len(pkt)), uint32(len(pkt)), 18, pkt, true)...)
	batch0 = append(batch0, buildBPFFrame(1797610000, 3000, uint32(len(pkt)), uint32(len(pkt)), 18, pkt, false)...)

	var clockMu sync.Mutex
	cur := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	reader := &fakeBPFReader{
		bufSize:  4096,
		reads:    [][]byte{batch0, frame},
		statsSeq: []BPFStats{{Recv: 4, Drop: 0}, {Recv: 4, Drop: 0}},
		onRead: func(call int) {
			if call == 1 {
				clockMu.Lock()
				cur = cur.Add(1 * time.Second)
				clockMu.Unlock()
			}
		},
	}

	runCtx, runCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer runCancel()
	err = Run(runCtx, cfg, reader, w, nowFn)
	if ErrorCodeOf(err) != CodeStorageError {
		t.Fatalf("expected CodeStorageError after post-swap fault, got %v", err)
	}

	// Verify the published trigger record on disk in gen=2 carried suppressed=2 and seq=2!
	actRaw, err := os.ReadFile(filepath.Join(dir, ActiveLogName))
	if err != nil {
		t.Fatalf("read active gen2: %v", err)
	}
	var publishedRec DropRecord
	if err := json.Unmarshal(bytes.TrimSpace(actRaw), &publishedRec); err != nil {
		t.Fatalf("unmarshal published gen2 record: %v", err)
	}
	if publishedRec.Gen != 2 || publishedRec.Seq != 2 || publishedRec.Suppressed != 2 {
		t.Fatalf("published gen2 record mismatch: %+v", publishedRec)
	}

	rawHealth, err := os.ReadFile(filepath.Join(dir, HealthFileName))
	if err != nil {
		t.Fatalf("read health: %v", err)
	}
	var health HealthSnapshot
	if err := json.Unmarshal(rawHealth, &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if health.State != "error" || health.ActiveGen != 2 || health.ActiveSeq != 2 || health.EmittedTotal != 2 || health.SuppressedIface != 2 {
		t.Fatalf("post-swap health accounting mismatch: %+v", health)
	}

	// Direct observable limiter-state check on post-swap fault:
	// After Append returns published=true, committing res MUST drain token and clear pending suppressed to 0!
	dir2 := makeTrustedTestDir(t)
	w2, err := OpenRotatingWriter(StorageConfig{OutDir: dir2, Group: "", MaxBytes: MinMaxBytes})
	if err != nil {
		t.Fatalf("open w2: %v", err)
	}
	defer w2.Close()
	for {
		ln := makeTestDropLine(t, "pflog-lim", 1, 1, "utun233")
		if w2.WillRotate(len(ln)) {
			break
		}
		if _, _, err := w2.Append(ln, 1); err != nil {
			t.Fatalf("fill w2: %v", err)
		}
	}
	w2.afterSwapHook = func() error { return errors.New("post-swap fault") }
	rl := NewRateLimiter(cfg)
	t0 := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	rl.Reserve("utun233", t0).Commit()
	if rl.Reserve("utun233", t0).Admitted {
		t.Fatalf("expected suppression at t0")
	}
	t1 := t0.Add(1 * time.Second)
	res := rl.Reserve("utun233", t1)
	if !res.Admitted || res.Suppressed != 1 {
		t.Fatalf("expected admitted with suppressed=1, got %+v", res)
	}
	pub, _, aErr := w2.Append(makeTestDropLine(t, "pflog-lim", 2, 1, "utun233"), 2)
	if !pub || aErr == nil {
		t.Fatalf("expected published=true + err, got pub=%v err=%v", pub, aErr)
	}
	if pub {
		res.Commit()
	}
	// Observable proof that Commit took effect:
	// (a) another Reserve at t1 is denied (token was consumed);
	// (b) Reserve at t1+1s has Suppressed==1 (only the single denied call above, NOT the committed pre-swap suppression!).
	if rl.Reserve("utun233", t1).Admitted {
		t.Fatalf("expected committed token to be consumed at t1")
	}
	resNext := rl.Reserve("utun233", t1.Add(1*time.Second))
	if !resNext.Admitted || resNext.Suppressed != 1 {
		t.Fatalf("expected cleared prior suppression (only 1 new suppression), got %+v", resNext)
	}
}
