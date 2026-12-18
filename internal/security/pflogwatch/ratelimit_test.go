package pflogwatch

import (
	"fmt"
	"testing"
	"time"
)

func TestRateLimiterTwoClassAntiStarvation60s(t *testing.T) {
	cfg := DefaultConfig()
	rl := NewRateLimiter(cfg)
	base := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	var tunAdmitted, otherAdmitted int
	// Simulate 60 seconds of a 50-interface non-tunnel flood while utun233 drops
	// 15 packets/sec (within its reserved 20 rec/s class budget).
	for sec := 0; sec < 60; sec++ {
		now := base.Add(time.Duration(sec) * time.Second)
		for i := 0; i < 50; i++ {
			iface := fmt.Sprintf("en%d", i)
			for k := 0; k < 5; k++ {
				if res := rl.Reserve(iface, now); res.Admitted {
					res.Commit()
					otherAdmitted++
				}
			}
		}
		for k := 0; k < 15; k++ {
			if res := rl.Reserve("utun233", now); res.Admitted {
				res.Commit()
				tunAdmitted++
			}
		}
	}

	// utun233 must have 100% admission (60 * 15 = 900) despite the 15,000-pkt non-tunnel flood!
	if tunAdmitted != 900 {
		t.Fatalf("utun233 was starved by non-tunnel flood: got %d, want 900", tunAdmitted)
	}
	if otherAdmitted == 0 {
		t.Fatalf("expected non-zero other-class admissions")
	}
	supIface, supOverflow := rl.SuppressionTotals()
	if supIface == 0 || supOverflow == 0 {
		t.Fatalf("expected both per-iface and overflow suppressions during 50-iface flood, got iface=%d overflow=%d", supIface, supOverflow)
	}
}

func TestRateLimiterOverflowIsolationTwoPhaseCommitAndRollback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TunRatePerSec = 5
	cfg.TunBurst = 2
	cfg.OtherRatePerSec = 5
	cfg.OtherBurst = 2
	cfg.RatePerSec = 1
	cfg.Burst = 1
	rl := NewRateLimiter(cfg)
	base := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	// 1. Two-phase Commit: if caller does NOT commit (write failed), tokens & pending suppressed stay intact!
	r1 := rl.Reserve("utun233", base)
	if !r1.Admitted || r1.Suppressed != 0 {
		t.Fatalf("initial reserve mismatch: %+v", r1)
	}
	r1.Commit()
	// Exhaust burst -> suppress twice.
	if r := rl.Reserve("utun233", base); r.Admitted {
		t.Fatalf("expected suppression after burst exhausted")
	}
	if r := rl.Reserve("utun233", base); r.Admitted {
		t.Fatalf("expected second suppression")
	}
	// Advance 1s -> admit with Suppressed=2, do NOT commit (simulate failed Append).
	t1 := base.Add(1 * time.Second)
	rUncommitted := rl.Reserve("utun233", t1)
	if !rUncommitted.Admitted || rUncommitted.Suppressed != 2 {
		t.Fatalf("expected Admitted=true Suppressed=2, got %+v", rUncommitted)
	}
	// Retry without having committed: MUST still see Suppressed=2 and be admitted!
	rRetry := rl.Reserve("utun233", t1)
	if !rRetry.Admitted || rRetry.Suppressed != 2 {
		t.Fatalf("uncommitted reservation lost pending suppressed count: got %+v", rRetry)
	}
	rRetry.Commit()

	// 2. Monotonic high-water mark against clock rollback (1s, 0s, 1s, 0s, 1s -> admits 1, not 3).
	rl2 := NewRateLimiter(cfg)
	// Drain initial burst at t=0.
	rl2.Reserve("utun0", base).Commit()
	seq := []time.Duration{1 * time.Second, 0, 1 * time.Second, 0, 1 * time.Second}
	admitted := 0
	for _, d := range seq {
		if r := rl2.Reserve("utun0", base.Add(d)); r.Admitted {
			r.Commit()
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("clock rollback allowed double refill: admitted=%d, want 1", admitted)
	}

	// 3. Overflow isolation: filling all 48 tracked non-tunnel slots + literal "_overflow" iface name.
	rl3 := NewRateLimiter(cfg)
	// Reserve literal "_overflow" first so it occupies a tracked slot, then fill remaining 47 slots.
	if r := rl3.Reserve("_overflow", base); !r.Admitted {
		t.Fatalf("expected _overflow to be tracked normally")
	} else {
		r.Commit()
	}
	for i := 0; i < MaxTrackedOtherIfaces-1; i++ {
		rl3.Reserve(fmt.Sprintf("en%d", i), base)
	}
	// Now 49th interface hits dedicated struct overflow bucket (separate from tracked "_overflow").
	tLater := base.Add(10 * time.Second)
	// First overflow packet admitted (Suppressed MUST be 0 on overflow).
	rOv1 := rl3.Reserve("bridge99", tLater)
	if !rOv1.Admitted || rOv1.Suppressed != 0 {
		t.Fatalf("first overflow packet mismatch: %+v", rOv1)
	}
	rOv1.Commit()
	// Second overflow packet at same timestamp suppressed into suppressedOverflow.
	if r := rl3.Reserve("bridge100", tLater); r.Admitted {
		t.Fatalf("expected second overflow packet suppressed")
	}
	// Next admitted overflow packet MUST still carry Suppressed=0 (never leaks aggregate overflow to one iface).
	rOv2 := rl3.Reserve("bridge101", tLater.Add(2*time.Second))
	if !rOv2.Admitted || rOv2.Suppressed != 0 {
		t.Fatalf("overflow record leaked aggregate suppression: %+v", rOv2)
	}
	rOv2.Commit()
	_, ovTotal := rl3.SuppressionTotals()
	if ovTotal != 1 {
		t.Fatalf("expected suppressedOverflow=1, got %d", ovTotal)
	}
}
