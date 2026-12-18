package pflogwatch

import (
	"math"
	"strings"
	"time"
)

type tokenBucket struct {
	rate      float64
	burst     float64
	tokens    float64
	hwm       time.Time
	hasHWM    bool
	suppressed uint64
}

func newTokenBucket(rate float64, burst int) *tokenBucket {
	b := float64(burst)
	return &tokenBucket{
		rate:   rate,
		burst:  b,
		tokens: b,
	}
}

// refill advances tokens strictly monotonically using a non-decreasing
// high-water mark so clock rollbacks never double-refill the same interval.
func (b *tokenBucket) refill(now time.Time) {
	if !b.hasHWM {
		b.hwm = now
		b.hasHWM = true
		return
	}
	if !now.After(b.hwm) {
		return
	}
	dt := now.Sub(b.hwm).Seconds()
	b.hwm = now
	if dt <= 0 || math.IsNaN(dt) || math.IsInf(dt, 0) {
		return
	}
	b.tokens += dt * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
}

func satInc(v *uint64) {
	if *v < math.MaxUint64 {
		*v++
	}
}

type classLimiter struct {
	classBucket *tokenBucket
	ifaceRate   float64
	ifaceBurst  int
	maxTracked  int
	tracked     map[string]*tokenBucket
	// overflow lives in a dedicated struct field (never a map key) to prevent
	// collisions with literal interface names and keep aggregate counts separate.
	overflow *tokenBucket
}

func newClassLimiter(classRate float64, classBurst int, ifaceRate float64, ifaceBurst int, maxTracked int) *classLimiter {
	if ifaceRate > classRate {
		ifaceRate = classRate
	}
	if ifaceBurst > classBurst {
		ifaceBurst = classBurst
	}
	return &classLimiter{
		classBucket: newTokenBucket(classRate, classBurst),
		ifaceRate:   ifaceRate,
		ifaceBurst:  ifaceBurst,
		maxTracked:  maxTracked,
		tracked:     make(map[string]*tokenBucket, maxTracked),
		overflow:    newTokenBucket(ifaceRate, ifaceBurst),
	}
}

// RateLimiter enforces two completely partitioned traffic classes (utun* vs other)
// so flooding non-tunnel interfaces can never starve tunnel drop telemetry.
type RateLimiter struct {
	tun                *classLimiter
	other              *classLimiter
	suppressedIface    uint64
	suppressedOverflow uint64
}

func NewRateLimiter(cfg Config) *RateLimiter {
	return &RateLimiter{
		tun:   newClassLimiter(cfg.TunRatePerSec, cfg.TunBurst, cfg.RatePerSec, cfg.Burst, MaxTrackedTunIfaces),
		other: newClassLimiter(cfg.OtherRatePerSec, cfg.OtherBurst, cfg.RatePerSec, cfg.Burst, MaxTrackedOtherIfaces),
	}
}

func isTunnelIface(iface string) bool {
	return strings.HasPrefix(iface, "utun")
}

// Reservation represents a two-phase admission check. Call Commit() ONLY after
// the serialized record has actually been published to disk; otherwise pending
// per-interface suppression counts remain intact for the next successful write.
type Reservation struct {
	Admitted   bool
	Suppressed uint64
	commit     func()
}

func (r Reservation) Commit() {
	if r.commit != nil {
		r.commit()
	}
}

func (rl *RateLimiter) Reserve(iface string, now time.Time) Reservation {
	cl := rl.other
	if isTunnelIface(iface) {
		cl = rl.tun
	}

	cl.classBucket.refill(now)

	ib, isTracked := cl.tracked[iface]
	if !isTracked && len(cl.tracked) < cl.maxTracked {
		ib = newTokenBucket(cl.ifaceRate, cl.ifaceBurst)
		cl.tracked[iface] = ib
		isTracked = true
	}

	if !isTracked {
		cl.overflow.refill(now)
		if cl.classBucket.tokens < 1.0 || cl.overflow.tokens < 1.0 {
			satInc(&rl.suppressedOverflow)
			return Reservation{Admitted: false}
		}
		// Never attach aggregate overflow suppression to an individual interface record.
		return Reservation{
			Admitted:   true,
			Suppressed: 0,
			commit: func() {
				cl.classBucket.tokens -= 1.0
				cl.overflow.tokens -= 1.0
			},
		}
	}

	ib.refill(now)
	if cl.classBucket.tokens < 1.0 || ib.tokens < 1.0 {
		satInc(&ib.suppressed)
		satInc(&rl.suppressedIface)
		return Reservation{Admitted: false}
	}

	pending := ib.suppressed
	return Reservation{
		Admitted:   true,
		Suppressed: pending,
		commit: func() {
			cl.classBucket.tokens -= 1.0
			ib.tokens -= 1.0
			ib.suppressed = 0
		},
	}
}

func (rl *RateLimiter) SuppressionTotals() (perIface uint64, overflow uint64) {
	return rl.suppressedIface, rl.suppressedOverflow
}
