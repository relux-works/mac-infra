//go:build darwin

package pflogwatch

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"
)

// Run executes the synchronous pflog0 capture -> parse -> two-class rate-limit ->
// atomic JSONL write loop, refreshing coverage health on startup, periodic
// HealthInterval deadlines (checked on BOTH data reads and idle timeouts),
// rotations, fatal errors, and clean shutdown.
func Run(ctx context.Context, cfg Config, reader BPFReader, writer *RotatingWriter, nowFn func() time.Time) error {
	return runWithLimiter(ctx, cfg, reader, writer, nil, nowFn)
}

func runWithLimiter(ctx context.Context, cfg Config, reader BPFReader, writer *RotatingWriter, rl *RateLimiter, nowFn func() time.Time) error {
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	if reader == nil || writer == nil {
		return NewError(CodeInvalidArgs, "reader and writer must be non-nil", nil)
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	bufLen := reader.BufferSize()
	if bufLen < MinBPFBufferSize || bufLen > MaxBPFBufferSize {
		return NewError(CodeBPFError, fmt.Sprintf("invalid BPF buffer size %d", bufLen), nil)
	}

	startNow := nowFn()
	runID, err := GenerateRunID(startNow)
	if err != nil {
		return err
	}

	if rl == nil {
		rl = NewRateLimiter(cfg)
	}
	buf := make([]byte, bufLen)

	var (
		seq          uint64
		emittedTotal uint64
		decodeErrors uint64
		prevStats    BPFStats
		hasPrevStats bool
		bpfStatsOK   bool
		totalRecv    uint64
		totalDrop    uint64
		lastHealthAt = startNow
	)

	pollStats := func() {
		st, err := reader.Stats()
		if err != nil {
			bpfStatsOK = false
			return
		}
		bpfStatsOK = true
		if hasPrevStats {
			// Unsigned 32-bit modulo subtraction safely handles uint32 wraparound.
			totalRecv += uint64(uint32(st.Recv - prevStats.Recv))
			totalDrop += uint64(uint32(st.Drop - prevStats.Drop))
		} else {
			totalRecv += uint64(st.Recv)
			totalDrop += uint64(st.Drop)
			hasPrevStats = true
		}
		prevStats = st
	}

	writeHealth := func(state string, lastErr string, ts time.Time) error {
		pollStats()
		supIface, supOverflow := rl.SuppressionTotals()
		h := HealthSnapshot{
			Schema:             SchemaPFHealthV1,
			RunID:              runID,
			State:              state,
			StartedAt:          startNow.UTC().Format("2006-01-02T15:04:05.000000Z"),
			UpdatedAt:          ts.UTC().Format("2006-01-02T15:04:05.000000Z"),
			Iface:              cfg.Iface,
			ActiveGen:          writer.ActiveGen(),
			ActiveSeq:          seq,
			EmittedTotal:       emittedTotal,
			SuppressedIface:    supIface,
			SuppressedOverflow: supOverflow,
			BPFStatsOK:         bpfStatsOK,
			KernelBPFRecv:      totalRecv,
			KernelBPFDrop:      totalDrop,
			DecodeErrors:       decodeErrors,
			Rotations:          writer.Rotations(),
			LastError:          lastErr,
		}
		if err := writer.WriteHealth(h); err != nil {
			return err
		}
		lastHealthAt = ts
		return nil
	}

	if err := writeHealth("running", "", startNow); err != nil {
		return err
	}

	for {
		if ctx.Err() != nil {
			return writeHealth("stopped", "", nowFn())
		}

		n, readErr := reader.Read(buf)
		iterNow := nowFn()

		if readErr != nil {
			if isInterrupted(readErr) {
				if ctx.Err() != nil {
					return writeHealth("stopped", "", iterNow)
				}
				if iterNow.Sub(lastHealthAt) >= cfg.HealthInterval {
					if hErr := writeHealth("running", "", iterNow); hErr != nil {
						return hErr
					}
				}
				continue
			}
			if ctx.Err() != nil {
				return writeHealth("stopped", "", iterNow)
			}
			err := NewError(CodeBPFError, "BPF read failed", readErr)
			_ = writeHealth("error", err.Error(), iterNow)
			return err
		}

		if n > 0 {
			var fatalErr error
			rotatedInBatch := false

			decErrs := DecodeBPFBuffer(buf[:n], nowFn, MaxBPFSnaplen, func(ts time.Time, tsSource string, pkt []byte) {
				if fatalErr != nil || ctx.Err() != nil {
					return
				}
				rec, keep, pErr := ParsePFLOGPacket(ts, tsSource, pkt)
				if pErr != nil {
					decodeErrors++
					return
				}
				if !keep {
					return
				}

				recNow := nowFn()
				res := rl.Reserve(rec.Iface, recNow)
				if !res.Admitted {
					return
				}

				nextSeq := seq + 1
				rec.RunID = runID
				rec.Seq = nextSeq
				rec.Suppressed = res.Suppressed

				// Determine exact target generation (incrementing if this record will rotate).
				// Marshal once with activeGen, check if rotation is triggered, and if so
				// re-marshal with activeGen+1 so the rotated file carries the new generation ID!
				curGen := writer.ActiveGen()
				rec.Gen = curGen
				line, mErr := marshalRecordLine(rec)
				if mErr != nil {
					fatalErr = mErr
					return
				}
				willRotate := writer.WillRotate(len(line))
				if willRotate {
					if curGen == math.MaxUint64 {
						fatalErr = NewError(CodeStorageError, "generation counter exhausted (MaxUint64)", nil)
						return
					}
					rec.Gen = curGen + 1
					line, mErr = marshalRecordLine(rec)
					if mErr != nil {
						fatalErr = mErr
						return
					}
				}

				published, rotated, wErr := writer.Append(line, rec.Gen)
				if published {
					// Record is ALREADY visible on disk (normal append or post-RENAME_SWAP).
					// Commit limiter suppression and monotonic sequence unconditionally!
					res.Commit()
					seq = nextSeq
					emittedTotal++
					if rotated {
						rotatedInBatch = true
					}
				}
				if wErr != nil {
					fatalErr = wErr
					return
				}
			})
			decodeErrors += decErrs

			if fatalErr != nil {
				_ = writeHealth("error", fatalErr.Error(), nowFn())
				return fatalErr
			}
			if ctx.Err() != nil {
				return writeHealth("stopped", "", nowFn())
			}
			postNow := nowFn()
			if rotatedInBatch || postNow.Sub(lastHealthAt) >= cfg.HealthInterval {
				if hErr := writeHealth("running", "", postNow); hErr != nil {
					return hErr
				}
			}
			continue
		}

		// Idle read timeout (n == 0): check cancellation & periodic health freshness.
		if ctx.Err() != nil {
			return writeHealth("stopped", "", iterNow)
		}
		if iterNow.Sub(lastHealthAt) >= cfg.HealthInterval {
			if hErr := writeHealth("running", "", iterNow); hErr != nil {
				return hErr
			}
		}
	}
}

func marshalRecordLine(rec DropRecord) ([]byte, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, NewError(CodeStorageError, "marshal drop record", err)
	}
	b = append(b, '\n')
	if len(b) > MaxRecordBytes {
		return nil, NewError(CodeStorageError, fmt.Sprintf("serialized record size %d exceeds %d byte cap", len(b), MaxRecordBytes), nil)
	}
	return b, nil
}
