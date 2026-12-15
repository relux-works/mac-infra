package cameracapture

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

var hookEnvAllowlist = map[string]bool{
	"PATH":   true,
	"HOME":   true,
	"TMPDIR": true,
	"LANG":   true,
	"LC_ALL": true,
}

// BuildSanitizedEnv constructs an explicitly non-nil environment slice
// containing ONLY the 5 allowed variables (PATH, HOME, TMPDIR, LANG, LC_ALL).
// Passing nil parent reads os.Environ(). Because the returned slice is always
// non-nil, exec.Cmd.Env will never silently inherit the parent environment.
func BuildSanitizedEnv(parent []string) []string {
	if parent == nil {
		parent = os.Environ()
	}
	out := make([]string, 0, len(hookEnvAllowlist))
	seen := make(map[string]bool, len(hookEnvAllowlist))
	for _, entry := range parent {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		key := entry[:idx]
		if !hookEnvAllowlist[key] || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, entry)
	}
	return out
}

// MarshalFrameEventLine encodes ev as exactly one compact LF-terminated JSON line.
func MarshalFrameEventLine(ev FrameEvent) ([]byte, error) {
	ev.Schema = SchemaFrame
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

type HookStatsCallback func(invocations, failures, overruns int64)

// HookWorker enforces at most 1 hook process in flight plus 1 coalesced latest
// pending event, bounded by both HookConfig.Timeout and remaining series lifetime.
type HookWorker struct {
	cfg      HookConfig
	lifeCtx  context.Context
	deadline time.Time
	onStats  HookStatsCallback

	mu      sync.Mutex
	pending *FrameEvent
	closed  bool
	notify  chan struct{}
	wg      sync.WaitGroup
}

func NewHookWorker(lifeCtx context.Context, cfg HookConfig, deadline time.Time, onStats HookStatsCallback) *HookWorker {
	w := &HookWorker{
		cfg:      cfg,
		lifeCtx:  lifeCtx,
		deadline: deadline,
		onStats:  onStats,
		notify:   make(chan struct{}, 1),
	}
	if cfg.Path != "" {
		w.wg.Add(1)
		go w.loop()
	}
	return w
}

// Enqueue submits ev to the single pending slot. If a prior pending event has
// not yet started, it is replaced (coalesce-to-latest) and hook_overruns is
// incremented via onStats. Returns false if the worker has been closed or has no hook path.
func (w *HookWorker) Enqueue(ev FrameEvent) bool {
	enqueued, overrun := w.EnqueueAndReport(ev)
	if overrun && w.onStats != nil {
		w.onStats(0, 0, 1)
	}
	return enqueued
}

// EnqueueAndReport submits ev without invoking onStats synchronously, allowing
// callers holding a lifecycle mutex (pubMu) to account for overruns under that
// lock while worker goroutine callbacks acquire the same lock in strict order.
func (w *HookWorker) EnqueueAndReport(ev FrameEvent) (enqueued bool, overrun bool) {
	if w == nil || w.cfg.Path == "" {
		return false, false
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return false, false
	}
	if w.pending != nil {
		overrun = true
	}
	cp := ev
	w.pending = &cp
	w.mu.Unlock()

	select {
	case w.notify <- struct{}{}:
	default:
	}
	return true, overrun
}

// StopAccepting immediately prevents new event admission and drops any
// undispatched pending event WITHOUT blocking on any currently executing hook.
// Safe to call under the supervisor lifecycle mutex before canceling lifeCtx.
func (w *HookWorker) StopAccepting() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.closed = true
	w.pending = nil
	w.mu.Unlock()

	select {
	case w.notify <- struct{}{}:
	default:
	}
}

// Close stops accepting new events, drops any undispatched pending event, and
// waits for any currently executing hook (canceled via lifeCtx) to exit and be reaped.
func (w *HookWorker) Close() {
	if w == nil {
		return
	}
	w.StopAccepting()
	w.wg.Wait()
}

func (w *HookWorker) popNext() (FrameEvent, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.pending == nil {
		return FrameEvent{}, false
	}
	ev := *w.pending
	w.pending = nil
	return ev, true
}

func (w *HookWorker) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

func (w *HookWorker) loop() {
	defer w.wg.Done()
	for {
		ev, ok := w.popNext()
		if !ok {
			if w.isClosed() || w.lifeCtx.Err() != nil {
				return
			}
			select {
			case <-w.notify:
				continue
			case <-w.lifeCtx.Done():
				return
			}
		}
		if w.lifeCtx.Err() != nil {
			return
		}
		timeout := w.cfg.Timeout
		if !w.deadline.IsZero() {
			rem := time.Until(w.deadline)
			if rem <= 0 {
				return
			}
			if rem < timeout {
				timeout = rem
			}
		}
		line, err := MarshalFrameEventLine(ev)
		if err != nil {
			if w.onStats != nil {
				w.onStats(1, 1, 0)
			}
			continue
		}
		runCtx, cancel := context.WithTimeout(w.lifeCtx, timeout)
		res, runErr := RunProcessGroup(runCtx, ProcSpec{
			Path:       w.cfg.Path,
			Args:       w.cfg.Args,
			Env:        BuildSanitizedEnv(nil),
			Stdin:      line,
			MaxStdout:  MaxHookOutputBytes,
			MaxStderr:  MaxHookOutputBytes,
			GraceDelay: 500 * time.Millisecond,
		})
		cancel()

		var failed int64
		if runErr != nil || res.ExitCode != 0 || res.TimedOut || res.Canceled || res.StdinErr != nil || res.ReadErr != nil {
			failed = 1
		}
		if w.onStats != nil {
			w.onStats(1, failed, 0)
		}
	}
}
