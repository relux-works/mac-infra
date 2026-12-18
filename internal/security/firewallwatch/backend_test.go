package firewallwatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The standard subprocess-test pattern enters before the testing flag parser.
func init() {
	if os.Getenv("FW_WATCH_HELPER") != "1" {
		return
	}
	socket := ""
	model := ""
	for i, a := range os.Args {
		if i+1 < len(os.Args) {
			if a == "--host" {
				socket = os.Args[i+1]
			}
			if a == "-m" {
				model = os.Args[i+1]
			}
		}
	}
	data, e := os.ReadFile(model)
	if e != nil {
		os.Exit(12)
	}
	dir := filepath.Dir(socket)
	if os.WriteFile(filepath.Join(dir, "model.loaded"), data, 0600) != nil {
		os.Exit(13)
	}
	l, e := net.Listen("unix", socket)
	if e != nil {
		os.Exit(14)
	}
	if publishFixturePID(filepath.Join(dir, "child.pid"), os.Getpid()) != nil {
		os.Exit(15)
	}
	_ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			if _, e := os.Stat(filepath.Join(dir, "hold")); e == nil {
				w.WriteHeader(503)
			}
			return
		}
		embeddingHandler(w, r)
	}))
	os.Exit(0)
}
func fixtureBackend(t *testing.T) Config {
	t.Helper()
	c := testConfig(t)
	if e := safeDir(c.StateDir); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(c.Model, []byte("model"), 0600); e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256([]byte("model"))
	c.ModelSHA256 = hex.EncodeToString(h[:])
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	c.LlamaServer = filepath.Join(filepath.Dir(c.Model), "server")
	// The fixture alone supplies a marker; production backendCommand inherits nothing.
	script := fmt.Sprintf("#!/bin/sh\nFW_WATCH_HELPER=1 exec '%s' \"$@\"\n", strings.ReplaceAll(binary, "'", "'\\''"))
	if e = os.WriteFile(c.LlamaServer, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	pool := `{"id":"one","app":"near","kind":"outbound","verdict":"allow","signer":"dev","remote":"internet","label":"noise"}` + "\n"
	if e = os.WriteFile(c.LabelledPool, []byte(pool), 0600); e != nil {
		t.Fatal(e)
	}
	return c
}

// publishFixturePID makes the fixture's PID visible only once it is complete:
// it writes a temporary file in the same directory and renames it into place.
// A direct os.WriteFile creates the file empty before writing it, so waitPID
// could read and reject empty contents (BUG-261029-2s0frz).
func publishFixturePID(path string, pid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".child.pid.*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(strconv.Itoa(pid))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// BUG-261029-2s0frz witness: a reader polling during publication never sees incomplete PID contents
// (with a direct os.WriteFile, about a third of 500 rounds did) and no temporary file is left behind.
func TestFixturePIDPublishIsAtomic(t *testing.T) {
	const rounds = 500
	incomplete := 0
	for range rounds {
		path := filepath.Join(t.TempDir(), "child.pid")
		contents, err := pollFixturePIDPublication(path, func() error { return publishFixturePID(path, 4242424) }, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if contents != "4242424" {
			incomplete++
		}
		if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".child.pid.*")); len(matches) != 0 {
			t.Fatalf("temporary PID files left behind: %v", matches)
		}
	}
	if incomplete != 0 {
		t.Fatalf("reader saw incomplete PID contents in %d of %d rounds", incomplete, rounds)
	}
}

// A publication that fails without creating the file is reported promptly, not polled for forever.
func TestFixturePIDPublishFailureIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-parent", "child.pid")
	start := time.Now()
	if _, err := pollFixturePIDPublication(path, func() error { return publishFixturePID(path, 4242424) }, 5*time.Second); err == nil {
		t.Fatal("publication into a missing directory was not reported as an error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("publication error took %s to report", elapsed)
	}
}

// A publisher that makes the file visible but then stalls is bounded by the round deadline too.
func TestFixturePIDPublishStallAfterVisibilityIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "child.pid")
	start := time.Now()
	_, err := pollFixturePIDPublication(path, func() error {
		if err := publishFixturePID(path, 4242424); err != nil {
			return err
		}
		time.Sleep(time.Second)
		return nil
	}, 50*time.Millisecond)
	if err == nil {
		t.Fatal("a stalled publisher was accepted")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("stalled publisher held the poller for %s", elapsed)
	}
}

// pollFixturePIDPublication runs publish while polling path as waitPID does, and returns the first
// contents the reader saw once publish has returned. It fails on a publication error, an unexpected
// read error, a missing file after publication, or publish not finishing within limit.
func pollFixturePIDPublication(path string, publish func() error, limit time.Duration) (string, error) {
	done := make(chan error, 1)
	go func() { done <- publish() }()
	deadline := time.After(limit)
	published := false
	for {
		b, err := os.ReadFile(path)
		if err == nil {
			if !published {
				select {
				case perr := <-done:
					if perr != nil {
						return "", perr
					}
				case <-deadline:
					return "", fmt.Errorf("publisher of %s did not return within %s", path, limit)
				}
			}
			return string(b), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		if published {
			return "", fmt.Errorf("publication returned but %s is missing", path)
		}
		select {
		case perr := <-done:
			if perr != nil {
				return "", perr
			}
			published = true
		case <-deadline:
			return "", fmt.Errorf("%s not visible after %s", path, limit)
		default:
		}
	}
}

func waitPID(t *testing.T, dir string) int {
	t.Helper()
	// An upper bound only: a freshly built fixture binary can take seconds to exec
	// while macOS scans it under a fully parallel `go test ./...`.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		b, e := os.ReadFile(filepath.Join(dir, "child.pid"))
		if e == nil {
			pid, e := strconv.Atoi(string(b))
			if e != nil {
				t.Fatal(e)
			}
			return pid
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("fixture never acknowledged startup")
	return 0
}
func assertReaped(t *testing.T, pid int) {
	t.Helper()
	if e := syscall.Kill(pid, 0); !errors.Is(e, syscall.ESRCH) {
		t.Fatalf("child %d not reaped: %v", pid, e)
	}
}

// Acknowledged, live fixture cancellation returns context.Canceled and reaps its exact PID.
func TestBackendStartupCancellation(t *testing.T) {
	c := fixtureBackend(t)
	c.ClassifierTimeout = "60s" // must outlast waitPID so cancellation, not the deadline, ends startup
	if e := os.WriteFile(filepath.Join(c.StateDir, "hold"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		b, e := StartBackend(ctx, c)
		if b != nil {
			b.Stop()
		}
		result <- e
	}()
	pid := waitPID(t, c.StateDir)
	if e := syscall.Kill(pid, 0); e != nil {
		t.Fatal("fixture already gone", e)
	}
	cancel()
	select {
	case e := <-result:
		if !errors.Is(e, context.Canceled) {
			t.Fatalf("wrong cancellation outcome: %v", e)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("cancel did not stop backend")
	}
	assertReaped(t, pid)
}

// Genuine child-owned UNIX service loads fd 3, reaches healthy, and is reaped after readiness; exit cannot be adopted away.
func TestBackendChildIdentityAndExit(t *testing.T) {
	c := fixtureBackend(t)
	c.ClassifierTimeout = "60s"
	b, e := StartBackend(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Stop()
	t.Cleanup(func() {
		select {
		case <-b.done:
		default:
			p, _ := os.FindProcess(b.pid)
			_ = p.Kill()
			<-b.done
		}
	})
	pid := waitPID(t, c.StateDir)
	if pid != b.pid {
		t.Fatal(pid, b.pid)
	}
	loaded, e := os.ReadFile(filepath.Join(c.StateDir, "model.loaded"))
	if e != nil || string(loaded) != "model" {
		t.Fatal("fd3 load", string(loaded), e)
	}
	cl, e := NewClassifier(c)
	if e != nil {
		t.Fatal(e)
	}
	cl.BindBackend(b)
	if e = cl.Init(context.Background()); e != nil {
		t.Fatal(e)
	}
	if !cl.CheckHealth(context.Background()) || cl.Classify(context.Background(), unmatched("near")).Label != "noise" {
		t.Fatal("healthy child rejected")
	}
	b.Stop()
	assertReaped(t, pid)
	if cl.Healthy() || cl.CheckHealth(context.Background()) || cl.Init(context.Background()) == nil {
		t.Fatal("dead child accepted")
	}
	// Even an answering replacement at the identical socket cannot revive this binding.
	if e = prepareSocket(c.SocketPath()); e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("unix", c.SocketPath())
	if e != nil {
		t.Fatal(e)
	}
	server := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(embeddingHandler)}}
	server.Start()
	defer server.Close()
	d := cl.Classify(context.Background(), unmatched("near"))
	// Explicit Stop remains shutdown even if a replacement answers its socket.
	if d.Label != "digest" || d.Reason != "backend_shutdown" {
		t.Fatal(d)
	}
}

// An answering goroutine listener has this process's PID, not the expected child's; no HTTP item bytes are sent.
func TestBackendRejectsPeerMismatch(t *testing.T) {
	c := testConfig(t)
	if e := safeDir(c.StateDir); e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("unix", c.SocketPath())
	if e != nil {
		t.Fatal(e)
	}
	called := make(chan struct{}, 1)
	server := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called <- struct{}{}; embeddingHandler(w, r) })}}
	server.Start()
	defer server.Close()
	b := &Backend{pid: os.Getpid() + 100000, socket: c.SocketPath(), done: make(chan struct{})}
	client := backendClient(b, time.Second)
	r, e := client.Get(c.Backend() + "/health")
	if e == nil {
		r.Body.Close()
		t.Fatal("mismatched PID accepted")
	}
	if !strings.Contains(e.Error(), "peer PID mismatch") {
		t.Fatal(e)
	}
	select {
	case <-called:
		t.Fatal("HTTP leaked to wrong peer")
	default:
	}
	cl, _ := NewClassifier(c)
	cl.BindBackend(b)
	cl.pool = []Item{{ID: "n", Label: "noise"}}
	cl.vectors = [][]float64{{1, 0}}
	if d := cl.Classify(context.Background(), unmatched("near")); d.Reason != "classifier_unavailable" {
		t.Fatal(d)
	}
}

// Unsafe stale objects and live sockets stay untouched; only an owned refused socket is removed.
func TestBackendStaleSocket(t *testing.T) {
	for _, kind := range []string{"file", "symlink", "live", "stale"} {
		t.Run(kind, func(t *testing.T) {
			c := testConfig(t)
			if e := safeDir(c.StateDir); e != nil {
				t.Fatal(e)
			}
			p := c.SocketPath()
			switch kind {
			case "file":
				_ = os.WriteFile(p, []byte("keep"), 0600)
			case "symlink":
				_ = os.Symlink(c.Model, p)
			default:
				l, e := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
				if e != nil {
					t.Fatal(e)
				}
				l.SetUnlinkOnClose(false)
				defer l.Close()
				if kind == "stale" {
					l.Close()
				}
			}
			e := prepareSocket(p)
			if kind == "stale" {
				if e != nil {
					t.Fatal(e)
				}
				if _, e = os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("not removed", e)
				}
			} else {
				if e == nil {
					t.Fatal("unsafe socket accepted")
				}
				if _, e = os.Lstat(p); e != nil {
					t.Fatal("object removed", e)
				}
			}
		})
	}
}

// Special files, symlinks, writable models and capped sizes fail promptly; valid regular model passes.
func TestModelFilePolicy(t *testing.T) {
	for _, kind := range []string{"fifo", "device", "symlink", "writable", "oversize", "valid"} {
		t.Run(kind, func(t *testing.T) {
			c := fixtureBackend(t)
			switch kind {
			case "fifo":
				_ = os.Remove(c.Model)
				if e := unix.Mkfifo(c.Model, 0600); e != nil {
					t.Fatal(e)
				}
			case "device":
				c.Model = "/dev/zero"
			case "symlink":
				target := c.Model + ".target"
				_ = os.Rename(c.Model, target)
				_ = os.Symlink(target, c.Model)
			case "writable":
				_ = os.Chmod(c.Model, 0620)
			case "oversize":
				c.MaxModelBytes = 4
			}
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			f, e := checkModel(ctx, c)
			if f != nil {
				f.Close()
			}
			if time.Since(start) > time.Second {
				t.Fatal("not prompt")
			}
			if (e == nil) != (kind == "valid") {
				t.Fatalf("%s: %v", kind, e)
			}
		})
	}
}

// Cancellation and the overall deadline interrupt a multi-chunk model hash, without starting a child.
func TestModelHashCancellation(t *testing.T) {
	c := testConfig(t)
	c.MaxModelBytes = 1 << 30
	f, e := os.Create(c.Model)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(512 << 20); e != nil {
		t.Fatal(e)
	}
	f.Close()
	for _, kind := range []string{"cancel", "deadline"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			var want error = context.Canceled
			if kind == "deadline" {
				ctx, cancel = context.WithTimeout(context.Background(), time.Millisecond)
				want = context.DeadlineExceeded
			} else {
				go func() { time.Sleep(time.Millisecond); cancel() }()
			}
			defer cancel()
			start := time.Now()
			f, e := checkModel(ctx, c)
			if f != nil {
				f.Close()
			}
			if !errors.Is(e, want) || time.Since(start) > time.Second {
				t.Fatal("hash did not respect context", e)
			}
		})
	}
}

// The checked descriptor, even after path replacement, is the file inherited by the fake child.
func TestModelSameDescriptor(t *testing.T) {
	c := fixtureBackend(t)
	f, e := checkModel(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = os.Rename(c.Model, c.Model+".old"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(c.Model, []byte("replacement"), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := backendCommand(context.Background(), c, f)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	_ = waitPID(t, c.StateDir)
	loaded, e := os.ReadFile(filepath.Join(c.StateDir, "model.loaded"))
	if e != nil || string(loaded) != "model" {
		t.Fatal("unchecked replacement loaded", string(loaded), e)
	}
}

// backendCommand always pins explicit bounded context, batch, micro-batch, and
// single-slot flags and never inherits LLAMA_ARG_* overrides.
func TestBackendCommandBoundsLlamaServerResources(t *testing.T) {
	t.Setenv("LLAMA_ARG_CTX_SIZE", "32768")
	t.Setenv("LLAMA_ARG_N_PARALLEL", "8")
	t.Setenv("LLAMA_ARG_BATCH", "8192")
	c := testConfig(t)
	f, e := os.Create(c.Model)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()

	cmd := backendCommand(context.Background(), c, f)
	if cmd.Env == nil || len(cmd.Env) != 0 {
		t.Fatalf("backendCommand must pass non-nil empty env, got %#v", cmd.Env)
	}
	flagVals := map[string]string{}
	hasOffline := false
	for i := 1; i < len(cmd.Args); i++ {
		if cmd.Args[i] == "--offline" {
			hasOffline = true
			continue
		}
		if strings.HasPrefix(cmd.Args[i], "-") && i+1 < len(cmd.Args) && !strings.HasPrefix(cmd.Args[i+1], "-") {
			flagVals[cmd.Args[i]] = cmd.Args[i+1]
			i++
		}
	}
	if !hasOffline {
		t.Fatalf("missing --offline in %q", cmd.Args)
	}
	for flag, want := range map[string]string{
		"--host":        c.SocketPath(),
		"--pooling":     "last",
		"--ctx-size":    "2048",
		"--batch-size":  "2048",
		"--ubatch-size": "512",
		"--parallel":    "1",
		"-m":            "/dev/fd/3",
	} {
		got, ok := flagVals[flag]
		if !ok || got != want {
			t.Fatalf("backendCommand flag %s=%q (present=%t), want %q (argv=%q)", flag, got, ok, want, cmd.Args)
		}
	}
	// Negative bounds: ctx/batch/ubatch/parallel must be strictly positive bounded integers (never 0 or -1).
	for _, flag := range []string{"--ctx-size", "--batch-size", "--ubatch-size", "--parallel"} {
		n, err := strconv.Atoi(flagVals[flag])
		if err != nil || n <= 0 {
			t.Fatalf("backendCommand %s=%q must be a positive bounded integer", flag, flagVals[flag])
		}
	}
	ctxN, _ := strconv.Atoi(flagVals["--ctx-size"])
	batchN, _ := strconv.Atoi(flagVals["--batch-size"])
	ubatchN, _ := strconv.Atoi(flagVals["--ubatch-size"])
	if ctxN > 4096 || batchN > ctxN || ubatchN > batchN {
		t.Fatalf("unexpected llama-server resource bounds: ctx=%d batch=%d ubatch=%d", ctxN, batchN, ubatchN)
	}
}

// LaunchAgent template and firewall reference doc must specify ProcessType=Standard
// (never Background, which starves macOS 27.3 MTLCompilerScheduler QoS).
func TestFirewallWatchLaunchAgentTemplateAndDocs(t *testing.T) {
	plistPath := filepath.Join("..", "..", "..", "agents", "skills", "mac-infra", "assets", "works.relux.mac-firewall-watch.plist")
	docPath := filepath.Join("..", "..", "..", "agents", "skills", "mac-infra", "references", "firewall.md")

	plistBytes, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("read plist template: %v", err)
	}
	plistText := string(plistBytes)
	if strings.Contains(plistText, "<string>Background</string>") {
		t.Fatalf("plist template must not use ProcessType=Background:\n%s", plistText)
	}
	if !strings.Contains(plistText, "MTLCompilerScheduler") || !strings.Contains(plistText, "27.3") {
		t.Fatalf("plist template must document macOS 27.3 MTLCompilerScheduler QoS starvation:\n%s", plistText)
	}

	// Parse top-level plist <dict> key/string pairs strictly with encoding/xml.
	dec := xml.NewDecoder(strings.NewReader(plistText))
	dictVals := map[string]string{}
	inDict := false
	pendingKey := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("invalid XML in plist template: %v", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "dict":
			inDict = true
		case "key":
			if !inDict {
				continue
			}
			var k string
			if err := dec.DecodeElement(&k, &se); err != nil {
				t.Fatalf("decode plist key: %v", err)
			}
			pendingKey = k
		case "string":
			if inDict && pendingKey != "" {
				var v string
				if err := dec.DecodeElement(&v, &se); err != nil {
					t.Fatalf("decode plist string for %s: %v", pendingKey, err)
				}
				dictVals[pendingKey] = v
				pendingKey = ""
			}
		default:
			if inDict && pendingKey != "" && se.Name.Local != "plist" {
				pendingKey = ""
			}
		}
	}
	if dictVals["Label"] != "works.relux.mac-firewall-watch" {
		t.Fatalf("plist Label=%q, want works.relux.mac-firewall-watch", dictVals["Label"])
	}
	if dictVals["ProcessType"] != "Standard" {
		t.Fatalf("plist ProcessType=%q, want Standard", dictVals["ProcessType"])
	}

	// Verify native Apple plist syntax via plutil -lint when present on macOS.
	if plutil, err := exec.LookPath("plutil"); err == nil {
		out, err := exec.Command(plutil, "-lint", plistPath).CombinedOutput()
		if err != nil {
			t.Fatalf("plutil -lint %s failed: %v (%s)", plistPath, err, strings.TrimSpace(string(out)))
		}
	}

	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read firewall.md: %v", err)
	}
	docText := string(docBytes)
	if !strings.Contains(docText, "with `ProcessType=Standard`") {
		t.Fatalf("firewall.md must document ProcessType=Standard for the example LaunchAgent")
	}
	if strings.Contains(docText, "with `ProcessType=Background`") {
		t.Fatalf("firewall.md must not prescribe ProcessType=Background for the example LaunchAgent")
	}
	if !strings.Contains(docText, "MTLCompilerScheduler") || !strings.Contains(docText, "--ctx-size 2048") {
		t.Fatalf("firewall.md must document MTLCompilerScheduler starvation and bounded --ctx-size 2048")
	}
}
