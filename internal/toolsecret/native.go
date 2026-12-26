package toolsecret

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const WorkerArgument = "__toolsecret_metadata_worker"
const QueryTimeout = 10 * time.Second
const AuthorizationTimeout = 60 * time.Second

type nativeRequest struct {
	Operation string `json:"operation"`
	Keychain  string `json:"keychain,omitempty"`
	Path      string `json:"path,omitempty"`
	Plan      *Plan  `json:"plan,omitempty"`
	AllowUI   bool   `json:"allow_ui"`
}

type nativeResponse struct {
	Status   int    `json:"status"`
	Message  string `json:"message"`
	Items    []Item `json:"items"`
	Owner    Owner  `json:"owner"`
	Prepared *Item  `json:"prepared"`
}

// Native executes each Security.framework operation in a killable child, rather
// than leaving a goroutine blocked in cgo after a context deadline.
type Native struct{}

func (Native) call(ctx context.Context, req nativeRequest) (nativeResponse, error) {
	timeout := QueryTimeout
	if req.AllowUI {
		timeout = AuthorizationTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var r nativeResponse
	exe, err := os.Executable()
	if err != nil {
		return r, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return r, err
	}
	cmd := exec.CommandContext(ctx, exe, WorkerArgument)
	cmd.Stdin = bytes.NewReader(body)
	// The native child independently checks the original terminal descriptors.
	if req.AllowUI {
		cmd.ExtraFiles = []*os.File{os.Stdin, os.Stdout}
	}
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return r, fmt.Errorf("native %s timed out; mutation outcome may be unknown: %w", req.Operation, ctx.Err())
	}
	if err != nil {
		return r, fmt.Errorf("native %s failed: %w", req.Operation, err)
	}
	if err = json.Unmarshal(out, &r); err != nil {
		return r, fmt.Errorf("invalid metadata worker response: %w", err)
	}
	if r.Status != 0 {
		if r.Status == -4 {
			return r, refuse("spi_unavailable", r.Message)
		}
		return r, fmt.Errorf("%s: %s (OSStatus %d)", req.Operation, r.Message, r.Status)
	}
	return r, nil
}

func (n Native) Startup(ctx context.Context) error {
	_, e := n.call(ctx, nativeRequest{Operation: "startup"})
	return e
}
func (n Native) Inventory(ctx context.Context, k string) ([]Item, error) {
	r, e := n.call(ctx, nativeRequest{Operation: "inventory", Keychain: k})
	return r.Items, e
}
func (n Native) Owner(ctx context.Context, p string) (Owner, error) {
	r, e := n.call(ctx, nativeRequest{Operation: "owner", Path: p})
	return r.Owner, e
}
func (n Native) Apply(ctx context.Context, k string, p Plan, ui bool) error {
	_, e := n.call(ctx, nativeRequest{Operation: "apply", Keychain: k, Plan: &p, AllowUI: ui})
	return e
}

// nativeDispatch is the single native entry; tests replace it to count dispatches.
var nativeDispatch = nativeCall

const maxWorkerRequestBytes = 4 << 20

// Worker serves exactly one metadata request. Only the CLI calls this dispatch;
// default tests never construct Native or perform keychain I/O.
func Worker(in io.Reader, out io.Writer) int {
	body, err := io.ReadAll(io.LimitReader(in, maxWorkerRequestBytes+1))
	if err != nil || len(body) > maxWorkerRequestBytes {
		return 1
	}
	if err := checkStrictRequestJSON(body); err != nil {
		return 1
	}
	var req nativeRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&req); err != nil {
		return 1
	}
	if decoder.Decode(new(any)) != io.EOF {
		return 1
	}
	if req.Operation != "startup" && req.Operation != "inventory" && req.Operation != "owner" && req.Operation != "apply" {
		return 1
	}
	if req.Operation == "apply" && req.Plan != nil &&
		(req.Plan.OwnerDecision == rollbackDecisionRef || containsPath(req.Plan.Keep, rollbackEncryptSubject)) &&
		!filepath.IsAbs(req.Keychain) {
		return 3
	}
	if req.AllowUI && (req.Operation != "apply" || !terminalFD(3) || !terminalFD(4)) {
		return 3
	}
	if req.AllowUI && MultiplexerPresent(os.LookupEnv) {
		return 3
	}
	if req.Operation == "apply" {
		// An ACL change is attended-only. The worker entry point is directly
		// callable, so refuse an unattended apply here, before any native
		// dispatch, instead of relying on bind's --owner-sitting gate. The
		// native layer refuses independently (incident 2026-10-29 11:30Z).
		if !req.AllowUI {
			return 3
		}
		if req.Plan == nil || ValidateOwner(req.Plan.Owner) != nil {
			return 3
		}
		// Recompute instead of accepting an arbitrary ACL from the worker protocol.
		kept := map[string]Owner{}
		for _, o := range req.Plan.KeepOwners {
			kept[o.Path] = o
		}
		p, e := PlanBind(req.Plan.Before, req.Plan.Owner, BindOptions{Keep: req.Plan.Keep, KeepOwners: kept, OwnerDecision: req.Plan.OwnerDecision})
		if e != nil {
			return 3
		}
		p.Keychain = req.Keychain
		a, _ := json.Marshal(p)
		b, _ := json.Marshal(req.Plan)
		if !bytes.Equal(a, b) {
			return 3
		}
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		return 1
	}
	result, err := nativeDispatch(string(canonical))
	if err != nil {
		return 1
	}
	_, err = io.WriteString(out, result)
	if err != nil && !errors.Is(err, io.EOF) {
		return 1
	}
	return 0
}

// checkStrictRequestJSON refuses invalid UTF-8, non-object documents, trailing
// values, excessive nesting, duplicate keys, and uppercase/case-folded keys
// before Go's case-insensitive encoding/json decodes the request.
func checkStrictRequestJSON(body []byte) error {
	if !utf8.Valid(body) {
		return errors.New("request is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("request must be a JSON object")
	}
	if err := walkStrictJSON(dec, delim, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON token")
	}
	return nil
}

func walkStrictJSON(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > 32 {
		return errors.New("request JSON nesting too deep")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("non-string JSON key")
			}
			lower := strings.ToLower(key)
			if lower != key {
				return fmt.Errorf("non-lowercase JSON key %q", key)
			}
			if seen[lower] {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[lower] = true
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := walkStrictJSON(dec, valTok, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			elemTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := walkStrictJSON(dec, elemTok, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim.String())
	}
	_, err := dec.Token()
	return err
}

func containsPath(paths []string, path string) bool {
	for _, candidate := range paths {
		if candidate == path {
			return true
		}
	}
	return false
}
