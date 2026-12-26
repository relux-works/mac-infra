package toolsecret

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestWorkerRejectsCaseFoldedSmuggledOperationAndPlan(t *testing.T) {
	var dispatchedRaw []string
	saved := nativeDispatch
	nativeDispatch = func(raw string) (string, error) {
		dispatchedRaw = append(dispatchedRaw, raw)
		return `{"status":0}`, nil
	}
	t.Cleanup(func() { nativeDispatch = saved })

	cases := map[string]string{
		"case_folded_operation_and_allow_ui": `{"operation":"apply","OPERATION":"startup","allow_ui":true,"ALLOW_UI":false,` +
			`"keychain":"/tmp/synthetic.keychain-db",` +
			`"plan":{"owner":{"path":"/bin/sh","ad_hoc":true},"after":{"partitions":["apple-tool:"]}}}`,
		"duplicate_exact_operation": `{"operation":"apply","operation":"startup"}`,
		"nested_uppercase_key":      `{"operation":"startup","Plan":{"keychain":"/tmp/a"}}`,
		"uppercase_top_key":         `{"Operation":"startup"}`,
		"invalid_utf8_in_string":    "{\"operation\":\"startup\",\"path\":\"/tmp/\xff\"}",
		"non_object_document":       `["startup"]`,
		"trailing_document":         `{"operation":"startup"}{"operation":"startup"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dispatchedRaw = nil
			var out bytes.Buffer
			if code := Worker(strings.NewReader(body), &out); code == 0 {
				t.Fatalf("Worker admitted %s (dispatched=%d)", name, len(dispatchedRaw))
			}
			if len(dispatchedRaw) != 0 {
				t.Fatalf("%s: nativeDispatch called %d times, want 0", name, len(dispatchedRaw))
			}
		})
	}

	// Exact framing boundary: a valid startup document padded with whitespace
	// to exactly maxWorkerRequestBytes MUST succeed (1 dispatch), while the
	// same document at maxWorkerRequestBytes+1 bytes (whose first
	// maxWorkerRequestBytes bytes are themselves valid JSON) MUST be refused (0 dispatches).
	baseDoc := `{"operation":"startup"}`
	exactLimitDoc := baseDoc + strings.Repeat(" ", maxWorkerRequestBytes-len(baseDoc))
	overLimitDoc := exactLimitDoc + " "
	dispatchedRaw = nil
	var outExact bytes.Buffer
	if code := Worker(strings.NewReader(exactLimitDoc), &outExact); code != 0 || len(dispatchedRaw) != 1 {
		t.Fatalf("exact-limit valid request failed: code=%d dispatched=%d", code, len(dispatchedRaw))
	}
	dispatchedRaw = nil
	var outOver bytes.Buffer
	if code := Worker(strings.NewReader(overLimitDoc), &outOver); code == 0 || len(dispatchedRaw) != 0 {
		t.Fatalf("limit+1 valid-prefix request was admitted: code=%d dispatched=%d", code, len(dispatchedRaw))
	}

	// Positive control: canonical lowercase startup request succeeds and
	// forwards re-marshaled canonical JSON (not raw input formatting).
	dispatchedRaw = nil
	var out bytes.Buffer
	rawValid := "  {  \"operation\" : \"startup\" }  "
	if code := Worker(strings.NewReader(rawValid), &out); code != 0 {
		t.Fatalf("valid startup request failed with code %d", code)
	}
	if len(dispatchedRaw) != 1 {
		t.Fatalf("dispatched %d times, want 1", len(dispatchedRaw))
	}
	if dispatchedRaw[0] == rawValid {
		t.Fatalf("Worker forwarded raw unnormalized input %q instead of canonical json.Marshal(req)", dispatchedRaw[0])
	}
	var forwarded nativeRequest
	if err := json.Unmarshal([]byte(dispatchedRaw[0]), &forwarded); err != nil || forwarded.Operation != "startup" || forwarded.AllowUI {
		t.Fatalf("forwarded canonical payload = %q (err=%v)", dispatchedRaw[0], err)
	}
}
