//go:build darwin && cgo

package kek

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCodeInspectorRefusesInjectionAndDebuggingEntitlements(t *testing.T) {
	dir := privateTemp(t)

	// Positive control: hardened runtime + library validation with zero entitlements passes.
	cleanBin := buildSigned(t, dir, "clean-hardened", "--options", "runtime,library")
	cleanID, err := (CodeInspector{}).File(cleanBin)
	if err != nil {
		t.Fatalf("inspect clean binary: %v", err)
	}
	if problem := cleanID.Problem(); problem != "" {
		t.Fatalf("clean hardened binary refused: %s (%+v)", problem, cleanID)
	}

	// Negative: every debugging / dyld / library-validation bypass entitlement
	// MUST be refused, even when paired with --options runtime,library or set false.
	entitlements := map[string]struct {
		key string
		val string
	}{
		"dyld_env_true":      {"com.apple.security.cs.allow-dyld-environment-variables", "<true/>"},
		"dyld_env_false":     {"com.apple.security.cs.allow-dyld-environment-variables", "<false/>"},
		"disable_lv":         {"com.apple.security.cs.disable-library-validation", "<true/>"},
		"unsigned_exec_mem":  {"com.apple.security.cs.allow-unsigned-executable-memory", "<true/>"},
		"cs_debugger":        {"com.apple.security.cs.debugger", "<true/>"},
		"legacy_get_task":    {"get-task-allow", "<true/>"},
		"com_apple_get_task": {"com.apple.security.get-task-allow", "<false/>"},
	}
	for name, tc := range entitlements {
		t.Run(name, func(t *testing.T) {
			plist := `<?xml version="1.0" encoding="UTF-8"?>` +
				`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` +
				`<plist version="1.0"><dict><key>` + tc.key + `</key>` + tc.val + `</dict></plist>`
			ep := filepath.Join(dir, name+".plist")
			if err := os.WriteFile(ep, []byte(plist), 0o600); err != nil {
				t.Fatal(err)
			}
			bin := buildSigned(t, dir, name, "--options", "runtime,library", "--entitlements", ep)
			id, err := (CodeInspector{}).File(bin)
			if err != nil {
				t.Fatalf("inspect %s: %v", name, err)
			}
			if problem := id.Problem(); problem == "" {
				t.Fatalf("binary with %s (%s) was accepted: %+v", tc.key, tc.val, id)
			}
		})
	}
}
