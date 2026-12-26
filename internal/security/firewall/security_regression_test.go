package firewall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testRunnerFunc func(context.Context, string, ...string) ([]byte, error)

func (f testRunnerFunc) Run(ctx context.Context, path string, args ...string) ([]byte, error) {
	return f(ctx, path, args...)
}

type testResolverFunc struct {
	aliases func(context.Context, string) ([]string, error)
	verify  func(context.Context, string) (AppIdentity, error)
}

func (r testResolverFunc) Aliases(ctx context.Context, p string) ([]string, error) {
	return r.aliases(ctx, p)
}

func (r testResolverFunc) VerifySigned(ctx context.Context, p string) (AppIdentity, error) {
	return r.verify(ctx, p)
}

func TestPlanRefusesAncestorSymlinkAndImmediateSwapBackTOCTOU(t *testing.T) {
	base := canonicalTempDir(t)
	realDir := filepath.Join(base, "real")
	realApp := filepath.Join(realDir, "Signed.app")
	if err := os.MkdirAll(realApp, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	// Negative 1: ancestor symlink MUST be refused before planning succeeds.
	ancestorLinkApp := filepath.Join(linkDir, "Signed.app")
	cfg := ownerConfig()
	cfg.Apps.Allow = []string{ancestorLinkApp}
	resolver := fakeResolver{signed: map[string]AppIdentity{
		ancestorLinkApp: {Identifier: "com.apple.signed", TeamID: "APPLE", CDHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}}
	if _, err := BuildPlan(context.Background(), cfg, hostLikeState(), resolver, true); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected ancestor symlink refusal, got err=%v", err)
	}

	// Negative 2: swapping to unsigned right before socketfilterfw --add and
	// swapping back during Observe MUST be caught by immediate per-step reverify
	// and rolled back cleanly.
	unsigned := false
	addedUnsigned := false
	host := newFakeHost(hostLikeState())
	runner := testRunnerFunc(func(ctx context.Context, path string, args ...string) ([]byte, error) {
		if path == SocketFilterFW && len(args) == 2 && args[0] == "--add" {
			unsigned = true
			addedUnsigned = true
		}
		if path == SocketFilterFW && len(args) == 1 && args[0] == "--getglobalstate" && addedUnsigned {
			unsigned = false // swap-back during Observe
		}
		return host.Run(ctx, path, args...)
	})
	swapRes := testResolverFunc{
		aliases: func(context.Context, string) ([]string, error) { return []string{realApp}, nil },
		verify: func(context.Context, string) (AppIdentity, error) {
			if unsigned {
				return AppIdentity{}, os.ErrPermission
			}
			return AppIdentity{Identifier: "com.apple.signed", TeamID: "APPLE", CDHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil
		},
	}
	cfg2 := ownerConfig()
	cfg2.Apps.Allow = []string{realApp}
	rep := Engine{Runner: runner, Resolver: swapRes}.Apply(context.Background(), cfg2, nil)
	if rep.Outcome != OutcomeRolledBack || !strings.Contains(rep.Error, "re-verify") {
		t.Fatalf("swap-during-apply was not caught before Observe: outcome=%s err=%s", rep.Outcome, rep.Error)
	}

	// Negative 3: CDHash change with identical Identifier/TeamID MUST also roll back.
	checks := 0
	cdhashRes := testResolverFunc{
		aliases: func(context.Context, string) ([]string, error) { return []string{realApp}, nil },
		verify: func(context.Context, string) (AppIdentity, error) {
			checks++
			hash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			if checks > 1 {
				hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			}
			return AppIdentity{Identifier: "com.apple.signed", TeamID: "APPLE", CDHash: hash}, nil
		},
	}
	rep2 := Engine{Runner: newFakeHost(hostLikeState()), Resolver: cdhashRes}.Apply(context.Background(), cfg2, nil)
	if rep2.Outcome != OutcomeRolledBack || !strings.Contains(rep2.Error, "signing identity changed") {
		t.Fatalf("CDHash change was not detected: outcome=%s err=%s", rep2.Outcome, rep2.Error)
	}
}
