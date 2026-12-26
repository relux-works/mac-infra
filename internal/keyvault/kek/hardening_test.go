package kek

import (
	"os"
	"strings"
	"testing"

	"github.com/relux-works/mac-infra/pkg/kekclient"
)

func TestCodeIdentityRefusesUnsafeEntitlementAndCrossUIDPeer(t *testing.T) {
	// Positive control: same-UID hardened binary without forbidden entitlements passes.
	clean := hardened(proxyHash)
	clean.UIDSet = true
	clean.UID = uint32(os.Getuid())
	if problem := clean.Problem(); problem != "" {
		t.Fatalf("clean same-UID identity refused: %s", problem)
	}

	// Negative: forbidden debugging/injection entitlement is refused.
	ent := clean
	ent.UnsafeEntitlement = true
	if problem := ent.Problem(); !strings.Contains(problem, "forbidden") {
		t.Fatalf("unsafe entitlement problem = %q, want forbidden refusal", problem)
	}

	// Negative: different peer UID is refused both at Problem() and Server.answer().
	f := newFixture(t, nil)
	f.inspect.peer = hardened(proxyHash)
	f.inspect.peer.UIDSet = true
	f.inspect.peer.UID = uint32(os.Getuid()) + 1
	resp, raw := f.unwrap()
	requireRefused(t, resp, raw, kekclient.CodeCallerRefused)

	// Negative: forbidden entitlement is also refused at Server.answer().
	f2 := newFixture(t, nil)
	f2.inspect.peer = hardened(proxyHash)
	f2.inspect.peer.UnsafeEntitlement = true
	resp2, raw2 := f2.unwrap()
	requireRefused(t, resp2, raw2, kekclient.CodeCallerRefused)
}
