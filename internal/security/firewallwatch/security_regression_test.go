package firewallwatch

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/mac-infra/internal/security/journal"
)

func TestParseNettopResistsDelimiterQuoteAndHeaderSmuggling(t *testing.T) {
	// 1. Process name containing "->" MUST NOT inherit preceding Apple process PID/identity.
	csvArrow := "" +
		"time,,bytes_out\n" +
		"nsurlsessiond.100,,1000\n" +
		"tcp4 10.0.0.2:50000<->10.0.0.1:443,,500\n" +
		"evil->x.9999,,50000\n" +
		"tcp4 10.0.0.2:51234<->10.0.0.5:443,,50000\n"
	items, _ := ParseNettop(csvArrow)
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %+v", items)
	}
	if items[0].PID != 100 || items[1].PID != 9999 || items[1].ProcName != "evil->x" {
		t.Fatalf("evil->x hijacked preceding process identity: %+v", items)
	}

	// 2. Bare quote in a process name MUST NOT blind subsequent processes.
	csvQuote := "" +
		"time,,bytes_out\n" +
		"a\"b.200,,100\n" +
		"victim.300,,4096\n" +
		"tcp4 10.0.0.2:50001<->198.51.100.9:4444,,4096\n"
	items2, _ := ParseNettop(csvQuote)
	if len(items2) != 1 || items2[0].PID != 300 || items2[0].ProcName != "victim" {
		t.Fatalf("bare quote blinded subsequent processes: %+v", items2)
	}

	// 3. ",bytes_out," in a process name MUST NOT hijack byteColumn.
	csvHeader := "" +
		"time,,bytes_out\n" +
		"a,bytes_out,b.400,,100\n" +
		"victim.500,,4096\n" +
		"tcp4 10.0.0.2:50002<->198.51.100.9:4444,,4096\n"
	items3, _ := ParseNettop(csvHeader)
	if len(items3) != 1 || items3[0].PID != 500 || items3[0].ProcName != "victim" {
		t.Fatalf(",bytes_out, hijacked byteColumn: %+v", items3)
	}

	// 4. Malformed non-connection row resets process context so orphan connections are dropped.
	csvCorrupt := "" +
		"time,,bytes_out\n" +
		"nsurlsessiond.100,,1000\n" +
		"corrupt_no_pid,,100\n" +
		"tcp4 10.0.0.2:51234<->198.51.100.9:4444,,4096\n"
	items4, unrecognized := ParseNettop(csvCorrupt)
	if len(items4) != 0 || unrecognized == 0 {
		t.Fatalf("expected malformed row to clear context and drop orphan flow: items=%+v unrec=%d", items4, unrecognized)
	}

	// 5. Protocol-prefixed or IP-like spoofed process names MUST NOT hijack preceding process identity.
	csvSpoof := "" +
		"time,,bytes_out\n" +
		"nsurlsessiond.100,,1000\n" +
		"tcp4 1->2.8888,,100\n" +
		"tcp4 10.0.0.2:51235<->198.51.100.9:4444,,4096\n" +
		"1.1.1.1:1->x.7777,,100\n" +
		"tcp4 10.0.0.2:51236<->198.51.100.9:4444,,4096\n"
	items5, _ := ParseNettop(csvSpoof)
	if len(items5) != 2 || items5[0].PID != 8888 || items5[1].PID != 7777 {
		t.Fatalf("spoofed process names hijacked identity: %+v", items5)
	}

	// 6. Non-header or malformed initial headers refuse parsing outright (verified
	// both directly via parseNettopHeader and via ParseNettop with numeric values
	// in all candidate trailing columns so ParseUint cannot mask acceptance).
	for name, badHeader := range map[string]string{
		"missing_marker":      "not_a_header,col1,col2",
		"spoofed_proc_header": "evil.123,bytes_out,10",
		"wrong_first_col":     "foo,,bytes_out",
		"duplicate_bytes_out": "time,bytes_out,bytes_out",
		"bad_col_chars":       "time,bad-col,bytes_out",
	} {
		if _, _, ok := parseNettopHeader(badHeader); ok {
			t.Fatalf("%s: parseNettopHeader accepted malformed header %q", name, badHeader)
		}
		csvBad := badHeader + "\nvictim.500,100,4096\ntcp4 10.0.0.2:50002<->198.51.100.9:4444,4096,4096\n"
		if itemsBad, unrecBad := ParseNettop(csvBad); len(itemsBad) != 0 || unrecBad == 0 {
			t.Fatalf("%s: malformed initial header was accepted: items=%+v unrec=%d", name, itemsBad, unrecBad)
		}
	}

	// 7. Empty first column resets preceding process context so subsequent flow is dropped.
	csvEmptyFirst := "" +
		"time,,bytes_out\n" +
		"nsurlsessiond.100,,1000\n" +
		",,100\n" +
		"tcp4 10.0.0.2:51234<->198.51.100.9:4444,,4096\n"
	if items7, unrec7 := ParseNettop(csvEmptyFirst); len(items7) != 0 || unrec7 == 0 {
		t.Fatalf("empty first column failed to reset process context: items=%+v unrec=%d", items7, unrec7)
	}
}

func TestSplitMustNotSuppressHardRulesOrUnsignedSSHSpoof(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	knn := map[string]any{"kind": "knn", "neighbours": []any{}}
	s := &Store{State: State{Events: []Event{
		{TS: now.Add(-6 * time.Minute), Source: "alf", App: "/tmp/evil", Signer: "unsigned", Verdict: "allow", RemoteClass: "unknown", Counts: 1, Label: "decide", Reason: "hard_unsigned_inbound", Mode: "shadow"},
		{TS: now.Add(-5 * time.Minute), Source: "alf", App: "/Applications/X.app", Signer: "unknown", Verdict: "allow", RemoteClass: "unknown", Counts: 1, Label: "decide", Reason: "hard_unverified_inbound", Mode: "shadow"},
		{TS: now.Add(-4 * time.Minute), Source: "alf", App: "/tmp/evil2", Signer: "Developer ID: X", Verdict: "allow", RemoteClass: "unknown", Counts: 1, Label: "decide", Reason: "policy_user_path", Mode: "shadow"},
		{TS: now.Add(-3 * time.Minute), Source: "nettop", App: "/Users/u/bin/ssh", Path: "/Users/u/bin/ssh", Signer: "unsigned", Verdict: "observed", RemoteClass: "loopback", Bucket: "127.0.0.0/24", Counts: 1, Label: "decide", Reason: knn, Mode: "shadow"},
		{TS: now.Add(-2 * time.Minute), Source: SourceNetfilter, App: "/Users/u/bin/limactl", Path: "/Users/u/bin/limactl", Signer: "ad-hoc", Verdict: "observed", RemoteClass: "loopback", Bucket: "127.0.0.0/24", Counts: 1, Label: "decide", Reason: knn, Mode: "shadow"},
		// Missing signer on ALF allow or missing Path on ssh/limactl MUST stay in needs_review.
		{TS: now.Add(-90 * time.Second), Source: "alf", App: "/Applications/Test.app", Signer: "", Verdict: "allow", RemoteClass: "unknown", Counts: 1, Label: "decide", Reason: knn, Mode: "shadow"},
		{TS: now.Add(-80 * time.Second), Source: "nettop", App: "/usr/bin/ssh", Path: "", Signer: "Apple", Verdict: "observed", RemoteClass: "loopback", Bucket: "127.0.0.0/24", Counts: 1, Label: "decide", Reason: knn, Mode: "shadow"},
		{TS: now.Add(-70 * time.Second), Source: "nettop", App: "limactl", Path: "", Signer: "Developer ID: Lima", Verdict: "observed", RemoteClass: "loopback", Bucket: "127.0.0.0/24", Counts: 1, Label: "decide", Reason: knn, Mode: "shadow"},
		// Positive controls: verified /usr/bin/ssh and Homebrew limactl loopback nettop kNN remain known_fp.
		{TS: now.Add(-1 * time.Minute), Source: "nettop", App: "/usr/bin/ssh", Path: "/usr/bin/ssh", Signer: "Apple", Verdict: "observed", RemoteClass: "loopback", Bucket: "127.0.0.0/24", Counts: 1, Label: "decide", Reason: knn, Mode: "shadow"},
		{TS: now.Add(-30 * time.Second), Source: "nettop", App: "limactl", Path: "/opt/homebrew/bin/limactl", Signer: "ad-hoc", Verdict: "observed", RemoteClass: "loopback", Bucket: "127.0.0.0/24", Counts: 1, Label: "decide", Reason: knn, Mode: "shadow"},
	}}}
	got := s.Split(now.Add(-time.Hour), now)
	if len(got.NeedsReview) != 8 {
		t.Fatalf("expected 8 high-risk/unattributed alerts in needs_review, got %d (alf_fp=%d ssh_fp=%d): %+v",
			len(got.NeedsReview), got.KnownFP[KnownFPALFUnknownOrAllow].Count, got.KnownFP[KnownFPLoopbackSSHKNN].Count, got.NeedsReview)
	}
	if got.KnownFP[KnownFPLoopbackSSHKNN].Count != 2 {
		t.Fatalf("expected 2 verified ssh/limactl controls in known_fp, got %d", got.KnownFP[KnownFPLoopbackSSHKNN].Count)
	}
}

func TestRulesHardUnsignedCoversNetfilterInboundObserved(t *testing.T) {
	port := 8080
	for _, signer := range []string{"unsigned", "ad-hoc", "no designated requirement"} {
		it := Item{
			Source: SourceNetfilter, Kind: "inbound", Verdict: "observed",
			App: "/Users/u/bin/backdoor", Signer: signer,
			Remote: "internet", LocalPort: &port, Count: 1,
		}
		d, fired := Rules(it)
		if !fired || d.Label != "decide" || d.Reason != "hard_unsigned_inbound" {
			t.Fatalf("netfilter inbound %s bypassed hard_unsigned_inbound: fired=%v decision=%+v", signer, fired, d)
		}
	}
	// Negative control: Apple-signed netfilter inbound does NOT fire hard_unsigned_inbound.
	signed := Item{
		Source: SourceNetfilter, Kind: "inbound", Verdict: "observed",
		App: "/usr/sbin/mDNSResponder", Signer: "Apple",
		Remote: "lan", LocalPort: &port, Count: 1,
	}
	if d, _ := Rules(signed); d.Reason == "hard_unsigned_inbound" {
		t.Fatalf("signed netfilter inbound fired hard_unsigned_inbound: %+v", d)
	}
}

func TestReconcileActionBoundsOversizedTargetAndActor(t *testing.T) {
	j, err := journal.Open(filepath.Join(t.TempDir(), "journal"), 100)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	act := NetfilterAction{
		TS:    t0,
		Op:    "kill",
		Actor: strings.Repeat("a", 128),
		OK:    true,
		Target: &struct {
			App  string `json:"app"`
			Host string `json:"host"`
			Port int    `json:"port"`
		}{
			App:  "/" + strings.Repeat("x", 700),
			Host: strings.Repeat("h", 200) + ".example",
			Port: 443,
		},
	}
	alarmed, err := ReconcileAction(j, act, t0)
	if err != nil || !alarmed {
		t.Fatalf("ReconcileAction failed to journal oversized mismatch alarm: alarmed=%v err=%v", alarmed, err)
	}
	entries, err := j.Read()
	if err != nil || len(entries) != 1 || entries[0].Kind != "reconcile_mismatch" || !strings.Contains(entries[0].Target, "...#") {
		t.Fatalf("unexpected journal entries: %+v err=%v", entries, err)
	}

	// Heavily JSON-escaped characters (<, >, &, quotes, control bytes, multibyte UTF-8)
	// expand up to 6x in json.Marshal and MUST still fit <= journal.MaxEntryBytes.
	escapedAct := NetfilterAction{
		TS:    t0.Add(time.Second),
		Op:    "block",
		Actor: strings.Repeat("<\"&\x01Я", 25),
		OK:    true,
		Target: &struct {
			App  string `json:"app"`
			Host string `json:"host"`
			Port int    `json:"port"`
		}{
			App:  "/" + strings.Repeat("<>&\"\x01Ж", 150),
			Host: strings.Repeat("h", 120) + ".example",
			Port: 443,
		},
	}
	alarmed2, err := ReconcileAction(j, escapedAct, t0.Add(time.Second))
	if err != nil || !alarmed2 {
		t.Fatalf("ReconcileAction failed on heavily JSON-escaped target/actor: alarmed=%v err=%v", alarmed2, err)
	}
	entries2, err := j.Read()
	if err != nil || len(entries2) != 2 || !strings.Contains(entries2[1].Target, "...#") || !strings.Contains(entries2[1].Action, "...#") {
		t.Fatalf("unexpected escaped journal entries: %+v err=%v", entries2, err)
	}
}
