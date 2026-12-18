//go:build darwin

package pflogwatch

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildPFLOGPacket(length, af, action, reason, dir uint8, ifname, ruleset string, ruleNR, subruleNR uint32, ip []byte) []byte {
	pkt := make([]byte, pflogPaddedHdrLen+len(ip))
	pkt[0] = length
	pkt[1] = af
	pkt[2] = action
	pkt[3] = reason
	copy(pkt[4:20], ifname)
	copy(pkt[20:36], ruleset)
	binary.BigEndian.PutUint32(pkt[36:40], ruleNR)
	binary.BigEndian.PutUint32(pkt[40:44], subruleNR)
	pkt[60] = dir
	copy(pkt[pflogPaddedHdrLen:], ip)
	return pkt
}

func buildIPv4(ihlBytes int, totLen uint16, fragOff uint16, proto uint8, src, dst [4]byte, l4 []byte) []byte {
	if ihlBytes < 20 {
		ihlBytes = 20
	}
	b := make([]byte, ihlBytes+len(l4))
	b[0] = 0x40 | byte((ihlBytes/4)&0x0f)
	binary.BigEndian.PutUint16(b[2:4], totLen)
	binary.BigEndian.PutUint16(b[6:8], fragOff&0x1fff)
	b[8] = 64
	b[9] = proto
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	copy(b[ihlBytes:], l4)
	return b
}

func buildIPv6(payloadLen uint16, nextHdr uint8, src, dst [16]byte, body []byte) []byte {
	b := make([]byte, 40+len(body))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], payloadLen)
	b[6] = nextHdr
	b[7] = 64
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	copy(b[40:], body)
	return b
}

func buildBPFFrame(tvSec, tvUsec int32, caplen, datalen uint32, hdrlen uint16, pkt []byte, pad bool) []byte {
	if hdrlen < bpfHdrMinLen {
		hdrlen = bpfHdrMinLen
	}
	frameLen := int(hdrlen) + len(pkt)
	if pad {
		frameLen = (frameLen + 3) &^ 3
	}
	buf := make([]byte, frameLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(tvSec))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(tvUsec))
	binary.LittleEndian.PutUint32(buf[8:12], caplen)
	binary.LittleEndian.PutUint32(buf[12:16], datalen)
	binary.LittleEndian.PutUint16(buf[16:18], hdrlen)
	copy(buf[hdrlen:], pkt)
	return buf
}

func TestPFLOGDropFilterZeroPayloadAndExactBounds(t *testing.T) {
	insns := PFLOGDropFilter()
	if len(insns) == 0 || len(insns) > 64 {
		t.Fatalf("unexpected BPF filter length: %d", len(insns))
	}

	sentinel := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE}
	src4 := [4]byte{10, 1, 0, 2}
	dst4 := [4]byte{1, 1, 1, 1}
	src6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dst6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}

	// 1. Exhaustive action filtering across all 256 action codes.
	tcpL4 := append([]byte{0xD4, 0x31, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0}, sentinel...)
	v4TCP := buildIPv4(20, uint16(20+len(tcpL4)), 0, 6, src4, dst4, tcpL4)
	for a := 0; a <= 255; a++ {
		pkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, uint8(a), 0, 1, "utun233", "", 1, 0xffffffff, v4TCP)
		ret := EvalBPFFilter(insns, pkt)
		if a == pfActionDrop || a == pfActionSynproxyDrop {
			if ret != 88 {
				t.Fatalf("action=%d got ret=%d, want 88", a, ret)
			}
		} else if ret != 0 {
			t.Fatalf("non-drop action=%d leaked ret=%d, want 0", a, ret)
		}
	}

	// 2. Unsupported pfloghdr.length or short wirelen dropped in-kernel.
	for _, badLen := range []uint8{0, 32, 60, 62, 100} {
		pkt := buildPFLOGPacket(badLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, v4TCP)
		if ret := EvalBPFFilter(insns, pkt); ret != 0 {
			t.Fatalf("pfloghdr.length=%d got ret=%d, want 0", badLen, ret)
		}
	}
	shortPkt := make([]byte, 63)
	shortPkt[0] = pflogRealHdrLen
	shortPkt[1] = afInetDarwin
	shortPkt[2] = pfActionDrop
	if ret := EvalBPFFilter(insns, shortPkt); ret != 0 {
		t.Fatalf("wirelen=63 got ret=%d, want 0", ret)
	}

	// 3. IPv4 across all valid IHL values (20..60): TCP & UDP ports only, ZERO payload bytes.
	udpL4 := append([]byte{0x14, 0xE9, 0x00, 0x35, 0x00, 0x10, 0x00, 0x00}, sentinel...)
	for ihl := 20; ihl <= 60; ihl += 4 {
		for _, tc := range []struct {
			name  string
			proto uint8
			l4    []byte
		}{
			{"tcp", 6, tcpL4},
			{"udp", 17, udpL4},
		} {
			ip := buildIPv4(ihl, uint16(ihl+len(tc.l4)), 0, tc.proto, src4, dst4, tc.l4)
			pkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "utun233", "", 7, 0xffffffff, ip)
			ret := EvalBPFFilter(insns, pkt)
			want := uint32(pflogPaddedHdrLen + ihl + 4)
			if ret != want || ret > MaxBPFSnaplen {
				t.Fatalf("ipv4 %s ihl=%d got ret=%d, want %d (<= %d)", tc.name, ihl, ret, want, MaxBPFSnaplen)
			}
			if bytes.Contains(pkt[:ret], sentinel[:4]) {
				t.Fatalf("ipv4 %s ihl=%d leaked payload sentinel in pkt[:%d]", tc.name, ihl, ret)
			}
		}

		// Non-initial IPv4 fragment must return strictly 64+IHL (0 L4 bytes).
		fragIP := buildIPv4(ihl, uint16(ihl+len(udpL4)), 1, 17, src4, dst4, udpL4)
		fragPkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 2, 0xffffffff, fragIP)
		if ret := EvalBPFFilter(insns, fragPkt); ret != uint32(pflogPaddedHdrLen+ihl) {
			t.Fatalf("ipv4 non-initial frag ihl=%d got ret=%d, want %d", ihl, ret, pflogPaddedHdrLen+ihl)
		}

		// Non-TCP/UDP (ICMP) must return strictly 64+IHL.
		icmpIP := buildIPv4(ihl, uint16(ihl+len(sentinel)), 0, 1, src4, dst4, sentinel)
		icmpPkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 2, 0xffffffff, icmpIP)
		if ret := EvalBPFFilter(insns, icmpPkt); ret != uint32(pflogPaddedHdrLen+ihl) {
			t.Fatalf("ipv4 icmp ihl=%d got ret=%d, want %d", ihl, ret, pflogPaddedHdrLen+ihl)
		}
	}

	// 4. IPv4 malformed/truncated bounds: tot_len < IHL, IHL=60 wirelen=84, tot_len == IHL+2, wirelen == 64+IHL+2.
	badTot := buildIPv4(20, 16, 0, 6, src4, dst4, tcpL4)
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, badTot)); ret != 64 {
		t.Fatalf("ipv4 tot_len<IHL got ret=%d, want 64", ret)
	}
	truncIHL60 := buildIPv4(60, 80, 0, 6, src4, dst4, nil)[:20]
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, truncIHL60)); ret != 64 {
		t.Fatalf("ipv4 ihl=60 wirelen=84 got ret=%d, want 64", ret)
	}
	shortTotL4 := buildIPv4(20, 22, 0, 6, src4, dst4, tcpL4)
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, shortTotL4)); ret != 84 {
		t.Fatalf("ipv4 tot_len=IHL+2 got ret=%d, want 84", ret)
	}
	shortWireL4 := buildIPv4(20, 60, 0, 6, src4, dst4, []byte{0x01, 0x02})
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, shortWireL4)); ret != 84 {
		t.Fatalf("ipv4 wirelen=86 got ret=%d, want 84", ret)
	}
	badVer4 := buildIPv4(20, 40, 0, 6, src4, dst4, tcpL4)
	badVer4[0] = 0x55
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, badVer4)); ret != 64 {
		t.Fatalf("ipv4 bad version got ret=%d, want 64", ret)
	}

	// 5. IPv6: direct TCP/UDP -> 108 (0 payload bytes); ext headers/ICMPv6/short payload_len -> 104; truncated -> 64.
	for _, nh := range []uint8{6, 17} {
		v6 := buildIPv6(uint16(len(udpL4)), nh, src6, dst6, udpL4)
		pkt := buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6)
		ret := EvalBPFFilter(insns, pkt)
		if ret != 108 {
			t.Fatalf("ipv6 nh=%d got ret=%d, want 108", nh, ret)
		}
		if bytes.Contains(pkt[:ret], sentinel[:4]) {
			t.Fatalf("ipv6 nh=%d leaked payload sentinel", nh)
		}
	}
	for _, nh := range []uint8{0, 43, 44, 58, 60} {
		v6 := buildIPv6(uint16(len(udpL4)), nh, src6, dst6, udpL4)
		pkt := buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6)
		if ret := EvalBPFFilter(insns, pkt); ret != 104 {
			t.Fatalf("ipv6 nh=%d got ret=%d, want 104", nh, ret)
		}
	}
	v6ShortPL := buildIPv6(2, 6, src6, dst6, tcpL4)
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6ShortPL)); ret != 104 {
		t.Fatalf("ipv6 payload_len=2 got ret=%d, want 104", ret)
	}
	v6ShortWire := buildIPv6(40, 17, src6, dst6, []byte{0x01, 0x02})
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6ShortWire)); ret != 104 {
		t.Fatalf("ipv6 wirelen=106 got ret=%d, want 104", ret)
	}
	v6Trunc := make([]byte, 32)
	v6Trunc[0] = 0x60
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6Trunc)); ret != 64 {
		t.Fatalf("ipv6 truncated got ret=%d, want 64", ret)
	}
	if ret := EvalBPFFilter(insns, buildPFLOGPacket(pflogRealHdrLen, 99, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v4TCP)); ret != 64 {
		t.Fatalf("unknown af got ret=%d, want 64", ret)
	}
}

func TestDecodeBPFBufferSignedTimevalBoundsAndCapacityCap(t *testing.T) {
	fallbackTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fallbackTime }

	p1 := make([]byte, 64)
	p1[0] = pflogRealHdrLen
	p2 := make([]byte, 65) // non-4-byte-aligned final record
	p2[0] = pflogRealHdrLen

	// Frame 1 padded to 4B boundary (valid kernel timestamp), Frame 2 unpadded final (negative tv_sec -> wall_fallback).
	var buf []byte
	buf = append(buf, buildBPFFrame(1797610000, 250000, 64, 100, 20, p1, true)...)
	buf = append(buf, buildBPFFrame(-1, 500, 65, 100, 18, p2, false)...)

	type gotFrame struct {
		ts     time.Time
		source string
		lenPkt int
		capPkt int
	}
	var got []gotFrame
	errs := DecodeBPFBuffer(buf, nowFn, MaxBPFSnaplen, func(ts time.Time, tsSource string, pkt []byte) {
		got = append(got, gotFrame{ts: ts, source: tsSource, lenPkt: len(pkt), capPkt: cap(pkt)})
	})
	if errs != 0 {
		t.Fatalf("unexpected decode errors: %d", errs)
	}
	if len(got) != 2 {
		t.Fatalf("got %d frames, want 2", len(got))
	}
	if got[0].source != "kernel" || got[0].ts.Unix() != 1797610000 || got[0].ts.Nanosecond() != 250_000_000 {
		t.Fatalf("frame 0 timestamp mismatch: %+v", got[0])
	}
	if got[0].capPkt != got[0].lenPkt {
		t.Fatalf("frame 0 slice capacity not capped: len=%d cap=%d", got[0].lenPkt, got[0].capPkt)
	}
	if got[1].source != "wall_fallback" || !got[1].ts.Equal(fallbackTime) || got[1].lenPkt != 65 || got[1].capPkt != 65 {
		t.Fatalf("frame 1 mismatch: %+v", got[1])
	}

	// Out-of-range tv_usec >= 1_000_000 and negative tv_usec must fall back to wall_fallback.
	for _, badUsec := range []int32{-1, 1_000_000, 9_999_999} {
		b := buildBPFFrame(1797610000, badUsec, 64, 64, 18, p1, false)
		var src string
		if e := DecodeBPFBuffer(b, nowFn, MaxBPFSnaplen, func(_ time.Time, tsSource string, _ []byte) { src = tsSource }); e != 0 || src != "wall_fallback" {
			t.Fatalf("badUsec=%d got errs=%d src=%q, want 0 wall_fallback", badUsec, e, src)
		}
	}

	// Malformed BPF frames must increment decodeErrors cleanly without panicking.
	malformed := []struct {
		name string
		buf  []byte
	}{
		{"rem_lt_18", make([]byte, 17)},
		{"hdrlen_lt_18", func() []byte {
			b := buildBPFFrame(1, 0, 4, 4, 18, make([]byte, 4), false)
			binary.LittleEndian.PutUint16(b[16:18], 12)
			return b
		}()},
		{"hdrlen_gt_rem", func() []byte {
			b := buildBPFFrame(1, 0, 4, 4, 18, make([]byte, 4), false)
			binary.LittleEndian.PutUint16(b[16:18], 99)
			return b
		}()},
		{"caplen_gt_datalen", buildBPFFrame(1, 0, 20, 10, 18, make([]byte, 20), false)},
		{"caplen_gt_maxsnap", buildBPFFrame(1, 0, 129, 129, 18, make([]byte, 129), false)},
		{"caplen_gt_avail", buildBPFFrame(1, 0, 64, 64, 18, make([]byte, 10), false)},
		{"misaligned_trailing_byte", append(buildBPFFrame(1, 0, 64, 64, 18, p1, false), 0x00)},
		{"extra_trailing_byte_after_pad", append(buildBPFFrame(1, 0, 65, 65, 18, p2, true), 0x00)},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			if e := DecodeBPFBuffer(tc.buf, nowFn, MaxBPFSnaplen, func(time.Time, string, []byte) {}); e == 0 {
				t.Fatalf("expected decode error for %s", tc.name)
			}
		})
	}
}

func TestParsePFLOGPacketIPv4IPv6ReasonsAndEdgeCases(t *testing.T) {
	ts := time.Date(2026, 12, 18, 12, 34, 56, 789000000, time.UTC)
	src4 := [4]byte{10, 2, 0, 5}
	dst4 := [4]byte{198, 51, 100, 9}
	src6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dst6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}

	// 1. Truncated and unsupported pfloghdr layouts fail closed with typed errors.
	if _, _, err := ParsePFLOGPacket(ts, "kernel", make([]byte, 63)); !errors.Is(err, ErrTruncatedPFLOGPacket) {
		t.Fatalf("got err=%v, want ErrTruncatedPFLOGPacket", err)
	}
	badLayout := buildPFLOGPacket(32, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, nil)
	if _, _, err := ParsePFLOGPacket(ts, "kernel", badLayout); !errors.Is(err, ErrUnsupportedPFLOGLayout) {
		t.Fatalf("got err=%v, want ErrUnsupportedPFLOGLayout", err)
	}

	// 2. Non-block action dropped cleanly without error; PF_SYNPROXY_DROP accepted.
	passPkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, 0, 0, 1, "en0", "", 1, 0xffffffff, nil)
	if _, keep, err := ParsePFLOGPacket(ts, "kernel", passPkt); err != nil || keep {
		t.Fatalf("pass action got keep=%v err=%v, want false nil", keep, err)
	}
	synDrop := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionSynproxyDrop, 14, 1, "en0", "anchor/sub", 42, 7, nil)
	rec, keep, err := ParsePFLOGPacket(ts, "kernel", synDrop)
	if err != nil || !keep || rec.Action != "synproxy_drop" || rec.Reason != "synproxy" || rec.RuleNR != 42 || rec.SubruleNR == nil || *rec.SubruleNR != 7 || rec.Ruleset != "anchor/sub" {
		t.Fatalf("synproxy_drop mismatch: rec=%+v keep=%v err=%v", rec, keep, err)
	}

	// 3. Exact Darwin XNU reasons 0..16 + unknown fallback.
	wantReasons := map[uint8]string{
		0: "match", 1: "bad-offset", 2: "fragment", 3: "short", 4: "normalize",
		5: "memory", 6: "bad-timestamp", 7: "congestion", 8: "ip-option",
		9: "proto-cksum", 10: "state-mismatch", 11: "state-insert", 12: "state-limit",
		13: "src-limit", 14: "synproxy", 15: "dummynet", 16: "invalid-port",
		17: "unknown_17", 255: "unknown_255",
	}
	for code, want := range wantReasons {
		p := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, code, 2, "utun233", "", 0xffffffff, 0xffffffff, nil)
		r, k, e := ParsePFLOGPacket(ts, "kernel", p)
		if e != nil || !k || r.Reason != want || r.RuleNR != -1 || r.SubruleNR != nil || r.Dir != "out" {
			t.Fatalf("reason=%d got %+v err=%v, want reason=%s rule_nr=-1", code, r, e, want)
		}
	}

	// 4. Observed port 0 serializes explicitly while absent ports omit keys in JSON.
	udpZero := buildIPv4(20, 28, 0, 17, src4, dst4, []byte{0, 0, 0, 0, 0, 8, 0, 0})
	rZero, _, err := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "utun233", "", 5, 0xffffffff, udpZero))
	if err != nil || rZero.Sport == nil || *rZero.Sport != 0 || rZero.Dport == nil || *rZero.Dport != 0 {
		t.Fatalf("port 0 mismatch: %+v err=%v", rZero, err)
	}
	rawZero, _ := json.Marshal(rZero)
	if !strings.Contains(string(rawZero), `"sport":0`) || !strings.Contains(string(rawZero), `"dport":0`) {
		t.Fatalf("observed port 0 omitted from JSON: %s", rawZero)
	}

	// 5. Every IPv4 IHL 20..60 with 0..4 trailing L4 bytes.
	for ihl := 20; ihl <= 60; ihl += 4 {
		for trail := 0; trail <= 4; trail++ {
			l4 := []byte{0x04, 0xD2, 0x01, 0xBB}[:trail]
			ip := buildIPv4(ihl, uint16(ihl+trail), 0, 6, src4, dst4, l4)
			r, _, e := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0", "", 1, 0xffffffff, ip))
			if e != nil {
				t.Fatalf("ihl=%d trail=%d err=%v", ihl, trail, e)
			}
			if trail == 4 {
				if r.Sport == nil || *r.Sport != 1234 || r.Dport == nil || *r.Dport != 443 {
					t.Fatalf("ihl=%d trail=4 ports mismatch: %+v", ihl, r)
				}
			} else if r.Sport != nil || r.Dport != nil {
				t.Fatalf("ihl=%d trail=%d unexpectedly parsed ports: %+v", ihl, trail, r)
			}
		}
	}

	// 6. IPv6 edge cases: direct TCP, jumbogram, 104B BPF cap on ext hdr, initial/non-initial frag, repeated frag, >8 hops.
	v6TCP := buildIPv6(4, 6, src6, dst6, []byte{0x12, 0x34, 0x00, 0x50})
	rV6, _, err := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6TCP))
	if err != nil || rV6.AF != "ipv6" || rV6.Proto != "tcp" || rV6.Sport == nil || *rV6.Sport != 0x1234 || rV6.Dport == nil || *rV6.Dport != 80 {
		t.Fatalf("ipv6 tcp mismatch: %+v err=%v", rV6, err)
	}
	// RFC 2675 jumbogram (payload_len=0, next_hdr=0) -> unknown.
	v6Jumbo := buildIPv6(0, 0, src6, dst6, make([]byte, 16))
	rJumbo, _, _ := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6Jumbo))
	if rJumbo.Proto != "unknown" || rJumbo.Sport != nil {
		t.Fatalf("ipv6 jumbo mismatch: %+v", rJumbo)
	}
	// Live 104B BPF cap with next_hdr=44 or next_hdr=0.
	v6CapFrag := buildIPv6(32, 44, src6, dst6, nil)
	rCapFrag, _, _ := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6CapFrag))
	if rCapFrag.Proto != "fragment" || rCapFrag.Sport != nil {
		t.Fatalf("ipv6 104B frag cap mismatch: %+v", rCapFrag)
	}
	v6CapExt := buildIPv6(32, 0, src6, dst6, nil)
	rCapExt, _, _ := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6CapExt))
	if rCapExt.Proto != "ipv6_ext" || rCapExt.Sport != nil {
		t.Fatalf("ipv6 104B ext cap mismatch: %+v", rCapExt)
	}
	// Non-initial IPv6 Fragment must STOP traversal immediately without reading L4 ports or bogus ext headers.
	nonInitFragBody := []byte{
		6, 0, 0x00, 0x08, 0, 0, 0, 1, // Fragment hdr: next=TCP(6), fragOff=1 (non-initial!)
		0x11, 0x22, 0x33, 0x44, // would look like ports if erroneously parsed
	}
	v6NonInit := buildIPv6(uint16(len(nonInitFragBody)), 44, src6, dst6, nonInitFragBody)
	rNonInit, _, _ := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6NonInit))
	if rNonInit.Proto != "tcp" || rNonInit.Sport != nil || rNonInit.Dport != nil {
		t.Fatalf("ipv6 non-initial frag parsed ports or wrong proto: %+v", rNonInit)
	}
	// Repeated Fragment header -> unknown.
	repFragBody := []byte{
		44, 0, 0, 0, 0, 0, 0, 1,
		44, 0, 0, 0, 0, 0, 0, 2,
	}
	v6RepFrag := buildIPv6(uint16(len(repFragBody)), 44, src6, dst6, repFragBody)
	rRepFrag, _, _ := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6RepFrag))
	if rRepFrag.Proto != "unknown" || rRepFrag.Sport != nil {
		t.Fatalf("ipv6 repeated frag mismatch: %+v", rRepFrag)
	}
	// >8 extension header chain -> unknown.
	var longExt []byte
	for i := 0; i < 9; i++ {
		nh := uint8(60)
		if i == 8 {
			nh = 6
		}
		longExt = append(longExt, nh, 0, 0, 0, 0, 0, 0, 0)
	}
	longExt = append(longExt, 0x00, 0x50, 0x01, 0xBB)
	v6Long := buildIPv6(uint16(len(longExt)), 60, src6, dst6, longExt)
	rLong, _, _ := ParsePFLOGPacket(ts, "kernel", buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 1, "en0", "", 3, 0xffffffff, v6Long))
	if rLong.Proto != "unknown" || rLong.Sport != nil {
		t.Fatalf("ipv6 >8 ext hdrs mismatch: %+v", rLong)
	}

	// 7. Control-char / ANSI escape / newline sanitization in ifname and ruleset.
	dirtyPkt := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "en0\nspoof", "bad\x1b[31m", 1, 0xffffffff, nil)
	rDirty, _, _ := ParsePFLOGPacket(ts, "other", dirtyPkt)
	if rDirty.Iface != "unknown" || rDirty.Ruleset != "" || rDirty.TSSource != "wall_fallback" {
		t.Fatalf("dirty field sanitization failed: %+v", rDirty)
	}
}

func TestTestOnlyPcapReplayCrossCheckAppleTCPDump(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/tcpdump"); err != nil {
		t.Skip("/usr/sbin/tcpdump unavailable")
	}

	// Build two canonical XNU DLT_PFLOG packets and verify Apple's own tcpdump
	// decodes identical rule, direction, action, interface, IPs, and ports.
	tcpSYN := make([]byte, 20)
	binary.BigEndian.PutUint16(tcpSYN[0:2], 54321)
	binary.BigEndian.PutUint16(tcpSYN[2:4], 443)
	tcpSYN[12] = 0x50
	tcpSYN[13] = 0x02 // SYN
	ip4 := buildIPv4(20, 40, 0, 6, [4]byte{10, 1, 0, 2}, [4]byte{1, 1, 1, 1}, tcpSYN)
	pkt1 := buildPFLOGPacket(pflogRealHdrLen, afInetDarwin, pfActionDrop, 0, 1, "utun233", "", 7, 0xffffffff, ip4)

	udpHdr := make([]byte, 8)
	binary.BigEndian.PutUint16(udpHdr[0:2], 5353)
	binary.BigEndian.PutUint16(udpHdr[2:4], 53)
	binary.BigEndian.PutUint16(udpHdr[4:6], 8)
	ip6 := buildIPv6(8, 17,
		[16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		[16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
		udpHdr)
	pkt2 := buildPFLOGPacket(pflogRealHdrLen, afInet6Darwin, pfActionDrop, 0, 2, "en0", "", 12, 0xffffffff, ip6)

	// Run our BPF filter + parser first.
	insns := PFLOGDropFilter()
	cap1 := EvalBPFFilter(insns, pkt1)
	cap2 := EvalBPFFilter(insns, pkt2)
	if cap1 != 88 || cap2 != 108 {
		t.Fatalf("unexpected filter caps: %d, %d", cap1, cap2)
	}
	ts := time.Unix(1797610000, 0).UTC()
	r1, keep1, err1 := ParsePFLOGPacket(ts, "kernel", pkt1[:cap1])
	r2, keep2, err2 := ParsePFLOGPacket(ts, "kernel", pkt2[:cap2])
	if err1 != nil || !keep1 || err2 != nil || !keep2 {
		t.Fatalf("parse failed: (%v,%v) (%v,%v)", keep1, err1, keep2, err2)
	}
	if r1.Iface != "utun233" || r1.RuleNR != 7 || r1.Src != "10.1.0.2" || r1.Dst != "1.1.1.1" || *r1.Sport != 54321 || *r1.Dport != 443 {
		t.Fatalf("r1 mismatch: %+v", r1)
	}
	if r2.Iface != "en0" || r2.RuleNR != 12 || r2.Src != "2001:db8::1" || r2.Dst != "2001:db8::2" || *r2.Sport != 5353 || *r2.Dport != 53 {
		t.Fatalf("r2 mismatch: %+v", r2)
	}

	// Write standard little-endian libpcap with DLT_PFLOG (117).
	var pcap bytes.Buffer
	_ = binary.Write(&pcap, binary.LittleEndian, uint32(0xa1b2c3d4))
	_ = binary.Write(&pcap, binary.LittleEndian, uint16(2))
	_ = binary.Write(&pcap, binary.LittleEndian, uint16(4))
	_ = binary.Write(&pcap, binary.LittleEndian, int32(0))
	_ = binary.Write(&pcap, binary.LittleEndian, uint32(0))
	_ = binary.Write(&pcap, binary.LittleEndian, uint32(256))
	_ = binary.Write(&pcap, binary.LittleEndian, uint32(117)) // DLT_PFLOG
	for _, p := range [][]byte{pkt1, pkt2} {
		_ = binary.Write(&pcap, binary.LittleEndian, uint32(1797610000))
		_ = binary.Write(&pcap, binary.LittleEndian, uint32(0))
		_ = binary.Write(&pcap, binary.LittleEndian, uint32(len(p)))
		_ = binary.Write(&pcap, binary.LittleEndian, uint32(len(p)))
		pcap.Write(p)
	}

	pcapPath := filepath.Join(t.TempDir(), "pflog-darwin.pcap")
	if err := os.WriteFile(pcapPath, pcap.Bytes(), 0o600); err != nil {
		t.Fatalf("write pcap: %v", err)
	}
	out, err := exec.Command("/usr/sbin/tcpdump", "-n", "-e", "-tt", "-r", pcapPath).CombinedOutput()
	if err != nil {
		t.Fatalf("tcpdump failed: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{
		"rule 7/", "block in on utun233", "10.1.0.2.54321 > 1.1.1.1.443",
		"rule 12/", "block out on en0", "2001:db8::1.5353 > 2001:db8::2.53",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("tcpdump output missing %q:\n%s", want, text)
		}
	}
}
