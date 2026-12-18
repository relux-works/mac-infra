//go:build darwin

package pflogwatch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	bpfHdrMinLen      = 18
	pflogRealHdrLen   = 61
	pflogPaddedHdrLen = 64

	pfActionDrop         = 1
	pfActionSynproxyDrop = 10

	afInetDarwin  = 2
	afInet6Darwin = 30

	maxIPv6ExtHops = 8
)

var (
	ErrUnsupportedPFLOGLayout = errors.New("unsupported pflog header layout")
	ErrTruncatedPFLOGPacket   = errors.New("truncated pflog header")
)

// Exact Darwin XNU PFRES_NAMES mapping (bsd/net/pfvar.h).
var darwinPFReasonNames = [...]string{
	0:  "match",
	1:  "bad-offset",
	2:  "fragment",
	3:  "short",
	4:  "normalize",
	5:  "memory",
	6:  "bad-timestamp",
	7:  "congestion",
	8:  "ip-option",
	9:  "proto-cksum",
	10: "state-mismatch",
	11: "state-insert",
	12: "state-limit",
	13: "src-limit",
	14: "synproxy",
	15: "dummynet",
	16: "invalid-port",
}

func pfReasonName(code uint8) string {
	if int(code) < len(darwinPFReasonNames) {
		return darwinPFReasonNames[code]
	}
	return fmt.Sprintf("unknown_%d", code)
}

func pfDirName(code uint8) string {
	switch code {
	case 0:
		return "inout"
	case 1:
		return "in"
	case 2:
		return "out"
	default:
		return "unknown"
	}
}

func pfActionName(code uint8) (string, bool) {
	switch code {
	case pfActionDrop:
		return "block", true
	case pfActionSynproxyDrop:
		return "synproxy_drop", true
	default:
		return "", false
	}
}

func protoName(num uint8) string {
	switch num {
	case 1:
		return "icmp"
	case 2:
		return "igmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 51:
		return "ah"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	default:
		return fmt.Sprintf("proto_%d", num)
	}
}

func isIPv6ExtHdr(nh uint8) bool {
	return nh == 0 || nh == 43 || nh == 44 || nh == 60
}

func sanitizePFLOGField(raw []byte, allowSlash bool, fallback string) string {
	end := len(raw)
	for i, b := range raw {
		if b == 0 {
			end = i
			break
		}
	}
	if end > 15 {
		end = 15
	}
	out := make([]byte, 0, end)
	for i := 0; i < end; i++ {
		b := raw[i]
		ok := (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' || b == ':' ||
			(allowSlash && b == '/')
		if !ok {
			return fallback
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		return fallback
	}
	return string(out)
}

// DecodeBPFBuffer decodes Darwin LP64 bpf_hdr frames using explicit little-endian
// offsets, signed timeval32 decoding, widened uint64 bounds checks, and strict
// 3-index slice capacity capping (cap(pkt) == len(pkt)).
func DecodeBPFBuffer(buf []byte, now func() time.Time, maxSnaplen uint32, emit func(ts time.Time, tsSource string, pkt []byte)) uint64 {
	var decodeErrors uint64
	n := uint64(len(buf))
	var offset uint64
	for offset < n {
		rem := n - offset
		if rem < bpfHdrMinLen {
			decodeErrors++
			break
		}
		hdr := buf[offset : offset+bpfHdrMinLen]
		tvSec := int32(binary.LittleEndian.Uint32(hdr[0:4]))
		tvUsec := int32(binary.LittleEndian.Uint32(hdr[4:8]))
		caplen := binary.LittleEndian.Uint32(hdr[8:12])
		datalen := binary.LittleEndian.Uint32(hdr[12:16])
		hdrlen := binary.LittleEndian.Uint16(hdr[16:18])

		if hdrlen < bpfHdrMinLen || uint64(hdrlen) > rem {
			decodeErrors++
			break
		}
		if caplen > datalen || (maxSnaplen > 0 && caplen > maxSnaplen) {
			decodeErrors++
			break
		}
		avail := rem - uint64(hdrlen)
		if uint64(caplen) > avail {
			decodeErrors++
			break
		}

		pktStart := offset + uint64(hdrlen)
		pktEnd := pktStart + uint64(caplen)
		// 3-index slice caps capacity strictly to len(pkt) so downstream slicing
		// cannot read bytes belonging to subsequent BPF records.
		pkt := buf[pktStart:pktEnd:pktEnd]

		var ts time.Time
		tsSource := "wall_fallback"
		if tvSec > 0 && tvUsec >= 0 && tvUsec < 1_000_000 {
			ts = time.Unix(int64(tvSec), int64(tvUsec)*1000).UTC()
			tsSource = "kernel"
		} else if now != nil {
			ts = now().UTC()
		} else {
			ts = time.Now().UTC()
		}

		emit(ts, tsSource, pkt)

		if pktEnd == n {
			// Permit an unpadded final complete record.
			break
		}
		step := (uint64(hdrlen) + uint64(caplen) + 3) &^ 3
		if step == 0 || offset+step > n {
			decodeErrors++
			break
		}
		offset += step
	}
	return decodeErrors
}

// ParsePFLOGPacket decodes a canonical XNU DLT_PFLOG packet into header-only
// DropRecord metadata (zero payload bytes ever read or returned).
func ParsePFLOGPacket(ts time.Time, tsSource string, pkt []byte) (DropRecord, bool, error) {
	if len(pkt) < pflogPaddedHdrLen {
		return DropRecord{}, false, ErrTruncatedPFLOGPacket
	}
	if pkt[0] != pflogRealHdrLen {
		return DropRecord{}, false, fmt.Errorf("%w: length=%d", ErrUnsupportedPFLOGLayout, pkt[0])
	}

	afByte := pkt[1]
	actionByte := pkt[2]
	reasonByte := pkt[3]
	actionName, keep := pfActionName(actionByte)
	if !keep {
		return DropRecord{}, false, nil
	}

	ifname := sanitizePFLOGField(pkt[4:20], false, "unknown")
	ruleset := sanitizePFLOGField(pkt[20:36], true, "")
	rulenrRaw := binary.BigEndian.Uint32(pkt[36:40])
	subrulenrRaw := binary.BigEndian.Uint32(pkt[40:44])
	dirByte := pkt[60]

	ruleNR := int64(-1)
	if rulenrRaw != 0xffffffff {
		ruleNR = int64(rulenrRaw)
	}
	var subruleNR *int64
	if subrulenrRaw != 0xffffffff {
		v := int64(subrulenrRaw)
		subruleNR = &v
	}

	if tsSource != "kernel" {
		tsSource = "wall_fallback"
	}

	rec := DropRecord{
		Schema:    SchemaPFDropsV1,
		TS:        ts.UTC().Format("2006-01-02T15:04:05.000000Z"),
		TSSource:  tsSource,
		Iface:     ifname,
		Dir:       pfDirName(dirByte),
		Action:    actionName,
		AF:        "unknown",
		Proto:     "unknown",
		RuleNR:    ruleNR,
		SubruleNR: subruleNR,
		Ruleset:   ruleset,
		Reason:    pfReasonName(reasonByte),
	}

	ip := pkt[pflogPaddedHdrLen:len(pkt):len(pkt)]
	switch afByte {
	case afInetDarwin:
		rec.AF = "ipv4"
		parseIPv4Meta(ip, &rec)
	case afInet6Darwin:
		rec.AF = "ipv6"
		parseIPv6Meta(ip, &rec)
	}
	return rec, true, nil
}

func parseIPv4Meta(ip []byte, rec *DropRecord) {
	if len(ip) < 20 || (ip[0]>>4) != 4 {
		return
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 {
		return
	}
	totLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totLen < ihl {
		return
	}
	effLen := len(ip)
	if totLen < effLen {
		effLen = totLen
	}
	if effLen < ihl {
		return
	}
	ip = ip[:effLen:effLen]

	var s4, d4 [4]byte
	copy(s4[:], ip[12:16])
	copy(d4[:], ip[16:20])
	rec.Src = netip.AddrFrom4(s4).String()
	rec.Dst = netip.AddrFrom4(d4).String()

	protoNum := ip[9]
	rec.Proto = protoName(protoNum)

	fragOff := binary.BigEndian.Uint16(ip[6:8]) & 0x1fff
	if fragOff == 0 && (protoNum == 6 || protoNum == 17) && effLen >= ihl+4 {
		sp := binary.BigEndian.Uint16(ip[ihl : ihl+2])
		dp := binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
		rec.Sport = &sp
		rec.Dport = &dp
	}
}

func parseIPv6Meta(ip []byte, rec *DropRecord) {
	if len(ip) < 40 || (ip[0]>>4) != 6 {
		return
	}
	var s16, d16 [16]byte
	copy(s16[:], ip[8:24])
	copy(d16[:], ip[24:40])
	rec.Src = netip.AddrFrom16(s16).String()
	rec.Dst = netip.AddrFrom16(d16).String()

	payloadLen := uint64(binary.BigEndian.Uint16(ip[4:6]))
	nextHdr := ip[6]
	// RFC 2675 jumbogram (payload_len == 0 with Hop-by-Hop) is unsupported.
	if payloadLen == 0 && nextHdr == 0 {
		rec.Proto = "unknown"
		return
	}

	declaredEnd := uint64(40) + payloadLen
	effLen64 := uint64(len(ip))
	if declaredEnd < effLen64 {
		effLen64 = declaredEnd
	}
	effLen := int(effLen64)
	ip = ip[:effLen:effLen]

	off := 40
	seenFrag := false
	nonInitialFrag := false
	for hops := 0; isIPv6ExtHdr(nextHdr); hops++ {
		if hops >= maxIPv6ExtHops {
			rec.Proto = "unknown"
			return
		}
		if nextHdr == 44 { // Fragment header (RFC 8200 §4.5)
			if seenFrag {
				rec.Proto = "unknown"
				return
			}
			seenFrag = true
			if off+8 > effLen {
				// Truncated at live 104B BPF cap or short capture: report fragment cleanly.
				rec.Proto = "fragment"
				return
			}
			nh := ip[off]
			fragOff := binary.BigEndian.Uint16(ip[off+2:off+4]) >> 3
			off += 8
			if fragOff != 0 {
				// Non-initial fragment: STOP traversal immediately! Never parse extension headers or L4 bytes.
				nonInitialFrag = true
				if isIPv6ExtHdr(nh) {
					rec.Proto = "fragment"
				} else {
					rec.Proto = protoName(nh)
				}
				return
			}
			nextHdr = nh
			continue
		}
		// Hop-by-Hop (0), Routing (43), Destination Options (60)
		if off+2 > effLen {
			rec.Proto = "ipv6_ext"
			return
		}
		extLen := (int(ip[off+1]) + 1) * 8
		if extLen < 8 || off+extLen > effLen {
			rec.Proto = "unknown"
			return
		}
		nextHdr = ip[off]
		off += extLen
	}

	rec.Proto = protoName(nextHdr)
	if !nonInitialFrag && (nextHdr == 6 || nextHdr == 17) && off+4 <= effLen {
		sp := binary.BigEndian.Uint16(ip[off : off+2])
		dp := binary.BigEndian.Uint16(ip[off+2 : off+4])
		rec.Sport = &sp
		rec.Dport = &dp
	}
}
