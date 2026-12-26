package firewallwatch

import (
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const SampleLimit = 16
const LineLimit = 64 * 1024

var handle = regexp.MustCompile(`^Handle flow with processPID: ([0-9]+) and bundleid: (.+)$`)
var known = regexp.MustCompile(`^KNOWN APP FLOW: (.+), return known verdict: (-?[0-9]+)$`)
var digits = regexp.MustCompile(`[0-9]`)
var ipv4Literal = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}`)
var ipCandidate = regexp.MustCompile(`[0-9A-Fa-f:.]+(?:%[a-zA-Z0-9]+)?`)

// Sanitize also handles IP literals embedded in untrusted app/signer fields.
func Sanitize(s string) string {
	// Invalid bytes become U+FFFD first, so JSON round trips cannot change the value.
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = ipv4Literal.ReplaceAllStringFunc(s, func(v string) string {
		if _, e := netip.ParseAddr(v); e == nil {
			return "[ip]"
		}
		return v
	})
	s = ipCandidate.ReplaceAllStringFunc(s, func(v string) string {
		if _, e := netip.ParseAddr(v); e == nil {
			return "[ip]"
		}
		// A dot may start a filename suffix or terminate punctuation. Try the
		// full token first (including IPv4-mapped IPv6), then dot boundaries.
		for i := len(v) - 1; i > 0; i-- {
			if v[i] == '.' {
				if a, e := netip.ParseAddr(v[:i]); e == nil && a.Is6() {
					return "[ip]" + v[i:]
				}
			}
		}
		return v
	})
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	return truncateUTF8(s, 1024)
}

// truncateUTF8 cuts s to at most n bytes without splitting a rune.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

type ALFParser struct {
	Unrecognized uint64   `json:"unrecognized"`
	Invalid      uint64   `json:"invalid_json"`
	Samples      []string `json:"samples"`
}

func (p *ALFParser) unknown(s string) {
	p.Unrecognized++
	s = digits.ReplaceAllString(Sanitize(s), "#")
	s = truncateUTF8(s, 256)
	for _, v := range p.Samples {
		if v == s {
			return
		}
	}
	if len(p.Samples) < SampleLimit {
		p.Samples = append(p.Samples, s)
	}
}
func (p *ALFParser) Parse(line []byte) *Item {
	var v struct {
		Message  string `json:"eventMessage"`
		Category string `json:"category"`
	}
	if len(line) > LineLimit || json.Unmarshal(line, &v) != nil {
		p.Invalid++
		return nil
	}
	if v.Category != "fw" {
		return nil
	}
	it := Item{Source: "alf", Kind: "unknown", Remote: "unknown", Verdict: "unknown", Count: 1, Signer: "unknown"}
	if m := handle.FindStringSubmatch(v.Message); m != nil {
		it.InspectionPath = m[2]
		it.App = Sanitize(m[2])
		return &it
	}
	if m := known.FindStringSubmatch(v.Message); m != nil {
		path := m[1]
		if strings.HasPrefix(path, "file://") {
			u, e := url.Parse(path)
			if e != nil || (u.Host != "" && u.Host != "localhost") {
				p.unknown(v.Message)
				return nil
			}
			path = u.Path
		}
		it.InspectionPath = path
		it.App = Sanitize(path)
		if m[2] == "1" {
			it.Verdict = "allow"
		} else {
			it.Verdict = "verdict_code:" + m[2]
		}
		return &it
	}
	p.unknown(v.Message)
	return nil
}

func BucketIP(s string) (class, bucket string, ok bool) {
	a, e := netip.ParseAddr(s)
	if e != nil {
		return "", "", false
	}
	a = a.Unmap().WithZone("")
	class = "internet-raw-ip"
	switch {
	case a.IsLoopback():
		class = "loopback"
	case netip.MustParsePrefix("100.64.0.0/10").Contains(a) || netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(a):
		class = "tailnet"
	case a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast():
		class = "lan"
	}
	bits := 64
	if a.Is4() {
		bits = 24
	}
	return class, netip.PrefixFrom(a, bits).Masked().String(), true
}
func endpoint(s string) (string, int, bool) {
	s = strings.TrimSpace(s)
	host, p, e := net.SplitHostPort(s)
	if e != nil {
		i := strings.LastIndex(s, ".")
		if i < 0 {
			return "", 0, false
		}
		host, p = s[:i], s[i+1:]
	}
	n, e := strconv.Atoi(p)
	host = strings.Trim(host, "[]")
	if e != nil || n < 1 || n > 65535 {
		return "", 0, false
	}
	return host, n, true
}

func stripNettopProto(s string) (string, bool) {
	for _, p := range []string{"tcp4 ", "tcp6 ", "udp4 ", "udp6 "} {
		if rest, ok := strings.CutPrefix(s, p); ok {
			return strings.TrimSpace(rest), true
		}
	}
	return s, false
}

func isNettopConnectionField(s string) bool {
	rest, hasProto := stripNettopProto(s)
	parts := strings.Split(rest, "<->")
	if len(parts) != 2 {
		parts = strings.Split(rest, "->")
	}
	if len(parts) != 2 {
		return false
	}
	lHost, _, lOK := endpoint(parts[0])
	if !lOK {
		return false
	}
	if _, _, lIP := BucketIP(lHost); !lIP {
		return false
	}
	if hasProto {
		return true
	}
	rHost, _, rOK := endpoint(parts[1])
	if !rOK {
		return false
	}
	_, _, rIP := BucketIP(rHost)
	return rIP
}

// splitRightCSVColumns peels trailingCols comma-separated columns off the right
// end of line, preserving any unquoted commas or quotes inside column 0 (such
// as raw macOS process names in nettop output).
func splitRightCSVColumns(line string, trailingCols int) (first string, tail []string, ok bool) {
	if trailingCols < 1 {
		return "", nil, false
	}
	tail = make([]string, trailingCols)
	rem := line
	for i := trailingCols - 1; i >= 0; i-- {
		idx := strings.LastIndexByte(rem, ',')
		if idx < 0 {
			return "", nil, false
		}
		tail[i] = strings.TrimSpace(rem[idx+1:])
		rem = rem[:idx]
	}
	return strings.TrimSpace(rem), tail, true
}

func unquoteNettopFirst(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func isNettopHeaderColName(s string) bool {
	if s == "" {
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// parseNettopHeader validates the initial CSV header line emitted by
// `nettop -L 1 -n -x -J bytes_out` (column 0 must be "" or "time", every
// header cell must be empty or an ASCII column identifier, and "bytes_out"
// must appear exactly once in columns 1..N).
func parseNettopHeader(line string) (trailingCols, byteTailIdx int, ok bool) {
	cols := strings.Split(line, ",")
	if len(cols) < 2 {
		return 0, -1, false
	}
	col0 := strings.TrimSpace(cols[0])
	if col0 != "" && col0 != "time" {
		return 0, -1, false
	}
	byteTailIdx = -1
	for i := 1; i < len(cols); i++ {
		name := strings.TrimSpace(cols[i])
		if !isNettopHeaderColName(name) {
			return 0, -1, false
		}
		if name == "bytes_out" {
			if byteTailIdx >= 0 {
				return 0, -1, false
			}
			byteTailIdx = i - 1
		}
	}
	if byteTailIdx < 0 {
		return 0, -1, false
	}
	return len(cols) - 1, byteTailIdx, true
}

// ParseNettop accepts numeric CSV connection rows, never process totals or DNS
// names. Positive bytes_out establishes outbound traffic, not SYN direction.
// Parsing is line-oriented and right-anchored so unquoted quotes, commas,
// ",bytes_out,", or "->" inside local process names cannot abort parsing,
// hijack byteColumn, or attribute traffic to a preceding process.
func ParseNettop(text string) (items []Item, unrecognized uint64) {
	app, procName, pid := "", "", 0
	headerSeen := false
	trailingCols := 0
	byteTailIdx := -1
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !headerSeen {
			var ok bool
			trailingCols, byteTailIdx, ok = parseNettopHeader(line)
			if !ok {
				unrecognized++
				return
			}
			headerSeen = true
			continue
		}
		firstRaw, tail, ok := splitRightCSVColumns(line, trailingCols)
		if !ok || firstRaw == "" {
			unrecognized++
			app, procName, pid = "", "", 0
			continue
		}
		first := unquoteNettopFirst(firstRaw)
		if !isNettopConnectionField(first) {
			if i := strings.LastIndex(firstRaw, "."); i > 0 {
				if n, e := strconv.Atoi(firstRaw[i+1:]); e == nil && n > 0 {
					app, procName, pid = Sanitize(firstRaw[:i]), firstRaw[:i], n
					continue
				}
			}
			unrecognized++
			app, procName, pid = "", "", 0
			continue
		}
		if app == "" || byteTailIdx < 0 || byteTailIdx >= len(tail) {
			unrecognized++
			continue
		}
		parts := strings.Split(first, "<->")
		if len(parts) != 2 {
			parts = strings.Split(first, "->")
		}
		if len(parts) != 2 {
			unrecognized++
			continue
		}
		peer, n, ok := endpoint(parts[1])
		if !ok {
			unrecognized++
			continue
		}
		class, bucket, ok := BucketIP(peer)
		if !ok {
			unrecognized++
			continue
		}
		b, e := strconv.ParseUint(tail[byteTailIdx], 10, 64)
		if e != nil {
			unrecognized++
			continue
		}
		if b == 0 {
			continue
		}
		items = append(items, Item{Source: "nettop", Kind: "outbound", App: app, Signer: "unknown", Verdict: "observed", Remote: class, RemotePort: &n, Bucket: bucket, MBOut: float64(b) / 1e6, Count: 1, PID: pid, ProcName: procName})
	}
	return
}

// persistedText reports whether a stored string meets the persisted-text
// invariants: valid UTF-8, at most limit bytes, no control characters. The
// validator uses this, not Sanitize idempotence, because a cap cut can turn a
// non-address token into an address-looking fragment.
func persistedText(s string, limit int) bool {
	if len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
