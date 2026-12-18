//go:build darwin

package pflogwatch

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"
)

type bpfStep struct {
	label string
	code  uint16
	jt    string
	jf    string
	k     uint32
}

// PFLOGDropFilter returns the verified classic BPF program installed on Darwin
// pflog0..pflog15 via BIOCSETF.
//
// Kernel-enforced invariants before copying bytes to userspace:
//  1. Drops every non-block action (accepts ONLY PF_DROP=1 and PF_SYNPROXY_DROP=10).
//  2. Drops unsupported pfloghdr layouts in-kernel (requires canonical XNU length==61 and wirelen>=64).
//  3. IPv4 (af==2): verifies wirelen>=84, version==4, IHL>=20, tot_len>=IHL, wirelen>=64+IHL;
//     returns 64+IHL+4 ONLY for initial-fragment TCP/UDP with tot_len>=IHL+4 and wirelen>=64+IHL+4
//     (ports only, >=4 B before UDP payload and >=16 B before TCP payload), 64+IHL for non-TCP/UDP,
//     non-initial fragments, or short tot_len/wirelen, and 64 for truncated/malformed IPv4.
//  4. IPv6 (af==30): verifies wirelen>=104, version==6; returns 108 (64+40+4) ONLY for direct
//     TCP/UDP with payload_len>=4 and wirelen>=108 (ports only, 0 payload bytes), 104 (64+40) for
//     all other next_hdr values or short payload_len/wirelen, and 64 for truncated/malformed IPv6.
//  5. Maximum possible capture length is MaxBPFSnaplen (128 bytes); zero application payload
//     bytes are ever copied from kernel to userspace.
func PFLOGDropFilter() []unix.BpfInsn {
	const (
		ldBAbs  = unix.BPF_LD | unix.BPF_B | unix.BPF_ABS
		ldHAbs  = unix.BPF_LD | unix.BPF_H | unix.BPF_ABS
		ldWLen  = unix.BPF_LD | unix.BPF_W | unix.BPF_LEN
		ldMem   = unix.BPF_LD | unix.BPF_MEM
		ldxBMsh = unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH
		ldxMem  = unix.BPF_LDX | unix.BPF_MEM
		stMem   = unix.BPF_ST
		aluAndK = unix.BPF_ALU | unix.BPF_AND | unix.BPF_K
		aluAddK = unix.BPF_ALU | unix.BPF_ADD | unix.BPF_K
		miscTXA = unix.BPF_MISC | unix.BPF_TXA
		jmpEqK  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jmpGeK  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		jmpGeX  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_X
		jmpSetK = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		retK    = unix.BPF_RET | unix.BPF_K
		retA    = unix.BPF_RET | unix.BPF_A
	)

	steps := []bpfStep{
		// Require PF_DROP (1) or PF_SYNPROXY_DROP (10)
		{code: ldBAbs, k: 2},
		{code: jmpEqK, jt: "check_len", k: pfActionDrop},
		{code: jmpEqK, jt: "check_len", jf: "drop", k: pfActionSynproxyDrop},

		// Require canonical XNU pfloghdr.length == 61 and wirelen >= 64; drop unsupported layouts in-kernel.
		{label: "check_len"},
		{code: ldBAbs, k: 0},
		{code: jmpEqK, jf: "drop", k: pflogRealHdrLen},
		{code: ldWLen},
		{code: jmpGeK, jf: "drop", k: pflogPaddedHdrLen},

		// Branch on pfloghdr.af
		{code: ldBAbs, k: 1},
		{code: jmpEqK, jt: "ipv4", jf: "check_ipv6", k: afInetDarwin},

		// --- IPv4 path (base offset 64) ---
		{label: "ipv4"},
		{code: ldWLen},
		{code: jmpGeK, jf: "ret_pflog", k: 84},
		{code: ldBAbs, k: 64},
		{code: aluAndK, k: 0xf0},
		{code: jmpEqK, jf: "ret_pflog", k: 0x40},
		{code: ldxBMsh, k: 64}, // X = IHL (0..60)
		{code: miscTXA},        // A = IHL
		{code: jmpGeK, jf: "ret_pflog", k: 20},
		// Require tot_len >= IHL
		{code: ldHAbs, k: 66},
		{code: jmpGeX, jf: "ret_pflog"},
		// Store M[0] = 64 + IHL and require wirelen >= 64 + IHL
		{code: miscTXA},
		{code: aluAddK, k: pflogPaddedHdrLen},
		{code: stMem, k: 0},
		{code: ldWLen},
		{code: ldxMem, k: 0},
		{code: jmpGeX, jf: "ret_pflog"},
		// Reload X = IHL
		{code: ldxBMsh, k: 64},
		// Non-initial IPv4 fragment -> return 64 + IHL (0 L4/payload bytes)
		{code: ldHAbs, k: 70},
		{code: jmpSetK, jt: "ret_v4_hdr", k: 0x1fff},
		// Only TCP (6) and UDP (17) get +4 port bytes
		{code: ldBAbs, k: 73},
		{code: jmpEqK, jt: "check_v4_ports", k: 6},
		{code: jmpEqK, jt: "check_v4_ports", jf: "ret_v4_hdr", k: 17},

		// Require tot_len >= IHL + 4 AND wirelen >= 64 + IHL + 4 before capturing ports
		{label: "check_v4_ports"},
		{code: miscTXA},     // A = IHL
		{code: aluAddK, k: 4},
		{code: stMem, k: 1}, // M[1] = IHL + 4
		{code: ldHAbs, k: 66},
		{code: ldxMem, k: 1},
		{code: jmpGeX, jf: "ret_v4_hdr"},
		{code: miscTXA}, // A = IHL + 4
		{code: aluAddK, k: pflogPaddedHdrLen},
		{code: stMem, k: 2}, // M[2] = 64 + IHL + 4
		{code: ldWLen},
		{code: ldxMem, k: 2},
		{code: jmpGeX, jf: "ret_v4_hdr"},
		{code: ldMem, k: 2}, // A = 64 + IHL + 4 (88..128)
		{code: retA},

		{label: "ret_v4_hdr"},
		{code: ldMem, k: 0}, // A = 64 + IHL (84..124)
		{code: retA},

		// --- IPv6 path (base offset 64) ---
		{label: "check_ipv6"},
		{code: jmpEqK, jf: "ret_pflog", k: afInet6Darwin},
		{code: ldWLen},
		{code: jmpGeK, jf: "ret_pflog", k: 104},
		{code: ldBAbs, k: 64},
		{code: aluAndK, k: 0xf0},
		{code: jmpEqK, jf: "ret_pflog", k: 0x60},
		{code: ldBAbs, k: 70}, // next_hdr = ip6[6]
		{code: jmpEqK, jt: "check_v6_ports", k: 6},
		{code: jmpEqK, jt: "check_v6_ports", jf: "ret_v6_hdr", k: 17},

		{label: "check_v6_ports"},
		{code: ldHAbs, k: 68}, // payload_len = ip6[4:6]
		{code: jmpGeK, jf: "ret_v6_hdr", k: 4},
		{code: ldWLen},
		{code: jmpGeK, jf: "ret_v6_hdr", k: 108},
		{code: retK, k: 108},

		{label: "ret_v6_hdr"},
		{code: retK, k: 104},

		{label: "ret_pflog"},
		{code: retK, k: pflogPaddedHdrLen},

		{label: "drop"},
		{code: retK, k: 0},
	}

	labels := map[string]int{}
	pc := 0
	for _, s := range steps {
		if s.label != "" {
			labels[s.label] = pc
			continue
		}
		pc++
	}

	out := make([]unix.BpfInsn, 0, pc)
	pc = 0
	for _, s := range steps {
		if s.label != "" {
			continue
		}
		var jt, jf uint8
		if s.jt != "" {
			target, ok := labels[s.jt]
			if !ok || target < pc+1 || target-(pc+1) > 255 {
				panic(fmt.Sprintf("invalid BPF jt target %q at pc=%d", s.jt, pc))
			}
			jt = uint8(target - (pc + 1))
		}
		if s.jf != "" {
			target, ok := labels[s.jf]
			if !ok || target < pc+1 || target-(pc+1) > 255 {
				panic(fmt.Sprintf("invalid BPF jf target %q at pc=%d", s.jf, pc))
			}
			jf = uint8(target - (pc + 1))
		}
		out = append(out, unix.BpfInsn{Code: s.code, Jt: jt, Jf: jf, K: s.k})
		pc++
	}
	return out
}

// EvalBPFFilter executes a classic BPF filter program against pkt, matching
// XNU bsd/net/bpf_filter.c semantics for unit verification.
func EvalBPFFilter(insns []unix.BpfInsn, pkt []byte) uint32 {
	var A, X uint32
	var M [16]uint32
	pc := 0
	for pc < len(insns) {
		in := insns[pc]
		pc++
		switch in.Code {
		case unix.BPF_LD | unix.BPF_B | unix.BPF_ABS:
			if uint64(in.K) >= uint64(len(pkt)) {
				return 0
			}
			A = uint32(pkt[in.K])
		case unix.BPF_LD | unix.BPF_H | unix.BPF_ABS:
			if uint64(in.K)+2 > uint64(len(pkt)) {
				return 0
			}
			A = uint32(binary.BigEndian.Uint16(pkt[in.K : in.K+2]))
		case unix.BPF_LD | unix.BPF_W | unix.BPF_LEN:
			A = uint32(len(pkt))
		case unix.BPF_LD | unix.BPF_MEM:
			if in.K >= 16 {
				return 0
			}
			A = M[in.K]
		case unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH:
			if uint64(in.K) >= uint64(len(pkt)) {
				return 0
			}
			X = uint32(pkt[in.K]&0x0f) << 2
		case unix.BPF_LDX | unix.BPF_MEM:
			if in.K >= 16 {
				return 0
			}
			X = M[in.K]
		case unix.BPF_ST:
			if in.K >= 16 {
				return 0
			}
			M[in.K] = A
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			A &= in.K
		case unix.BPF_ALU | unix.BPF_ADD | unix.BPF_K:
			A += in.K
		case unix.BPF_MISC | unix.BPF_TXA:
			A = X
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if A == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			if A >= in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_X:
			if A >= X {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			if (A & in.K) != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		case unix.BPF_RET | unix.BPF_A:
			return A
		default:
			return 0
		}
	}
	return 0
}
