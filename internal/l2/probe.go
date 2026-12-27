// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"cmp"
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/net/bpf"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
	"github.com/59k-ai/cysec-scanner/internal/scope"
)

// maxARPTargets is how many addresses one run may ask for, over all interfaces.
const maxARPTargets = 4096

// maxFrame is the most that is read of a frame: a jumbo frame.
const maxFrame = 9216

var allNodes = netip.MustParseAddr("ff02::1")

// arpTarget is one address to ask for on one interface.
type arpTarget struct {
	iface string
	addr  netip.Addr
}

// hostView is what this machine looks like at one moment.
type hostView struct {
	links []netutil.Interface // the physical interfaces
	macs  map[string]bool     // of all interfaces
	addrs map[netip.Addr]bool // of all interfaces
}

// arpTargets returns the addresses to ask for, in order, at most maxARPTargets.
//
// First comes the /24 of each private address that a device outside our subnets
// claimed, on the interface where it was seen; those with most devices lead.
// Then come the extra ranges, on every interface. An interface without an IPv4
// address gets none, because a request needs a sender address, and 0.0.0.0 can
// make a starting host give up its own. Left out are public addresses, our own,
// the excluded ones, and every address an excluded MAC was seen with.
//
// overBudget names the interfaces with addresses that did not fit.
func arpTargets(t *Table, o Options, h hostView) (targets []arpTarget, overBudget map[string]bool) {
	overBudget = map[string]bool{}
	var onLink []netip.Prefix
	var senders []string
	for _, l := range h.links {
		for _, p := range l.Addrs {
			if p.Addr().Is4() {
				onLink = append(onLink, p.Masked())
			}
		}
		if _, ok := ownIPv4(l, netip.Addr{}); ok {
			senders = append(senders, l.Name)
		}
	}
	excluded := plainPrefixes(o.ExcludePrefixes)
	excludedMACs := excludedMACs(o)
	held := t.addrsOf(excludedMACs)

	planned := map[arpTarget]bool{}
	// add plans the addresses of block, except the network and broadcast
	// address of the range it is a part of.
	add := func(iface string, block, whole netip.Prefix, skip []netip.Prefix) {
		if overBudget[iface] || slices.ContainsFunc(excluded, func(p netip.Prefix) bool {
			return p.Bits() <= block.Bits() && p.Contains(block.Addr())
		}) {
			return
		}
		for a := block.Addr(); block.Contains(a); a = a.Next() {
			target := arpTarget{iface, a}
			if whole.Bits() < 31 && (a == whole.Addr() || !whole.Contains(a.Next())) ||
				!hostAddr(a) || h.addrs[a] || held[a] || planned[target] ||
				scope.Contains(excluded, a) || scope.Contains(skip, a) {
				continue
			}
			if len(targets) == maxARPTargets {
				overBudget[iface] = true
				return
			}
			planned[target] = true
			targets = append(targets, target)
		}
	}

	type seenRange struct {
		iface string
		p     netip.Prefix
	}
	devices := map[seenRange]map[string]bool{}
	for _, c := range t.ForeignIPv4(onLink) {
		// A tagged frame comes from a VLAN that our untagged request does not reach.
		if c.Tagged || excludedMACs[c.MAC] || scope.Contains(excluded, c.Addr) || !slices.Contains(senders, c.Interface) {
			continue
		}
		r := seenRange{c.Interface, netip.PrefixFrom(c.Addr, 24).Masked()}
		if devices[r] == nil {
			devices[r] = map[string]bool{}
		}
		devices[r][c.MAC] = true
	}
	for _, r := range slices.SortedFunc(maps.Keys(devices), func(a, b seenRange) int {
		return cmp.Or(cmp.Compare(len(devices[b]), len(devices[a])), a.p.Addr().Compare(b.p.Addr()), cmp.Compare(a.iface, b.iface))
	}) {
		add(r.iface, r.p, r.p, onLink)
	}

	for _, p := range plainPrefixes(o.ExtraRanges) {
		if _, class := scope.Classify(p.String()); class != scope.Private || !p.Addr().Is4() || p.Addr().IsLoopback() {
			continue
		}
		// In blocks of a /24, so that a large range does not all go to the first
		// interface, and an excluded part costs nothing.
		for block := netip.PrefixFrom(p.Addr(), max(p.Bits(), 24)); p.Contains(block.Addr()); block = nextBlock(block) {
			for _, iface := range senders {
				add(iface, block, p, nil)
			}
			if len(overBudget) == len(senders) {
				return targets, overBudget
			}
		}
	}
	return targets, overBudget
}

// nextBlock returns the IPv4 prefix after p, or one without a valid address.
func nextBlock(p netip.Prefix) netip.Prefix {
	b := p.Addr().As4()
	n := uint64(binary.BigEndian.Uint32(b[:])) + 1<<(32-p.Bits())
	if n > 0xffffffff {
		return netip.Prefix{}
	}
	binary.BigEndian.PutUint32(b[:], uint32(n))
	return netip.PrefixFrom(netip.AddrFrom4(b), p.Bits())
}

// plainPrefixes returns the valid prefixes in canonical form, an IPv4-mapped one
// as IPv4.
func plainPrefixes(ps []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		if p.IsValid() {
			p, _ = scope.Classify(p.String())
			out = append(out, p)
		}
	}
	return out
}

func excludedMACs(o Options) map[string]bool {
	out := map[string]bool{}
	for _, s := range o.ExcludeMACs {
		if mac, ok := canonicalMAC(s); ok {
			out[mac] = true
		}
	}
	return out
}

// addrsOf returns every address the given MACs were seen with, also those a
// frame did not prove.
func (t *Table) addrsOf(macs map[string]bool) map[netip.Addr]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[netip.Addr]bool{}
	for mac := range macs {
		if e := t.macs[mac]; e != nil {
			for a := range e.addrs {
				out[a] = true
			}
			for a := range e.unconfirmed {
				out[a] = true
			}
		}
	}
	return out
}

// echoExcluded reports whether an exclusion forbids the echo request to ff02::1:
// every IPv6 host on the link takes it and may answer from its link-local
// address, so it cannot leave out a single one.
func echoExcluded(o Options) bool {
	return len(o.ExcludeMACs) > 0 || slices.ContainsFunc(o.ExcludePrefixes, func(p netip.Prefix) bool {
		return p.Overlaps(netip.MustParsePrefix("fe80::/10")) || p.Contains(allNodes)
	})
}

// ownIPv4 returns the address of l to ask for target with: the one in the subnet
// of target, otherwise the first, a self-assigned one (169.254.0.0/16) last.
func ownIPv4(l netutil.Interface, target netip.Addr) (netip.Addr, bool) {
	var best netip.Addr
	for _, p := range l.Addrs {
		a := p.Addr()
		if !a.Is4() || !hostAddr(a) {
			continue
		}
		if p.Contains(target) {
			return a, true
		}
		if !best.IsValid() || best.IsLinkLocalUnicast() && !a.IsLinkLocalUnicast() {
			best = a
		}
	}
	return best, best.IsValid()
}

func ownLinkLocal(l netutil.Interface) (netip.Addr, bool) {
	for _, p := range l.Addrs {
		if linkLocal6(p.Addr()) {
			return p.Addr(), true
		}
	}
	return netip.Addr{}, false
}

// arpRequest is a broadcast frame that asks who has target.
func arpRequest(mac net.HardwareAddr, sender, target netip.Addr) []byte {
	b := make([]byte, 0, 60)
	b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	b = append(b, mac...)
	b = append(b, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1)
	b = append(append(b, mac...), sender.AsSlice()...)
	b = append(append(b, 0, 0, 0, 0, 0, 0), target.AsSlice()...)
	return b[:60] // padded to the shortest Ethernet frame
}

// echoRequest is a frame with an ICMPv6 echo request to ff02::1.
func echoRequest(mac net.HardwareAddr, src netip.Addr, id int) ([]byte, error) {
	msg, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: id, Seq: 1, Data: make([]byte, 8)},
	}).Marshal(icmp.IPv6PseudoHeader(src.AsSlice(), allNodes.AsSlice()))
	if err != nil {
		return nil, err
	}
	b := append([]byte{0x33, 0x33, 0, 0, 0, 1}, mac...)
	b = append(b, 0x86, 0xdd, 0x60, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(msg)))
	b = append(b, protoICMPv6, 1) // hop limit 1: ff02::1 stays on the link
	b = append(append(b, src.AsSlice()...), allNodes.AsSlice()...)
	return append(b, msg...), nil
}

// isAnswer reports whether a frame that Parse accepted answers a request of this
// machine, given its MACs. That is an ARP reply or a solicited neighbour
// advertisement addressed to us, or an echo reply.
//
// It does not matter whether this package or the kernel asked: a proxy ARP
// gateway answers the kernel's requests during a sweep in the same way. A reply
// that announces the sender's own address (sender and target address are equal)
// is unprompted, also from an address we asked for.
func isAnswer(frame []byte, own map[string]bool) bool {
	if len(frame) < 14 {
		return false
	}
	is := func(b []byte) bool { return own[net.HardwareAddr(b).String()] }
	toUs := is(frame[:6])
	typ, b := binary.BigEndian.Uint16(frame[12:]), frame[14:]
	for (typ == etherVLAN || typ == etherQinQ) && len(b) >= 4 {
		typ, b = binary.BigEndian.Uint16(b[2:]), b[4:]
	}
	switch {
	case typ == etherARP && len(b) >= 28:
		return b[7] == 2 && string(b[14:18]) != string(b[24:28]) && (toUs || is(b[18:24]))
	case typ == etherIPv6 && len(b) >= 40:
		next, b := b[6], b[40:]
		for (next == protoHopByHop || next == protoRouting || next == protoDestOptions) && len(b) >= 8 {
			next, b = b[0], b[min(len(b), (int(b[1])+1)*8):]
		}
		if next != protoICMPv6 || len(b) < 5 {
			return false
		}
		return b[0] == 129 || b[0] == 136 && b[4]&0x40 != 0 && toUs
	}
	return false
}

// protocolFilter is the program for the socket: only frames of the protocols
// that Parse reads get through, so that no other traffic reaches this process.
// It allows for one VLAN tag in the frame. IPv6 with an extension header passes
// only for ICMPv6 after hop-by-hop options, as MLD has it.
func protocolFilter() []bpf.Instruction {
	// X is 4 behind a VLAN tag, otherwise 0; every offset below adds it.
	load := func(off uint32, size int) bpf.Instruction { return bpf.LoadIndirect{Off: off, Size: size} }
	pass, drop := bpf.RetConstant{Val: maxFrame}, bpf.RetConstant{Val: 0}
	// when runs then, which must end in a return, if the loaded value is v.
	when := func(v uint32, then ...bpf.Instruction) []bpf.Instruction {
		return append([]bpf.Instruction{bpf.JumpIf{Cond: bpf.JumpEqual, Val: v, SkipFalse: uint8(len(then))}}, then...)
	}
	anyOf := func(vs ...uint32) []bpf.Instruction {
		var out []bpf.Instruction
		for _, v := range vs {
			out = append(out, when(v, pass)...)
		}
		return out
	}

	ports := []uint32{67, 68, 137, 138, 1900, 5353, 5355}
	v4 := []bpf.Instruction{
		load(23, 1),
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: protoUDP, SkipTrue: 1},
		drop,
		load(20, 2),
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x3fff, SkipFalse: 1}, // a fragment
		drop,
		load(14, 1), // the header length, added to X
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0x0f},
		bpf.ALUOpConstant{Op: bpf.ALUOpShiftLeft, Val: 2},
		bpf.ALUOpX{Op: bpf.ALUOpAdd},
		bpf.TAX{},
		load(14, 2),
	}
	v4 = append(v4, anyOf(ports...)...)
	v4 = append(append(v4, load(16, 2)), anyOf(ports...)...)
	v4 = append(v4, drop)

	udp6 := append([]bpf.Instruction{load(54, 2)}, anyOf(1900, 5353, 5355)...)
	udp6 = append(append(udp6, load(56, 2)), anyOf(1900, 5353, 5355)...)
	udp6 = append(udp6, drop)
	icmp6 := append([]bpf.Instruction{load(54, 1)}, anyOf(128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 143)...)
	icmp6 = append(icmp6, drop)
	options := append([]bpf.Instruction{load(54, 1)}, anyOf(protoICMPv6)...)
	options = append(options, drop)
	v6 := []bpf.Instruction{load(20, 1)}
	v6 = append(v6, when(protoUDP, udp6...)...)
	v6 = append(v6, when(protoICMPv6, icmp6...)...)
	v6 = append(v6, when(protoHopByHop, options...)...)
	v6 = append(v6, drop)

	out := []bpf.Instruction{
		bpf.LoadConstant{Dst: bpf.RegX, Val: 0},
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherVLAN, SkipTrue: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherQinQ, SkipFalse: 2},
		bpf.LoadConstant{Dst: bpf.RegX, Val: 4},
		load(12, 2),
	}
	out = append(out, anyOf(etherARP, etherLLDP)...)
	out = append(out, when(etherIPv4, v4...)...)
	out = append(out, when(etherIPv6, v6...)...)
	out = append(out, bpf.JumpIf{Cond: bpf.JumpGreaterThan, Val: maxLength, SkipFalse: 1}, drop, load(14, 2))
	out = append(out, anyOf(0x4242, 0xaaaa)...) // LLC of STP and of CDP
	return append(out, drop)
}
