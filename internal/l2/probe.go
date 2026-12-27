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

var mappedIPv4 = netip.MustParsePrefix("::ffff:0:0/96")

// allNodes is every IPv6 host on the link.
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
	vlans map[int]int         // VLAN ID by index, for the VLAN interfaces
}

// arpPlan is what one look at the table says about ARP. The maps are by
// interface.
type arpPlan struct {
	targets    []arpTarget     // in order, at most maxARPTargets
	overBudget map[string]bool // has addresses that did not fit, or an extra range it cannot use
	taggedOnly map[string]bool // saw a range that no untagged frame showed
}

// arpTargets plans the addresses to ask for.
//
// First come the extra ranges, on every interface, so that no one on the wire
// can push out what the operator asked for by inventing ranges. An extra range
// that is not wholly private IPv4 space is skipped. Then comes the /24 of each
// private address that a device outside our subnets claimed, on the interface
// where it was seen; those with most devices lead. A range seen only in tagged
// frames is left out: it is in a VLAN that our untagged request does not reach.
//
// An interface without a carrier or without an IPv4 address gets no target. A
// request needs a sender address, and 0.0.0.0 can make a starting host give up
// its own. Left out are public addresses, our own, the excluded ones, and every
// address of an excluded device (see exclusions). If an exclusion cannot be
// read, there are no targets at all.
func arpTargets(t *Table, o Options, h hostView) arpPlan {
	plan := arpPlan{overBudget: map[string]bool{}, taggedOnly: map[string]bool{}}
	excluded := readExclusions(o)
	if excluded.unreadable {
		return plan
	}
	var onLink []netip.Prefix
	var senders []string
	for _, l := range h.links {
		for _, p := range l.Addrs {
			if p.Addr().Is4() {
				onLink = append(onLink, p.Masked())
			}
		}
		if _, ok := ownIPv4(l, netip.Addr{}); ok && l.Running {
			senders = append(senders, l.Name)
		}
	}
	claims := t.ForeignIPv4(onLink) // first, so that no claim is newer than the exclusions
	devices, held := t.excludedDevices(excluded)

	planned := map[arpTarget]bool{}
	// add plans the addresses of block, except the network and broadcast
	// address of the range it is a part of.
	add := func(iface string, block, whole netip.Prefix, skip []netip.Prefix) {
		if plan.overBudget[iface] || slices.ContainsFunc(excluded.prefixes, func(p netip.Prefix) bool {
			return p.Bits() <= block.Bits() && p.Contains(block.Addr())
		}) {
			return
		}
		for a := block.Addr(); block.Contains(a); a = a.Next() {
			target := arpTarget{iface, a}
			if whole.Bits() < 31 && (a == whole.Addr() || !whole.Contains(a.Next())) ||
				!hostAddr(a) || h.addrs[a] || held[a] || planned[target] ||
				scope.Contains(excluded.prefixes, a) || scope.Contains(skip, a) {
				continue
			}
			if len(plan.targets) == maxARPTargets {
				plan.overBudget[iface] = true
				return
			}
			planned[target] = true
			plan.targets = append(plan.targets, target)
		}
	}

	unusable := false
	for _, p := range o.ExtraRanges {
		p, ok := plainPrefix(p)
		if _, class := scope.Classify(p.String()); !ok || class != scope.Private || !p.Addr().Is4() || p.Addr().IsLoopback() {
			unusable = true
			continue
		}
		// In blocks of a /24, so that a large range does not all go to the first
		// interface, and an excluded part costs nothing.
		for block := netip.PrefixFrom(p.Addr(), max(p.Bits(), 24)); p.Contains(block.Addr()) && len(plan.overBudget) < len(senders); block = nextBlock(block) {
			for _, iface := range senders {
				add(iface, block, p, nil)
			}
		}
	}

	type seenRange struct {
		iface string
		p     netip.Prefix
	}
	seen := map[seenRange]map[string]bool{} // the devices in it
	tagged := map[seenRange]bool{}
	// By range alone: one seen untagged on any interface counts as swept for
	// tagged_ranges.
	untagged := map[netip.Prefix]bool{}
	for _, c := range claims {
		if devices[c.MAC] {
			continue
		}
		r := seenRange{c.Interface, netip.PrefixFrom(c.Addr, 24).Masked()}
		if c.Tagged {
			tagged[r] = true
			continue
		}
		untagged[r.p] = true
		if !slices.Contains(senders, c.Interface) {
			continue
		}
		if seen[r] == nil {
			seen[r] = map[string]bool{}
		}
		seen[r][c.MAC] = true
	}
	for r := range tagged {
		if !untagged[r.p] {
			plan.taggedOnly[r.iface] = true
		}
	}
	for _, r := range slices.SortedFunc(maps.Keys(seen), func(a, b seenRange) int {
		return cmp.Or(cmp.Compare(len(seen[b]), len(seen[a])), a.p.Addr().Compare(b.p.Addr()), cmp.Compare(a.iface, b.iface))
	}) {
		add(r.iface, r.p, r.p, onLink)
	}
	if unusable {
		for _, iface := range senders {
			plan.overBudget[iface] = true
		}
	}
	return plan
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

// plainPrefix returns p in canonical form, an IPv4-mapped one as IPv4. It
// reports false for a prefix that is not valid, or that holds IPv4-mapped
// addresses without being one IPv4 range; ::/0 means every IPv6 address.
func plainPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return p, false
	}
	p, _ = scope.Classify(p.String())
	return p, p.Bits() == 0 || !p.Overlaps(mappedIPv4)
}

// exclusions is what must not be probed. An excluded device is an excluded MAC,
// or one that was seen with an excluded address; none of its addresses is asked
// for.
type exclusions struct {
	macs     map[string]bool
	prefixes []netip.Prefix
	// any is true if the options name at least one exclusion. It rules out the
	// echo request to ff02::1, which every device on the link receives.
	any bool
	// unreadable is true if one of them makes no sense. We cannot tell what it
	// was meant to protect, so nothing at all is probed.
	unreadable bool
}

func readExclusions(o Options) exclusions {
	x := exclusions{macs: map[string]bool{}, any: len(o.ExcludeMACs)+len(o.ExcludePrefixes) > 0}
	for _, s := range o.ExcludeMACs {
		mac, ok := canonicalMAC(s)
		x.macs[mac] = true
		x.unreadable = x.unreadable || !ok
	}
	for _, p := range o.ExcludePrefixes {
		p, ok := plainPrefix(p)
		x.prefixes = append(x.prefixes, p)
		x.unreadable = x.unreadable || !ok
	}
	return x
}

// covers reports whether the device with this MAC is excluded. If the table had
// no room for one of its addresses, that one may have been an excluded one.
func (x exclusions) covers(mac string, e *entry) bool {
	if x.macs[mac] {
		return true
	}
	if len(x.prefixes) == 0 {
		return false
	}
	if e.truncated {
		return true
	}
	for a := range e.addrs {
		if scope.Contains(x.prefixes, a) {
			return true
		}
	}
	for a := range e.unconfirmed {
		if scope.Contains(x.prefixes, a) {
			return true
		}
	}
	return false
}

// excludedDevices returns the MACs of the excluded devices, and every address
// they were seen with, also those a frame did not prove.
func (t *Table) excludedDevices(x exclusions) (macs map[string]bool, addrs map[netip.Addr]bool) {
	macs, addrs = map[string]bool{}, map[netip.Addr]bool{}
	if !x.any {
		return macs, addrs
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for mac, e := range t.macs {
		if x.covers(mac, e) {
			macs[mac] = true
			for a := range e.addrs {
				addrs[a] = true
			}
			for a := range e.unconfirmed {
				addrs[a] = true
			}
		}
	}
	return macs, addrs
}

// heldByExcluded reports whether an excluded device was seen with a.
func (t *Table) heldByExcluded(a netip.Addr, x exclusions) bool {
	if !x.any {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for mac, e := range t.macs {
		if (e.addrs[a] != nil || e.unconfirmed[a]) && x.covers(mac, e) {
			return true
		}
	}
	return false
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
