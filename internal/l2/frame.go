// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package l2 finds devices from the frames they put on the local segment.
//
// Frames are untrusted input: every length is checked before it is used, and no
// frame is stored or logged. A Sighting holds copies, never a slice of the frame.
package l2

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
)

// Sighting is one observation of a device on an interface.
type Sighting struct {
	Interface string
	MAC       string // canonical lower-case colon form
	VLAN      int    // 0 = untagged
	// LinkVLAN is the VLAN that Interface itself stands for, if it is a VLAN
	// interface. Its frames have no tag, and what they show is on our link.
	LinkVLAN int
	Source   string       // arp dhcp ndp mld mdns llmnr netbios ssdp lldp cdp stp icmpv6 neighbour
	Addrs    []netip.Addr // only addresses the sender claims as its own
	Hostname string
	// ChassisID (LLDP/CDP only) is "mac:<mac>" for a unicast MAC, otherwise
	// "lldp:<subtype>:<value>" or "cdp:device:<value>", the value hex-encoded
	// when it is not printable UTF-8. Only the "mac:" form identifies a device
	// well enough to merge sightings on it; the others are free text.
	ChassisID string
	Probed    bool // an answer to our probe, not unprompted
	// Unconfirmed is a source address the frame cannot prove local: an IPv4
	// packet to a subnet broadcast. Zero means none. Hostname in such a sighting
	// belongs to this address. Both count only if the same MAC claims the same
	// address in the Addrs of an ARP or NDP sighting with Probed false. Nothing
	// else confirms them: a router that forwards a directed broadcast looks the
	// same, and by proxy ARP it also answers our probe for that address.
	Unconfirmed netip.Addr
}

const (
	etherIPv4  = 0x0800
	etherARP   = 0x0806
	etherVLAN  = 0x8100
	etherIPv6  = 0x86dd
	etherLLDP  = 0x88cc
	etherQinQ  = 0x88a8
	maxLength  = 1500 // a larger type/length value is an EtherType
	maxVLANTag = 2
)

// parser holds what the layers below Ethernet need to know about the frame.
type parser struct {
	s         Sighting
	src       []byte // Ethernet source, the device's own MAC
	broadcast bool   // Ethernet destination is ff:ff:ff:ff:ff:ff
}

// Parse reads one Ethernet frame received on iface. It reports false for a
// frame that is truncated, malformed, from a group or zero source MAC, or not
// one of the discovery protocols.
//
// MAC is always the Ethernet source. Addrs holds only what the frame shows the
// sender to claim: the ARP sender address; NDP addresses (hop limit 255, and an
// advertisement's target only with the Override flag); the IP source of a packet
// sent to 224.0.0.0/24, 255.255.255.255 or ff02::/16; and an fe80::/10 source
// of a unicast ICMPv6, mDNS or LLMNR packet. A subnet broadcast proves nothing,
// because a router can forward it: its source goes in Unconfirmed, not Addrs.
//
// When ARP or NDP names a link-layer address other than the Ethernet source
// (VRRP, a translating bridge), no address is taken from it. A proxy ARP answer
// names the proxy's own MAC, so one frame cannot show it; the merge step handles
// it by counting probed addresses.
//
// Probed is always false: Parse cannot know which probes we sent, so the
// listener sets it.
func Parse(iface string, frame []byte) (Sighting, bool) {
	if len(frame) < 14 {
		return Sighting{}, false
	}
	p := parser{
		src:       frame[6:12],
		broadcast: string(frame[0:6]) == "\xff\xff\xff\xff\xff\xff",
	}
	if p.src[0]&1 != 0 || string(p.src) == "\x00\x00\x00\x00\x00\x00" {
		return Sighting{}, false
	}
	p.s = Sighting{Interface: iface, MAC: net.HardwareAddr(p.src).String()}

	typ, b := binary.BigEndian.Uint16(frame[12:]), frame[14:]
	for tags := 0; typ == etherVLAN || typ == etherQinQ; tags++ {
		if tags == maxVLANTag || len(b) < 4 {
			return Sighting{}, false
		}
		if tags == 0 { // the outer tag names the VLAN
			p.s.VLAN = int(binary.BigEndian.Uint16(b) & 0x0fff)
		}
		typ, b = binary.BigEndian.Uint16(b[2:]), b[4:]
	}

	var ok bool
	switch {
	case typ <= maxLength:
		ok = int(typ) <= len(b) && p.llc(b[:typ])
	case typ == etherARP:
		ok = p.arp(b)
	case typ == etherIPv4:
		ok = p.ipv4(b)
	case typ == etherIPv6:
		ok = p.ipv6(b)
	case typ == etherLLDP:
		ok = p.lldp(b)
	}
	if !ok {
		return Sighting{}, false
	}
	return p.s, true
}

// claim records an address the sender holds. An address no single host can hold
// is dropped, as is a duplicate.
func (p *parser) claim(a netip.Addr) {
	if hostAddr(a) && !slices.Contains(p.s.Addrs, a) {
		p.s.Addrs = append(p.s.Addrs, a)
	}
}

// hostAddr reports whether a single host can hold a.
func hostAddr(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.Is4In6() {
		return false
	}
	// 0.0.0.0/8 is "this network"; 240.0.0.0/4 is reserved and ends in the
	// limited broadcast address.
	return !a.Is4() || a.As4()[0] != 0 && a.As4()[0] < 240
}

// linkScoped reports whether a packet to dst cannot have been routed to us, so
// that its source address belongs to the sender.
func linkScoped(dst netip.Addr) bool {
	if dst.Is4() {
		b := dst.As4()
		return b == [4]byte{255, 255, 255, 255} || (b[0] == 224 && b[1] == 0 && b[2] == 0)
	}
	b := dst.As16()
	return b[0] == 0xff && b[1] == 0x02
}

func (p *parser) arp(b []byte) bool {
	// Ethernet hardware, IPv4 protocol, their address lengths, then request or reply.
	if len(b) < 28 || string(b[:6]) != "\x00\x01\x08\x00\x06\x04" {
		return false
	}
	if op := binary.BigEndian.Uint16(b[6:]); op != 1 && op != 2 {
		return false
	}
	p.s.Source = "arp"
	if string(b[8:14]) == string(p.src) {
		p.claim(netip.AddrFrom4([4]byte(b[14:18])))
	}
	return true
}

func (p *parser) ipv4(b []byte) bool {
	if len(b) < 20 || b[0]>>4 != 4 {
		return false
	}
	head, total := int(b[0]&0x0f)*4, int(binary.BigEndian.Uint16(b[2:]))
	if head < 20 || total < head || total > len(b) {
		return false
	}
	// A fragment (offset or "more fragments") does not carry a whole datagram.
	if binary.BigEndian.Uint16(b[6:])&0x3fff != 0 || b[9] != protoUDP {
		return false
	}
	src, dst := netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	return p.udp(b[head:total], src, dst, b[8])
}

const (
	protoHopByHop    = 0
	protoUDP         = 17
	protoRouting     = 43
	protoICMPv6      = 58
	protoDestOptions = 60
	maxExtHeaders    = 4
)

func (p *parser) ipv6(b []byte) bool {
	if len(b) < 40 || b[0]>>4 != 6 {
		return false
	}
	n := int(binary.BigEndian.Uint16(b[4:]))
	if n > len(b)-40 {
		return false
	}
	next, hop := b[6], b[7]
	src, dst := netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
	b = b[40 : 40+n]
	for i := 0; i <= maxExtHeaders; i++ {
		switch next {
		case protoHopByHop, protoRouting, protoDestOptions:
			if len(b) < 8 || (int(b[1])+1)*8 > len(b) {
				return false
			}
			next, b = b[0], b[(int(b[1])+1)*8:]
		case protoUDP:
			return p.udp(b, src, dst, hop)
		case protoICMPv6:
			return p.icmpv6(b, src, dst, hop)
		default:
			return false
		}
	}
	return false
}

// linkLocalUnicast reports a unicast packet from an fe80::/10 address, which no
// router forwards.
func linkLocalUnicast(src, dst netip.Addr) bool {
	return src.Is6() && src.IsLinkLocalUnicast() && !dst.IsMulticast()
}

func (p *parser) udp(b []byte, src, dst netip.Addr, ttl byte) bool {
	if len(b) < 8 {
		return false
	}
	n := int(binary.BigEndian.Uint16(b[4:]))
	if n < 8 || n > len(b) {
		return false
	}
	sport, dport := binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
	data := b[8:n]
	port := func(n uint16) bool { return sport == n || dport == n }

	var ok bool
	switch {
	case src.Is4() && (sport == 68 && dport == 67 || sport == 67 && (dport == 68 || dport == 67)):
		var foreign bool
		ok, foreign = p.dhcp(data)
		if foreign {
			return ok
		}
	case port(5353):
		p.s.Source = "mdns"
		ok = p.dnsName(data, src)
	case port(5355):
		p.s.Source = "llmnr"
		ok = p.dnsName(data, src)
	case src.Is4() && port(137):
		ok = p.netbiosName(data, src)
	case src.Is4() && port(138):
		ok = p.netbiosDatagram(data, src)
	case port(1900):
		ok = p.ssdp(data)
	}
	if !ok {
		return false
	}
	responder := p.s.Source == "mdns" || p.s.Source == "llmnr"
	if linkScoped(dst) || responder && linkLocalUnicast(src, dst) {
		p.claim(src)
	} else if p.broadcast && src.Is4() && !dst.IsMulticast() && hostAddr(src) {
		// linkScoped has taken 255.255.255.255, so dst is a subnet broadcast.
		p.s.Unconfirmed = src
	}
	// A DNS or NetBIOS name is kept only from a sender shown to be on the link:
	// by its claimed address, or for mDNS and LLMNR by an untouched TTL. A
	// NetBIOS name also goes with Unconfirmed, for the consumer to confirm; the
	// parser took it only from a message that embeds that same address.
	keep := slices.Contains(p.s.Addrs, src) ||
		responder && ttl == 255 ||
		p.s.Source == "netbios" && p.s.Unconfirmed == src
	if (responder || p.s.Source == "netbios") && !keep {
		p.s.Hostname = ""
	}
	return true
}
