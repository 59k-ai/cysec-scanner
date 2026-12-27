// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// name makes a name taken from a frame safe to carry.
func name(b []byte) string { return netutil.SanitizeHostname(string(b)) }

// --- NDP, MLD, echo ---

func (p *parser) icmpv6(b []byte, src, dst netip.Addr, hop byte) bool {
	if len(b) < 4 {
		return false
	}
	switch typ := b[0]; typ {
	case 133, 134, 135, 136, 137: // neighbour discovery
		return p.ndp(typ, b, src, hop)
	case 130, 131, 132, 143: // multicast listener discovery
		if len(b) < 8 || typ != 143 && len(b) < 24 {
			return false
		}
		p.s.Source = "mld"
	case 128, 129: // echo request and reply
		if len(b) < 8 {
			return false
		}
		p.s.Source = "icmpv6"
	default:
		return false
	}
	if linkScoped(dst) || linkLocalUnicast(src, dst) {
		p.claim(src)
	}
	return true
}

func (p *parser) ndp(typ byte, b []byte, src netip.Addr, hop byte) bool {
	// Fixed part of each message type, 133 to 137.
	fixed := [...]int{8, 16, 24, 24, 40}[typ-133]
	if len(b) < fixed || b[1] != 0 {
		return false
	}
	// The link-layer option naming the sender: target for an advertisement,
	// source for the rest. A redirect's target option is another node's.
	own := byte(1)
	if typ == 136 {
		own = 2
	}
	mine := true
	for o := b[fixed:]; len(o) > 0; {
		if len(o) < 2 || o[1] == 0 || int(o[1])*8 > len(o) {
			return false
		}
		if o[0] == own && !bytes.Equal(o[2:8], p.src) {
			mine = false
		}
		o = o[int(o[1])*8:]
	}
	p.s.Source = "ndp"
	// Below 255 the message may have crossed a router (RFC 4861).
	if hop != 255 || !mine {
		return true
	}
	p.claim(src)
	// A solicitation's target belongs to the node asked for (or, in duplicate
	// address detection, to nobody yet). An advertisement's is the sender's when
	// it sets Override; a proxy leaves the flag clear (RFC 4861 7.2.8).
	if typ == 136 && b[4]&0x20 != 0 {
		p.claim(netip.AddrFrom16([16]byte(b[8:24])))
	}
	return true
}

// --- DHCP ---

var dhcpCookie = []byte{99, 130, 83, 99}

// dhcp reads a BOOTP message. foreign means the frame does not tie the IP source
// to the sender: a relay is involved, or a request is for another client.
func (p *parser) dhcp(b []byte) (ok, foreign bool) {
	if len(b) < 240 || !bytes.Equal(b[236:240], dhcpCookie) || b[0] != 1 && b[0] != 2 {
		return false, false
	}
	p.s.Source = "dhcp"
	relayed := string(b[24:28]) != "\x00\x00\x00\x00"
	// A request is the sender's own when chaddr is the Ethernet source.
	own := b[1] == 1 && b[2] == 6 && bytes.Equal(b[28:34], p.src)
	var hostname []byte
	for o := b[240:]; len(o) > 0 && o[0] != 255; {
		if o[0] == 0 { // padding
			o = o[1:]
			continue
		}
		if len(o) < 2 || int(o[1])+2 > len(o) {
			return false, false
		}
		if o[0] == 12 {
			hostname = o[2 : 2+int(o[1])]
		}
		o = o[2+int(o[1]):]
	}
	// Option 12 names the client. It is the sender's name only in a request the
	// client sent itself: not relayed, and its own.
	if b[0] == 1 && !relayed && own {
		p.s.Hostname = name(hostname)
	}
	return true, relayed || b[0] == 1 && !own
}

// --- mDNS and LLMNR ---

// maxRecords bounds the records read from one message.
const maxRecords = 64

// dnsName accepts a DNS message and, from a response, takes the name whose
// address record is the packet's own source: a responder's name for itself.
// Records it cannot read leave the sighting without a name.
func (p *parser) dnsName(b []byte, src netip.Addr) bool {
	var d dnsmessage.Parser
	h, err := d.Start(b)
	if err != nil {
		return false
	}
	if !h.Response || d.SkipAllQuestions() != nil {
		return true
	}
	sections := []struct {
		header func() (dnsmessage.ResourceHeader, error)
		skip   func() error
	}{
		{d.AnswerHeader, d.SkipAnswer},
		{d.AuthorityHeader, d.SkipAuthority},
		{d.AdditionalHeader, d.SkipAdditional},
	}
	n := 0
	for _, s := range sections {
		for ; n < maxRecords; n++ {
			rh, err := s.header()
			if err == dnsmessage.ErrSectionDone {
				break
			}
			if err != nil {
				return true
			}
			var addr netip.Addr
			switch rh.Type {
			case dnsmessage.TypeA:
				r, err := d.AResource()
				if err != nil {
					return true
				}
				addr = netip.AddrFrom4(r.A)
			case dnsmessage.TypeAAAA:
				r, err := d.AAAAResource()
				if err != nil {
					return true
				}
				addr = netip.AddrFrom16(r.AAAA)
			default:
				if s.skip() != nil {
					return true
				}
			}
			if addr == src {
				p.s.Hostname = netutil.SanitizeHostname(rh.Name.String())
				return true
			}
		}
	}
	return true
}

// --- NetBIOS ---

const (
	nbTypeNB    = 32     // name service record type
	nbGroupFlag = 0x8000 // the name is a workgroup or domain, not a host
)

// netbiosName accepts a name service message. Only a registration or refresh
// states the sender's own name, and only for its own address; a query names
// someone else.
func (p *parser) netbiosName(b []byte, src netip.Addr) bool {
	var d dnsmessage.Parser
	h, err := d.Start(b)
	if err != nil {
		return false
	}
	p.s.Source = "netbios"
	if op := h.OpCode; h.Response || op != 5 && op != 8 && op != 9 && op != 15 {
		return true
	}
	q, err := d.Question()
	if err != nil || d.SkipAllQuestions() != nil || d.SkipAllAnswers() != nil || d.SkipAllAuthorities() != nil {
		return true
	}
	rh, err := d.AdditionalHeader()
	if err != nil || rh.Type != nbTypeNB {
		return true
	}
	r, err := d.UnknownResource()
	if err != nil || len(r.Data) < 6 || binary.BigEndian.Uint16(r.Data)&nbGroupFlag != 0 ||
		netip.AddrFrom4([4]byte(r.Data[2:6])) != src {
		return true
	}
	label, _, _ := strings.Cut(q.Name.String(), ".") // a scope ID may follow
	if n, suffix, ok := decodeNetBIOS(label); ok && suffix == 0x00 {
		p.s.Hostname = n
	}
	return true
}

// netbiosDatagram accepts a datagram service message and takes its source name.
func (p *parser) netbiosDatagram(b []byte, src netip.Addr) bool {
	if len(b) < 10 {
		return false
	}
	p.s.Source = "netbios"
	// Types 0x10-0x12 carry the names, after a 14-byte header holding the
	// originator's address.
	if b[0] < 0x10 || b[0] > 0x12 || len(b) < 14+34 || b[14] != 32 || netip.AddrFrom4([4]byte(b[4:8])) != src {
		return true
	}
	// 0x00 is the workstation service, 0x20 the server service.
	if n, suffix, ok := decodeNetBIOS(string(b[15:47])); ok && (suffix == 0x00 || suffix == 0x20) {
		p.s.Hostname = n
	}
	return true
}

// decodeNetBIOS undoes the first-level encoding of RFC 1001: 16 bytes written
// as 32 letters A to P, the last byte being the service suffix.
func decodeNetBIOS(s string) (host string, suffix byte, ok bool) {
	if len(s) != 32 {
		return "", 0, false
	}
	var raw [16]byte
	for i := range raw {
		hi, lo := s[2*i]-'A', s[2*i+1]-'A'
		if hi > 15 || lo > 15 {
			return "", 0, false
		}
		raw[i] = hi<<4 | lo
	}
	if !utf8.Valid(raw[:15]) {
		return "", 0, false
	}
	n := netutil.SanitizeHostname(strings.TrimRight(string(raw[:15]), " \x00"))
	return n, raw[15], n != "*"
}

// --- SSDP ---

func (p *parser) ssdp(b []byte) bool {
	for _, start := range []string{"NOTIFY * HTTP/1.1\r\n", "M-SEARCH * HTTP/1.1\r\n", "HTTP/1.1 200 "} {
		if bytes.HasPrefix(b, []byte(start)) {
			p.s.Source = "ssdp"
			return true
		}
	}
	return false
}

// --- LLDP, CDP, STP ---

// lldp reads the TLVs of an LLDPDU up to its end marker. The chassis ID is
// mandatory.
func (p *parser) lldp(b []byte) bool {
	chassis := false
	for {
		if len(b) < 2 {
			return false
		}
		head := binary.BigEndian.Uint16(b)
		typ, n := head>>9, int(head&0x1ff)
		if n > len(b)-2 {
			return false
		}
		v := b[2 : 2+n]
		b = b[2+n:]
		switch typ {
		case 0:
			p.s.Source = "lldp"
			return chassis
		case 1:
			if n < 2 {
				return false
			}
			chassis, p.s.ChassisID = true, lldpChassisID(v[0], v[1:])
		case 5:
			p.s.Hostname = name(v)
		}
	}
}

// maxChassisValue is the longest chassis ID 802.1AB allows.
const maxChassisValue = 255

// lldpChassisID writes a chassis ID in the form documented on Sighting, or ""
// for one that identifies nothing.
func lldpChassisID(subtype byte, v []byte) string {
	switch subtype {
	case 4: // MAC address
		if len(v) != 6 || v[0]&1 != 0 || string(v) == "\x00\x00\x00\x00\x00\x00" {
			return ""
		}
		return "mac:" + net.HardwareAddr(v).String()
	case 5: // network address: IANA family, then the address
		a, ok := netip.AddrFromSlice(v[1:])
		if !ok || !(v[0] == 1 && a.Is4() || v[0] == 2 && a.Is6()) || a.IsLoopback() || a.IsUnspecified() {
			return ""
		}
		return "lldp:5:" + a.String()
	}
	return textChassisID("lldp:"+strconv.Itoa(int(subtype))+":", v)
}

func textChassisID(prefix string, v []byte) string {
	if len(v) == 0 || len(v) > maxChassisValue {
		return ""
	}
	if utf8.Valid(v) && bytes.IndexFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
		return prefix + string(v)
	}
	return prefix + hex.EncodeToString(v)
}

// llc reads an 802.3 payload: a spanning tree BPDU or a CDP message.
func (p *parser) llc(b []byte) bool {
	if rest, ok := bytes.CutPrefix(b, []byte{0x42, 0x42, 0x03}); ok {
		return p.stp(rest)
	}
	// SNAP with Cisco's OUI and the CDP protocol ID.
	if rest, ok := bytes.CutPrefix(b, []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}); ok {
		return p.cdp(rest)
	}
	return false
}

func (p *parser) stp(b []byte) bool {
	// Protocol ID 0, version, then the type, which fixes the minimum length.
	if len(b) < 4 || b[0] != 0 || b[1] != 0 {
		return false
	}
	switch {
	case b[3] == 0x00 && len(b) >= 35: // configuration
	case b[3] == 0x02 && len(b) >= 36: // rapid and multiple spanning tree
	case b[3] == 0x80: // topology change notification
	default:
		return false
	}
	p.s.Source = "stp"
	return true
}

func (p *parser) cdp(b []byte) bool {
	if len(b) < 4 { // version, TTL, checksum
		return false
	}
	for b = b[4:]; len(b) > 0; {
		if len(b) < 4 {
			return false
		}
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if n < 4 || n > len(b) {
			return false
		}
		if typ == 1 { // device ID
			p.s.ChassisID = textChassisID("cdp:device:", b[4:n])
			p.s.Hostname = name(b[4:n])
		}
		b = b[n:]
	}
	p.s.Source = "cdp"
	return true
}
