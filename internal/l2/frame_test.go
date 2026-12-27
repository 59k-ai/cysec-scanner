// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	hostMAC  = "00:00:5e:00:53:01"
	otherMAC = "00:00:5e:00:53:02"
	linkAddr = "fe80::200:5eff:fe00:5301"
)

// loadHex reads a fixture: hex bytes separated by white space, "#" comments.
func loadHex(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "l2", name+".hex"))
	if err != nil {
		t.Fatal(err)
	}
	var digits strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		digits.WriteString(strings.Join(strings.Fields(line), ""))
	}
	b, err := hex.DecodeString(digits.String())
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

var fixtures = []struct {
	name string
	want Sighting
}{
	{"arp-request", Sighting{Source: "arp", Addrs: addrs("192.168.10.20")}},
	{"dhcp-discover", Sighting{Source: "dhcp", Hostname: "laptop-01"}},
	{"ndp-solicitation", Sighting{Source: "ndp", Addrs: addrs(linkAddr)}},
	{"mld-report", Sighting{Source: "mld", Addrs: addrs(linkAddr)}},
	{"icmpv6-echo", Sighting{Source: "icmpv6", Addrs: addrs(linkAddr)}},
	{"mdns-response", Sighting{Source: "mdns", Addrs: addrs("192.168.10.30"), Hostname: "printer-lab.local"}},
	// Unicast to the querier: the source address is not shown to be on the link.
	{"llmnr-response", Sighting{Source: "llmnr", Hostname: "workstation-7"}},
	// A subnet broadcast can be forwarded by a router, so the source is passed
	// on unconfirmed.
	{"netbios-registration", Sighting{Source: "netbios", Unconfirmed: netip.MustParseAddr("192.168.10.50"), Hostname: "FILESRV"}},
	// 239.255.255.250 is routable multicast.
	{"ssdp-notify", Sighting{Source: "ssdp"}},
	{"lldp", Sighting{Source: "lldp", ChassisID: "mac:00:00:5e:00:53:a0", Hostname: "switch-a"}},
	{"cdp", Sighting{Source: "cdp", ChassisID: "cdp:device:switch-b", Hostname: "switch-b"}},
	{"stp", Sighting{Source: "stp"}},
}

func check(t *testing.T, frame []byte, want Sighting) {
	t.Helper()
	want.Interface = "eth0"
	if want.MAC == "" {
		want.MAC = hostMAC
	}
	got, ok := Parse("eth0", frame)
	if !ok {
		t.Fatalf("Parse = false, want %+v", want)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Parse =\n %+v\nwant\n %+v", got, want)
	}
}

func rejected(t *testing.T, frame []byte) {
	t.Helper()
	if got, ok := Parse("eth0", frame); ok {
		t.Errorf("Parse = %+v, want false", got)
	}
}

func TestParseFixtures(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) { check(t, loadHex(t, f.name), f.want) })
	}
}

// tag inserts 802.1Q tags, outermost first, after the two MAC addresses.
func tag(frame []byte, tags ...uint32) []byte {
	out := slices.Clone(frame[:12])
	for _, v := range tags {
		out = binary.BigEndian.AppendUint32(out, v)
	}
	return append(out, frame[12:]...)
}

func TestParseVLAN(t *testing.T) {
	arp := loadHex(t, "arp-request")
	want := Sighting{Source: "arp", Addrs: addrs("192.168.10.20")}
	for name, c := range map[string]struct {
		frame []byte
		vlan  int
	}{
		"tagged":        {tag(arp, 0x8100_0064), 100},
		"priority bits": {tag(arp, 0x8100_a064), 100},
		"priority only": {tag(arp, 0x8100_a000), 0},
		"QinQ 802.1ad":  {tag(arp, 0x88a8_00c8, 0x8100_0064), 200},
		"QinQ 802.1Q":   {tag(arp, 0x8100_00c8, 0x8100_0064), 200},
		"tagged 802.3":  {tag(loadHex(t, "stp"), 0x8100_0007), 7},
	} {
		t.Run(name, func(t *testing.T) {
			w := want
			if name == "tagged 802.3" {
				w = Sighting{Source: "stp"}
			}
			w.VLAN = c.vlan
			check(t, c.frame, w)
		})
	}
	t.Run("three tags", func(t *testing.T) { rejected(t, tag(arp, 0x8100_0001, 0x8100_0002, 0x8100_0003)) })
}

func TestParseTruncated(t *testing.T) {
	frames := map[string][]byte{"tagged": tag(loadHex(t, "arp-request"), 0x8100_0064)}
	for _, f := range fixtures {
		frames[f.name] = loadHex(t, f.name)
	}
	for name, frame := range frames {
		for n := range frame {
			// Capacity is cut too, so an over-read panics instead of passing.
			if got, ok := Parse("eth0", frame[:n:n]); ok {
				t.Errorf("%s cut to %d of %d bytes: %+v", name, n, len(frame), got)
				break
			}
		}
	}
}

// Ethernet pads short frames; the padding is not part of the packet.
func TestParsePadded(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			check(t, append(loadHex(t, f.name), make([]byte, 18)...), f.want)
		})
	}
}

// --- builders for the variants ---

func mac(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, ":", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func eth(dst, src string, typ int, payload []byte) []byte {
	b := append(mac(dst), mac(src)...)
	b = binary.BigEndian.AppendUint16(b, uint16(typ))
	return append(b, payload...)
}

const bcast = "ff:ff:ff:ff:ff:ff"

func ip4(s string) []byte { a := netip.MustParseAddr(s).As4(); return a[:] }
func ip6(s string) []byte { a := netip.MustParseAddr(s).As16(); return a[:] }

func arpFrame(src, sha, spa string, op int) []byte {
	p := []byte{0, 1, 8, 0, 6, 4, 0, byte(op)}
	p = append(append(p, mac(sha)...), ip4(spa)...)
	p = append(append(p, make([]byte, 6)...), ip4("192.168.10.1")...)
	return eth(bcast, src, 0x0806, p)
}

func udp4(dstMAC, src, dst string, sport, dport int, payload []byte) []byte {
	p := []byte{0x45, 0, 0, 0, 0, 1, 0, 0, 255, 17, 0, 0}
	binary.BigEndian.PutUint16(p[2:], uint16(28+len(payload)))
	p = append(append(p, ip4(src)...), ip4(dst)...)
	p = binary.BigEndian.AppendUint16(p, uint16(sport))
	p = binary.BigEndian.AppendUint16(p, uint16(dport))
	p = binary.BigEndian.AppendUint16(p, uint16(8+len(payload)))
	p = append(append(p, 0, 0), payload...)
	return eth(dstMAC, hostMAC, 0x0800, p)
}

func ip6Frame(src, dst string, next, hop int, payload []byte) []byte {
	p := []byte{0x60, 0, 0, 0, 0, 0, byte(next), byte(hop)}
	binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
	p = append(append(p, ip6(src)...), ip6(dst)...)
	return eth("33:33:00:00:00:01", hostMAC, 0x86dd, append(p, payload...))
}

// ndp builds a neighbour discovery message; target "" leaves the field out and
// opt 0 leaves the link-layer address option out.
func ndp(typ int, target string, opt int, optMAC string) []byte {
	b := []byte{byte(typ), 0, 0, 0, 0, 0, 0, 0}
	if typ == 136 {
		b[4] = 0x20 // override
	}
	switch typ {
	case 134:
		b = append(b, make([]byte, 8)...)
	case 135, 136:
		b = append(b, ip6(target)...)
	case 137:
		b = append(append(b, ip6(target)...), ip6(target)...)
	}
	if opt != 0 {
		b = append(append(b, byte(opt), 1), mac(optMAC)...)
	}
	return b
}

// dhcp builds a BOOTP message with the given options and an end option.
func dhcp(op int, giaddr, chaddr string, opts ...byte) []byte {
	b := make([]byte, 236)
	b[0], b[1], b[2] = byte(op), 1, 6
	copy(b[24:], ip4(giaddr))
	copy(b[28:], mac(chaddr))
	b = append(b, 99, 130, 83, 99)
	return append(append(b, opts...), 255)
}

func hostOption(name string) []byte { return append([]byte{12, byte(len(name))}, name...) }

func TestParseARP(t *testing.T) {
	t.Run("probe has no address", func(t *testing.T) {
		check(t, arpFrame(hostMAC, hostMAC, "0.0.0.0", 1), Sighting{Source: "arp"})
	})
	t.Run("a reply is not marked probed", func(t *testing.T) {
		check(t, arpFrame(hostMAC, hostMAC, "172.20.30.40", 2), Sighting{Source: "arp", Addrs: addrs("172.20.30.40")})
	})
	// VRRP and MAC-translating bridges: the frame shows who sent it, not that
	// the sender holds the address. Proxy ARP names the proxy's own MAC, so one
	// frame cannot show it; the merge step counts probed addresses.
	t.Run("sender hardware address differs", func(t *testing.T) {
		check(t, arpFrame(hostMAC, "00:00:5e:00:01:07", "192.168.10.1", 2), Sighting{Source: "arp"})
	})
	for _, spa := range []string{"224.0.0.1", "255.255.255.255", "127.0.0.1", "0.1.2.3", "240.0.0.1"} {
		t.Run("never "+spa, func(t *testing.T) {
			check(t, arpFrame(hostMAC, hostMAC, spa, 1), Sighting{Source: "arp"})
		})
	}
	t.Run("unknown operation", func(t *testing.T) { rejected(t, arpFrame(hostMAC, hostMAC, "192.168.10.2", 3)) })
	t.Run("group source MAC", func(t *testing.T) { rejected(t, arpFrame("01:00:5e:00:00:01", hostMAC, "192.168.10.2", 1)) })
	t.Run("zero source MAC", func(t *testing.T) { rejected(t, arpFrame("00:00:00:00:00:00", hostMAC, "192.168.10.2", 1)) })
}

func TestParseDHCP(t *testing.T) {
	const all = "255.255.255.255"
	t.Run("requested address is never an address", func(t *testing.T) {
		opts := append([]byte{53, 1, 3, 50, 4, 192, 168, 10, 99, 0}, hostOption("host\x1b[31m.")...)
		check(t, udp4(bcast, "0.0.0.0", all, 68, 67, dhcp(1, "0.0.0.0", hostMAC, opts...)),
			Sighting{Source: "dhcp", Hostname: "host[31m"})
	})
	t.Run("rebinding client claims its source", func(t *testing.T) {
		check(t, udp4(bcast, "192.168.10.99", all, 68, 67, dhcp(1, "0.0.0.0", hostMAC)),
			Sighting{Source: "dhcp", Addrs: addrs("192.168.10.99")})
	})
	t.Run("relayed: neither address nor the client's name", func(t *testing.T) {
		check(t, udp4(bcast, "10.9.0.1", all, 67, 67, dhcp(1, "10.9.0.1", otherMAC, hostOption("remote")...)),
			Sighting{Source: "dhcp"})
	})
	t.Run("another client's name", func(t *testing.T) {
		check(t, udp4(bcast, "0.0.0.0", all, 68, 67, dhcp(1, "0.0.0.0", otherMAC, hostOption("other")...)),
			Sighting{Source: "dhcp"})
	})
	t.Run("another client's request claims nothing", func(t *testing.T) {
		check(t, udp4(bcast, "192.168.10.99", all, 68, 67, dhcp(1, "0.0.0.0", otherMAC)), Sighting{Source: "dhcp"})
	})
	t.Run("relayed to a subnet broadcast", func(t *testing.T) {
		check(t, udp4(bcast, "10.9.0.1", "192.168.10.255", 67, 67, dhcp(1, "10.9.0.1", otherMAC)), Sighting{Source: "dhcp"})
	})
	t.Run("server reply names the client, not the server", func(t *testing.T) {
		check(t, udp4(bcast, "192.168.10.1", all, 67, 68, dhcp(2, "0.0.0.0", hostMAC, hostOption("assigned")...)),
			Sighting{Source: "dhcp", Addrs: addrs("192.168.10.1")})
	})
	t.Run("option past the end", func(t *testing.T) {
		b := dhcp(1, "0.0.0.0", hostMAC, 12, 200)
		rejected(t, udp4(bcast, "0.0.0.0", all, 68, 67, b))
	})
	t.Run("no magic cookie", func(t *testing.T) {
		b := dhcp(1, "0.0.0.0", hostMAC)
		b[236] = 0
		rejected(t, udp4(bcast, "0.0.0.0", all, 68, 67, b))
	})
}

func TestParseNDP(t *testing.T) {
	icmp := func(src string, hop int, b []byte) []byte { return ip6Frame(src, "ff02::1", 58, hop, b) }
	const global = "2001:db8::10"
	for name, c := range map[string]struct {
		frame []byte
		want  []netip.Addr
	}{
		"advertisement claims its target": {icmp(linkAddr, 255, ndp(136, global, 2, hostMAC)), addrs(linkAddr, global)},
		"advertisement without option":    {icmp(linkAddr, 255, ndp(136, linkAddr, 0, "")), addrs(linkAddr)},
		"advertisement for another MAC":   {icmp(linkAddr, 255, ndp(136, global, 2, otherMAC)), nil},
		"solicitation for another MAC":    {icmp(linkAddr, 255, ndp(135, global, 1, otherMAC)), nil},
		"duplicate address detection":     {icmp("::", 255, ndp(135, global, 0, "")), nil},
		"router solicitation":             {icmp(linkAddr, 255, ndp(133, "", 1, hostMAC)), addrs(linkAddr)},
		"router advertisement":            {icmp(linkAddr, 255, ndp(134, "", 1, hostMAC)), addrs(linkAddr)},
		"redirect":                        {icmp(linkAddr, 255, ndp(137, global, 0, "")), addrs(linkAddr)},
		"hop limit not 255":               {icmp(linkAddr, 64, ndp(136, global, 2, hostMAC)), nil},
		"multicast target":                {icmp("::", 255, ndp(136, "ff02::1", 0, "")), nil},
	} {
		t.Run(name, func(t *testing.T) { check(t, c.frame, Sighting{Source: "ndp", Addrs: c.want}) })
	}
	t.Run("advertisement without override", func(t *testing.T) {
		b := ndp(136, global, 2, hostMAC)
		b[4] = 0x40 // solicited only, as a proxy answers
		check(t, icmp(linkAddr, 255, b), Sighting{Source: "ndp", Addrs: addrs(linkAddr)})
	})
	t.Run("link-local echo reply to one host", func(t *testing.T) {
		check(t, ip6Frame(linkAddr, "fe80::5", 58, 64, []byte{129, 0, 0, 0, 0, 1, 0, 1}),
			Sighting{Source: "icmpv6", Addrs: addrs(linkAddr)})
	})
	t.Run("zero-length option", func(t *testing.T) {
		rejected(t, icmp(linkAddr, 255, append(ndp(133, "", 0, ""), 1, 0, 0, 0, 0, 0, 0, 0)))
	})
	t.Run("echo reply to one host", func(t *testing.T) {
		check(t, ip6Frame(global, "2001:db8::5", 58, 64, []byte{129, 0, 0, 0, 0, 1, 0, 1}), Sighting{Source: "icmpv6"})
	})
	t.Run("other ICMPv6", func(t *testing.T) { rejected(t, icmp(linkAddr, 255, []byte{1, 0, 0, 0, 0, 0, 0, 0})) })
	t.Run("fragment", func(t *testing.T) {
		rejected(t, ip6Frame(linkAddr, "ff02::1", 44, 1, []byte{58, 0, 0, 1, 0, 0, 0, 1, 128, 0, 0, 0, 0, 0, 0, 0}))
	})
}

func TestParseDestinationScope(t *testing.T) {
	ssdp := []byte("M-SEARCH * HTTP/1.1\r\n\r\n")
	src := "192.168.10.60"
	for name, c := range map[string]struct {
		frame []byte
		want  []netip.Addr
	}{
		"relayed, off-link source": {udp4(otherMAC, "203.0.113.9", "192.168.10.5", 40000, 1900, ssdp), nil},
		"routable multicast":       {udp4("01:00:5e:7f:ff:fa", src, "239.255.255.250", 40000, 1900, ssdp), nil},
		"limited broadcast":        {udp4(otherMAC, src, "255.255.255.255", 40000, 1900, ssdp), addrs(src)},
		"link-local multicast":     {udp4("01:00:5e:00:00:01", src, "224.0.0.1", 40000, 1900, ssdp), addrs(src)},
		"IPv6 link scope":          {ip6Frame(linkAddr, "ff02::c", 17, 1, udpBody(40000, 1900, ssdp)), addrs(linkAddr)},
		"IPv6 site scope":          {ip6Frame(linkAddr, "ff05::c", 17, 1, udpBody(40000, 1900, ssdp)), nil},
		"unspecified source":       {udp4(bcast, "0.0.0.0", "255.255.255.255", 40000, 1900, ssdp), nil},
		"multicast source":         {udp4(bcast, "224.0.0.9", "255.255.255.255", 40000, 1900, ssdp), nil},
		"IPv4-mapped IPv6 source":  {ip6Frame("::ffff:10.0.0.1", "ff02::c", 17, 1, udpBody(40000, 1900, ssdp)), nil},
	} {
		t.Run(name, func(t *testing.T) { check(t, c.frame, Sighting{Source: "ssdp", Addrs: c.want}) })
	}
	for name, c := range map[string]struct {
		dst, src    string
		unconfirmed netip.Addr
	}{
		"subnet broadcast":                    {"192.168.10.255", src, netip.MustParseAddr(src)},
		"routable multicast on broadcast MAC": {"239.255.255.250", src, netip.Addr{}},
		"subnet broadcast, reserved source":   {"192.168.10.255", "240.0.0.1", netip.Addr{}},
		"subnet broadcast, no source":         {"192.168.10.255", "0.0.0.0", netip.Addr{}},
		"subnet broadcast, multicast source":  {"192.168.10.255", "224.0.0.9", netip.Addr{}},
		"subnet broadcast, loopback source":   {"192.168.10.255", "127.0.0.1", netip.Addr{}},
	} {
		t.Run(name, func(t *testing.T) {
			check(t, udp4(bcast, c.src, c.dst, 40000, 1900, ssdp), Sighting{Source: "ssdp", Unconfirmed: c.unconfirmed})
		})
	}
	t.Run("link-local unicast SSDP", func(t *testing.T) {
		check(t, ip6Frame(linkAddr, "fe80::5", 17, 64, udpBody(1900, 40000, []byte("HTTP/1.1 200 OK\r\n\r\n"))),
			Sighting{Source: "ssdp"})
	})
	t.Run("not SSDP on its port", func(t *testing.T) { rejected(t, udp4(bcast, src, "255.255.255.255", 40000, 1900, []byte("junk"))) })
	t.Run("other port", func(t *testing.T) { rejected(t, udp4(bcast, src, "255.255.255.255", 40000, 9, ssdp)) })
	t.Run("IPv4 fragment", func(t *testing.T) {
		f := udp4(bcast, src, "255.255.255.255", 40000, 1900, ssdp)
		f[14+6] = 0x20
		rejected(t, f)
	})
}

func udpBody(sport, dport int, payload []byte) []byte {
	return udp4(bcast, "10.0.0.1", "10.0.0.2", sport, dport, payload)[34:]
}

func TestParseNames(t *testing.T) {
	mdns := func(payload []byte) []byte {
		return udp4("01:00:5e:00:00:fb", "192.168.10.30", "224.0.0.251", 5353, 5353, payload)
	}
	base := loadHex(t, "mdns-response")[42:]
	plain := Sighting{Source: "mdns", Addrs: addrs("192.168.10.30")}
	t.Run("record for another address", func(t *testing.T) {
		b := slices.Clone(base)
		b[len(b)-1] = 31
		check(t, mdns(b), plain)
	})
	t.Run("query carries no own name", func(t *testing.T) {
		b := slices.Clone(base)
		b[2] = 0
		check(t, mdns(b), plain)
	})
	t.Run("unreadable records keep the sighting", func(t *testing.T) {
		check(t, mdns(base[:20]), plain)
	})
	t.Run("short header", func(t *testing.T) { rejected(t, mdns(base[:11])) })
	t.Run("compression loop", func(t *testing.T) {
		b := append(slices.Clone(base[:12]), 0xc0, 0x0c)
		check(t, mdns(b), plain)
	})
	// The registration sent to the limited broadcast address, so that the source
	// is claimed.
	limited := func() []byte {
		f := loadHex(t, "netbios-registration")
		copy(f[30:], ip4("255.255.255.255"))
		return f
	}
	named := Sighting{Source: "netbios", Addrs: addrs("192.168.10.50"), Hostname: "FILESRV"}
	unnamed := Sighting{Source: "netbios", Addrs: addrs("192.168.10.50")}
	t.Run("netbios registration", func(t *testing.T) { check(t, limited(), named) })
	t.Run("netbios registers another address", func(t *testing.T) {
		f := limited()
		f[len(f)-1] = 51
		check(t, f, unnamed)
	})
	t.Run("netbios name not UTF-8", func(t *testing.T) {
		f := limited()
		f[42+13], f[42+14] = 'P', 'P' // first name byte becomes 0xff
		check(t, f, unnamed)
	})
	t.Run("netbios group name", func(t *testing.T) {
		f := limited()
		f[len(f)-6] = 0x80
		check(t, f, Sighting{Source: "netbios", Addrs: addrs("192.168.10.50")})
	})
	t.Run("netbios query names someone else", func(t *testing.T) {
		f := limited()
		f[42+2], f[42+3] = 0x01, 0x10
		check(t, f, Sighting{Source: "netbios", Addrs: addrs("192.168.10.50")})
	})
	datagram := func(dst, headerIP string) []byte {
		b := append([]byte{0x11, 0x02, 0, 1}, ip4(headerIP)...)
		b = append(b, 0, 138, 0, 68, 0, 0, 32)
		for _, c := range []byte("FILESRV        \x20") {
			b = append(b, 'A'+c>>4, 'A'+c&15)
		}
		return udp4(bcast, "192.168.10.50", dst, 138, 138, append(b, 0))
	}
	t.Run("netbios datagram source name", func(t *testing.T) {
		check(t, datagram("255.255.255.255", "192.168.10.50"), named)
	})
	t.Run("netbios datagram relayed for another", func(t *testing.T) {
		check(t, datagram("255.255.255.255", "192.168.10.51"), unnamed)
	})
	sender := netip.MustParseAddr("192.168.10.50")
	t.Run("netbios announcement to the subnet broadcast", func(t *testing.T) {
		check(t, datagram("192.168.10.255", "192.168.10.50"),
			Sighting{Source: "netbios", Unconfirmed: sender, Hostname: "FILESRV"})
	})
	t.Run("netbios announcement for another address", func(t *testing.T) {
		check(t, datagram("192.168.10.255", "192.168.10.51"), Sighting{Source: "netbios", Unconfirmed: sender})
	})
	t.Run("netbios registration of another address, subnet broadcast", func(t *testing.T) {
		f := loadHex(t, "netbios-registration")
		f[len(f)-1] = 51
		check(t, f, Sighting{Source: "netbios", Unconfirmed: sender})
	})
	t.Run("routed unicast netbios", func(t *testing.T) {
		f := loadHex(t, "netbios-registration")
		copy(f, mac(otherMAC))
		copy(f[30:], ip4("192.168.20.5"))
		check(t, f, Sighting{Source: "netbios"})
	})
	t.Run("routed unicast mDNS", func(t *testing.T) {
		f := loadHex(t, "mdns-response")
		copy(f, mac(otherMAC))
		copy(f[30:], ip4("192.168.20.5"))
		f[22] = 63
		check(t, f, Sighting{Source: "mdns"})
	})
	t.Run("unicast name needs TTL 255", func(t *testing.T) {
		f := loadHex(t, "llmnr-response")
		f[22] = 64
		check(t, f, Sighting{Source: "llmnr"})
	})
	t.Run("link-scoped name needs no TTL", func(t *testing.T) {
		f := loadHex(t, "mdns-response")
		f[22] = 1
		check(t, f, Sighting{Source: "mdns", Addrs: addrs("192.168.10.30"), Hostname: "printer-lab.local"})
	})
	// An answer from a link-local address cannot have been routed.
	answer := func(src string, hop int) []byte {
		b := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 4, 'h', 'o', 's', 't', 0, 0, 28, 0, 1, 0, 0, 0, 120, 0, 16}
		b = append(b, ip6(src)...)
		return ip6Frame(src, "fe80::5", 17, hop, udpBody(5353, 40000, b))
	}
	t.Run("link-local unicast mDNS", func(t *testing.T) {
		check(t, answer(linkAddr, 1), Sighting{Source: "mdns", Addrs: addrs(linkAddr), Hostname: "host"})
	})
	t.Run("link-local unicast LLMNR", func(t *testing.T) {
		f := answer(linkAddr, 1)
		f[14+40], f[14+41] = 0x14, 0xeb // source port 5355
		check(t, f, Sighting{Source: "llmnr", Addrs: addrs(linkAddr), Hostname: "host"})
	})
	t.Run("global unicast mDNS", func(t *testing.T) {
		check(t, answer("2001:db8::10", 64), Sighting{Source: "mdns"})
	})

	lldp := func(subtype byte, id []byte) []byte {
		b := append([]byte{0x02, byte(1 + len(id)), subtype}, id...)
		return eth("01:80:c2:00:00:0e", hostMAC, 0x88cc, append(b, 0, 0))
	}
	for name, c := range map[string]struct {
		subtype byte
		id      []byte
		want    string
	}{
		"MAC":                 {4, mac(otherMAC), "mac:" + otherMAC},
		"zero MAC":            {4, make([]byte, 6), ""},
		"group MAC":           {4, mac("01:00:5e:00:00:01"), ""},
		"short MAC":           {4, []byte{1, 2}, ""},
		"IPv4 address":        {5, []byte{1, 192, 168, 10, 2}, "lldp:5:192.168.10.2"},
		"loopback address":    {5, []byte{1, 127, 0, 0, 1}, ""},
		"unspecified address": {5, []byte{1, 0, 0, 0, 0}, ""},
		"unknown family":      {5, []byte{9, 1, 2, 3, 4}, ""},
		"local text":          {7, []byte("rack 4/a"), "lldp:7:rack 4/a"},
		"text like a MAC":     {7, []byte(otherMAC), "lldp:7:" + otherMAC},
		"binary":              {7, []byte{0x00, 0xff, 0x10}, "lldp:7:00ff10"},
		"bidi control":        {7, []byte("a\u202eb"), "lldp:7:61e280ae62"},
		"over 255 bytes":      {7, nil, ""},
	} {
		t.Run("LLDP chassis "+name, func(t *testing.T) {
			id := c.id
			if name == "over 255 bytes" {
				b := append([]byte{0x03, 0x01, 7}, make([]byte, 256)...)
				check(t, eth("01:80:c2:00:00:0e", hostMAC, 0x88cc, append(b, 0, 0)), Sighting{Source: "lldp"})
				return
			}
			check(t, lldp(c.subtype, id), Sighting{Source: "lldp", ChassisID: c.want})
		})
	}
	t.Run("LLDP without a chassis", func(t *testing.T) {
		rejected(t, eth("01:80:c2:00:00:0e", hostMAC, 0x88cc, []byte{0, 0}))
	})
	t.Run("unknown EtherType", func(t *testing.T) { rejected(t, eth(bcast, hostMAC, 0x9000, make([]byte, 46))) })
}
