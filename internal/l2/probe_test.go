// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"bytes"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/bpf"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

const (
	ownMAC  = "00:00:5e:00:53:f0"
	ownMAC2 = "00:00:5e:00:53:f1"
	ownLink = "fe80::200:5eff:fe00:53f0"
)

// nic is a network interface of the scanning machine.
func nic(name, mac string, addrs ...string) netutil.Interface {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		panic(err)
	}
	i := netutil.Interface{Name: name, MAC: hw, Running: true}
	for _, a := range addrs {
		i.Addrs = append(i.Addrs, netip.MustParsePrefix(a))
	}
	return i
}

// unplugged is i without a carrier.
func unplugged(i netutil.Interface) netutil.Interface {
	i.Running = false
	return i
}

func hostWith(links ...netutil.Interface) hostView {
	h := hostView{links: links, macs: map[string]bool{}, addrs: map[netip.Addr]bool{}}
	for _, l := range links {
		h.macs[l.MAC.String()] = true
		for _, p := range l.Addrs {
			h.addrs[p.Addr()] = true
		}
	}
	return h
}

// ranges shows targets as "iface first-last(count)" for each run of
// consecutive addresses, in order.
func ranges(targets []arpTarget) []string {
	var out []string
	for i := 0; i < len(targets); {
		j := i + 1
		for j < len(targets) && targets[j].iface == targets[i].iface && targets[j].addr == targets[j-1].addr.Next() {
			j++
		}
		out = append(out, fmt.Sprintf("%s %s-%s(%d)", targets[i].iface, targets[i].addr, targets[j-1].addr, j-i))
		i = j
	}
	return out
}

func TestARPTargets(t *testing.T) {
	eth0 := nic("eth0", ownMAC, "192.168.10.5/24")
	eth1 := nic("eth1", ownMAC2, "10.9.0.5/24")
	arp := func(mac, addr string, opts ...func(*Sighting)) Sighting { return seen(mac, "arp", addr, opts...) }
	for _, tc := range []struct {
		name  string
		sight []Sighting
		opt   Options
		links []netutil.Interface // default eth0
		want  []string
		over  []string
		tag   []string // interfaces with ranges seen only in tagged frames
	}{
		{name: "nothing seen"},
		{name: "the /24 of a foreign address", sight: []Sighting{arp(hostMAC, "172.16.5.10")},
			want: []string{"eth0 172.16.5.1-172.16.5.254(254)"}},
		{name: "on-link, public, link-local and answered addresses start no sweep", sight: []Sighting{
			arp(hostMAC, "192.168.10.77"), arp(hostMAC, "8.8.8.8"), arp(hostMAC, "169.254.3.3"), arp(hostMAC, "172.16.5.10", probed)}},
		{name: "another protocol starts no sweep", sight: []Sighting{seen(hostMAC, "mdns", "172.16.5.10")}},
		{name: "a tagged frame starts no sweep", sight: []Sighting{arp(hostMAC, "172.16.5.10", vlan(7))}, tag: []string{"eth0"}},
		{name: "a range seen tagged and untagged is swept", sight: []Sighting{
			arp(hostMAC, "172.16.5.10", vlan(7)), arp(otherMAC, "172.16.5.11")},
			want: []string{"eth0 172.16.5.1-172.16.5.254(254)"}},
		{name: "a range seen tagged here and untagged on its VLAN interface", links: []netutil.Interface{eth0, eth1},
			sight: []Sighting{arp(hostMAC, "172.16.5.10", vlan(7)), arp(hostMAC, "172.16.5.10", on("eth1"))},
			want:  []string{"eth1 172.16.5.1-172.16.5.254(254)"}},
		{name: "a tagged range of an excluded MAC", sight: []Sighting{arp(hostMAC, "172.16.5.10", vlan(7))},
			opt: Options{ExcludeMACs: []string{hostMAC}}},
		{name: "nothing without a carrier", links: []netutil.Interface{unplugged(eth0), eth1},
			sight: []Sighting{arp(hostMAC, "172.16.5.10")}, opt: Options{ExtraRanges: prefixes("10.1.0.8/30")},
			want: []string{"eth1 10.1.0.9-10.1.0.10(2)"}},
		{name: "on the interface where it was seen", links: []netutil.Interface{eth0, eth1},
			sight: []Sighting{arp(hostMAC, "172.16.5.10", on("eth1"))},
			want:  []string{"eth1 172.16.5.1-172.16.5.254(254)"}},
		{name: "never without an own IPv4 address", links: []netutil.Interface{nic("eth0", ownMAC, ownLink+"/64")},
			sight: []Sighting{arp(hostMAC, "172.16.5.10")}, opt: Options{ExtraRanges: prefixes("10.1.0.0/24")}},
		{name: "most hosts first", sight: []Sighting{
			arp(nthMAC(1), "172.16.5.1"), arp(nthMAC(2), "172.16.6.1"), arp(nthMAC(3), "172.16.6.2"),
			// One device with many addresses is one host.
			arp(nthMAC(4), "172.16.4.1"), arp(nthMAC(4), "172.16.4.2"), arp(nthMAC(4), "172.16.4.3")},
			want: []string{"eth0 172.16.6.1-172.16.6.254(254)", "eth0 172.16.4.1-172.16.4.254(254)", "eth0 172.16.5.1-172.16.5.254(254)"}},
		{name: "on-link addresses of a wider /24 are left to the sweep",
			links: []netutil.Interface{nic("eth0", ownMAC, "10.1.1.200/25")}, sight: []Sighting{arp(hostMAC, "10.1.1.3")},
			want: []string{"eth0 10.1.1.1-10.1.1.127(127)"}},
		{name: "extra ranges on every interface with IPv4", links: []netutil.Interface{eth0, eth1, nic("eth2", otherMAC)},
			opt:  Options{ExtraRanges: prefixes("10.1.0.8/29")},
			want: []string{"eth0 10.1.0.9-10.1.0.14(6)", "eth1 10.1.0.9-10.1.0.14(6)"}},
		{name: "an extra range keeps the inner .0 and .255", opt: Options{ExtraRanges: prefixes("10.1.2.7/23")},
			want: []string{"eth0 10.1.2.1-10.1.3.254(510)"}},
		{name: "single addresses", opt: Options{ExtraRanges: prefixes("10.1.0.255/32", "10.1.0.8/31")},
			want: []string{"eth0 10.1.0.255-10.1.0.255(1)", "eth0 10.1.0.8-10.1.0.9(2)"}},
		{name: "never our own address", opt: Options{ExtraRanges: prefixes("192.168.10.4/30")},
			want: []string{"eth0 192.168.10.6-192.168.10.6(1)"}},
		{name: "extra ranges that are not private IPv4",
			opt:  Options{ExtraRanges: prefixes("127.0.0.0/8", "10.1.0.8/30")},
			want: []string{"eth0 10.1.0.9-10.1.0.10(2)"}, over: []string{"eth0"}},
		{name: "a public extra range", opt: Options{ExtraRanges: prefixes("8.8.8.0/24")}, over: []string{"eth0"}},
		{name: "a mixed extra range", opt: Options{ExtraRanges: prefixes("10.0.0.0/7")}, over: []string{"eth0"}},
		{name: "everything as extra range", opt: Options{ExtraRanges: prefixes("0.0.0.0/0")}, over: []string{"eth0"}},
		{name: "an IPv6 extra range", opt: Options{ExtraRanges: prefixes("fd00::/120")}, over: []string{"eth0"}},
		{name: "an unreadable extra range", opt: Options{ExtraRanges: make([]netip.Prefix, 1)}, over: []string{"eth0"}},
		{name: "an unreadable excluded MAC stops everything", sight: []Sighting{arp(hostMAC, "172.16.5.10")},
			opt: Options{ExtraRanges: prefixes("10.1.0.8/30"), ExcludeMACs: []string{"00:00:5e:00:53"}}},
		{name: "an unreadable excluded prefix stops everything", sight: []Sighting{arp(hostMAC, "172.16.5.10")},
			opt: Options{ExtraRanges: prefixes("10.1.0.8/30"), ExcludePrefixes: make([]netip.Prefix, 1)}},
		{name: "a prefix with all mapped addresses says nothing clear", sight: []Sighting{arp(hostMAC, "172.16.5.10")},
			opt: Options{ExcludePrefixes: prefixes("::ffff:0:0/90")}},
		{name: "all of IPv6 excluded", opt: Options{ExtraRanges: prefixes("10.1.0.8/30"), ExcludePrefixes: prefixes("::/0")},
			want: []string{"eth0 10.1.0.9-10.1.0.10(2)"}},
		{name: "each address once", sight: []Sighting{arp(hostMAC, "172.16.5.10")},
			opt:  Options{ExtraRanges: prefixes("172.16.5.0/24", "172.16.5.0/28", "172.16.5.0/24")},
			want: []string{"eth0 172.16.5.1-172.16.5.254(254)"}},
		{name: "excluded prefixes", sight: []Sighting{arp(hostMAC, "172.16.5.10"), arp(otherMAC, "172.16.6.10")},
			opt: Options{ExtraRanges: prefixes("10.1.0.0/29", "10.2.0.0/16"),
				ExcludePrefixes: prefixes("172.16.5.128/25", "172.16.6.0/24", "10.1.0.4/32", "::ffff:10.2.0.0/112")},
			want: []string{"eth0 10.1.0.1-10.1.0.3(3)", "eth0 10.1.0.5-10.1.0.6(2)", "eth0 172.16.5.1-172.16.5.127(127)"}},
		{name: "an excluded MAC starts no sweep", sight: []Sighting{arp(hostMAC, "172.16.5.10")},
			opt: Options{ExcludeMACs: []string{"00-00-5E-00-53-01"}}},
		{name: "addresses of an excluded MAC, however seen", sight: []Sighting{
			arp(otherMAC, "172.16.5.10"), arp(hostMAC, "172.16.5.3"), seen(hostMAC, "mdns", "172.16.5.6"),
			seen(hostMAC, "netbios", "", unconfirmed("172.16.5.9"))},
			opt: Options{ExcludeMACs: []string{hostMAC}},
			want: []string{"eth0 172.16.5.1-172.16.5.2(2)", "eth0 172.16.5.4-172.16.5.5(2)",
				"eth0 172.16.5.7-172.16.5.8(2)", "eth0 172.16.5.10-172.16.5.254(245)"}},
		{name: "a device with an excluded address has no other address", sight: []Sighting{
			arp(hostMAC, "172.16.5.10"), seen(hostMAC, "mdns", "192.168.10.66"), // starts no sweep
			arp(otherMAC, "172.16.6.10"), arp(nthMAC(1), "172.16.6.3"), arp(nthMAC(1), "192.168.10.66", probed),
			seen(nthMAC(2), "arp", "172.16.6.5"), seen(nthMAC(2), "netbios", "", unconfirmed("192.168.10.66"))},
			opt:  Options{ExcludePrefixes: prefixes("192.168.10.66/32")},
			want: []string{"eth0 172.16.6.1-172.16.6.2(2)", "eth0 172.16.6.4-172.16.6.4(1)", "eth0 172.16.6.6-172.16.6.254(249)"}},
		{name: "a device with more addresses than the table keeps", sight: func() (ss []Sighting) {
			for i := range maxAddrsPerMAC + 1 { // one of them may be the excluded one
				ss = append(ss, arp(hostMAC, nthAddr(i+1)))
			}
			return ss
		}(), opt: Options{ExcludePrefixes: prefixes("192.168.10.66/32")}},
		{name: "exactly the budget", opt: Options{ExtraRanges: prefixes("10.1.0.0/20", "10.2.0.0/32", "10.2.0.2/32")},
			want: []string{"eth0 10.1.0.1-10.1.15.254(4094)", "eth0 10.2.0.0-10.2.0.0(1)", "eth0 10.2.0.2-10.2.0.2(1)"}},
		{name: "the operator's ranges come before 17 forged ones", links: []netutil.Interface{eth0, eth1},
			sight: func() (ss []Sighting) {
				for i := range 17 {
					ss = append(ss, arp(nthMAC(2*i), fmt.Sprintf("172.16.%d.1", i)), arp(nthMAC(2*i+1), fmt.Sprintf("172.16.%d.2", i)))
				}
				return ss
			}(), opt: Options{ExtraRanges: prefixes("10.1.0.0/24")},
			want: []string{"eth0 10.1.0.1-10.1.0.254(254)", "eth1 10.1.0.1-10.1.0.254(254)", "...4096"}, over: []string{"eth0"}},
		{name: "an extra range above the budget", links: []netutil.Interface{eth0, eth1},
			sight: []Sighting{arp(hostMAC, "172.16.5.10", on("eth1"))}, opt: Options{ExtraRanges: prefixes("10.0.0.0/8")},
			want: []string{"eth0 10.0.0.1-10.0.0.255(255)", "...4096"}, over: []string{"eth0", "eth1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.links == nil {
				tc.links = []netutil.Interface{eth0}
			}
			plan := arpTargets(tableOf(tc.sight...), tc.opt, hostWith(tc.links...))
			got := ranges(plan.targets)
			if n := len(tc.want); n > 0 && strings.HasPrefix(tc.want[n-1], "...") {
				got = append(got[:n-1:n-1], fmt.Sprintf("...%d", len(plan.targets)))
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("targets %q\n   want %q", got, tc.want)
			}
			for _, c := range []struct {
				what string
				got  map[string]bool
				want []string
			}{{"over budget", plan.overBudget, tc.over}, {"tagged only", plan.taggedOnly, tc.tag}} {
				if got := slices.Sorted(maps.Keys(c.got)); !slices.Equal(got, c.want) {
					t.Errorf("%s: %v, want %v", c.what, got, c.want)
				}
			}
		})
	}
}

func TestARPRequest(t *testing.T) {
	two := nic("eth0", ownMAC, "fd00::5/64", "169.254.7.7/16", "192.168.10.5/24", "10.9.0.5/16")
	for target, sender := range map[string]string{
		"172.16.5.10":  "192.168.10.5", // foreign: the first address that is not self-assigned
		"10.9.200.1":   "10.9.0.5",     // on-link: the address of that subnet
		"169.254.1.1":  "169.254.7.7",
		"192.168.10.9": "192.168.10.5",
	} {
		src, ok := ownIPv4(two, netip.MustParseAddr(target))
		if !ok || src.String() != sender {
			t.Fatalf("sender for %s = %v, %t; want %s", target, src, ok, sender)
		}
	}
	if src, ok := ownIPv4(nic("eth0", ownMAC, "169.254.7.7/16"), netip.MustParseAddr("172.16.5.10")); !ok || src.String() != "169.254.7.7" {
		t.Errorf("only a self-assigned address: %v, %t", src, ok)
	}
	for _, a := range [][]string{nil, {ownLink + "/64"}, {"0.0.0.0/0"}} {
		if src, ok := ownIPv4(nic("eth0", ownMAC, a...), netip.MustParseAddr("172.16.5.10")); ok {
			t.Errorf("addresses %v: sender %v, want none", a, src)
		}
	}

	got := arpRequest(two.MAC, netip.MustParseAddr("192.168.10.5"), netip.MustParseAddr("172.16.5.10"))
	want := append(mac("ff:ff:ff:ff:ff:ff"), mac(ownMAC)...)
	want = append(want, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	want = append(append(want, mac(ownMAC)...), 192, 168, 10, 5)
	want = append(want, 0, 0, 0, 0, 0, 0, 172, 16, 5, 10)
	want = append(want, make([]byte, 60-len(want))...)
	if !bytes.Equal(got, want) {
		t.Errorf("request\n%x, want\n%x", got, want)
	}
}

func TestEchoRequest(t *testing.T) {
	src, ok := ownLinkLocal(nic("eth0", ownMAC, "192.168.10.5/24", "fd00::5/64", ownLink+"/64"))
	if !ok || src.String() != ownLink {
		t.Fatalf("ownLinkLocal = %v, %t", src, ok)
	}
	if a, ok := ownLinkLocal(nic("eth0", ownMAC, "169.254.1.1/16", "fd00::5/64")); ok {
		t.Fatalf("ownLinkLocal = %v without a link-local IPv6 address", a)
	}
	hw := nic("eth0", ownMAC).MAC
	f, err := echoRequest(hw, src, 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f[:14], append(append(mac("33:33:00:00:00:01"), mac(ownMAC)...), 0x86, 0xdd)) {
		t.Errorf("Ethernet header %x", f[:14])
	}
	if s, ok := Parse("eth0", f); !ok || s.Source != "icmpv6" || !reflect.DeepEqual(s.Addrs, addrs(ownLink)) {
		t.Errorf("Parse = %+v, %t", s, ok)
	}
	if dst := netip.AddrFrom16([16]byte(f[38:54])); dst.String() != "ff02::1" || f[54] != 128 || f[20] != 58 {
		t.Errorf("not an echo request to ff02::1: %x", f)
	}
	// The checksum over the pseudo-header and the message comes out as zero.
	msg := f[54:]
	sum := uint32(len(msg)) + 58
	for _, b := range [][]byte{f[22:54], msg} {
		for i, c := range b {
			sum += uint32(c) << (8 * (1 - i%2))
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	if len(msg)%2 != 0 || sum != 0xffff {
		t.Errorf("ICMPv6 checksum: sum %#x, length %d", sum, len(msg))
	}
}

// reply is an ARP frame with a free choice of every field.
func reply(op int, dst, src, spa, tha, tpa string) []byte {
	b := arpFrame(src, src, spa, op)
	copy(b, mac(dst))
	copy(b[32:38], mac(tha))
	copy(b[38:42], ip4(tpa))
	return b
}

func TestIsAnswer(t *testing.T) {
	const zero = "00:00:00:00:00:00"
	own := map[string]bool{ownMAC: true, ownMAC2: true}
	na := ndp(136, linkAddr, 2, hostMAC)
	solicited := bytes.Clone(na)
	solicited[4] |= 0x40
	unicast := func(f []byte) []byte { return append(mac(ownMAC), f[6:]...) }
	echo := []byte{129, 0, 0, 0, 1, 2, 0, 1}
	withOptions := append([]byte{58, 0, 1, 4, 0, 0, 0, 0}, echo...)
	for _, tc := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"reply to us", reply(2, ownMAC, hostMAC, "172.16.5.10", ownMAC, "192.168.10.5"), true},
		{"reply to our other interface", reply(2, ownMAC2, hostMAC, "172.16.5.10", ownMAC2, "192.168.10.5"), true},
		{"broadcast reply that names us", reply(2, bcast, hostMAC, "172.16.5.10", ownMAC, "192.168.10.5"), true},
		{"unicast reply that does not name us", reply(2, ownMAC, hostMAC, "172.16.5.10", zero, "192.168.10.5"), true},
		{"tagged reply to us", tag(reply(2, ownMAC, hostMAC, "172.16.5.10", ownMAC, "192.168.10.5"), 0x81000007), true},
		{"gratuitous reply", reply(2, bcast, hostMAC, "172.16.5.10", bcast, "172.16.5.10"), false},
		{"gratuitous reply, own MAC as target", reply(2, bcast, hostMAC, "172.16.5.10", hostMAC, "172.16.5.10"), false},
		{"gratuitous reply sent to us", reply(2, ownMAC, hostMAC, "172.16.5.10", ownMAC, "172.16.5.10"), false},
		{"announcement", reply(1, bcast, hostMAC, "172.16.5.10", zero, "172.16.5.10"), false},
		{"request for us", reply(1, bcast, hostMAC, "172.16.5.10", zero, "192.168.10.5"), false},
		{"unicast request to us", reply(1, ownMAC, hostMAC, "172.16.5.10", ownMAC, "192.168.10.5"), false},
		{"reply to another host", reply(2, otherMAC, hostMAC, "172.16.5.10", otherMAC, "172.16.5.9"), false},
		{"echo reply", ip6Frame(linkAddr, ownLink, 58, 64, echo), true},
		{"echo reply with an options header", ip6Frame(linkAddr, ownLink, 0, 64, withOptions), true},
		{"echo request", ip6Frame(linkAddr, ownLink, 58, 64, []byte{128, 0, 0, 0, 1, 2, 0, 1}), false},
		{"solicited advertisement to us", unicast(ip6Frame(linkAddr, ownLink, 58, 255, solicited)), true},
		{"solicited advertisement to another", ip6Frame(linkAddr, ownLink, 58, 255, solicited), false},
		{"unsolicited advertisement", unicast(ip6Frame(linkAddr, ownLink, 58, 255, na)), false},
		{"solicitation to us", unicast(ip6Frame(linkAddr, ownLink, 58, 255, ndp(135, ownLink, 1, hostMAC))), false},
		{"other protocol", loadHex(t, "mdns-response"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := Parse("eth0", tc.frame); !ok {
				t.Fatal("the frame does not parse")
			}
			if got := isAnswer(tc.frame, own); got != tc.want {
				t.Errorf("isAnswer = %t, want %t", got, tc.want)
			}
			for n := range tc.frame { // no panic on any length
				isAnswer(tc.frame[:n], own)
			}
		})
	}
}

// The socket filter lets everything through that Parse understands, and little
// else, so that other traffic never reaches this process.
func TestFrameFilter(t *testing.T) {
	vm, err := bpf.NewVM(protocolFilter())
	if err != nil {
		t.Fatal(err)
	}
	passes := func(f []byte) bool {
		n, err := vm.Run(f)
		if err != nil {
			t.Fatal(err)
		}
		if n != 0 && n != maxFrame {
			t.Fatalf("the filter returns %d bytes", n)
		}
		return n != 0
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "l2", "*.hex"))
	if err != nil || len(files) < len(fixtures) {
		t.Fatalf("fixtures: %v, %v", files, err)
	}
	wanted := map[string][]byte{}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".hex")
		wanted[name] = loadHex(t, name)
	}
	for port := range map[int]bool{67: true, 68: true, 137: true, 138: true, 1900: true, 5353: true, 5355: true} {
		wanted[fmt.Sprintf("from UDP %d", port)] = udp4("ff:ff:ff:ff:ff:ff", "192.168.10.9", "255.255.255.255", port, 40000, nil)
		wanted[fmt.Sprintf("to UDP %d", port)] = udp4("ff:ff:ff:ff:ff:ff", "192.168.10.9", "255.255.255.255", 40000, port, nil)
	}
	for _, port := range []int{1900, 5353, 5355} {
		wanted[fmt.Sprintf("IPv6 from UDP %d", port)] = ip6Frame(linkAddr, "ff02::fb", 17, 255, udpBody(port, 40000, nil))
		wanted[fmt.Sprintf("IPv6 to UDP %d", port)] = ip6Frame(linkAddr, "ff02::fb", 17, 255, udpBody(40000, port, nil))
	}
	for _, typ := range []byte{128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 143} {
		wanted[fmt.Sprintf("ICMPv6 %d", typ)] = ip6Frame(linkAddr, "ff02::1", 58, 255, []byte{typ, 0, 0, 0})
	}
	withOptions := udp4("ff:ff:ff:ff:ff:ff", "192.168.10.9", "255.255.255.255", 68, 67, nil)
	withOptions = append(append(withOptions[:34:34], 1, 1, 1, 1), withOptions[34:]...)
	withOptions[14] = 0x46
	wanted["IPv4 options"] = withOptions
	for name, f := range wanted {
		if !passes(f) {
			t.Errorf("%s is filtered out", name)
		}
		if !passes(tag(f, 0x81000007)) || !passes(tag(f, 0x88a80007)) {
			t.Errorf("%s with a VLAN tag is filtered out", name)
		}
	}

	fragment := udp4("ff:ff:ff:ff:ff:ff", "192.168.10.9", "255.255.255.255", 68, 67, nil)
	fragment[21] = 1
	tcp := udp4(ownMAC, "192.168.10.9", "192.168.10.5", 5353, 5353, nil)
	tcp[23] = 6
	for name, f := range map[string][]byte{
		"TCP":              tcp,
		"other UDP":        udp4(ownMAC, "192.168.10.9", "192.168.10.5", 53, 40000, nil),
		"fragment":         fragment,
		"IPv6 TCP":         ip6Frame(linkAddr, ownLink, 6, 64, udpBody(5353, 5353, nil)),
		"other IPv6 UDP":   ip6Frame(linkAddr, ownLink, 17, 64, udpBody(53, 40000, nil)),
		"ICMPv6 error":     ip6Frame(linkAddr, ownLink, 58, 64, []byte{1, 0, 0, 0}),
		"ICMPv6 138":       ip6Frame(linkAddr, ownLink, 58, 64, []byte{138, 0, 0, 0}),
		"options, no ICMP": ip6Frame(linkAddr, ownLink, 0, 64, append([]byte{6, 0, 0, 0, 0, 0, 0, 0}, udpBody(5353, 5353, nil)...)),
		"other EtherType":  eth("ff:ff:ff:ff:ff:ff", hostMAC, 0x88e1, make([]byte, 46)),
		"other LLC":        eth("ff:ff:ff:ff:ff:ff", hostMAC, 46, make([]byte, 46)),
		"short":            {1, 2, 3},
	} {
		if passes(f) {
			t.Errorf("%s passes the filter", name)
		}
	}
	if raw, err := bpf.Assemble(protocolFilter()); err != nil || len(raw) > 4000 {
		t.Errorf("assemble: %d instructions, %v", len(raw), err)
	}
}
