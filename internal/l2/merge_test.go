// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/59k-ai/cysec-scanner/payload"
)

const (
	thirdMAC  = "00:00:5e:00:53:03"
	randomMAC = "02:00:5e:00:53:09"
	foreign   = "172.20.30.40"
	inScope   = "192.168.10.20"
)

// seen is an unprompted sighting on eth0. The options below change it.
func seen(mac, source, addr string, opts ...func(*Sighting)) Sighting {
	s := Sighting{Interface: "eth0", MAC: mac, Source: source}
	if addr != "" {
		s.Addrs = addrs(strings.Fields(addr)...)
	}
	for _, o := range opts {
		o(&s)
	}
	return s
}

func probed(s *Sighting)                 { s.Probed = true }
func on(iface string) func(*Sighting)    { return func(s *Sighting) { s.Interface = iface } }
func vlan(id int) func(*Sighting)        { return func(s *Sighting) { s.VLAN = id } }
func called(name string) func(*Sighting) { return func(s *Sighting) { s.Hostname = name } }
func chassis(id string) func(*Sighting)  { return func(s *Sighting) { s.ChassisID = id } }
func unconfirmed(a string) func(*Sighting) {
	return func(s *Sighting) { s.Unconfirmed = netip.MustParseAddr(a) }
}

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// known is an asset the sweep recorded; mac may be empty.
func known(id, ip, mac string) payload.AssetItem {
	a := payload.AssetItem{ExternalID: id}
	if ip != "" {
		a.IPAddress = &ip
	}
	if mac != "" {
		a.MACAddress = &mac
	}
	return a
}

// routed is an asset that discovery found behind a router.
func routed(id, ip string) payload.AssetItem {
	a := known(id, ip, "")
	a.Classification = &payload.ClassificationEvidence{Evidence: map[string]string{"l2_segment": "routed"}}
	return a
}

func tableOf(ss ...Sighting) *Table {
	t := NewTable()
	for _, s := range ss {
		t.Add(s)
	}
	return t
}

// show prints everything a change says except the vendor, empty parts left out.
func show(c Change) string {
	var b strings.Builder
	if c.Existing != "" {
		b.WriteString("update " + c.Existing)
		if c.Asset.ExternalID != "" || c.Asset.IPAddress != nil || c.Asset.MACAddress != nil {
			b.WriteString(" IDENTITY")
		}
	} else {
		b.WriteString("new " + c.Asset.ExternalID)
		if c.Asset.MACAddress == nil {
			b.WriteString(" NOMAC")
		} else if "mac:"+*c.Asset.MACAddress != c.Asset.ExternalID {
			b.WriteString(" mac=" + *c.Asset.MACAddress)
		}
	}
	if c.Asset.IPAddress != nil {
		b.WriteString(" ip=" + *c.Asset.IPAddress)
	}
	for _, al := range c.Asset.NetworkAliases {
		b.WriteString(" aka=" + al.Address)
	}
	if c.Asset.Hostname != "" {
		b.WriteString(" host=" + c.Asset.Hostname)
	}
	if c.Asset.Classification != nil {
		ev := c.Asset.Classification.Evidence
		for _, k := range slices.Sorted(maps.Keys(ev)) {
			if k != "mac_vendor" {
				b.WriteString(" " + k + "=" + ev[k])
			}
		}
	}
	if c.DialAddr != "" {
		b.WriteString(" dial=" + c.DialAddr)
	}
	if c.SkipReason != "" {
		b.WriteString(" skip=" + c.SkipReason)
	}
	return b.String()
}

func notScanned(reason string) string {
	return " port_scan=not_scanned port_scan_reason=" + reason + " skip=" + reason
}

func ownSet(macs ...string) map[string]bool {
	m := map[string]bool{}
	for _, a := range macs {
		m[a] = true
	}
	return m
}

// answers returns n answers of mac to our ARP probes in the foreign range.
func answers(mac string, n int) []Sighting {
	var out []Sighting
	for i := range n {
		out = append(out, seen(mac, "arp", fmt.Sprintf("172.20.30.%d", 100+i), probed))
	}
	return out
}

func TestMerge(t *testing.T) {
	lan := prefixes("192.168.10.0/24")
	inventoried := []payload.AssetItem{known("mac:"+hostMAC, inScope, hostMAC)}
	bare := func(mac, source string) string {
		return "new mac:" + mac + " l2_only=true l2_source=" + source + notScanned("no_address")
	}
	foreignHost := func(mac, ip string) string {
		return "new mac:" + mac + " ip=" + ip + " l2_only=true l2_source=arp" + notScanned("foreign_range")
	}
	var sixteen strings.Builder
	sixteen.WriteString("new mac:" + hostMAC + " ip=172.20.30.100")
	for i := 1; i < 16; i++ {
		fmt.Fprintf(&sixteen, " aka=172.20.30.%d", 100+i)
	}
	sixteen.WriteString(" l2_only=true l2_source=arp" + notScanned("foreign_range"))

	cases := []struct {
		name string
		in   MergeInput
		ss   []Sighting
		want []string
	}{
		// Foreign, in-scope and public IPv4.
		{"foreign address, unknown MAC", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", foreign)},
			[]string{foreignHost(hostMAC, foreign)}},
		{"foreign address, known MAC", MergeInput{Assets: inventoried},
			[]Sighting{seen(hostMAC, "arp", inScope), seen(hostMAC, "arp", foreign)},
			[]string{"update mac:" + hostMAC + " aka=" + foreign + " l2_source=arp"}},
		{"known MAC in another spelling", MergeInput{Assets: []payload.AssetItem{known("x", inScope, "00-00-5E-00-53-01")}},
			[]Sighting{seen(hostMAC, "arp", foreign)},
			[]string{"update x aka=" + foreign + " l2_source=arp"}},
		{"two in-scope addresses on one MAC", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", "192.168.10.21"), seen(hostMAC, "arp", inScope)},
			[]string{
				"new ip:192.168.10.21 mac=" + hostMAC + " ip=192.168.10.21 l2_source=arp",
				"new mac:" + hostMAC + " ip=" + inScope + " l2_source=arp",
			}},
		{"second in-scope address of an inventoried MAC", MergeInput{Assets: inventoried},
			[]Sighting{seen(hostMAC, "arp", "192.168.10.21")},
			[]string{
				"new ip:192.168.10.21 mac=" + hostMAC + " ip=192.168.10.21 l2_source=arp",
				"update mac:" + hostMAC + " l2_source=arp",
			}},
		{"new in-scope host with a foreign address too", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", foreign), seen(hostMAC, "arp", inScope)},
			[]string{"new mac:" + hostMAC + " ip=" + inScope + " aka=" + foreign + " l2_source=arp"}},
		{"public address", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", "203.0.113.7")},
			[]string{"new mac:" + hostMAC + " ip=203.0.113.7 l2_only=true l2_source=arp" + notScanned("public_address")}},
		{"private before public, routable before self-assigned", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", "192.0.2.1"), seen(hostMAC, "arp", "169.254.3.4"), seen(hostMAC, "arp", "192.168.20.5")},
			[]string{"new mac:" + hostMAC + " ip=192.168.20.5 aka=192.0.2.1 aka=169.254.3.4 l2_only=true l2_source=arp" + notScanned("foreign_range")}},
		{"a virtual MAC claims it too", MergeInput{},
			[]Sighting{seen("00:00:5e:00:01:07", "arp", foreign), seen(hostMAC, "arp", foreign)},
			[]string{foreignHost(hostMAC, foreign)}},

		// IPv6.
		{"IPv6 only", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", linkAddr+" 2001:db8::5")},
			[]string{"new mac:" + hostMAC + " ip=2001:db8::5 aka=" + linkAddr + " l2_source=ndp dial=" + linkAddr + "%eth0"}},
		{"link-local only", MergeInput{},
			[]Sighting{seen(hostMAC, "icmpv6", linkAddr+"%eth0", probed)},
			[]string{"new mac:" + hostMAC + " ip=" + linkAddr + " l2_source=icmpv6 dial=" + linkAddr + "%eth0"}},
		{"unique-local only", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", "fd00::5")},
			[]string{"new mac:" + hostMAC + " ip=fd00::5 l2_source=ndp dial=fd00::5"}},
		{"global only: the port stage refuses it", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", "2001:db8::5")},
			[]string{"new mac:" + hostMAC + " ip=2001:db8::5 l2_only=true l2_source=ndp" + notScanned("public_address")}},
		{"global only, in scope", MergeInput{Scope: prefixes("2001:db8::/64")},
			[]Sighting{seen(hostMAC, "ndp", "2001:db8::5")},
			[]string{"new mac:" + hostMAC + " ip=2001:db8::5 l2_source=ndp dial=2001:db8::5"}},
		{"IPv6 of an inventoried host, no zone in the alias", MergeInput{Assets: inventoried},
			[]Sighting{seen(hostMAC, "ndp", linkAddr+"%eth0")},
			[]string{"update mac:" + hostMAC + " aka=" + linkAddr + " l2_source=ndp"}},
		{"foreign IPv4 with link-local", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", linkAddr), seen(hostMAC, "arp", foreign)},
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " aka=" + linkAddr + " l2_only=true l2_source=arp,ndp" + notScanned("foreign_range")}},
		{"same link-local on two links", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", "fe80::1"), seen(otherMAC, "ndp", "fe80::1", on("eth1"))},
			[]string{
				"new mac:" + hostMAC + " ip=fe80::1 l2_source=ndp dial=fe80::1%eth0",
				"new mac:" + otherMAC + " ip=fe80::1 l2_source=ndp dial=fe80::1%eth1",
			}},
		{"same link-local on one link is never dialled", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", "fe80::1"), seen(otherMAC, "ndp", "fe80::1")},
			[]string{
				"new mac:" + hostMAC + " ip=fe80::1 l2_only=true l2_source=ndp" + notScanned("foreign_range"),
				"new mac:" + otherMAC + " ip=fe80::1 l2_only=true l2_source=ndp" + notScanned("foreign_range"),
			}},
		{"IPv6 seen only in another VLAN is never dialled", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", linkAddr, vlan(20))},
			[]string{"new mac:" + hostMAC + " ip=" + linkAddr + " l2_only=true l2_source=ndp l2_vlan=20" + notScanned("foreign_range")}},

		// No address.
		{"no address", MergeInput{},
			[]Sighting{seen(hostMAC, "stp", ""), seen(hostMAC, "lldp", "")},
			[]string{bare(hostMAC, "lldp,stp")}},
		{"DHCP name without address", MergeInput{},
			[]Sighting{seen(hostMAC, "dhcp", "", called("laptop-01"))},
			[]string{"new mac:" + hostMAC + " host=laptop-01 l2_only=true l2_source=dhcp" + notScanned("no_address")}},

		// MACs that are not devices.
		{"virtual, group and own MACs", MergeInput{OwnMACs: ownSet(hostMAC, "00-00-5E-00-53-02")},
			[]Sighting{
				seen("00:00:5e:00:01:07", "arp", foreign), seen("00:00:5e:00:02:07", "ndp", "fe80::7"),
				seen("00:00:0c:07:ac:01", "arp", "172.20.30.41"), seen("00:00:0c:9f:f1:23", "arp", "172.20.30.42"),
				seen("00:05:73:a0:01:23", "ndp", "fe80::8"),
				seen("01:00:5e:00:00:fb", "arp", "172.20.30.43"), seen("ff:ff:ff:ff:ff:ff", "arp", "172.20.30.44"),
				seen("00:00:00:00:00:00", "arp", "172.20.30.45"), seen("nonsense", "arp", "172.20.30.46"),
				seen(hostMAC, "arp", "172.20.30.47"), seen(otherMAC, "arp", "172.20.30.48"),
			}, nil},
		{"virtual MAC holds an inventoried address", MergeInput{Assets: []payload.AssetItem{known("mac:00:00:5e:00:01:07", inScope, "00:00:5e:00:01:07")}},
			[]Sighting{seen("00:00:5e:00:01:07", "arp", inScope+" "+foreign)}, nil},

		// Chassis.
		{"two ports, one chassis MAC", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)),
				seen(otherMAC, "cdp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "ndp", "fe80::2"),
			},
			[]string{"new mac:" + thirdMAC + " ip=fe80::2 l2_macs=" + hostMAC + "," + otherMAC + " l2_source=cdp,lldp,ndp dial=fe80::2%eth0"}},
		{"the chassis MAC's address comes before a port's", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(hostMAC, "ndp", "fe80::1"),
				seen(thirdMAC, "icmpv6", "fe80::99", probed),
			},
			[]string{"new mac:" + thirdMAC + " ip=fe80::99 aka=fe80::1 l2_macs=" + hostMAC + " l2_source=icmpv6,lldp,ndp dial=fe80::99%eth0"}},
		{"a port's address is not dialled instead of the chassis MAC's", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(hostMAC, "ndp", "fe80::1"),
				seen(thirdMAC, "ndp", "fe80::99", vlan(20)),
			},
			[]string{"new mac:" + thirdMAC + " ip=fe80::99 aka=fe80::1 l2_macs=" + hostMAC + " l2_only=true l2_source=lldp,ndp" + notScanned("foreign_range")}},
		{"an address both have is not dialled over the port's link", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(hostMAC, "ndp", "fe80::1", on("eth1")),
				seen(thirdMAC, "ndp", "fe80::1", vlan(20)),
			},
			[]string{"new mac:" + thirdMAC + " ip=fe80::1 l2_macs=" + hostMAC + " l2_only=true l2_source=lldp,ndp" + notScanned("foreign_range")}},
		{"a port with an address of its own is not merged", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)),
				seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "arp", foreign),
			},
			[]string{
				"new mac:" + otherMAC + " ip=" + foreign + " l2_only=true l2_source=arp,lldp" + notScanned("foreign_range"),
				"new mac:" + thirdMAC + " l2_macs=" + hostMAC + " l2_only=true l2_source=lldp" + notScanned("no_address"),
			}},
		{"nor one with a global IPv6 address", MergeInput{},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(hostMAC, "ndp", "fd00::5")},
			[]string{"new mac:" + hostMAC + " ip=fd00::5 l2_source=lldp,ndp dial=fd00::5"}},
		{"two ports, chassis ID is not a MAC", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("lldp:7:switch-1")), seen(otherMAC, "lldp", "", chassis("lldp:7:switch-1")),
			},
			[]string{bare(hostMAC, "lldp"), bare(otherMAC, "lldp")}},
		{"one port names two chassis", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(hostMAC, "lldp", "", chassis("mac:"+otherMAC)),
			},
			[]string{bare(hostMAC, "lldp")}},
		{"a random or virtual chassis MAC ties nothing", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+randomMAC)), seen(otherMAC, "lldp", "", chassis("mac:00:00:5e:00:01:07")),
			},
			[]string{bare(hostMAC, "lldp"), bare(otherMAC, "lldp")}},
		{"a port of an inventoried switch", MergeInput{Assets: inventoried},
			[]Sighting{seen(otherMAC, "lldp", "", chassis("mac:"+hostMAC)), seen(otherMAC, "ndp", "fe80::2")},
			[]string{"update mac:" + hostMAC + " aka=fe80::2 l2_macs=" + otherMAC + " l2_source=lldp,ndp"}},
		{"ports with assets of their own keep them", MergeInput{Assets: []payload.AssetItem{
			known("mac:"+hostMAC, inScope, hostMAC), known("mac:"+otherMAC, "192.168.10.21", otherMAC)}},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)),
				seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "arp", foreign),
			},
			[]string{"update mac:" + hostMAC + " l2_source=lldp", "update mac:" + otherMAC + " aka=" + foreign + " l2_source=arp,lldp"}},

		{"a chassis that names another chassis keeps its own ports", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+otherMAC)), seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC)),
				seen(thirdMAC, "stp", ""),
			},
			[]string{
				"new mac:" + otherMAC + " l2_macs=" + hostMAC + " l2_only=true l2_source=lldp" + notScanned("no_address"),
				bare(thirdMAC, "stp"),
			}},

		// Proxy ARP.
		{"17 probed answers", MergeInput{}, answers(hostMAC, 17), []string{bare(hostMAC, "arp")}},
		{"16 probed answers", MergeInput{}, answers(hostMAC, 16), []string{sixteen.String()}},
		{"unprompted claims do not count", MergeInput{},
			append(answers(hostMAC, 16), seen(hostMAC, "arp", "172.20.30.1"), seen(hostMAC, "arp", "172.20.30.2")),
			[]string{strings.Replace(sixteen.String(), "ip=172.20.30.100", "ip=172.20.30.1 aka=172.20.30.2 aka=172.20.30.100", 1)}},
		{"proxy keeps what it claims itself", MergeInput{},
			append(answers(hostMAC, 140), seen(hostMAC, "arp", foreign), seen(hostMAC, "icmpv6", linkAddr, probed)),
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " aka=" + linkAddr + " l2_only=true l2_source=arp,icmpv6" + notScanned("foreign_range")}},
		{"host claims what a proxy answered for", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", foreign, probed), seen(otherMAC, "arp", foreign)},
			[]string{bare(hostMAC, "arp"), foreignHost(otherMAC, foreign)}},
		{"two answers to one probe: nobody has it", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", foreign, probed), seen(otherMAC, "arp", foreign, probed)},
			[]string{bare(hostMAC, "arp"), bare(otherMAC, "arp")}},

		// Unconfirmed addresses and names.
		{"router answers one probe for an unconfirmed address", MergeInput{},
			[]Sighting{seen(hostMAC, "netbios", "", unconfirmed(foreign), called("PC-7")), seen(hostMAC, "arp", foreign, probed)},
			[]string{bare(hostMAC, "arp,netbios")}},
		{"unconfirmed alone", MergeInput{},
			[]Sighting{seen(hostMAC, "netbios", "", unconfirmed(foreign), called("PC-7"))},
			[]string{bare(hostMAC, "netbios")}},
		{"mDNS does not confirm", MergeInput{},
			[]Sighting{seen(hostMAC, "netbios", "", unconfirmed(foreign), called("PC-7")), seen(hostMAC, "mdns", foreign)},
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " l2_only=true l2_source=mdns,netbios" + notScanned("foreign_range")}},
		{"another MAC does not confirm", MergeInput{},
			[]Sighting{seen(hostMAC, "netbios", "", unconfirmed(foreign), called("PC-7")), seen(otherMAC, "arp", foreign)},
			[]string{bare(hostMAC, "netbios"), foreignHost(otherMAC, foreign)}},
		{"unprompted ARP confirms", MergeInput{},
			[]Sighting{seen(hostMAC, "netbios", "", unconfirmed(foreign), called("PC-7")), seen(hostMAC, "arp", foreign)},
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " host=PC-7 l2_only=true l2_source=arp,netbios" + notScanned("foreign_range")}},

		// Names.
		{"a name stays with its address", MergeInput{},
			[]Sighting{seen(hostMAC, "mdns", inScope, called("one.local")), seen(hostMAC, "arp", "192.168.10.21"), seen(hostMAC, "dhcp", "", called("either"))},
			[]string{
				"new ip:192.168.10.21 mac=" + hostMAC + " ip=192.168.10.21 l2_source=arp,dhcp,mdns",
				"new mac:" + hostMAC + " ip=" + inScope + " host=one.local l2_source=arp,dhcp,mdns",
			}},

		{"the better protocol names the host", MergeInput{},
			[]Sighting{seen(hostMAC, "dhcp", "", called("alpha")), seen(hostMAC, "mdns", "", called("zeta.local"))},
			[]string{"new mac:" + hostMAC + " host=zeta.local l2_only=true l2_source=dhcp,mdns" + notScanned("no_address")}},

		// Randomised MACs.
		{"a randomised MAC without an asset takes no address", MergeInput{},
			[]Sighting{seen(randomMAC, "arp", foreign), seen("06:00:5e:00:53:01", "arp", foreign), seen("08:00:5e:00:53:01", "arp", foreign)},
			[]string{foreignHost("08:00:5e:00:53:01", foreign)}},
		{"a randomised MAC with an asset does", MergeInput{},
			[]Sighting{seen(randomMAC, "arp", foreign+" "+inScope), seen("08:00:5e:00:53:01", "arp", foreign)},
			[]string{
				"new mac:" + randomMAC + " ip=" + inScope + " aka=" + foreign + " l2_source=arp",
				bare("08:00:5e:00:53:01", "arp"),
			}},
		{"what a phone claims is not its proxy's", MergeInput{},
			[]Sighting{seen(randomMAC, "arp", foreign), seen(hostMAC, "arp", foreign, probed)},
			[]string{bare(hostMAC, "arp")}},
		{"randomised MAC, L2 only", MergeInput{},
			[]Sighting{seen(randomMAC, "arp", foreign), seen(randomMAC, "ndp", linkAddr)}, nil},
		{"randomised MAC with an asset", MergeInput{Assets: []payload.AssetItem{known("mac:"+randomMAC, inScope, randomMAC)}},
			[]Sighting{seen(randomMAC, "ndp", linkAddr)},
			[]string{"update mac:" + randomMAC + " aka=" + linkAddr + " l2_source=ndp"}},
		{"randomised MAC with a new in-scope address", MergeInput{},
			[]Sighting{seen(randomMAC, "arp", inScope)},
			[]string{"new mac:" + randomMAC + " ip=" + inScope + " l2_source=arp"}},

		// Exclusions.
		{"excluded MAC", MergeInput{Assets: inventoried, ExcludeMACs: ownSet("00-00-5E-00-53-01")},
			[]Sighting{seen(hostMAC, "arp", foreign+" "+inScope)}, nil},
		{"excluded address hides the whole device", MergeInput{ExcludePrefixes: prefixes("172.20.30.40/32")},
			[]Sighting{seen(hostMAC, "arp", foreign), seen(hostMAC, "ndp", linkAddr)}, nil},
		{"excluded address, unconfirmed", MergeInput{ExcludePrefixes: prefixes("172.20.30.40/32")},
			[]Sighting{seen(hostMAC, "netbios", "", unconfirmed(foreign)), seen(hostMAC, "ndp", linkAddr)}, nil},
		{"excluded address on the asset", MergeInput{Assets: inventoried, ExcludePrefixes: prefixes(inScope + "/32")},
			[]Sighting{seen(hostMAC, "ndp", linkAddr)}, nil},
		{"excluded address on the asset of the chassis", MergeInput{Assets: inventoried, ExcludePrefixes: prefixes(inScope + "/32")},
			[]Sighting{seen(otherMAC, "lldp", "", chassis("mac:"+hostMAC)), seen(otherMAC, "ndp", "fe80::2")}, nil},
		{"excluded address on the chassis itself", MergeInput{ExcludePrefixes: prefixes("192.168.10.9/32")},
			[]Sighting{
				seen(thirdMAC, "arp", "192.168.10.9"), seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)),
				seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "arp", foreign),
			}, nil},
		{"excluded address on one of two chassis", MergeInput{ExcludePrefixes: prefixes("192.168.10.9/32")},
			[]Sighting{
				seen(thirdMAC, "arp", "192.168.10.9"), seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)),
				seen(hostMAC, "lldp", "", chassis("mac:"+otherMAC)),
			}, nil},
		{"own chassis with an excluded address", MergeInput{OwnMACs: ownSet(thirdMAC), ExcludePrefixes: prefixes("192.168.10.9/32")},
			[]Sighting{seen(thirdMAC, "arp", "192.168.10.9"), seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC))},
			[]string{bare(hostMAC, "lldp")}},
		{"excluded address on one port", MergeInput{ExcludePrefixes: prefixes("fe80::2/128")},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)),
				seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "ndp", "fe80::2"),
			},
			[]string{"new mac:" + thirdMAC + " l2_macs=" + hostMAC + " l2_only=true l2_source=lldp" + notScanned("no_address")}},
		{"excluded link-local IPv6", MergeInput{ExcludePrefixes: prefixes(linkAddr + "/128")},
			[]Sighting{seen(hostMAC, "ndp", linkAddr+"%eth0")}, nil},
		{"excluded chassis, locally administered", MergeInput{ExcludeMACs: ownSet(randomMAC)},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+randomMAC)), seen(hostMAC, "arp", foreign)}, nil},
		{"own chassis, locally administered", MergeInput{OwnMACs: ownSet(randomMAC)},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+randomMAC))},
			[]string{bare(hostMAC, "lldp")}},
		{"own chassis", MergeInput{OwnMACs: ownSet(thirdMAC)},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC))},
			[]string{bare(hostMAC, "lldp"), bare(otherMAC, "lldp")}},
		{"excluded chassis, virtual", MergeInput{ExcludeMACs: ownSet("00:00:5e:00:01:07")},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:00:00:5e:00:01:07"))}, nil},
		{"two chassis, one excluded", MergeInput{ExcludeMACs: ownSet(otherMAC)},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(hostMAC, "lldp", "", chassis("mac:"+otherMAC))}, nil},
		{"too many chassis", MergeInput{},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(1))), seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(2))),
				seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(3))), seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(4))),
				seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(5))),
			},
			[]string{bare(hostMAC, "lldp")}},
		{"too many chassis, one may be excluded", MergeInput{ExcludeMACs: ownSet(otherMAC)},
			[]Sighting{
				seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(1))), seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(2))),
				seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(3))), seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(4))),
				seen(hostMAC, "lldp", "", chassis("mac:"+nthMAC(5))),
			}, nil},
		{"proxy answered for an excluded address", MergeInput{ExcludePrefixes: prefixes("172.20.30.105/32")},
			append(answers(hostMAC, 20), seen(hostMAC, "arp", foreign)),
			[]string{foreignHost(hostMAC, foreign)}},
		{"proxy claims an excluded address", MergeInput{ExcludePrefixes: prefixes(foreign + "/32")},
			append(answers(hostMAC, 20), seen(hostMAC, "arp", foreign)), nil},
		{"answered for an excluded address, no proxy", MergeInput{ExcludePrefixes: prefixes("172.20.30.105/32")},
			answers(hostMAC, 10), nil},
		{"answered for an excluded address, also unconfirmed", MergeInput{ExcludePrefixes: prefixes(foreign + "/32")},
			[]Sighting{seen(hostMAC, "netbios", "", unconfirmed(foreign)), seen(hostMAC, "arp", foreign, probed)}, nil},
		{"excluded port hides its chassis", MergeInput{ExcludeMACs: ownSet(hostMAC)},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC))}, nil},

		// Assets whose MAC is missing or wrong.
		{"asset without MAC, claimed by ARP", MergeInput{Assets: []payload.AssetItem{known("ip:"+inScope, inScope, "")}},
			[]Sighting{seen(hostMAC, "arp", inScope), seen(hostMAC, "ndp", linkAddr)},
			[]string{"update ip:" + inScope + " aka=" + linkAddr + " l2_macs=" + hostMAC + " l2_source=arp,ndp"}},
		{"asset without MAC, and one with the MAC", MergeInput{Assets: []payload.AssetItem{
			known("ip:"+inScope, inScope, ""), known("mac:"+hostMAC, "192.168.10.21", hostMAC)}},
			[]Sighting{seen(hostMAC, "arp", inScope), seen(hostMAC, "ndp", linkAddr)},
			[]string{"update mac:" + hostMAC + " aka=" + linkAddr + " l2_source=arp,ndp"}},
		{"asset without MAC, and a new in-scope address", MergeInput{Assets: []payload.AssetItem{known("ip:"+inScope, inScope, "")}},
			[]Sighting{seen(hostMAC, "arp", inScope+" 192.168.10.21"), seen(hostMAC, "ndp", linkAddr)},
			[]string{"new mac:" + hostMAC + " ip=192.168.10.21 aka=" + linkAddr + " l2_source=arp,ndp"}},
		{"asset without MAC, two claimants", MergeInput{Assets: []payload.AssetItem{known("ip:"+inScope, inScope, "")}},
			[]Sighting{seen(hostMAC, "arp", inScope), seen(otherMAC, "arp", inScope), seen(otherMAC, "ndp", linkAddr)},
			[]string{bare(hostMAC, "arp"), "new mac:" + otherMAC + " ip=" + linkAddr + " l2_source=arp,ndp dial=" + linkAddr + "%eth0"}},
		{"asset without MAC, answered probe only", MergeInput{Assets: []payload.AssetItem{known("ip:"+inScope, inScope, "")}},
			[]Sighting{seen(hostMAC, "arp", inScope, probed), seen(hostMAC, "ndp", linkAddr)},
			[]string{"new mac:" + hostMAC + " ip=" + linkAddr + " l2_source=arp,ndp dial=" + linkAddr + "%eth0"}},
		{"asset without MAC, answered probe and nothing else", MergeInput{Assets: []payload.AssetItem{known("ip:"+inScope, inScope, "")}},
			[]Sighting{seen(hostMAC, "arp", inScope, probed)},
			[]string{bare(hostMAC, "arp")}},
		{"routed asset, claimed by ARP", MergeInput{Assets: []payload.AssetItem{routed("ip:"+inScope, inScope)}},
			[]Sighting{seen(hostMAC, "arp", inScope), seen(hostMAC, "ndp", linkAddr), seen(otherMAC, "arp", inScope, probed)},
			[]string{"new mac:" + hostMAC + " ip=" + linkAddr + " l2_source=arp,ndp dial=" + linkAddr + "%eth0", bare(otherMAC, "arp")}},
		{"address inventoried with another MAC", MergeInput{Assets: inventoried},
			[]Sighting{seen(otherMAC, "arp", inScope)},
			[]string{bare(otherMAC, "arp")}},

		// VLANs and interfaces.
		{"one VLAN", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", foreign, vlan(20))},
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " l2_only=true l2_source=arp l2_vlan=20" + notScanned("foreign_range")}},
		{"two VLANs", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", foreign, vlan(20)), seen(hostMAC, "arp", "172.20.31.1", vlan(30))},
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " aka=172.20.31.1 l2_only=true l2_source=arp" + notScanned("foreign_range")}},
		{"in-scope address in another VLAN", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", inScope, vlan(20))},
			[]string{"new mac:" + hostMAC + " ip=" + inScope + " l2_only=true l2_source=arp l2_vlan=20" + notScanned("foreign_range")}},
		{"in-scope address in another VLAN and untagged", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", inScope, vlan(20)), seen(hostMAC, "arp", inScope)},
			[]string{"new mac:" + hostMAC + " ip=" + inScope + " l2_source=arp"}},
		{"the same address here and in another VLAN", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", inScope, vlan(20)), seen(otherMAC, "arp", inScope)},
			[]string{
				"new mac:" + hostMAC + " l2_only=true l2_source=arp l2_vlan=20" + notScanned("no_address"),
				"new mac:" + otherMAC + " ip=" + inScope + " l2_source=arp",
			}},
		{"asset without MAC, claimed in another VLAN", MergeInput{Assets: []payload.AssetItem{known("ip:"+inScope, inScope, "")}},
			[]Sighting{seen(hostMAC, "arp", inScope, vlan(20)), seen(hostMAC, "arp", foreign, vlan(20))},
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " l2_only=true l2_source=arp l2_vlan=20" + notScanned("foreign_range")}},
		{"asset without MAC, claimed here and in another VLAN", MergeInput{Assets: []payload.AssetItem{known("ip:"+inScope, inScope, "")}},
			[]Sighting{seen(hostMAC, "arp", inScope, vlan(20)), seen(otherMAC, "arp", inScope), seen(otherMAC, "ndp", linkAddr)},
			[]string{
				"update ip:" + inScope + " aka=" + linkAddr + " l2_macs=" + otherMAC + " l2_source=arp,ndp",
				"new mac:" + hostMAC + " l2_only=true l2_source=arp l2_vlan=20" + notScanned("no_address"),
			}},
		{"claimed in another VLAN by a phone, here by a host that also answered", MergeInput{},
			[]Sighting{
				seen(randomMAC, "arp", "192.168.10.21"), seen(randomMAC, "arp", inScope, vlan(20)),
				seen("08:00:5e:00:53:01", "arp", inScope, vlan(20)), seen("08:00:5e:00:53:01", "arp", inScope, probed),
			},
			[]string{
				"new mac:" + randomMAC + " ip=192.168.10.21 l2_source=arp",
				"new mac:08:00:5e:00:53:01 ip=" + inScope + " l2_source=arp",
			}},
		{"claimed in another VLAN by a phone, only answered here", MergeInput{},
			[]Sighting{
				seen(randomMAC, "arp", "192.168.10.21"), seen(randomMAC, "arp", inScope, vlan(20)),
				seen("08:00:5e:00:53:01", "arp", inScope, probed),
			},
			[]string{
				"new mac:" + randomMAC + " ip=192.168.10.21 aka=" + inScope + " l2_source=arp",
				bare("08:00:5e:00:53:01", "arp"),
			}},
		{"one MAC on two interfaces", MergeInput{},
			[]Sighting{seen(hostMAC, "ndp", linkAddr, on("eth1")), seen(hostMAC, "ndp", linkAddr)},
			[]string{"new mac:" + hostMAC + " ip=" + linkAddr + " l2_source=ndp dial=" + linkAddr + "%eth0"}},
		{"dual-homed router without LLDP", MergeInput{},
			[]Sighting{seen(hostMAC, "arp", "172.20.30.1"), seen(otherMAC, "arp", "172.20.31.1", on("eth1"))},
			[]string{foreignHost(hostMAC, "172.20.30.1"), foreignHost(otherMAC, "172.20.31.1")}},

		// Late merge.
		{"late: a lasting reason stays", MergeInput{Late: true},
			[]Sighting{
				seen(hostMAC, "ndp", linkAddr), seen(otherMAC, "arp", inScope), seen(thirdMAC, "arp", foreign),
				seen("00:00:5e:00:53:04", "arp", "203.0.113.7"), seen("00:00:5e:00:53:05", "stp", ""),
			},
			[]string{
				"new mac:" + hostMAC + " ip=" + linkAddr + " l2_only=true l2_source=ndp" + notScanned("seen_late"),
				"new mac:" + otherMAC + " ip=" + inScope + " l2_source=arp" + notScanned("seen_late"),
				foreignHost(thirdMAC, foreign),
				"new mac:00:00:5e:00:53:04 ip=203.0.113.7 l2_only=true l2_source=arp" + notScanned("public_address"),
				bare("00:00:5e:00:53:05", "stp"),
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.in.Scope == nil {
				tc.in.Scope = lan
			}
			before, _ := json.Marshal(tc.in.Assets)
			reversed := slices.Clone(tc.ss)
			slices.Reverse(reversed)
			for _, ss := range [][]Sighting{tc.ss, reversed} {
				tab := tableOf(ss...)
				changes := mergeAll(tab, tc.in)
				var got []string
				for _, c := range changes {
					got = append(got, show(c))
				}
				if !slices.Equal(got, tc.want) {
					t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(tc.want, "\n  "))
				}
				if !reflect.DeepEqual(changes, mergeAll(tab, tc.in)) {
					t.Error("a second merge of the same input differs")
				}
			}
			if after, _ := json.Marshal(tc.in.Assets); string(after) != string(before) {
				t.Errorf("input modified: %s", after)
			}
		})
	}
}

func TestMergeVendorAndEmptyLists(t *testing.T) {
	c := mergeAll(tableOf(seen(hostMAC, "stp", "")), MergeInput{})
	if len(c) != 1 {
		t.Fatalf("changes = %d, want 1", len(c))
	}
	a := c[0].Asset
	if a.MACVendor == nil || *a.MACVendor == "" || a.Classification.Evidence["mac_vendor"] != *a.MACVendor {
		t.Errorf("vendor = %v, evidence %v", a.MACVendor, a.Classification.Evidence)
	}
	if a.Services == nil || a.NetworkAliases == nil || a.Classification.SecurityFlags == nil {
		t.Error("a required list is nil")
	}
	if a.AssetType != "unknown" || a.Classification.AssetType != "unknown" {
		t.Errorf("asset type = %q, %q", a.AssetType, a.Classification.AssetType)
	}
}

// apply adds changes to assets the way the engine does.
func apply(assets []payload.AssetItem, changes []Change) []payload.AssetItem {
	assets = slices.Clone(assets)
	for _, c := range changes {
		if c.Existing == "" {
			assets = append(assets, c.Asset)
			continue
		}
		i := slices.IndexFunc(assets, func(a payload.AssetItem) bool { return a.ExternalID == c.Existing })
		a := &assets[i]
		a.NetworkAliases = append(slices.Clone(a.NetworkAliases), c.Asset.NetworkAliases...)
		if c.Asset.Classification != nil {
			ev := map[string]string{}
			if a.Classification != nil {
				maps.Copy(ev, a.Classification.Evidence)
			}
			maps.Copy(ev, c.Asset.Classification.Evidence)
			a.Classification = &payload.ClassificationEvidence{Evidence: ev}
		}
	}
	return assets
}

func showAll(changes []Change) string {
	var out []string
	for _, c := range changes {
		out = append(out, show(c))
	}
	return strings.Join(out, "\n  ")
}

// TestMergeAgain merges, applies the result, and merges late: without news
// nothing changes, and what is new respects what the first merge decided.
func TestMergeAgain(t *testing.T) {
	macless := []payload.AssetItem{known("ip:"+inScope, inScope, "")}
	cases := []struct {
		name        string
		assets      []payload.AssetItem
		first, late []Sighting
		want        []string
	}{
		{"a device gets an address", nil,
			[]Sighting{seen(hostMAC, "arp", foreign), seen(otherMAC, "stp", "")},
			[]Sighting{seen(otherMAC, "ndp", "fe80::2")},
			[]string{"update mac:" + otherMAC + " aka=fe80::2 l2_source=ndp,stp"}},
		{"an address moves to a lower MAC", nil,
			[]Sighting{seen(otherMAC, "arp", foreign)}, []Sighting{seen(hostMAC, "arp", foreign)},
			[]string{"new mac:" + hostMAC + " l2_only=true l2_source=arp" + notScanned("no_address")}},
		{"an alias moves to a lower MAC", nil,
			[]Sighting{seen(otherMAC, "arp", inScope+" "+foreign)}, []Sighting{seen(hostMAC, "arp", foreign)},
			[]string{"new mac:" + hostMAC + " l2_only=true l2_source=arp" + notScanned("no_address")}},
		{"a second asset for the MAC does not take the aliases", macless,
			[]Sighting{seen(hostMAC, "arp", inScope+" "+foreign), seen(hostMAC, "ndp", linkAddr)},
			[]Sighting{seen(hostMAC, "arp", "192.168.10.21")},
			[]string{"new mac:" + hostMAC + " ip=192.168.10.21 l2_source=arp,ndp" + notScanned("seen_late")}},
		{"a second claimant does not take the aliases", macless,
			[]Sighting{seen(hostMAC, "arp", inScope), seen(hostMAC, "ndp", linkAddr)},
			[]Sighting{seen(otherMAC, "arp", inScope)},
			[]string{"new mac:" + otherMAC + " l2_only=true l2_source=arp" + notScanned("no_address")}},
		{"a new port of a known chassis", nil,
			[]Sighting{seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC))},
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC))},
			[]string{"update mac:" + thirdMAC + " l2_macs=" + hostMAC + "," + otherMAC}},
		{"a merged port turns out to be a device", nil,
			[]Sighting{seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC))},
			[]Sighting{seen(hostMAC, "arp", foreign)},
			[]string{"new mac:" + hostMAC + " ip=" + foreign + " l2_only=true l2_source=arp,lldp" + notScanned("foreign_range")}},
		{"two assets with one MAC, the later one sorts first",
			[]payload.AssetItem{known("ip:192.168.10.30", "192.168.10.30", hostMAC)},
			[]Sighting{seen(hostMAC, "arp", inScope), seen(hostMAC, "ndp", linkAddr)},
			[]Sighting{seen(hostMAC, "arp", foreign)},
			[]string{"update ip:192.168.10.30 aka=" + foreign}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tab := tableOf(tc.first...)
			in := MergeInput{Scope: prefixes("192.168.10.0/24"), Assets: tc.assets}
			in.Assets = apply(in.Assets, mergeAll(tab, in))
			in.Late = true
			if c := mergeAll(tab, in); len(c) != 0 {
				t.Errorf("late merge without news: %s", showAll(c))
			}
			for _, s := range tc.late {
				tab.Add(s)
			}
			if got := showAll(mergeAll(tab, in)); got != strings.Join(tc.want, "\n  ") {
				t.Errorf("late merge\n  %s\nwant\n  %s", got, strings.Join(tc.want, "\n  "))
			}
		})
	}
}

func TestSelfReportedMACIsNoMatch(t *testing.T) {
	a := known("ip:"+inScope, inScope, hostMAC)
	a.Classification = &payload.ClassificationEvidence{Evidence: map[string]string{"mac_source": "netbios_self_reported"}}
	c := mergeAll(tableOf(seen(hostMAC, "arp", foreign)), MergeInput{Scope: prefixes("192.168.10.0/24"), Assets: []payload.AssetItem{a}})
	if len(c) != 1 || c[0].Existing != "" || c[0].Asset.ExternalID != "mac:"+hostMAC {
		t.Errorf("a MAC the host only reported about itself matched: %v", c)
	}
}

func TestRandomisedMACs(t *testing.T) {
	tab := tableOf(
		seen(randomMAC, "arp", foreign), seen(randomMAC, "ndp", linkAddr), seen("06:00:5e:00:53:01", "mdns", ""),
		seen(randomMAC, "arp", foreign, on("eth1")), seen(hostMAC, "arp", foreign),
	)
	for iface, want := range map[string]int{"eth0": 2, "eth1": 1, "eth2": 0} {
		if got := tab.RandomisedMACs(iface); got != want {
			t.Errorf("RandomisedMACs(%s) = %d, want %d", iface, got, want)
		}
	}
}

func TestForeignIPv4(t *testing.T) {
	ss := []Sighting{
		seen(hostMAC, "arp", foreign, on("eth1")),
		seen(hostMAC, "arp", foreign),
		seen(otherMAC, "arp", "10.9.8.7", vlan(20)),
		seen("00:00:5e:00:01:07", "arp", "172.20.31.1"),
		// None of these is a target.
		seen(hostMAC, "arp", inScope),
		seen(hostMAC, "arp", "203.0.113.7"),
		seen(hostMAC, "arp", "172.20.32.1", probed),
		seen(hostMAC, "mdns", "172.20.33.1"),
		seen(hostMAC, "arp", "169.254.3.4"),
		seen(hostMAC, "ndp", "fd00::1"),
		seen(hostMAC, "netbios", "", unconfirmed("172.20.34.1")),
		// Heard on eth0; the answer on eth2 does not make eth2 a place to ask.
		seen(hostMAC, "arp", foreign, on("eth2"), probed),
	}
	want := []Claim{
		{Interface: "eth0", MAC: otherMAC, Addr: netip.MustParseAddr("10.9.8.7"), Tagged: true},
		{Interface: "eth0", MAC: hostMAC, Addr: netip.MustParseAddr(foreign)},
		{Interface: "eth0", MAC: "00:00:5e:00:01:07", Addr: netip.MustParseAddr("172.20.31.1")},
		{Interface: "eth1", MAC: hostMAC, Addr: netip.MustParseAddr(foreign)},
	}
	for range 2 {
		if got := tableOf(ss...).ForeignIPv4(prefixes("192.168.10.0/24")); !slices.Equal(got, want) {
			t.Errorf("got  %v\nwant %v", got, want)
		}
		slices.Reverse(ss)
	}
}

func nthMAC(i int) string {
	return fmt.Sprintf("00:00:5e:%02x:%02x:%02x", 0x10+i>>16, i>>8&0xff, i&0xff)
}

func nthAddr(i int) string { return fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff) }

func TestTableBounds(t *testing.T) {
	t.Run("MACs", func(t *testing.T) {
		t.Parallel()
		tab := NewTable()
		for i := range maxMACs {
			tab.Add(seen(nthMAC(i), "stp", ""))
		}
		if tab.Dropped("eth0") {
			t.Fatal("dropped at the limit, not above it")
		}
		tab.Add(seen(nthMAC(maxMACs), "stp", "", on("eth1")))
		if tab.Dropped("eth0") || !tab.Dropped("eth1") {
			t.Error("the drop is not reported on the interface it happened on")
		}
		tab.Add(seen(nthMAC(0), "arp", foreign)) // a known MAC still learns
		if got := mergeAll(tab, MergeInput{}); len(got) != maxMACs || *got[0].Asset.IPAddress != foreign {
			t.Errorf("devices = %d, want %d, the first with %s", len(got), maxMACs, foreign)
		}
	})
	t.Run("addresses per MAC", func(t *testing.T) {
		t.Parallel()
		tab := NewTable()
		for i := range maxAddrsPerMAC {
			tab.Add(seen(hostMAC, "arp", nthAddr(i+1)))
		}
		if tab.Dropped("eth0") {
			t.Fatal("dropped at the limit")
		}
		tab.Add(seen(hostMAC, "arp", nthAddr(maxAddrsPerMAC+1)))
		tab.Add(seen(hostMAC, "arp", nthAddr(1)))
		if !tab.Dropped("eth0") {
			t.Error("drop not reported")
		}
		c := mergeAll(tab, MergeInput{})
		if len(c) != 1 || len(c[0].Asset.NetworkAliases) != maxAddrsPerMAC-1 {
			t.Fatalf("changes = %d", len(c))
		}
		// A dropped address may be the excluded one, so the device is left alone.
		if c := mergeAll(tab, MergeInput{ExcludePrefixes: prefixes("192.0.2.0/24")}); len(c) != 0 {
			t.Error("a device with forgotten addresses passed the exclusion list")
		}
	})
	t.Run("probed answers are no loss", func(t *testing.T) {
		t.Parallel()
		tab := tableOf(answers(hostMAC, 140)...)
		if tab.Dropped("eth0") {
			t.Error("a proxy reports a drop")
		}
		if n := len(tab.macs[hostMAC].addrs); n != maxProbedPerMAC {
			t.Errorf("stored %d answers, want %d", n, maxProbedPerMAC)
		}
	})
	t.Run("names per MAC", func(t *testing.T) {
		t.Parallel()
		tab := NewTable()
		for i := range maxNamesPerMAC + 1 {
			if tab.Dropped("eth0") {
				t.Fatalf("dropped at name %d", i)
			}
			tab.Add(seen(hostMAC, "mdns", "", called(fmt.Sprintf("name-%d", i))))
		}
		if !tab.Dropped("eth0") {
			t.Error("drop not reported")
		}
	})
	t.Run("unconfirmed per MAC", func(t *testing.T) {
		t.Parallel()
		tab := NewTable()
		for i := range maxProbedPerMAC + 1 {
			tab.Add(seen(hostMAC, "netbios", "", unconfirmed(nthAddr(i+1))))
		}
		if !tab.Dropped("eth0") {
			t.Error("drop not reported")
		}
		// The forgotten one could be any address, so an answered probe proves nothing.
		tab.Add(seen(hostMAC, "arp", nthAddr(maxProbedPerMAC+1), probed))
		if c := mergeAll(tab, MergeInput{}); len(c) != 1 || c[0].Asset.IPAddress != nil {
			t.Error("an address was taken although unconfirmed ones were forgotten")
		}
	})
	t.Run("total", func(t *testing.T) {
		t.Parallel()
		tab := NewTable()
		n := 0
		for m := 0; tab.items < maxItems; m++ {
			for i := 0; i < 32 && tab.items < maxItems; i++ {
				tab.Add(seen(nthMAC(m), "arp", nthAddr(n+1)))
				n++
			}
		}
		if tab.Dropped("eth0") {
			t.Fatal("dropped at the limit")
		}
		// A new device still gets its first address of each family.
		tab.Add(seen(hostMAC, "arp", foreign))
		tab.Add(seen(hostMAC, "ndp", "fd00::1"))
		if tab.Dropped("eth0") || len(tab.macs[hostMAC].addrs) != 2 {
			t.Errorf("a new device has %d addresses, want 2", len(tab.macs[hostMAC].addrs))
		}
		tab.Add(seen(hostMAC, "arp", nthAddr(1)))
		if !tab.Dropped("eth0") || len(tab.macs[hostMAC].addrs) != 2 {
			t.Error("drop not reported")
		}
	})
}

func TestSnapshotIsACopy(t *testing.T) {
	tab := tableOf(seen(hostMAC, "arp", foreign, probed))
	snap := tab.snapshot()
	tab.Add(seen(hostMAC, "arp", foreign))
	if !onlyProbed(snap[hostMAC].addrs[netip.MustParseAddr(foreign)]) {
		t.Error("a later sighting reaches the snapshot")
	}
}

// TestMergeInvariants merges random mixes of sightings: the order they arrive in
// does not matter, and the assets keep the rules the accumulator relies on.
func TestMergeInvariants(t *testing.T) {
	for seed := range uint64(8) {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			t.Parallel()
			mergeInvariants(t, rand.New(rand.NewPCG(seed, 2)), 3000)
		})
	}
}

func mergeInvariants(t *testing.T, r *rand.Rand, rounds int) {
	macs := []string{hostMAC, otherMAC, thirdMAC, randomMAC, "00:00:5e:00:01:07", "00:00:5e:00:53:04"}
	ips := []string{"", inScope, "192.168.10.21", foreign, "172.20.30.41", "203.0.113.7", linkAddr, "fe80::1", "2001:db8::5", "fd00::5"}
	sources := []string{"arp", "ndp", "mdns", "dhcp", "lldp", "netbios"}
	const excludedIP = "172.20.30.41"
	in := MergeInput{
		Scope:       prefixes("192.168.10.0/24"),
		Assets:      []payload.AssetItem{known("mac:"+hostMAC, inScope, hostMAC), known("ip:192.168.10.22", "192.168.10.22", "")},
		ExcludeMACs: ownSet("00:00:5e:00:53:04"), ExcludePrefixes: prefixes(excludedIP + "/32"),
	}
	mix := func(n int) []Sighting {
		var ss []Sighting
		for range n {
			s := seen(macs[r.IntN(len(macs))], sources[r.IntN(len(sources))], ips[r.IntN(len(ips))], on(fmt.Sprintf("eth%d", r.IntN(2))))
			s.Probed = r.IntN(4) == 0
			s.VLAN = 20 * (r.IntN(4) / 3)
			if r.IntN(4) == 0 {
				s.ChassisID = "mac:" + macs[r.IntN(len(macs))]
			}
			if r.IntN(4) == 0 {
				s.Hostname = fmt.Sprintf("name-%d", r.IntN(3))
				s.Unconfirmed = netip.MustParseAddr([]string{foreign, inScope}[r.IntN(2)])
			}
			ss = append(ss, s)
		}
		return ss
	}
	for round := range rounds {
		in, ss := in, mix(1+r.IntN(8))
		if round%2 == 0 { // the inventory before the sweep found a MAC
			in.Assets = []payload.AssetItem{known("ip:"+inScope, inScope, ""), known("ip:192.168.10.21", "192.168.10.21", ""), known("z", "192.168.10.22", otherMAC)}
		}
		if round%4 == 1 {
			in.Assets = []payload.AssetItem{routed("ip:"+inScope, inScope), known("mac:"+otherMAC, "192.168.10.22", otherMAC)}
		}
		switch round % 3 {
		case 1: // our own MAC in place of an excluded one
			in.ExcludeMACs, in.OwnMACs = nil, ownSet(thirdMAC)
		case 2: // nothing is left out
			in.ExcludeMACs, in.ExcludePrefixes = nil, nil
			if r.IntN(4) == 0 {
				mac := macs[r.IntN(len(macs))]
				for i := range maxChassis + 1 {
					ss = append(ss, seen(mac, "lldp", "", chassis("mac:"+nthMAC(i))))
				}
			}
		}
		want := mergeAll(tableOf(ss...), in)
		r.Shuffle(len(ss), func(i, j int) { ss[i], ss[j] = ss[j], ss[i] })
		if got := mergeAll(tableOf(ss...), in); !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d: the order of the sightings changes the result", round)
		}
		ids, primary := map[string]bool{}, map[string]bool{}
		for _, a := range in.Assets {
			ids[a.ExternalID], primary[*a.IPAddress] = true, true
		}
		for _, c := range want {
			text := show(c)
			if in.ExcludePrefixes != nil && strings.Contains(text, excludedIP) ||
				in.ExcludeMACs != nil && strings.Contains(text, "53:04") || in.OwnMACs != nil && strings.Contains(text, thirdMAC) {
				t.Fatalf("round %d: excluded or own device in %s", round, text)
			}
			for _, al := range c.Asset.NetworkAliases {
				if strings.Contains(al.Address, "%") {
					t.Fatalf("round %d: zone in alias %s", round, al.Address)
				}
			}
			if c.Existing != "" {
				continue
			}
			if ids[c.Asset.ExternalID] {
				t.Fatalf("round %d: second asset %s", round, c.Asset.ExternalID)
			}
			ids[c.Asset.ExternalID] = true
			if ip := c.Asset.IPAddress; ip != nil && !strings.HasPrefix(*ip, "fe80:") {
				if strings.Contains(*ip, "%") || primary[*ip] {
					t.Fatalf("round %d: zone in, or second asset with, address %s", round, *ip)
				}
				primary[*ip] = true
			}
			if c.DialAddr != "" && (c.SkipReason != "" || !netip.MustParseAddr(c.DialAddr).Is6()) {
				t.Fatalf("round %d: dials %s", round, text)
			}
		}

		in.Assets, in.Late = apply(in.Assets, want), true
		tab := tableOf(ss...)
		if c := mergeAll(tab, in); len(c) != 0 {
			t.Fatalf("round %d: a late merge without news says\n  %s\nafter\n  %s\nfrom %+v", round, showAll(c), showAll(want), ss)
		}
		for mac, e := range tab.macs {
			if (virtual(mac) || excludedBy(tab, in, mac, e)) && strings.Contains(showAll(want), mac) {
				t.Fatalf("round %d: %s should be left out of\n  %s\nfrom %+v", round, mac, showAll(want), ss)
			}
		}
		extra := mix(1 + r.IntN(4))
		for _, s := range extra {
			tab.Add(s)
		}
		more := mergeAll(tab, in)
		in.Assets = apply(in.Assets, more)
		if c := mergeAll(tab, in); len(c) != 0 {
			t.Fatalf("round %d: a third merge without news says\n  %s\nafter\n  %s\nfrom %+v then %+v", round, showAll(c), showAll(more), ss, extra)
		}
		reported := map[string]bool{}
		for _, a := range in.Assets {
			if a.MACAddress != nil {
				reported[*a.MACAddress] = true
			}
			if a.Classification != nil {
				for _, mac := range strings.Split(a.Classification.Evidence["l2_macs"], ",") {
					reported[mac] = true
				}
			}
		}
		for mac, e := range tab.macs {
			if !virtual(mac) && !randomised(mac) && !excludedBy(tab, in, mac, e) && !reported[mac] {
				t.Fatalf("round %d: %s was seen and is in no asset\nfrom %+v then %+v", round, mac, ss, extra)
			}
		}
		holder := map[string]string{}
		for _, a := range in.Assets {
			held := []string{}
			if a.IPAddress != nil {
				held = append(held, *a.IPAddress)
			}
			for _, al := range a.NetworkAliases {
				held = append(held, al.Address)
			}
			for _, ip := range held {
				if other, twice := holder[ip]; twice && !strings.HasPrefix(ip, "fe80:") {
					t.Fatalf("round %d: %s is on %s and %s", round, ip, other, a.ExternalID)
				}
				holder[ip] = a.ExternalID
			}
		}
	}
}

// excludedBy says whether in leaves out mac, written apart from the code under
// test: our own MAC, a listed MAC on it or its chassis, or an address on it or a
// chassis it names.
func excludedBy(tab *Table, in MergeInput, mac string, e *entry) bool {
	listed := func(m string) bool { return in.ExcludeMACs[m] }
	if in.OwnMACs[mac] || listed(mac) || slices.ContainsFunc(e.chassis, listed) || e.chassisFull && len(in.ExcludeMACs) > 0 {
		return true
	}
	for other, o := range tab.macs {
		if !listed(other) || len(o.chassis) != 1 || o.chassis[0] == other {
			continue
		}
		c := o.chassis[0] // identifies a switch unless randomised, virtual or ours
		if !randomised(c) && !virtual(c) && !in.OwnMACs[c] && (c == mac || slices.Equal(o.chassis, e.chassis)) {
			return true
		}
	}
	byAddress := func(m string) bool {
		o := tab.macs[m]
		if o == nil {
			return false
		}
		for _, p := range in.ExcludePrefixes {
			for a := range o.addrs {
				if p.Contains(a) {
					return true
				}
			}
			for a := range o.unconfirmed {
				if p.Contains(a) {
					return true
				}
			}
		}
		return false
	}
	return byAddress(mac) || slices.ContainsFunc(e.chassis, func(c string) bool { return !in.OwnMACs[c] && byAddress(c) })
}

func TestMACListIsCapped(t *testing.T) {
	tab := NewTable()
	port := func(i int) string { return fmt.Sprintf("00:00:5e:20:00:%02x", i) }
	for i := range 70 {
		tab.Add(seen(port(i+1), "lldp", "", chassis("mac:"+thirdMAC)))
	}
	var in MergeInput
	in.Assets = apply(nil, mergeAll(tab, in))
	list := func() []string {
		if in.Assets[0].ExternalID != "mac:"+thirdMAC {
			t.Fatalf("first asset = %s, want the chassis", in.Assets[0].ExternalID)
		}
		return strings.Split(in.Assets[0].Classification.Evidence["l2_macs"], ",")
	}
	if l := list(); len(l) != 65 || l[0] != port(1) || l[63] != port(64) || l[64] != "+6" {
		t.Errorf("list = %v", l)
	}
	in.Late = true
	if c := mergeAll(tab, in); len(c) != 0 {
		t.Errorf("late merge without news: %s", showAll(c))
	}
	// A port beyond the list becomes a device. The count does not go back.
	tab.Add(seen(port(70), "arp", foreign))
	if c := mergeAll(tab, in); len(c) != 1 || c[0].Asset.ExternalID != "mac:"+port(70) {
		t.Errorf("a port got an address: %s", showAll(c))
	}
	tab.Add(seen(port(0), "lldp", "", chassis("mac:"+thirdMAC)))
	in.Assets = apply(in.Assets, mergeAll(tab, in))
	if l := list(); len(l) != 65 || l[0] != port(0) || l[63] != port(63) || l[64] != "+6" {
		t.Errorf("extended list = %v", l)
	}
	if c := mergeAll(tab, in); len(c) != 0 {
		t.Errorf("a further merge without news: %s", showAll(c))
	}
}

// TestCutOffPortHidesOnlyItself: with excluded prefixes a MAC whose addresses did
// not all fit is left out, but not the other ports of its chassis.
func TestCutOffPortHidesOnlyItself(t *testing.T) {
	tab := tableOf(seen(otherMAC, "lldp", "", chassis("mac:"+thirdMAC)), seen(hostMAC, "lldp", "", chassis("mac:"+thirdMAC)))
	for i := range maxAddrsPerMAC + 1 {
		tab.Add(seen(hostMAC, "ndp", fmt.Sprintf("fe80::%x", i+1)))
	}
	got := showAll(mergeAll(tab, MergeInput{ExcludePrefixes: prefixes("192.0.2.0/24")}))
	if want := "new mac:" + thirdMAC + " l2_macs=" + otherMAC + " l2_only=true l2_source=lldp" + notScanned("no_address"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// Without exclusions it is reported, but not merged: what did not fit may be
	// an address of its own.
	c := mergeAll(tab, MergeInput{})
	if len(c) != 2 || c[0].Asset.ExternalID != "mac:"+hostMAC || c[1].Asset.Classification.Evidence["l2_macs"] != otherMAC {
		t.Errorf("without exclusions: %d changes, want the cut-off port and the chassis", len(c))
	}
}

// TestMergeScales floods a full table in the shapes that tempt a loop over all
// MACs inside a loop over MACs. It compares growth, not time.
func TestMergeScales(t *testing.T) {
	linkLocal := func(i int) string { return fmt.Sprintf("fe80::%x:%x", i>>16+1, i&0xffff) }
	macless := []payload.AssetItem{known("ip:"+inScope, inScope, "")}
	shapes := []struct {
		name   string
		assets []payload.AssetItem
		frames func(i int) []Sighting
	}{
		{"one address without a MAC, claimed by all", macless, func(i int) []Sighting {
			return []Sighting{seen(nthMAC(i), "arp", inScope), seen(nthMAC(i), "ndp", linkLocal(i))}
		}},
		{"one chassis named by all", nil, func(i int) []Sighting {
			return []Sighting{seen(nthMAC(i), "lldp", "", chassis("mac:"+thirdMAC)), seen(nthMAC(i), "mdns", linkLocal(i), called("n"))}
		}},
		{"one free address claimed by phones, then by devices", nil, func(i int) []Sighting {
			return []Sighting{seen([]string{"02", "08"}[i%2]+nthMAC(i)[2:], "arp", foreign)}
		}},
		{"one free address answered by all", nil, func(i int) []Sighting {
			return []Sighting{seen(nthMAC(i), "arp", foreign, probed), seen(nthMAC(i), "ndp", "fe80::1")}
		}},
	}
	mergeAll(tableOf(seen(hostMAC, "stp", "")), MergeInput{}) // load the vendor list

	// Filling the tables takes longer than merging them, so that part runs at once.
	sizes := [...]int{maxMACs / 32, maxMACs / 4, maxMACs}
	tables := make([][len(sizes)]*Table, len(shapes))
	var wg sync.WaitGroup
	for i, sh := range shapes {
		for j, n := range sizes {
			wg.Go(func() {
				tab := NewTable()
				for k := range n {
					for _, s := range sh.frames(k) {
						tab.Add(s)
					}
				}
				tables[i][j] = tab
			})
		}
	}
	wg.Wait()

	for i, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			measure := func(j, runs int) float64 {
				best := time.Duration(math.MaxInt64)
				for range runs {
					// Repeated, because the clock of Windows is too coarse for the
					// few milliseconds of the small table.
					start, n := time.Now(), 0
					for n == 0 || time.Since(start) < 100*time.Millisecond {
						mergeAll(tables[i][j], MergeInput{Scope: prefixes("192.168.10.0/24"), Assets: sh.assets})
						n++
					}
					best = min(best, time.Since(start)/time.Duration(n))
				}
				t.Logf("%d MACs: %v", sizes[j], best)
				return float64(best)
			}
			// The full table comes last, or a quadratic loop would run for
			// minutes. It takes 64 and 16 times as long for these steps. A busy
			// machine can spoil a measurement, so a bad one is repeated.
			small, middle := 0.0, 0.0
			for try := 0; try < 3 && middle >= 32*small; try++ {
				small, middle = measure(0, 5), measure(1, 3)
			}
			if middle >= 32*small {
				t.Fatalf("8 times the MACs take %.0f times as long", middle/small)
			}
			full := measure(2, 1)
			for try := 0; try < 3 && full >= 10*middle; try++ {
				middle, full = measure(1, 3), measure(2, 1)
			}
			if full >= 10*middle {
				t.Fatalf("4 times the MACs take %.0f times as long", full/middle)
			}
		})
	}
}

// TestTableConcurrent is for the race detector.
func TestTableConcurrent(t *testing.T) {
	tab := NewTable()
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 500 {
				tab.Add(seen(nthMAC(i%50), "arp", nthAddr(i+1), on(fmt.Sprintf("eth%d", g)), called("n")))
				if i%100 == 0 {
					mergeAll(tab, MergeInput{})
					tab.ForeignIPv4(nil)
					tab.RandomisedMACs("eth0")
					tab.Dropped("eth0")
				}
			}
		})
	}
	wg.Wait()
	if got := len(mergeAll(tab, MergeInput{})); got != 50 {
		t.Errorf("devices = %d, want 50", got)
	}
}
