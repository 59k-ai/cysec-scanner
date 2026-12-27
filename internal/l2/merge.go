// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/59k-ai/cysec-scanner/internal/oui"
	"github.com/59k-ai/cysec-scanner/internal/scope"
	"github.com/59k-ai/cysec-scanner/payload"
)

// Classification-evidence keys of this package.
const (
	// evidenceSource lists the protocols a device was seen by, sorted and
	// separated by commas.
	evidenceSource = "l2_source"
	// evidenceVLAN is the VLAN ID, when every frame of the device carried it.
	evidenceVLAN = "l2_vlan"
	// evidenceOnly is "true" on an asset that was never swept or port-scanned.
	evidenceOnly = "l2_only"

	evidenceVendor = "mac_vendor" // as discovery writes it

	// How discovery marks a MAC that the host only reported about itself.
	evidenceMACSource = "mac_source"
	macSelfReported   = "netbios_self_reported"

	assetTypeUnknown = "unknown"
	ruleName         = "l2-discovery-v1"
	confidenceLow    = 0.1
)

// MergeInput is what Merge knows besides the table.
type MergeInput struct {
	Scope           []netip.Prefix // guard-approved
	Assets          []payload.AssetItem
	OwnMACs         map[string]bool // this machine's own interfaces
	ExcludeMACs     map[string]bool
	ExcludePrefixes []netip.Prefix
	Late            bool // final merge, after the port stage: new assets get the reason seen_late
}

// Change is one new asset, or an addition to an existing one.
type Change struct {
	// Asset is the whole new asset. With Existing set it holds only what to add:
	// the new NetworkAliases, and the new or changed keys in
	// Classification.Evidence (Classification is nil if there are none).
	Asset    payload.AssetItem
	Existing string // external_id of the asset to update, "" = new
	// DialAddr is where the port stage connects instead of the asset's
	// ip_address, with a zone if link-local: fe80::1%eth0. Empty means the
	// ip_address.
	DialAddr string
	// SkipReason is why a new asset is not port-scanned, a port_scan_reason
	// value. The asset's evidence says the same. Empty means it is scanned.
	SkipReason string
}

// Merge turns the sightings into asset changes, ordered by external_id. It
// reads its input and changes nothing, and equal input gives an equal result.
//
// A device is a MAC, or the switch that LLDP or CDP ties several port MACs to.
// Each in-scope IPv4 address is an asset of its own, as the sweep has it. All
// other addresses become aliases of the asset with that MAC, or of one new
// asset. An existing asset never changes its external_id or address.
//
// Two devices are preferred to one wrong merge, and a missing value to a wrong
// one:
//   - An address belongs to one MAC. One claimed unprompted wins over one that
//     only answered our probe; among several claims the lowest MAC has it, and
//     among several answers nobody.
//   - A MAC that answered for more than 16 addresses is a proxy ARP gateway, and
//     none of those addresses is recorded.
//   - An excluded MAC or address hides the whole device, and so does an address
//     the table had no room for while there are excluded prefixes.
func Merge(t *Table, in MergeInput) []Change {
	m := newMerger(t.snapshot(), in)
	for _, key := range slices.Sorted(maps.Keys(m.devices)) {
		m.device(key, m.devices[key])
	}
	return m.changes()
}

type merger struct {
	in      MergeInput
	macs    map[string]*entry
	devices map[string][]string // device MAC -> the MACs seen for it, sorted

	byMAC   map[string]int     // MAC -> index of the asset that has it
	byIP    map[netip.Addr]int // primary address -> index of the asset
	claims  map[netip.Addr]*claimants
	links   map[string]int // zoned link-local address -> number of MACs with it
	usedIDs map[string]bool

	updates map[int]*draft // by asset index
	created []*draft
}

// claimants lists the MACs behind an address, sorted.
type claimants struct{ unprompted, answered []string }

// draft collects what goes into one change.
type draft struct {
	id, mac string
	ip      netip.Addr   // in-scope address of a new asset
	addrs   []netip.Addr // the other addresses
	macs    []string     // the MACs it was seen by
	names   []seenName
}

func newMerger(macs map[string]*entry, in MergeInput) *merger {
	m := &merger{
		in: in, macs: macs, devices: map[string][]string{},
		byMAC: map[string]int{}, byIP: map[netip.Addr]int{},
		claims: map[netip.Addr]*claimants{}, links: map[string]int{},
		usedIDs: map[string]bool{}, updates: map[int]*draft{},
	}

	// Several assets can share a MAC. The one keyed on it comes first, then the
	// lowest external_id.
	order := make([]int, len(in.Assets))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Compare(in.Assets[a].ExternalID, in.Assets[b].ExternalID)
	})
	for _, i := range order {
		a := in.Assets[i]
		m.usedIDs[a.ExternalID] = true
		if mac := assetMAC(a); mac != "" {
			if _, taken := m.byMAC[mac]; !taken || a.ExternalID == "mac:"+mac {
				m.byMAC[mac] = i
			}
		}
		if ip := assetAddr(a); ip.IsValid() && !linkLocal6(ip) {
			if _, taken := m.byIP[ip]; !taken {
				m.byIP[ip] = i
			}
		}
	}

	// Claims count for every MAC, also one that is left out below: its address is
	// still not free for another.
	for _, mac := range slices.Sorted(maps.Keys(macs)) {
		e := macs[mac]
		e.discardUnproven()
		for a, spots := range e.addrs {
			if linkLocal6(a) {
				for _, sp := range spots {
					if !sp.tagged {
						m.links[a.WithZone(sp.iface).String()]++
					}
				}
				continue
			}
			c := m.claims[a]
			if c == nil {
				c = &claimants{}
				m.claims[a] = c
			}
			if onlyProbed(spots) {
				c.answered = append(c.answered, mac)
			} else {
				c.unprompted = append(c.unprompted, mac)
			}
		}
	}

	hidden := map[string]bool{}
	for _, set := range []map[string]bool{in.OwnMACs, in.ExcludeMACs} {
		for s, on := range set {
			if mac, ok := canonicalMAC(s); ok && on {
				hidden[mac] = true
			}
		}
	}
	hiddenDevice := map[string]bool{}
	for _, mac := range slices.Sorted(maps.Keys(macs)) {
		if virtual(mac) {
			continue
		}
		e, key := macs[mac], mac
		// A made-up or shared chassis MAC does not identify a switch.
		if c := e.chassis; c != "" && !e.chassisMixed && !randomised(c) && !virtual(c) {
			key = c
		}
		m.devices[key] = append(m.devices[key], mac)
		if hidden[mac] || hidden[key] || m.excluded(e) || m.assetExcluded(mac) || m.assetExcluded(key) {
			hiddenDevice[key] = true
		}
	}
	for key := range hiddenDevice {
		delete(m.devices, key)
	}
	return m
}

// discardUnproven removes the addresses that an answer to our probe does not
// prove: those of a proxy ARP gateway, and one that also came in a frame a router
// may have forwarded, because that router answers for it by proxy ARP too. What it
// removes is still an address the exclusions apply to, so it stays in unconfirmed.
func (e *entry) discardUnproven() {
	var answered [2]int
	for a, spots := range e.addrs {
		if onlyProbed(spots) {
			answered[family(a)]++
		}
	}
	for a, spots := range e.addrs {
		f := family(a)
		if !onlyProbed(spots) {
			continue
		}
		if e.proxy[f] || answered[f] > maxProxied || e.unconfirmed[a] || e.unconfirmedFull && a.Is4() {
			delete(e.addrs, a)
			if e.unconfirmed == nil {
				e.unconfirmed = map[netip.Addr]bool{}
			}
			e.unconfirmed[a] = true
		}
	}
}

// excluded reports whether an address exclusion covers any address e was seen
// with, or may cover one the table had no room for.
func (m *merger) excluded(e *entry) bool {
	if len(m.in.ExcludePrefixes) == 0 {
		return false
	}
	if e.truncated {
		return true
	}
	for a := range e.addrs {
		if scope.Contains(m.in.ExcludePrefixes, a) {
			return true
		}
	}
	for a := range e.unconfirmed {
		if scope.Contains(m.in.ExcludePrefixes, a) {
			return true
		}
	}
	return false
}

// assetExcluded reports whether the asset with this MAC has an excluded address.
func (m *merger) assetExcluded(mac string) bool {
	i, ok := m.byMAC[mac]
	return ok && scope.Contains(m.in.ExcludePrefixes, assetAddr(m.in.Assets[i]))
}

// owns reports whether a, a free address, goes to mac.
func (m *merger) owns(mac string, a netip.Addr) bool {
	c := m.claims[a]
	if len(c.unprompted) == 0 {
		return len(c.answered) == 1 && c.answered[0] == mac
	}
	for _, o := range c.unprompted {
		if !virtual(o) {
			return o == mac
		}
	}
	return false
}

// device distributes what was seen of one device over its assets.
func (m *merger) device(key string, macs []string) {
	var rest draft // of the MACs that have no asset
	var home *draft
	if i, ok := m.byMAC[key]; ok {
		home = m.update(i)
	}
	accounted := true // every MAC in rest is the holder of a recorded address

	for _, mac := range macs {
		e := m.macs[mac]
		var own *draft // the asset with this MAC
		if i, ok := m.byMAC[mac]; ok {
			own = m.update(i)
		}
		var others, inScope []netip.Addr
		held := false
		for _, a := range slices.SortedFunc(maps.Keys(e.addrs), netip.Addr.Compare) {
			if linkLocal6(a) {
				others = append(others, a)
				continue
			}
			if i, recorded := m.byIP[a]; recorded {
				// An asset without a MAC is this device if nobody else claims
				// its address. With another MAC it is another device.
				if assetMAC(m.in.Assets[i]) == "" {
					held = true
					if c := m.claims[a].unprompted; own == nil && len(c) == 1 && c[0] == mac {
						own = m.update(i)
					}
				}
				continue
			}
			switch {
			case !m.owns(mac, a):
			case a.Is4() && scope.Contains(m.in.Scope, a):
				inScope = append(inScope, a)
			default:
				others = append(others, a)
			}
		}

		_, haveMAC := m.byMAC[mac]
		alone := own == nil && len(inScope) < 2 // at most one asset has this MAC
		for _, a := range inScope {
			d := &draft{id: "mac:" + mac, mac: mac, ip: a, macs: []string{mac}}
			if haveMAC || m.usedIDs[d.id] {
				d.id = "ip:" + a.String()
			}
			if m.usedIDs[d.id] {
				continue // an asset has this id with another address
			}
			m.usedIDs[d.id] = true
			d.names = e.usableNames(alone)
			m.created = append(m.created, d)
			if own == nil {
				own = d
			}
		}

		if own != nil {
			own.addrs = append(own.addrs, others...)
			own.macs = insert(own.macs, mac)
			if home == nil {
				home = own
			}
			continue
		}
		rest.addrs = append(rest.addrs, others...)
		rest.macs = insert(rest.macs, mac)
		rest.names = append(rest.names, e.usableNames(true)...)
		accounted = accounted && held
	}

	switch {
	case len(rest.macs) == 0:
	case home != nil:
		home.addrs = append(home.addrs, rest.addrs...)
		for _, mac := range rest.macs {
			home.macs = insert(home.macs, mac)
		}
		home.names = append(home.names, rest.names...)
	case randomised(key), len(rest.addrs) == 0 && accounted, m.usedIDs["mac:"+key]:
		// A made-up MAC without an in-scope address would come back as a new
		// device every day.
	default:
		rest.id, rest.mac = "mac:"+key, key
		m.usedIDs[rest.id] = true
		m.created = append(m.created, &rest)
	}
}

func (m *merger) update(i int) *draft {
	d := m.updates[i]
	if d == nil {
		d = &draft{id: m.in.Assets[i].ExternalID}
		m.updates[i] = d
	}
	return d
}

// usableNames returns the names whose address is proven. A name without an
// address is one of them only if the MAC stands for a single asset (alone).
func (e *entry) usableNames(alone bool) []seenName {
	var out []seenName
	for _, n := range e.names {
		if n.unconfirmed && !has(e.addrs[n.addr], confirming) || !n.addr.IsValid() && !alone {
			continue
		}
		out = append(out, n)
	}
	return out
}

func (m *merger) changes() []Change {
	var out []Change
	for i, d := range m.updates {
		if c, news := m.addition(m.in.Assets[i], d); news {
			out = append(out, c)
		}
	}
	for _, d := range m.created {
		out = append(out, m.asset(d))
	}
	id := func(c Change) string { return cmp.Or(c.Existing, c.Asset.ExternalID) }
	slices.SortFunc(out, func(a, b Change) int { return cmp.Compare(id(a), id(b)) })
	return out
}

// addition is the change to an existing asset, and whether it says anything new.
func (m *merger) addition(a payload.AssetItem, d *draft) (Change, bool) {
	c := Change{Existing: a.ExternalID}
	known := map[netip.Addr]bool{assetAddr(a): true}
	for _, al := range a.NetworkAliases {
		if ip, err := netip.ParseAddr(al.Address); err == nil {
			known[plain(ip)] = true
		}
	}
	d.addrs = slices.DeleteFunc(d.addrs, func(ip netip.Addr) bool { return known[ip] })
	c.Asset.NetworkAliases = m.aliases(d)

	ev := m.evidence(d)
	if a.Classification != nil {
		for k, v := range ev {
			if a.Classification.Evidence[k] == v {
				delete(ev, k)
			}
		}
	}
	if len(ev) > 0 {
		c.Asset.Classification = &payload.ClassificationEvidence{Evidence: ev}
	}
	return c, len(ev) > 0 || len(c.Asset.NetworkAliases) > 0
}

// asset builds a new asset.
func (m *merger) asset(d *draft) Change {
	ip, inScope := d.ip, d.ip.IsValid()
	m.sortAddrs(d)
	if !inScope && len(d.addrs) > 0 {
		ip = d.addrs[0]
	}

	var c Change
	switch {
	case inScope:
	case !ip.IsValid():
		c.SkipReason = payload.PortScanReasonNoAddress
	case ip.Is4() && scope.IsPrivate(ip):
		c.SkipReason = payload.PortScanReasonForeignRange
	case ip.Is4():
		c.SkipReason = payload.PortScanReasonPublicAddress
	default:
		c.DialAddr, c.SkipReason = m.dial(d)
	}
	if m.in.Late {
		c.DialAddr, c.SkipReason = "", payload.PortScanReasonSeenLate
	}

	ev := m.evidence(d)
	vendor := oui.LookupVendor(d.mac)
	if vendor != nil {
		ev[evidenceVendor] = *vendor
	}
	if c.SkipReason != "" {
		ev[payload.EvidencePortScan] = payload.PortScanNotScanned
		ev[payload.EvidencePortScanReason] = c.SkipReason
		if !inScope { // the sweep covered the scope
			ev[evidenceOnly] = "true"
		}
	}
	d.addrs = slices.DeleteFunc(d.addrs, func(a netip.Addr) bool { return a == ip })
	c.Asset = payload.AssetItem{
		ExternalID:     d.id,
		AssetType:      assetTypeUnknown,
		Services:       []payload.ServiceItem{},
		NetworkAliases: m.aliases(d),
		MACAddress:     &d.mac,
		MACVendor:      vendor,
		Classification: &payload.ClassificationEvidence{
			AssetType: assetTypeUnknown, Confidence: confidenceLow, RuleName: ruleName,
			Evidence: ev, SecurityFlags: []string{},
		},
	}
	if ip.IsValid() {
		s := ip.String()
		c.Asset.IPAddress = &s
	}
	c.Asset.Hostname = hostname(d, ip)
	return c
}

// dial returns where to connect to an IPv6 device, or why not to. A link-local
// address comes first, because it cannot leave the link. It is used only when one
// device alone has it there, or the ports of another would be reported. An address
// seen only in tagged frames is in a VLAN this machine is not in.
func (m *merger) dial(d *draft) (addr, skipReason string) {
	reason := payload.PortScanReasonForeignRange
	routed := ""
	for _, a := range d.addrs {
		if a.Is4() {
			continue
		}
		var ifaces []string
		for _, mac := range d.macs {
			for _, sp := range m.macs[mac].addrs[a] {
				if !sp.tagged && sp.iface != "" {
					ifaces = insert(ifaces, sp.iface)
				}
			}
		}
		if linkLocal6(a) {
			for _, iface := range ifaces {
				if zoned := a.WithZone(iface).String(); m.links[zoned] == 1 {
					return zoned, ""
				}
			}
			continue
		}
		switch {
		case len(ifaces) == 0:
		case !scope.IsPrivate(a) && !scope.Contains(m.in.Scope, a):
			reason = payload.PortScanReasonPublicAddress // the port stage refuses it
		case routed == "":
			routed = a.String()
		}
	}
	if routed != "" {
		return routed, ""
	}
	return "", reason
}

// sortAddrs puts the best address for ip_address first: IPv4, then global or
// unique-local IPv6, then link-local. Within a family a self-assigned IPv4 address
// comes last, a claimed address before one that only answered our probe, and a
// private IPv4 address before a public one. The rest is by value.
func (m *merger) sortAddrs(d *draft) {
	rank := func(a netip.Addr) int {
		answered := true
		for _, mac := range d.macs {
			if spots, ok := m.macs[mac].addrs[a]; ok && !onlyProbed(spots) {
				answered = false
			}
		}
		n := 0
		for _, worse := range []bool{a.Is6(), a.IsLinkLocalUnicast(), answered, a.Is4() && !scope.IsPrivate(a)} {
			n *= 2
			if worse {
				n++
			}
		}
		return n
	}
	slices.SortFunc(d.addrs, func(a, b netip.Addr) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), a.Compare(b))
	})
	d.addrs = slices.Compact(d.addrs)
}

func (m *merger) aliases(d *draft) []payload.NetworkAliasItem {
	m.sortAddrs(d)
	out := make([]payload.NetworkAliasItem, 0, len(d.addrs))
	for _, a := range d.addrs {
		out = append(out, payload.NetworkAliasItem{Address: a.String()})
	}
	return out
}

func (m *merger) evidence(d *draft) map[string]string {
	ev := map[string]string{}
	var sources []string
	vlans := map[int]bool{}
	for _, mac := range d.macs {
		e := m.macs[mac]
		for _, s := range e.sources {
			sources = insert(sources, s)
		}
		vlans[e.vlan] = true
		if e.vlanMixed {
			vlans[0] = true
		}
	}
	if len(sources) > 0 {
		ev[evidenceSource] = strings.Join(sources, ",")
	}
	if len(vlans) == 1 && !vlans[0] {
		for id := range vlans {
			ev[evidenceVLAN] = strconv.Itoa(id)
		}
	}
	return ev
}

// nameOrder ranks the protocols a name can come from, best first.
var nameOrder = []string{"mdns", "llmnr", "dhcp", "netbios"}

// hostname picks the best name of a new asset. One that belongs to an address
// counts only if the asset has that address.
func hostname(d *draft, ip netip.Addr) string {
	var best *seenName
	for i, n := range d.names {
		if n.addr.IsValid() && n.addr != ip && !slices.Contains(d.addrs, n.addr) {
			continue
		}
		if best == nil || cmp.Or(
			cmp.Compare(slices.Index(nameOrder, n.source), slices.Index(nameOrder, best.source)),
			cmp.Compare(n.name, best.name)) < 0 {
			best = &d.names[i]
		}
	}
	if best == nil {
		return ""
	}
	return best.name
}

func linkLocal6(a netip.Addr) bool { return a.Is6() && a.IsLinkLocalUnicast() }

// assetMAC returns the MAC that identifies a, or "". One the host only reported
// about itself does not: it proves nothing about the frames.
func assetMAC(a payload.AssetItem) string {
	if a.MACAddress != nil && (a.Classification == nil || a.Classification.Evidence[evidenceMACSource] != macSelfReported) {
		if mac, ok := canonicalMAC(*a.MACAddress); ok {
			return mac
		}
	}
	id, _ := strings.CutPrefix(a.ExternalID, "mac:")
	mac, _ := canonicalMAC(id)
	return mac
}

// assetAddr returns the address of a, or the zero Addr.
func assetAddr(a payload.AssetItem) netip.Addr {
	if a.IPAddress == nil {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(*a.IPAddress)
	if err != nil {
		return netip.Addr{}
	}
	return plain(ip)
}
