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
	Scope           []netip.Prefix      // guard-approved
	Assets          []payload.AssetItem // in the order they were recorded
	OwnMACs         map[string]bool     // this machine's own interfaces
	ExcludeMACs     map[string]bool
	ExcludePrefixes []netip.Prefix
	Late            bool // final merge, after the port stage: a new asset it would have scanned gets the reason seen_late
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
// Merging the same table again after its changes were applied gives none.
//
// A device is a MAC, or the switch that LLDP or CDP ties several port MACs to.
// Each in-scope IPv4 address is an asset of its own, as the sweep has it. All
// other addresses become aliases of the asset with that MAC, or of one new
// asset. An in-scope address seen only in tagged frames is one of those others:
// it is in a VLAN this machine is not in. An existing asset never changes its
// external_id or address.
//
// Two devices are preferred to one wrong merge, and a missing value to a wrong
// one:
//   - An address belongs to one asset, the first to have it as its address or
//     alias. IPv6 link-local addresses are exempt: they repeat on every link.
//   - A free address goes to one MAC (see winner).
//   - A MAC that answered for more than 16 addresses is a proxy ARP gateway, and
//     none of those addresses is recorded.
//   - An excluded MAC or address hides the whole device, and so does an address
//     the table had no room for while there are excluded prefixes. A port is
//     hidden by any chassis it names, and by naming more than the table keeps.
func Merge(t *Table, in MergeInput) []Change {
	m := newMerger(t.snapshot(), in)
	keys := slices.DeleteFunc(slices.Sorted(maps.Keys(m.devices)), func(key string) bool { return m.hidden[key] })
	for _, key := range keys {
		m.settle(key, m.devices[key])
	}
	// Who may have the other addresses depends on which MACs have an asset now.
	m.settled = true
	for _, key := range keys {
		m.device(key, m.devices[key])
	}
	return m.changes()
}

type merger struct {
	in      MergeInput
	macs    map[string]*entry
	devices map[string][]string // device MAC -> the MACs seen for it, sorted
	keyOf   map[string]string   // the reverse
	hidden  map[string]bool     // device MACs left out: virtual, our own, excluded

	byMAC   map[string][]int      // MAC -> the assets that have it, the best first
	byAddr  map[netip.Addr]int    // address or alias -> the asset that has it
	held    []map[netip.Addr]bool // the same by asset, with link-local ones
	claims  map[netip.Addr]*claimants
	links   map[string]int // zoned link-local address -> number of MACs with it
	usedIDs map[string]bool

	settled bool
	own     map[string]*draft // MAC -> the asset its other addresses go to
	macless map[string][]int  // device MAC -> its assets that were recorded without a MAC
	updates map[int]*draft    // by asset index
	created []*draft
}

// claimants lists the MACs behind an address, sorted: those that claimed it here,
// those that claimed it in another VLAN only, and those that answered our probe.
type claimants struct{ here, elsewhere, answered []string }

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
		in: in, macs: macs, devices: map[string][]string{}, keyOf: map[string]string{}, hidden: map[string]bool{},
		byMAC: map[string][]int{}, byAddr: map[netip.Addr]int{}, held: make([]map[netip.Addr]bool, len(in.Assets)),
		claims: map[netip.Addr]*claimants{}, links: map[string]int{},
		usedIDs: map[string]bool{}, own: map[string]*draft{}, macless: map[string][]int{}, updates: map[int]*draft{},
	}
	m.indexAssets()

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
			switch {
			case claimedHere(spots):
				c.here = append(c.here, mac)
			case !onlyProbed(spots):
				c.elsewhere = append(c.elsewhere, mac)
			default:
				c.answered = append(c.answered, mac)
			}
		}
	}
	m.groupDevices()
	return m
}

// indexAssets fills byMAC, byAddr, held and usedIDs.
func (m *merger) indexAssets() {
	for i, a := range m.in.Assets {
		m.usedIDs[a.ExternalID] = true
		// Several assets can share a MAC. The one keyed on it comes first, then
		// the one recorded first, so that a new asset does not take its place.
		if mac := assetMAC(a); mac != "" {
			if a.ExternalID == "mac:"+mac {
				m.byMAC[mac] = slices.Insert(m.byMAC[mac], 0, i)
			} else {
				m.byMAC[mac] = append(m.byMAC[mac], i)
			}
		}
		m.held[i] = map[netip.Addr]bool{}
		if ip := assetAddr(a); ip.IsValid() {
			m.held[i][ip] = true
			if _, taken := m.byAddr[ip]; !taken && !linkLocal6(ip) {
				m.byAddr[ip] = i
			}
		}
	}
	for i, a := range m.in.Assets {
		for _, al := range a.NetworkAliases {
			ip, err := netip.ParseAddr(al.Address)
			if err != nil {
				continue
			}
			ip = plain(ip)
			m.held[i][ip] = true
			if _, taken := m.byAddr[ip]; !taken && !linkLocal6(ip) {
				m.byAddr[ip] = i
			}
		}
	}
}

// groupDevices ties port MACs to their chassis and leaves out what is not a
// device to report.
func (m *merger) groupDevices() {
	listed := map[string]bool{}
	for _, set := range []map[string]bool{m.in.OwnMACs, m.in.ExcludeMACs} {
		for s, on := range set {
			if mac, ok := canonicalMAC(s); ok && on {
				listed[mac] = true
			}
		}
	}
	// A port that names two chassis MACs is not tied to either, and a made-up or
	// shared MAC does not identify a switch.
	chassis, named := map[string]string{}, map[string]bool{}
	for mac, e := range m.macs {
		if len(e.chassis) == 1 && !virtual(mac) && !randomised(e.chassis[0]) && !virtual(e.chassis[0]) {
			chassis[mac] = e.chassis[0]
			if e.chassis[0] != mac {
				named[e.chassis[0]] = true
			}
		}
	}
	for _, mac := range slices.Sorted(maps.Keys(m.macs)) {
		e, key := m.macs[mac], mac
		// The chassis of other ports is a device of its own, whatever it names.
		if c := chassis[mac]; c != "" && !named[mac] {
			key = c
		}
		m.keyOf[mac] = key
		m.devices[key] = append(m.devices[key], mac)
		hide := virtual(mac) || e.chassisFull || listed[mac] || m.excluded(e) || m.assetExcluded(mac)
		for _, c := range e.chassis {
			hide = hide || listed[c] || m.assetExcluded(c)
		}
		if hide {
			m.hidden[key] = true
		}
	}
}

// discardUnproven removes the addresses that an answer to our probe does not
// prove: those of a proxy ARP gateway, and one that also came in a frame a router
// may have forwarded, because that router answers for it by proxy ARP too. The
// second kind stays in unconfirmed, where the exclusions still see it.
func (e *entry) discardUnproven() {
	var answered [2]int
	for a, spots := range e.addrs {
		if onlyProbed(spots) {
			answered[family(a)]++
		}
	}
	maps.DeleteFunc(e.addrs, func(a netip.Addr, spots []spot) bool {
		f := family(a)
		return onlyProbed(spots) &&
			(e.proxy[f] || answered[f] > maxProxied || e.unconfirmed[a] || e.unconfirmedFull && a.Is4())
	})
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

// assetExcluded reports whether an asset with this MAC has an excluded address.
func (m *merger) assetExcluded(mac string) bool {
	return slices.ContainsFunc(m.byMAC[mac], func(i int) bool {
		return scope.Contains(m.in.ExcludePrefixes, assetAddr(m.in.Assets[i]))
	})
}

// winner returns the MAC that gets a, an address no asset has, or "". A claim
// here comes before one from another VLAN, and among equals the lowest MAC has
// it. An answer to our probe counts only if nobody claims the address and nobody
// else answered: the other one may be a proxy.
func (m *merger) winner(a netip.Addr) string {
	c := m.claims[a]
	for i, macs := range [][]string{c.here, c.elsewhere} {
		for _, mac := range macs {
			if virtual(mac) {
				continue
			}
			// A made-up MAC without an asset is not reported, so the address
			// would be lost with it. An in-scope address claimed here gives it
			// one.
			key := m.keyOf[mac]
			getsAsset := i == 0 && !m.settled || m.own[mac] != nil
			if !randomised(key) || m.hidden[key] || getsAsset {
				return mac
			}
		}
	}
	if len(c.here)+len(c.elsewhere) == 0 && len(c.answered) == 1 {
		return c.answered[0]
	}
	return ""
}

// inScopeHere reports an address that the sweep covers and that is on this link.
func (m *merger) inScopeHere(a netip.Addr, spots []spot) bool {
	return a.Is4() && untagged(spots) && scope.Contains(m.in.Scope, a)
}

// settle creates the assets for the free in-scope addresses of a device, and
// decides which asset the other addresses of each of its MACs go to: the one that
// has the MAC, else a new one with it, else the first of the device that was
// recorded without a MAC. own stays empty if there is none.
func (m *merger) settle(key string, macs []string) {
	free := map[string][]netip.Addr{}
	for _, mac := range macs {
		addrs := m.macs[mac].addrs
		for _, a := range slices.SortedFunc(maps.Keys(addrs), netip.Addr.Compare) {
			if linkLocal6(a) {
				continue
			}
			i, recorded := m.byAddr[a]
			switch {
			case !recorded:
				if m.inScopeHere(a, addrs[a]) && m.winner(a) == mac {
					free[mac] = append(free[mac], a)
				}
			case assetAddr(m.in.Assets[i]) == a && assetMAC(m.in.Assets[i]) == "" && m.claimant(i, a) == key:
				if !slices.Contains(m.macless[key], i) {
					m.macless[key] = append(m.macless[key], i)
				}
			}
		}
	}
	macless := m.macless[key]
	slices.SortFunc(macless, func(i, j int) int {
		return assetAddr(m.in.Assets[i]).Compare(assetAddr(m.in.Assets[j]))
	})

	for _, mac := range macs {
		withMAC := m.byMAC[mac]
		alone := len(withMAC)+len(macless) == 0 && len(free[mac]) < 2 // at most one asset has this MAC
		for _, a := range free[mac] {
			d := &draft{id: "mac:" + mac, mac: mac, ip: a, macs: []string{mac}}
			if len(withMAC) > 0 || m.usedIDs[d.id] {
				d.id = "ip:" + a.String()
			}
			if m.usedIDs[d.id] {
				continue // an asset has this id with another address
			}
			m.usedIDs[d.id] = true
			d.names = m.macs[mac].usableNames(alone)
			m.created = append(m.created, d)
			if m.own[mac] == nil {
				m.own[mac] = d
			}
		}
		if len(withMAC) > 0 {
			m.own[mac] = m.update(withMAC[0])
		}
		if m.own[mac] == nil && len(macless) > 0 {
			m.own[mac] = m.update(macless[0])
		}
	}
}

// claimant returns the device that asset i, recorded without a MAC, belongs to:
// of those that claim its address a here, the only one, or else the one the asset
// already has most other addresses of, the lowest of equals. "" means it is open.
func (m *merger) claimant(i int, a netip.Addr) string {
	var keys []string
	for _, mac := range m.claims[a].here {
		keys = insert(keys, m.keyOf[mac])
	}
	if len(keys) == 1 {
		return keys[0]
	}
	best, most := "", 0
	for _, key := range keys {
		shared := map[netip.Addr]bool{}
		for _, mac := range m.devices[key] {
			for b := range m.macs[mac].addrs {
				if b != a && m.held[i][b] {
					shared[b] = true
				}
			}
		}
		if len(shared) > most {
			best, most = key, len(shared)
		}
	}
	return best
}

// device distributes the other addresses of one device over its assets.
func (m *merger) device(key string, macs []string) {
	var rest draft    // of the MACs that have no asset
	accounted := true // each of them has the address of a recorded asset
	for _, mac := range macs {
		e := m.macs[mac]
		var others []netip.Addr
		holds := false
		for a, spots := range e.addrs {
			if linkLocal6(a) {
				if !m.deviceHolds(key, macs, a) {
					others = append(others, a)
				}
			} else if i, recorded := m.byAddr[a]; recorded {
				// An asset without a MAC may be this device.
				holds = holds || untagged(spots) && assetMAC(m.in.Assets[i]) == ""
			} else if !m.inScopeHere(a, spots) && m.winner(a) == mac {
				others = append(others, a)
			}
		}
		if own := m.own[mac]; own != nil {
			own.addrs = append(own.addrs, others...)
			own.macs = insert(own.macs, mac)
			continue
		}
		rest.addrs = append(rest.addrs, others...)
		rest.macs = insert(rest.macs, mac)
		rest.names = append(rest.names, e.usableNames(true)...)
		accounted = accounted && holds
	}
	if len(rest.macs) == 0 {
		return
	}

	if home := m.home(key, macs); home != nil {
		home.addrs = append(home.addrs, rest.addrs...)
		for _, mac := range rest.macs {
			home.macs = insert(home.macs, mac)
		}
		home.names = append(home.names, rest.names...)
		return
	}
	// A made-up MAC without an in-scope address would come back as a new device
	// every day.
	if randomised(key) || len(rest.addrs) == 0 && accounted || m.usedIDs["mac:"+key] {
		return
	}
	rest.id, rest.mac = "mac:"+key, key
	m.usedIDs[rest.id] = true
	m.created = append(m.created, &rest)
}

// deviceHolds reports whether an asset of the device has a, so that a link-local
// address stays where the device first got it.
func (m *merger) deviceHolds(key string, macs []string, a netip.Addr) bool {
	assets := slices.Concat(m.byMAC[key], m.macless[key])
	for _, mac := range macs {
		assets = append(assets, m.byMAC[mac]...)
	}
	return slices.ContainsFunc(assets, func(i int) bool { return m.held[i][a] })
}

// home returns the asset for the ports of a device that have none of their own:
// the one with the chassis MAC, else that of the lowest port. Nil means the
// device has no asset yet.
func (m *merger) home(key string, macs []string) *draft {
	if m.keyOf[key] == key && m.own[key] != nil {
		return m.own[key]
	}
	if assets := m.byMAC[key]; len(assets) > 0 {
		return m.update(assets[0])
	}
	for _, mac := range macs {
		if own := m.own[mac]; own != nil {
			return own
		}
	}
	return nil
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
		if c, news := m.addition(m.in.Assets[i], m.held[i], d); news {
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
func (m *merger) addition(a payload.AssetItem, held map[netip.Addr]bool, d *draft) (Change, bool) {
	c := Change{Existing: a.ExternalID}
	d.addrs = slices.DeleteFunc(d.addrs, func(ip netip.Addr) bool { return held[ip] })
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
	case ip.Is4() && (scope.IsPrivate(ip) || scope.Contains(m.in.Scope, ip)): // in scope: another VLAN
		c.SkipReason = payload.PortScanReasonForeignRange
	case ip.Is4():
		c.SkipReason = payload.PortScanReasonPublicAddress
	default:
		c.DialAddr, c.SkipReason = m.dial(d)
	}
	if m.in.Late && c.SkipReason == "" { // a reason that also holds next time stays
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
