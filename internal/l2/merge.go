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
	// evidenceVLAN is the VLAN ID, when every frame of the device carried it or
	// came in on an interface of this machine for that VLAN.
	evidenceVLAN = "l2_vlan"
	// evidenceOnly is "true" on an asset that was never swept or port-scanned.
	evidenceOnly = "l2_only"
	// evidenceMACs lists the other MACs seen for this device: the merged ports of
	// a switch, or the MAC of an asset that was recorded without one. Sorted,
	// separated by commas; after maxListedMACs comes "+N" for the N others.
	evidenceMACs  = "l2_macs"
	maxListedMACs = 64

	evidenceVendor = "mac_vendor" // as discovery writes it

	// How discovery marks a MAC that the host only reported about itself.
	evidenceMACSource = "mac_source"
	macSelfReported   = "netbios_self_reported"
	// How discovery marks a host behind a router. No frame here is from it.
	evidenceSegment = "l2_segment"
	segmentRouted   = "routed"

	assetTypeUnknown = "unknown"
	ruleName         = "l2-discovery-v1"
	confidenceLow    = 0.1
)

// What the merges of one run may add. Anyone on the segment can invent devices and
// addresses without end, and a result too large to send is lost as a whole.
const (
	maxNewAssets  = 4096
	maxNewAliases = 16384
)

// MergeInput is what Merge knows besides the table.
type MergeInput struct {
	Scope           []netip.Prefix      // guard-approved
	Assets          []payload.AssetItem // in the order they were recorded
	OwnMACs         map[string]bool     // this machine's own interfaces
	ExcludeMACs     map[string]bool
	ExcludePrefixes []netip.Prefix
	// NewAssets and NewAliases count what earlier merges of the run have added.
	NewAssets, NewAliases int
	Late                  bool // final merge, after the port stage: a new asset it would have scanned gets the reason seen_late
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
// A device is a MAC. LLDP and CDP tie port MACs to the MAC of their chassis, but a
// port with an asset or an address of its own (other than link-local) stays a
// device. Each MAC that is not left out is in the result or in the input, as
// mac_address or in the evidence l2_macs, so that a device cannot hide by
// what it sends. Left out are our own, group, virtual and randomised MACs, the
// last only without an asset, and what is excluded.
//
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
//   - An excluded MAC hides its device and the whole chassis it is tied to. An
//     excluded address hides the MAC that has it and the ports that name this MAC
//     as chassis, but an excluded port does not hide its chassis. An address the
//     table had no room for hides its MAC while there are excluded prefixes, and
//     so does a chassis it had no room for while there are excluded MACs.
//
// There is a limit to the new assets and to the aliases of a run; full lists the
// interfaces on which something was left out for it, sorted. An asset of the input
// is never left out. Of the new ones the first of each device comes before the
// second of any. Then come devices with an address in the scope and those that
// answered a probe, then those seen first. Aliases are handed out in rounds, one
// for each asset.
//
// The cost grows with the size of the table, whatever the frames say: no step may
// loop over all MACs for each MAC.
func Merge(t *Table, in MergeInput) (changes []Change, full []string) {
	return merge(t, in, max(0, maxNewAssets-in.NewAssets), max(0, maxNewAliases-in.NewAliases))
}

func merge(t *Table, in MergeInput, maxAssets, maxAliases int) (changes []Change, full []string) {
	m := newMerger(t.snapshot(), in)
	keys := slices.Sorted(maps.Keys(m.devices))
	for _, key := range keys {
		m.settle(key)
	}
	// Who may have the other addresses depends on which MACs have an asset now.
	m.settled = true
	clear(m.winners)
	for _, key := range keys {
		m.device(key, m.devices[key])
	}
	return m.changes(maxAssets, maxAliases)
}

type merger struct {
	in      MergeInput
	macs    map[string]*entry
	devices map[string][]string // device MAC -> the MACs seen for it, sorted; only visible ones
	hidden  map[string]bool     // MACs left out: virtual, our own, excluded

	byMAC   map[string][]int      // MAC -> the assets that have it, the best first
	byAddr  map[netip.Addr]int    // address or alias -> the asset that has it
	held    []map[netip.Addr]bool // the same by asset, with link-local ones
	claims  map[netip.Addr]*claimants
	links   map[string]int // zoned link-local address -> number of MACs with it
	usedIDs map[string]bool

	settled bool
	winners map[netip.Addr]string // what winner found, for the current step
	matches map[int]string        // what claimant found
	placed  map[netip.Addr]bool   // in-scope addresses that got a new asset
	own     map[string]*draft     // device MAC -> the asset its other addresses go to
	macless map[string][]int      // device MAC -> its assets that were recorded without a MAC
	updates map[int]*draft        // by asset index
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
	key     string       // the MAC of the device; the others in macs are its ports
	macs    []string     // the MACs it was seen by
	names   []seenName
	nth     int // how many new assets of the same device come before it
}

func newMerger(macs map[string]*entry, in MergeInput) *merger {
	m := &merger{
		in: in, macs: macs, devices: map[string][]string{}, hidden: map[string]bool{},
		byMAC: map[string][]int{}, byAddr: map[netip.Addr]int{}, held: make([]map[netip.Addr]bool, len(in.Assets)),
		claims: map[netip.Addr]*claimants{}, links: map[string]int{}, usedIDs: map[string]bool{},
		winners: map[netip.Addr]string{}, matches: map[int]string{}, placed: map[netip.Addr]bool{},
		own: map[string]*draft{}, macless: map[string][]int{}, updates: map[int]*draft{},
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
	own, excluded := canonicalSet(m.in.OwnMACs), canonicalSet(m.in.ExcludeMACs)
	// A port that names two chassis MACs is not tied to either. A made-up or
	// shared MAC does not identify a switch, and our own is not one.
	tied := map[string]string{}
	excludedChassis := map[string]bool{}
	for mac, e := range m.macs {
		if len(e.chassis) != 1 || virtual(mac) {
			continue
		}
		if c := e.chassis[0]; c != mac && !randomised(c) && !virtual(c) && !own[c] {
			tied[mac] = c
			if excluded[mac] {
				excludedChassis[c] = true
			}
		}
	}
	byAddress := m.excludedByAddress()
	for mac, e := range m.macs {
		m.hidden[mac] = virtual(mac) || own[mac] || excluded[mac] || byAddress[mac] ||
			slices.ContainsFunc(e.chassis, func(c string) bool { return excluded[c] || byAddress[c] && !own[c] }) ||
			excludedChassis[mac] || excludedChassis[tied[mac]] ||
			e.chassisFull && len(excluded) > 0 || e.truncated && len(m.in.ExcludePrefixes) > 0
	}

	// The chassis of other ports is a device of its own, whatever it names.
	merged, named := map[string]string{}, map[string]bool{}
	for mac, c := range tied {
		if !m.hidden[mac] && !m.hidden[c] && len(m.byMAC[mac]) == 0 && !m.macs[mac].addressed() {
			merged[mac] = c
			named[c] = true
		}
	}
	for _, mac := range slices.Sorted(maps.Keys(m.macs)) {
		if m.hidden[mac] {
			continue
		}
		key := mac
		if c := merged[mac]; c != "" && !named[mac] {
			key = c
		}
		m.devices[key] = append(m.devices[key], mac)
	}
}

// canonicalSet returns the MACs that are true in set, in canonical form.
func canonicalSet(set map[string]bool) map[string]bool {
	out := map[string]bool{}
	for s, on := range set {
		if mac, ok := canonicalMAC(s); ok && on {
			out[mac] = true
		}
	}
	return out
}

// addressed reports whether e has, or may have had, an address that is not
// link-local.
func (e *entry) addressed() bool {
	for a := range e.addrs {
		if !linkLocal6(a) {
			return true
		}
	}
	return e.truncated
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

// excludedByAddress returns the MACs that were seen with an excluded address, or
// have an asset with one.
func (m *merger) excludedByAddress() map[string]bool {
	out := map[string]bool{}
	if len(m.in.ExcludePrefixes) == 0 {
		return out
	}
	excluded := func(a netip.Addr) bool { return scope.Contains(m.in.ExcludePrefixes, a) }
	for mac, e := range m.macs {
		for a := range e.addrs {
			if excluded(a) {
				out[mac] = true
			}
		}
		for a := range e.unconfirmed {
			if excluded(a) {
				out[mac] = true
			}
		}
	}
	for mac, assets := range m.byMAC {
		for _, i := range assets {
			if excluded(assetAddr(m.in.Assets[i])) {
				out[mac] = true
			}
		}
	}
	return out
}

// winner returns the MAC that gets a, an address no asset has, or "". A claim
// here comes before one from another VLAN, and among equals the lowest MAC has
// it. An answer to our probe counts only if nobody claims the address and nobody
// else answered: the other one may be a proxy.
func (m *merger) winner(a netip.Addr) string {
	mac, found := m.winners[a]
	if !found {
		mac = m.findWinner(m.claims[a])
		m.winners[a] = mac
	}
	return mac
}

func (m *merger) findWinner(c *claimants) string {
	for i, macs := range [][]string{c.here, c.elsewhere} {
		for _, mac := range macs {
			if virtual(mac) {
				continue
			}
			// A made-up MAC without an asset is not reported, so the address
			// would be lost with it. An in-scope address claimed here gives it
			// one.
			getsAsset := i == 0
			if m.settled {
				getsAsset = m.own[mac] != nil
			}
			if !randomised(mac) || m.hidden[mac] || getsAsset {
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
// decides which asset its other addresses go to: the one that has the MAC, else a
// new one with it, else the first one recorded without a MAC. own stays empty if
// there is none. A merged port has none of these addresses.
func (m *merger) settle(key string) {
	e := m.macs[key]
	if e == nil { // a chassis known only from its ports
		e = &entry{}
	}
	withMAC := m.byMAC[key]
	var free []netip.Addr
	for _, a := range slices.SortedFunc(maps.Keys(e.addrs), netip.Addr.Compare) {
		if linkLocal6(a) {
			continue
		}
		if i, recorded := m.byAddr[a]; !recorded {
			if m.inScopeHere(a, e.addrs[a]) && m.winner(a) == key {
				free = append(free, a)
			}
		} else if assetAddr(m.in.Assets[i]) == a && m.claimant(i, a) == key {
			m.macless[key] = append(m.macless[key], i)
		}
	}
	macless := m.macless[key]

	nth := 0
	alone := len(withMAC)+len(macless) == 0 && len(free) < 2 // at most one asset has this MAC
	for _, a := range free {
		d := &draft{id: "mac:" + key, mac: key, ip: a, key: key, macs: []string{key}}
		if len(withMAC) > 0 || m.usedIDs[d.id] {
			d.id = "ip:" + a.String()
		}
		if m.usedIDs[d.id] {
			continue // an asset has this id with another address
		}
		m.usedIDs[d.id] = true
		m.placed[a] = true
		d.names = e.usableNames(alone)
		d.nth = nth
		nth++
		m.created = append(m.created, d)
		if m.own[key] == nil {
			m.own[key] = d
		}
	}
	if len(withMAC) > 0 {
		m.own[key] = m.update(withMAC[0])
	} else if m.own[key] == nil && len(macless) > 0 {
		m.own[key] = m.update(macless[0])
	}
}

// claimant returns the MAC that asset i, recorded without one, belongs to: the
// only one that claims its address a here, or the one an earlier merge put in its
// evidence. "" means none, because the asset has a MAC or is behind a router, or
// because several claim the address.
func (m *merger) claimant(i int, a netip.Addr) string {
	mac, found := m.matches[i]
	if found {
		return mac
	}
	asset := m.in.Assets[i]
	here := m.claims[a].here
	switch {
	case assetMAC(asset) != "" || evidenceOf(asset, evidenceSegment) == segmentRouted:
	case len(here) == 1:
		mac = here[0]
	default:
		before, _ := otherMACs(asset)
		for _, c := range here {
			if slices.Contains(before, c) {
				mac = c
				break
			}
		}
	}
	m.matches[i] = mac
	return mac
}

// device puts the other addresses of one device, and its ports, on its asset.
func (m *merger) device(key string, macs []string) {
	own := m.own[key]
	if own == nil {
		if randomised(key) || m.usedIDs["mac:"+key] {
			// A made-up MAC without an in-scope address would come back as a
			// new device every day.
			return
		}
		own = &draft{id: "mac:" + key, mac: key}
		if e := m.macs[key]; e != nil {
			own.names = e.usableNames(true)
		}
		m.usedIDs[own.id] = true
		m.created = append(m.created, own)
	}
	own.key, own.macs = key, macs
	// A link-local address stays where the device first got it.
	held := map[netip.Addr]bool{}
	for _, i := range slices.Concat(m.byMAC[key], m.macless[key]) {
		for a := range m.held[i] {
			held[a] = true
		}
	}
	for _, mac := range macs {
		e := m.macs[mac]
		for a, spots := range e.addrs {
			if linkLocal6(a) {
				if !held[a] {
					own.addrs = append(own.addrs, a)
				}
				continue
			}
			_, recorded := m.byAddr[a]
			if !recorded && !m.placed[a] && !m.inScopeHere(a, spots) && m.winner(a) == mac {
				own.addrs = append(own.addrs, a)
			}
		}
		if mac != key {
			own.names = append(own.names, e.usableNames(true)...)
		}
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

func (m *merger) changes(maxAssets, maxAliases int) (out []Change, full []string) {
	lost := map[string]bool{} // by interface
	lose := func(d *draft) {
		for _, mac := range d.macs {
			for _, iface := range m.macs[mac].ifaces {
				lost[iface] = true
			}
		}
	}
	created := m.byLikelihood()
	keep := min(len(created), maxAssets)
	for _, d := range created[keep:] {
		lose(d)
	}

	var drafts []*draft // of the changes in out
	for _, i := range slices.Sorted(maps.Keys(m.updates)) {
		if c, news := m.addition(m.in.Assets[i], m.held[i], m.updates[i]); news {
			out, drafts = append(out, c), append(drafts, m.updates[i])
		}
	}
	for _, d := range created[:keep] {
		out, drafts = append(out, m.asset(d)), append(drafts, d)
	}
	for i, n := range share(out, maxAliases) {
		if aliases := out[i].Asset.NetworkAliases; n < len(aliases) {
			out[i].Asset.NetworkAliases = aliases[:n:n]
			lose(drafts[i])
		}
	}
	out = slices.DeleteFunc(out, func(c Change) bool { // nothing is left of it
		return c.Existing != "" && len(c.Asset.NetworkAliases) == 0 && c.Asset.Classification == nil
	})
	id := func(c Change) string { return cmp.Or(c.Existing, c.Asset.ExternalID) }
	slices.SortFunc(out, func(a, b Change) int { return cmp.Compare(id(a), id(b)) })
	return out, slices.Sorted(maps.Keys(lost))
}

// byLikelihood returns the new assets in the order in which they get a place.
func (m *merger) byLikelihood() []*draft {
	type rank struct{ nth, unproven, order int }
	ranks := make(map[*draft]rank, len(m.created))
	for _, d := range m.created {
		r := rank{nth: d.nth, unproven: 1, order: maxMACs}
		if d.ip.IsValid() {
			r.unproven = 0
		}
		for _, mac := range d.macs {
			e := m.macs[mac]
			r.order = min(r.order, e.order)
			if e.answered {
				r.unproven = 0
			}
		}
		ranks[d] = r
	}
	return slices.SortedFunc(slices.Values(m.created), func(a, b *draft) int {
		x, y := ranks[a], ranks[b]
		return cmp.Or(cmp.Compare(x.nth, y.nth), cmp.Compare(x.unproven, y.unproven), cmp.Compare(x.order, y.order), cmp.Compare(a.id, b.id))
	})
}

// share says how many aliases each change keeps if there is room for limit.
func share(cs []Change, limit int) []int {
	keep := make([]int, len(cs))
	for more := true; more && limit > 0; {
		more = false
		for i, c := range cs {
			if keep[i] < len(c.Asset.NetworkAliases) && limit > 0 {
				keep[i]++
				limit--
				more = true
			}
		}
	}
	return keep
}

// addition is the change to an existing asset, and whether it says anything new.
func (m *merger) addition(a payload.AssetItem, held map[netip.Addr]bool, d *draft) (Change, bool) {
	c := Change{Existing: a.ExternalID}
	d.addrs = slices.DeleteFunc(d.addrs, func(ip netip.Addr) bool { return held[ip] })
	m.sortAddrs(d)
	c.Asset.NetworkAliases = aliases(d)

	ev := m.evidence(d, a)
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

	ev := m.evidence(d, payload.AssetItem{MACAddress: &d.mac})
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
		NetworkAliases: aliases(d),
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
// seen only in tagged frames is in a VLAN this machine is not in. That of a merged
// port is used only if the MAC of the device has none.
//
// With an excluded IPv4 address there is no answer at all: d has no IPv4 address
// here, so it may be the excluded host, and nothing in its IPv6 frames would show
// that.
func (m *merger) dial(d *draft) (addr, skipReason string) {
	reason := payload.PortScanReasonForeignRange
	if slices.ContainsFunc(m.in.ExcludePrefixes, func(p netip.Prefix) bool { return p.Addr().Unmap().Is4() }) {
		return "", reason
	}
	routed := ""
	here := map[netip.Addr][]string{} // the interfaces it was seen on untagged
	macs := d.macs
	if e := m.macs[d.key]; e != nil && len(e.addrs) > 0 {
		macs = []string{d.key}
	}
	for _, mac := range macs {
		for a, spots := range m.macs[mac].addrs {
			for _, sp := range spots {
				if a.Is6() && !sp.tagged && sp.iface != "" {
					here[a] = insert(here[a], sp.iface)
				}
			}
		}
	}
	for _, a := range d.addrs {
		if a.Is4() {
			continue
		}
		ifaces := here[a]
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

// sortAddrs puts the best address for ip_address first: those of the device's own
// MAC before those of merged ports, then IPv4, global or unique-local IPv6, and
// link-local. Within a family a self-assigned IPv4 address
// comes last, a claimed address before one that only answered our probe, and a
// private IPv4 address before a public one. The rest is by value.
func (m *merger) sortAddrs(d *draft) {
	var own map[netip.Addr][]spot
	if e := m.macs[d.key]; e != nil {
		own = e.addrs
	}
	claimed := map[netip.Addr]bool{}
	for _, mac := range d.macs {
		for a, spots := range m.macs[mac].addrs {
			if !onlyProbed(spots) {
				claimed[a] = true
			}
		}
	}
	rank := func(a netip.Addr) int {
		n := 0
		for _, worse := range []bool{own[a] == nil, a.Is6(), a.IsLinkLocalUnicast(), !claimed[a], a.Is4() && !scope.IsPrivate(a)} {
			n *= 2
			if worse {
				n++
			}
		}
		return n
	}
	ranks := make(map[netip.Addr]int, len(d.addrs))
	for _, a := range d.addrs {
		ranks[a] = rank(a)
	}
	slices.SortFunc(d.addrs, func(a, b netip.Addr) int {
		return cmp.Or(cmp.Compare(ranks[a], ranks[b]), a.Compare(b))
	})
	d.addrs = slices.Compact(d.addrs)
}

// aliases lists d.addrs, which are sorted.
func aliases(d *draft) []payload.NetworkAliasItem {
	out := make([]payload.NetworkAliasItem, 0, len(d.addrs))
	for _, a := range d.addrs {
		out = append(out, payload.NetworkAliasItem{Address: a.String()})
	}
	return out
}

// evidence returns the l2 keys for d, which goes to asset a.
func (m *merger) evidence(d *draft, a payload.AssetItem) map[string]string {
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
	if list := macList(d.macs, a); list != "" {
		ev[evidenceMACs] = list
	}
	return ev
}

// macList returns the value of l2_macs: macs and those a already lists,
// without the MAC of a itself.
func macList(macs []string, a payload.AssetItem) string {
	before, total := otherMACs(a)
	all := slices.Concat(before, macs)
	slices.Sort(all)
	self := assetMAC(a)
	all = slices.DeleteFunc(slices.Compact(all), func(mac string) bool { return mac == self })
	total = max(total, len(all))
	if len(all) > maxListedMACs {
		all = all[:maxListedMACs]
	}
	if total > len(all) {
		all = append(all, "+"+strconv.Itoa(total-len(all)))
	}
	return strings.Join(all, ",")
}

// otherMACs reads l2_macs of a: the MACs it lists, and how many there are
// with those it only counts.
func otherMACs(a payload.AssetItem) (macs []string, total int) {
	list := evidenceOf(a, evidenceMACs)
	if list == "" {
		return nil, 0
	}
	macs = strings.Split(list, ",")
	if more, counted := strings.CutPrefix(macs[len(macs)-1], "+"); counted {
		macs = macs[:len(macs)-1]
		total, _ = strconv.Atoi(more)
	}
	return macs, total + len(macs)
}

func evidenceOf(a payload.AssetItem, key string) string {
	if a.Classification == nil {
		return ""
	}
	return a.Classification.Evidence[key]
}

// nameOrder ranks the protocols a name can come from, best first.
var nameOrder = []string{"mdns", "llmnr", "dhcp", "netbios"}

// hostname picks the best name of a new asset. One that belongs to an address
// counts only if the asset has that address.
func hostname(d *draft, ip netip.Addr) string {
	has := map[netip.Addr]bool{{}: true, ip: true} // a name may have no address
	for _, a := range d.addrs {
		has[a] = true
	}
	var best *seenName
	for i, n := range d.names {
		if !has[n.addr] {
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
	if a.MACAddress != nil && evidenceOf(a, evidenceMACSource) != macSelfReported {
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
