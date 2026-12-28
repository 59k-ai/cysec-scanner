// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"cmp"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/59k-ai/cysec-scanner/internal/scope"
)

// Limits of a Table. Every sender on the segment is untrusted and may invent
// MACs, addresses and names, so each dimension has its own limit, and maxItems
// caps the addresses and names of all MACs together. The first address of each
// family comes on top: others with many addresses cannot take it from a device.
const (
	maxMACs         = 65536
	maxItems        = 4 * maxMACs
	maxAddrsPerMAC  = 256 // addresses the MAC claimed unprompted
	maxProbedPerMAC = 64  // per address family; also the unconfirmed addresses
	maxNamesPerMAC  = 8   // confirmed and unconfirmed names each
	maxChassis      = 4   // chassis MACs one port may name
)

// maxProxied is how many addresses one MAC may answer our probes for and still
// be taken as their holder. Above it the MAC is a proxy ARP gateway.
const maxProxied = 16

// Table collects sightings per MAC. It is safe for concurrent use.
//
// At a limit the table ignores what is new and keeps updating what it knows, so
// a flood cannot push out a device already seen. Dropped reports the loss.
type Table struct {
	mu      sync.Mutex
	macs    map[string]*entry
	items   int             // addresses and names stored, over all MACs
	dropped map[string]bool // by interface
}

// entry is what the table knows about one MAC.
type entry struct {
	// order counts the MACs seen before this one.
	order int
	// answered: it answered a probe of this machine, which someone who invents
	// devices has to wait for.
	answered bool
	ifaces   []string
	sources  []string
	// vlan is the one VLAN of all frames, whether they had its tag or came in on
	// an interface for it; vlanMixed means they differ.
	vlan      int
	vlanMixed bool
	// chassis holds every MAC from a "mac:" chassis ID; chassisFull means there
	// were more.
	chassis     []string
	chassisFull bool

	addrs       map[netip.Addr][]spot
	unconfirmed map[netip.Addr]bool
	names       []seenName

	proxy           [2]bool // more probed answers than stored, by family
	unconfirmedFull bool    // some unconfirmed address was not stored
	truncated       bool    // some address was not stored
}

// spot is a place where an address was seen, and how.
type spot struct {
	iface  string
	tagged bool // in a frame with a VLAN tag, so not reachable untagged
	how    uint8
}

// Bits of spot.how. None set: only answers to our own probes.
const (
	unprompted uint8 = 1 << iota
	confirming       // unprompted ARP or NDP
	byARP            // unprompted ARP
)

// seenName is a name with the address it belongs to, if the frame showed one.
// An unconfirmed name counts only once that address is confirmed.
type seenName struct {
	name, source string
	addr         netip.Addr
	unconfirmed  bool
}

// NewTable returns an empty table.
func NewTable() *Table {
	return &Table{macs: map[string]*entry{}, dropped: map[string]bool{}}
}

// Add records a sighting. One without a usable MAC is ignored.
func (t *Table) Add(s Sighting) {
	mac, ok := canonicalMAC(s.MAC)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.macs[mac]
	vlan := cmp.Or(s.LinkVLAN, s.VLAN)
	if e == nil {
		if len(t.macs) >= maxMACs {
			t.dropped[s.Interface] = true
			return
		}
		e = &entry{order: len(t.macs), vlan: vlan}
		t.macs[mac] = e
	}
	e.ifaces = insert(e.ifaces, s.Interface)
	e.sources = insert(e.sources, s.Source)
	e.vlanMixed = e.vlanMixed || e.vlan != vlan
	if id, isMAC := strings.CutPrefix(s.ChassisID, "mac:"); isMAC {
		if id, ok := canonicalMAC(id); ok {
			if c := insert(e.chassis, id); len(c) <= maxChassis {
				e.chassis = c
			} else {
				e.chassisFull = true
				t.dropped[s.Interface] = true
			}
		}
	}

	seen := spot{iface: s.Interface, tagged: s.VLAN != 0}
	if !s.Probed {
		seen.how = unprompted
		switch s.Source {
		case "arp":
			seen.how |= confirming | byARP
		case "ndp":
			seen.how |= confirming
		}
	}
	var first netip.Addr
	for _, a := range s.Addrs {
		if a = plain(a); !hostAddr(a) {
			continue
		}
		if !first.IsValid() {
			first = a
		}
		t.addAddr(e, a, seen)
		e.answered = e.answered || s.Probed
	}
	u := plain(s.Unconfirmed)
	if hostAddr(u) && !e.unconfirmed[u] {
		if len(e.unconfirmed) >= maxProbedPerMAC || !t.reserve() {
			t.dropped[s.Interface] = true
			e.unconfirmedFull, e.truncated = true, true
		} else {
			if e.unconfirmed == nil {
				e.unconfirmed = map[netip.Addr]bool{}
			}
			e.unconfirmed[u] = true
		}
	}
	if s.Hostname != "" {
		n := seenName{name: s.Hostname, source: s.Source, addr: first}
		if hostAddr(u) {
			n.addr, n.unconfirmed = u, true
		}
		t.addName(e, n, s.Interface)
	}
}

// addAddr records that the MAC of e holds a, as seen at one spot.
func (t *Table) addAddr(e *entry, a netip.Addr, seen spot) {
	spots, known := e.addrs[a]
	if !known || onlyProbed(spots) && seen.how != 0 {
		claimed, answered, first := 0, 0, !known
		for b, sp := range e.addrs {
			first = first && b.Is4() != a.Is4()
			if !onlyProbed(sp) {
				claimed++
			} else if b.Is4() == a.Is4() {
				answered++
			}
		}
		switch {
		case seen.how == 0 && answered >= maxProbedPerMAC:
			// Far above maxProxied: none of these will be recorded, so
			// forgetting this one loses nothing.
			e.proxy[family(a)] = true
			return
		case seen.how != 0 && claimed >= maxAddrsPerMAC, !known && !first && !t.reserve():
			t.dropped[seen.iface] = true
			e.truncated = true
			return
		}
	}
	for i := range spots {
		if spots[i].iface == seen.iface && spots[i].tagged == seen.tagged {
			spots[i].how |= seen.how
			return
		}
	}
	if e.addrs == nil {
		e.addrs = map[netip.Addr][]spot{}
	}
	e.addrs[a] = append(spots, seen)
}

func (t *Table) addName(e *entry, n seenName, iface string) {
	if slices.Contains(e.names, n) {
		return
	}
	same := 0
	for _, o := range e.names {
		if o.unconfirmed == n.unconfirmed {
			same++
		}
	}
	if same >= maxNamesPerMAC || !t.reserve() {
		t.dropped[iface] = true
		return
	}
	e.names = append(e.names, n)
}

// reserve takes room for one address or name, or reports that there is none.
func (t *Table) reserve() bool {
	if t.items >= maxItems {
		return false
	}
	t.items++
	return true
}

// Dropped reports whether a limit made the table ignore something seen on
// iface, so that the coverage of that interface is partial. Answers to our
// probes from a proxy ARP gateway are left out on purpose and do not count.
func (t *Table) Dropped(iface string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropped[iface]
}

// has reports whether the device with this MAC was seen with a.
func (t *Table) has(mac string, a netip.Addr) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.macs[mac]
	return e != nil && e.addrs[plain(a)] != nil
}

// RandomisedMACs returns how many locally administered MACs were seen on iface.
// It counts every one of them, with or without an asset; the caller keeps its own
// interfaces (bridges often have such a MAC) out of the table.
func (t *Table) RandomisedMACs(iface string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for mac, e := range t.macs {
		if randomised(mac) && slices.Contains(e.ifaces, iface) {
			n++
		}
	}
	return n
}

// Claim is an IPv4 address that a MAC claimed by unprompted ARP.
type Claim struct {
	Interface string
	MAC       string
	Addr      netip.Addr
	// Tagged: seen on this interface only in frames with a VLAN tag, so an
	// untagged ARP request does not reach the address.
	Tagged bool
}

// ForeignIPv4 returns the private IPv4 addresses outside known that a device
// claimed by unprompted ARP: the ranges worth an ARP sweep. A public address
// never appears, and neither does one learnt only from another protocol or from
// an answer to our own probe, or a self-assigned one (169.254.0.0/16), which
// belongs to no range. The order is by interface, address, then MAC, with
// one entry for each interface. The caller applies its exclusions.
func (t *Table) ForeignIPv4(known []netip.Prefix) []Claim {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Claim
	for mac, e := range t.macs {
		for a, spots := range e.addrs {
			if !a.Is4() || a.IsLinkLocalUnicast() || !scope.IsPrivate(a) || scope.Contains(known, a) {
				continue
			}
			tagged := map[string]bool{}
			for _, sp := range spots {
				if sp.how&byARP != 0 {
					other, seen := tagged[sp.iface]
					tagged[sp.iface] = sp.tagged && (!seen || other)
				}
			}
			for iface, tag := range tagged {
				out = append(out, Claim{Interface: iface, MAC: mac, Addr: a, Tagged: tag})
			}
		}
	}
	slices.SortFunc(out, func(a, b Claim) int {
		return cmp.Or(cmp.Compare(a.Interface, b.Interface), a.Addr.Compare(b.Addr), cmp.Compare(a.MAC, b.MAC))
	})
	return out
}

// snapshot returns a copy of the entries that shares nothing with the table.
func (t *Table) snapshot() map[string]*entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]*entry, len(t.macs))
	for mac, e := range t.macs {
		c := *e
		c.ifaces, c.sources = slices.Clone(e.ifaces), slices.Clone(e.sources)
		c.chassis, c.names = slices.Clone(e.chassis), slices.Clone(e.names)
		c.unconfirmed = maps.Clone(e.unconfirmed)
		c.addrs = make(map[netip.Addr][]spot, len(e.addrs))
		for a, spots := range e.addrs {
			c.addrs[a] = slices.Clone(spots)
		}
		out[mac] = &c
	}
	return out
}

// has reports whether one of the spots has the given bit.
func has(spots []spot, bit uint8) bool {
	return slices.ContainsFunc(spots, func(s spot) bool { return s.how&bit != 0 })
}

// untagged reports an address seen on the link this machine is on, not only in
// another VLAN.
func untagged(spots []spot) bool {
	return slices.ContainsFunc(spots, func(s spot) bool { return !s.tagged })
}

// claimedHere reports an address claimed unprompted in an untagged frame.
func claimedHere(spots []spot) bool {
	return slices.ContainsFunc(spots, func(s spot) bool { return !s.tagged && s.how&unprompted != 0 })
}

// onlyProbed reports an address known only from answers to our own probes.
func onlyProbed(spots []spot) bool { return !has(spots, unprompted) }

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// plain is a without its zone, an IPv4-mapped address as IPv4.
func plain(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// insert adds v to the sorted list s unless it is there.
func insert(s []string, v string) []string {
	i, found := slices.BinarySearch(s, v)
	if found {
		return s
	}
	return slices.Insert(s, i, v)
}

// canonicalMAC returns s as a lower-case colon MAC. It refuses what cannot be
// the address of one station: another length, all zero, a group address.
func canonicalMAC(s string) (string, bool) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || [6]byte(hw) == [6]byte{} {
		return "", false
	}
	return hw.String(), true
}

// randomised reports a locally administered canonical MAC, as phones make up.
func randomised(mac string) bool { return strings.IndexByte("2367abef", mac[1]) >= 0 }

// virtual reports the MAC of a VRRP or HSRP group, which moves between routers.
func virtual(mac string) bool {
	for _, p := range [...]string{
		"00:00:5e:00:01:", // VRRP, IPv4
		"00:00:5e:00:02:", // VRRP, IPv6
		"00:00:0c:07:ac:", // HSRP version 1
		"00:00:0c:9f:f",   // HSRP version 2
		"00:05:73:a0:0",   // HSRP, IPv6
	} {
		if strings.HasPrefix(mac, p) {
			return true
		}
	}
	return false
}
