// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"net/netip"
	"sort"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
	"github.com/59k-ai/cysec-scanner/internal/oui"
)

// Hostname resolvers, exposed as injectable seams so the enrichment can be proven
// deterministically without real DNS/mDNS/NetBIOS traffic.
var (
	resolveRDNS    = netutil.ReverseDNS
	resolveMDNS    = netutil.ResolveMDNS
	resolveNetBIOS = netutil.NetBIOSNodeStatus
)

// Per-resolver timeouts. Each is short and per-host so one silent host never
// stalls the run; resolution is best-effort and any miss returns "".
const (
	rdnsTimeout    = 500 * time.Millisecond
	mdnsTimeout    = 500 * time.Millisecond
	netbiosTimeout = 500 * time.Millisecond
)

// Name is what the three hostname resolvers answered for one address. Name is
// the first non-empty answer in the rDNS -> mDNS -> NetBIOS precedence order and
// "" when nothing answered. RDNS, MDNS and NetBIOS say which resolvers returned a
// name, independent of precedence. NetBIOSMAC is the unit ID of the NetBIOS
// node-status reply as a validated unicast MAC, or "".
type Name struct {
	Name       string
	RDNS       bool
	MDNS       bool
	NetBIOS    bool
	NetBIOSMAC string
}

// LookupName asks the three hostname resolvers for ip, one after the other, each
// under its own short timeout and ctx. mDNS and NetBIOS are asked for IPv4
// addresses only: the mDNS reverse query is an in-addr.arpa name, and NetBIOS
// over TCP/IP has no IPv6 transport, so nothing is sent for an IPv6 address
// beyond the PTR question. The answers are sanitized by the resolvers.
//
// It is the per-host lookup of the discovery stage, shared with callers that
// recorded the host some other way.
func LookupName(ctx context.Context, ip string) Name {
	var n Name
	rdns := resolveRDNS(ctx, ip, rdnsTimeout)
	mdns, netbios := "", ""
	if addr, err := netip.ParseAddr(ip); err == nil && (addr.Is4() || addr.Is4In6()) {
		mdns = resolveMDNS(ctx, ip, mdnsTimeout)
		nbstat := resolveNetBIOS(ctx, ip, netbiosTimeout)
		netbios = nbstat.Name
		n.NetBIOSMAC = nbstat.MAC
	}
	n.RDNS = rdns != ""
	n.MDNS = mdns != ""
	n.NetBIOS = netbios != ""
	switch {
	case rdns != "":
		n.Name = rdns
	case mdns != "":
		n.Name = mdns
	case netbios != "":
		n.Name = netbios
	}
	return n
}

// enrichHostnames resolves a hostname for each collected host and records which
// resolvers answered. For every host it runs LookupName (honoring ctx), sets the
// asset hostname from the first non-empty result in the rDNS -> mDNS -> NetBIOS
// precedence order, and sets a per-resolver hit flag for EACH resolver that
// returned a name — independent of precedence. A host where nothing answered
// keeps an empty hostname and all three flags false, leaving the payload
// strict-valid.
//
// NetBIOS also answers with a unit ID, used as the host's MAC (and vendor) only
// when the ARP cache gave none; see the comment at the assignment below.
//
// The hit flags are internal bookkeeping on the keyed host record (no new payload
// field): they are the producer the classification enrichment consumes to emit
// the mdns/netbios presence evidence, so a host that answered mDNS but lost the
// name to rDNS still carries its mdns flag.
func enrichHostnames(ctx context.Context, entries map[string]hostEntry) {
	ids := make([]string, 0, len(entries))
	for id := range entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// The unit-ID MAC fallback is L2 evidence, so it applies on local segments
	// only. With the ARP cache hidden, L2 enrichment never marked routed hosts.
	local := localNetworks()

	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		e := entries[id]

		n := LookupName(ctx, e.ip)
		e.rdnsHit = n.RDNS
		e.mdnsHit = n.MDNS
		e.netbiosHit = n.NetBIOS
		if n.Name != "" {
			e.hostname = n.Name
		}

		// The node-status unit ID is a fallback MAC source for a host the ARP
		// cache did not cover (macOS 27 hides the cache without administrator
		// rights). An ARP MAC always wins, so output is unchanged wherever ARP
		// answered. A routed or off-segment host keeps a null MAC (DISC-03). The
		// value is self-reported, so the external id is not re-keyed to it and
		// classification evidence records its source.
		if e.mac == nil && !e.routed && n.NetBIOSMAC != "" && ipInAnyCIDR(e.ip, local) {
			m := n.NetBIOSMAC
			e.mac = &m
			e.macVendor = oui.LookupVendor(m)
			e.macFromNetBIOS = true
		}

		entries[id] = e
	}
}
