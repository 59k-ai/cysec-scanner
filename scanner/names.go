// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net/netip"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/discovery"
)

// defaultNameWorkers is the number of lookups LookupNames runs at a time when
// NameLookup.Workers is not set.
const defaultNameWorkers = 16

// lookupOne is the per-address lookup LookupNames runs: the discovery stage's
// own. Tests replace it so no lookup leaves the machine.
var lookupOne = discovery.LookupName

// HostName is what the engine's hostname lookup found for one asset.
type HostName struct {
	// Name is the first answer in the order reverse DNS, mDNS, NetBIOS, cleaned
	// as the discovery stage cleans it: no control, format or line-separator
	// characters, no trailing dot, at most 253 bytes. It is "" when nothing
	// answered.
	Name string
	// ReverseDNS, MDNS and NetBIOS say which lookups returned a name, whichever
	// of them gave Name.
	ReverseDNS bool
	MDNS       bool
	NetBIOS    bool
}

// NameLookup bounds a LookupNames call.
type NameLookup struct {
	// Workers is the number of addresses looked up at a time; 0 or less means 16.
	Workers int
	// Limit bounds the whole call; 0 means only the context bounds it.
	Limit time.Duration
}

// LookupNames looks up host names for recorded assets the way the discovery
// stage does for the hosts it finds, so a stage that finds hosts with another
// tool can name them as the engine would. For each address it sends a PTR
// question to the system's resolver and, for an IPv4 address, one mDNS question
// to the local multicast group and one NetBIOS node-status datagram to UDP port
// 137 of the address. Each lookup waits at most half a second per question.
//
// Only recorded assets whose IP address lies in Scope are asked; unknown ids,
// assets without an address and addresses outside Scope are skipped, and an id
// given twice is asked once. At most opts.Workers addresses are looked up at a
// time. The call returns when every lookup is done, when ctx ends or when
// opts.Limit has passed, whichever comes first; it does not wait for a lookup
// that ignores its deadline (a system resolver may), and drops that answer. A
// context that has already ended starts no lookup.
//
// The result has an entry for each id where something answered. LookupNames
// writes nothing to the assets, so the caller decides what to keep, and it never
// fails. It must not be called from inside an UpdateAsset function. Safe for
// concurrent stages.
func (sc *ScanContext) LookupNames(ctx context.Context, externalIDs []string, opts NameLookup) map[string]HostName {
	type job struct{ id, ip string }
	out := map[string]HostName{}
	seen := make(map[string]bool, len(externalIDs))
	jobs := make([]job, 0, len(externalIDs))
	for _, id := range externalIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		a, ok := sc.st.Asset(id)
		if !ok || a.IPAddress == nil || *a.IPAddress == "" {
			continue
		}
		addr, err := netip.ParseAddr(*a.IPAddress)
		if err != nil || !sc.inScope(addr) {
			continue
		}
		if addr.Is4In6() { // looked up in its IPv4 form
			addr = netip.AddrFrom4(addr.As4())
		}
		jobs = append(jobs, job{id: id, ip: addr.String()})
	}
	if len(jobs) == 0 || ctx.Err() != nil {
		return out
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultNameWorkers
	}
	if opts.Limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Limit)
		defer cancel()
	}

	type answer struct {
		id string
		n  discovery.Name
	}
	// Buffered for every address, so an answer that comes after the call has
	// returned blocks nobody and is dropped with the channel.
	answers := make(chan answer, len(jobs))
	look := lookupOne
	running, next := 0, 0
	for {
		for running < workers && next < len(jobs) && ctx.Err() == nil {
			j := jobs[next]
			next++
			running++
			go func() { answers <- answer{id: j.id, n: look(ctx, j.ip)} }()
		}
		if running == 0 {
			return out
		}
		select {
		case a := <-answers:
			running--
			if a.n.RDNS || a.n.MDNS || a.n.NetBIOS {
				out[a.id] = HostName{Name: a.n.Name, ReverseDNS: a.n.RDNS, MDNS: a.n.MDNS, NetBIOS: a.n.NetBIOS}
			}
		case <-ctx.Done():
			return out
		}
	}
}
