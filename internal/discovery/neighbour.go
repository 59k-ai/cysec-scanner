// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"slices"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/l2"
)

const (
	// watchEvery is how often the neighbour table is read during the sweep. An
	// entry stays confirmed for at least 15 seconds, and the check of one whose
	// device is gone takes 8, so neither can fall between two reads. How long an
	// entry has been confirmed when the sweep starts is not known, hence the read
	// before it.
	watchEvery = 5 * time.Second
	// settleEvery is how often it is read while an entry is being checked.
	settleEvery = time.Second
)

// neighbours reads the IPv4 neighbour table with the state of each entry, which
// arpTable does not have; a seam like those in discovery.go.
var neighbours = l2.IPv4Neighbours

// confirmations holds the MAC of each IPv4 neighbour that the system has
// confirmed and has not begun to doubt since.
type confirmations map[string]string

// read brings c up to date and returns the addresses the system is checking.
func (c confirmations) read() (checking map[string]bool, err error) {
	list, err := neighbours()
	if err != nil {
		return nil, err
	}
	checking = map[string]bool{}
	for _, n := range list {
		if n.Checking {
			checking[n.Addr.String()] = true
			delete(c, n.Addr.String())
		}
	}
	// Last, as an address can have an entry on more than one interface.
	for _, n := range list {
		if n.Confirmed {
			delete(checking, n.Addr.String())
			c[n.Addr.String()] = n.MAC
		}
	}
	return checking, nil
}

// watchNeighbours reads the table at once and then until stop is called, which
// returns what was confirmed. A confirmed entry can turn stale during the sweep,
// and a ping sent before that does not make the system check it, so at the end a
// silent host that is there would look like one that is gone.
func watchNeighbours(caps capabilities.Capabilities) (stop func() confirmations) {
	c := confirmations{}
	if !caps.ARPCache {
		return func() confirmations { return c }
	}
	_, _ = c.read() // dropUnconfirmed handles an error
	end, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		tick := time.NewTicker(watchEvery)
		defer tick.Stop()
		for {
			select {
			case <-end:
				return
			case <-tick.C:
				_, _ = c.read()
			}
		}
	}()
	return func() confirmations {
		close(end)
		<-ended
		return c
	}
}

// dropUnconfirmed removes from arp the hosts in scope that did not answer the
// sweep and that the system has not confirmed. The ping makes the system use an
// old entry and check it, and until that fails the entry of a host that is gone
// looks like any other. While such a check is open it waits, for at most
// l2.SettleTime, so that a live host that ignores ICMP is not lost.
//
// If the state cannot be read (always on macOS), arp stays as it is: a host that
// is gone may then be listed, but none that is there is lost.
func dropUnconfirmed(ctx context.Context, arp map[string]string, entries map[string]hostEntry, scope []string, confirmed confirmations) {
	var silent []string
	for ip := range arp {
		if _, answered := entries[externalID(ip)]; !answered && ipInAnyCIDR(ip, scope) {
			silent = append(silent, ip)
		}
	}
	if len(silent) == 0 {
		return
	}
	for end := time.Now().Add(l2.SettleTime); ; {
		checking, err := confirmed.read()
		if err != nil {
			return
		}
		open := slices.ContainsFunc(silent, func(ip string) bool { return checking[ip] })
		if !open || ctx.Err() != nil || !time.Now().Before(end) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(settleEvery):
		}
	}
	for _, ip := range silent {
		if mac, ok := confirmed[ip]; ok {
			arp[ip] = mac // the address may have moved to another device
		} else {
			delete(arp, ip)
		}
	}
}
