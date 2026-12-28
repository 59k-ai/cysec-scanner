// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import "net/netip"

// SettleTime is how long the system takes at most to finish checking an entry.
const SettleTime = settleTime

// IPv4Neighbour is an entry of the kernel's IPv4 neighbour table. One that is
// neither Confirmed nor Checking is stale.
type IPv4Neighbour struct {
	Addr      netip.Addr
	MAC       string // can be empty while Checking
	Confirmed bool   // the system knows that the neighbour is there
	Checking  bool   // it has used an old entry and is finding out
}

// IPv4Neighbours reads the kernel's IPv4 neighbours with their state, for the
// sweep of the scope; a session does not use it. It needs no rights and sends
// nothing. Failed and static entries are left out. On systems other than Linux
// and Windows it returns an error.
func IPv4Neighbours() ([]IPv4Neighbour, error) {
	list, err := readIPv4Neighbours()
	if err != nil {
		return nil, err
	}
	var out []IPv4Neighbour
	for _, n := range list {
		if n.addr.Is4() {
			out = append(out, IPv4Neighbour{Addr: n.addr, MAC: n.mac, Confirmed: !n.stale && !n.waiting, Checking: n.waiting})
		}
	}
	return out, nil
}
