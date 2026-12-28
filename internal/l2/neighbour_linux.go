// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// maxNeighbourAge is how long ago the kernel may have last heard from a
// neighbour. In a small network it never removes an entry, so without a limit a
// device that is long gone would be found in every run.
const maxNeighbourAge = time.Hour

// readNeighbours reads the kernel's IPv6 neighbour table. It needs no rights and
// sends nothing.
func readNeighbours() ([]neighbour, error) { return dumpNeighbours(unix.AF_INET6) }

func readIPv4Neighbours() ([]neighbour, error) { return dumpNeighbours(unix.AF_INET) }

func dumpNeighbours(family uint8) ([]neighbour, error) {
	dump, err := syscall.NetlinkRIB(unix.RTM_GETNEIGH, int(family))
	if err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	return parseNeighbours(dump, family)
}

// parseNeighbours returns the entries of family with a MAC that the kernel learnt
// from the neighbour itself within maxNeighbourAge: no failed, static, multicast
// or proxy entries. Only the IPv4 ones are marked stale or waiting: a session
// takes every recent IPv6 entry for a neighbour that is there.
//
// An incomplete IPv4 entry is waiting too, though it has no MAC. It may have
// failed in an earlier run and be asked again now, and /proc/net/arp still shows
// the old MAC of such an entry.
func parseNeighbours(dump []byte, family uint8) ([]neighbour, error) {
	msgs, err := syscall.ParseNetlinkMessage(dump)
	if err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	wanted := uint16(unix.NUD_REACHABLE | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE)
	if family == unix.AF_INET {
		wanted |= unix.NUD_INCOMPLETE
	}
	var out []neighbour
	for _, m := range msgs {
		// struct ndmsg: family, 3 bytes padding, index, state, flags, type.
		b := m.Data
		if m.Header.Type != unix.RTM_NEWNEIGH || len(b) < unix.SizeofNdMsg || b[0] != family {
			continue
		}
		state := binary.NativeEndian.Uint16(b[8:])
		if state&wanted == 0 || b[10]&unix.NTF_PROXY != 0 {
			continue
		}
		recent := false
		n := neighbour{iface: int(int32(binary.NativeEndian.Uint32(b[4:])))}
		if family == unix.AF_INET {
			n.stale = state&unix.NUD_STALE != 0
			n.waiting = state&(unix.NUD_DELAY|unix.NUD_PROBE|unix.NUD_INCOMPLETE) != 0
		}
		eachAttr(b[unix.SizeofNdMsg:], func(kind uint16, v []byte) {
			switch kind {
			case unix.NDA_DST:
				if a, ok := netip.AddrFromSlice(v); ok && a.Is4() == (family == unix.AF_INET) {
					n.addr = a
				}
			case unix.NDA_LLADDR:
				if len(v) == 6 {
					n.mac = net.HardwareAddr(v).String()
				}
			case unix.NDA_CACHEINFO:
				// struct nda_cacheinfo: the time since the entry was confirmed,
				// used and changed, in hundredths of a second.
				if len(v) >= 12 {
					age := min(binary.NativeEndian.Uint32(v), binary.NativeEndian.Uint32(v[8:]))
					recent = time.Duration(age)*(10*time.Millisecond) <= maxNeighbourAge
				}
			}
		})
		if recent && (n.mac != "" || state&unix.NUD_INCOMPLETE != 0) && n.addr.IsValid() {
			out = append(out, n)
		}
	}
	return out, nil
}
