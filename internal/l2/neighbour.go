// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"strings"
)

// Parsers for the neighbour tables of Windows and macOS. They are built on every
// system, so that they are tested on every system.

// hiddenMAC is what macOS shows in place of an address it keeps to itself.
const hiddenMAC = "02:00:00:00:00:00"

// parseNeighbourNDP reads the output of ndp -an. index maps the interface names.
// Left out are permanent, expired, incomplete and proxy entries. The output has
// the time an entry has left, not its age, so a stale one is marked as such.
// A table of which macOS shows no MAC at all is an error: fs.ErrPermission.
func parseNeighbourNDP(out []byte, index map[string]int) ([]neighbour, error) {
	var list []neighbour
	hidden := false
	for line := range bytes.Lines(out) {
		// Neighbor, Linklayer Address, Netif, Expire, St, Flgs, Prbs.
		f := strings.Fields(string(line))
		if len(f) > 1 {
			mac, _ := ndpMAC(f[1])
			hidden = hidden || mac == hiddenMAC
		}
		if len(f) < 5 || f[3] == "permanent" || f[3] == "expired" || len(f) > 5 && strings.Contains(f[5], "p") {
			continue
		}
		var stale, waiting bool
		switch f[4] {
		case "R":
		case "D", "P":
			waiting = true
		case "S":
			stale = true
		default:
			continue
		}
		addr, err := netip.ParseAddr(f[0])
		mac, ok := ndpMAC(f[1])
		i, known := index[f[2]]
		if err == nil && ok && mac != hiddenMAC && known {
			list = append(list, neighbour{iface: i, mac: mac, addr: addr.WithZone(""), stale: stale, waiting: waiting})
		}
	}
	if len(list) == 0 && hidden {
		return nil, fmt.Errorf("neighbour table: hidden by the system: %w", fs.ErrPermission)
	}
	return list, nil
}

// ndpMAC reads a MAC as macOS prints it, without leading zeros.
func ndpMAC(s string) (string, bool) {
	parts := strings.Split(s, ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	hw, err := net.ParseMAC(strings.Join(parts, ":"))
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return hw.String(), true
}

// MIB_IPNET_TABLE2 is the number of rows, padding to 8 bytes, then the rows,
// each a MIB_IPNET_ROW2: the address as SOCKADDR_INET at 0, the interface index
// at 28, the MAC at 40, its length at 72, the state at 76 and the flags at 80.
const (
	ipNetHeaderSize = 8
	ipNetRowSize    = 88
	maxIPNetRows    = 1 << 16
	winAFInet       = 2
	winAFInet6      = 23
)

// NL_NEIGHBOR_STATE
const (
	nlProbe     = 2
	nlDelay     = 3
	nlStale     = 4
	nlReachable = 5
)

var errNeighbourTable = errors.New("neighbour table: unexpected size")

// parseIPNetTable reads a MIB_IPNET_TABLE2. Left out are unreachable, incomplete
// and permanent entries (static and multicast ones). Windows gives no age, so a
// stale entry is marked as such.
func parseIPNetTable(b []byte) ([]neighbour, error) {
	if len(b) < ipNetHeaderSize {
		return nil, errNeighbourTable
	}
	n := binary.LittleEndian.Uint32(b)
	if n > maxIPNetRows || len(b)-ipNetHeaderSize < int(n)*ipNetRowSize {
		return nil, errNeighbourTable
	}
	var out []neighbour
	for i := range int(n) {
		row := b[ipNetHeaderSize+i*ipNetRowSize:][:ipNetRowSize]
		state := binary.LittleEndian.Uint32(row[76:])
		if state < nlProbe || state > nlReachable || row[80]&2 != 0 || binary.LittleEndian.Uint32(row[72:]) != 6 {
			continue
		}
		var addr netip.Addr
		switch binary.LittleEndian.Uint16(row) {
		case winAFInet:
			addr = netip.AddrFrom4([4]byte(row[4:8]))
		case winAFInet6:
			addr = netip.AddrFrom16([16]byte(row[8:24]))
		default:
			continue
		}
		out = append(out, neighbour{
			iface:   int(binary.LittleEndian.Uint32(row[28:])),
			mac:     net.HardwareAddr(row[40:46]).String(),
			addr:    addr,
			stale:   state == nlStale,
			waiting: state == nlProbe || state == nlDelay,
		})
	}
	return out, nil
}
