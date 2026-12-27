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
func readNeighbours() ([]neighbour, error) {
	dump, err := syscall.NetlinkRIB(unix.RTM_GETNEIGH, unix.AF_INET6)
	if err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	return parseNeighbours(dump)
}

// parseNeighbours returns the entries with a MAC that the kernel learnt from the
// neighbour itself within maxNeighbourAge: no failed, static, multicast or proxy
// entries.
func parseNeighbours(dump []byte) ([]neighbour, error) {
	msgs, err := syscall.ParseNetlinkMessage(dump)
	if err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	const learnt = unix.NUD_REACHABLE | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE
	var out []neighbour
	for _, m := range msgs {
		// struct ndmsg: family, 3 bytes padding, index, state, flags, type.
		b := m.Data
		if m.Header.Type != unix.RTM_NEWNEIGH || len(b) < unix.SizeofNdMsg || b[0] != unix.AF_INET6 ||
			binary.NativeEndian.Uint16(b[8:])&learnt == 0 || b[10]&unix.NTF_PROXY != 0 {
			continue
		}
		recent := false
		n := neighbour{iface: int(int32(binary.NativeEndian.Uint32(b[4:])))}
		for b = b[unix.SizeofNdMsg:]; len(b) >= unix.SizeofRtAttr; {
			size := int(binary.NativeEndian.Uint16(b))
			if size < unix.SizeofRtAttr || size > len(b) {
				break
			}
			v := b[unix.SizeofRtAttr:size]
			switch binary.NativeEndian.Uint16(b[2:]) {
			case unix.NDA_DST:
				if len(v) == 16 {
					n.addr = netip.AddrFrom16([16]byte(v))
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
			b = b[min(len(b), (size+unix.RTA_ALIGNTO-1)&^(unix.RTA_ALIGNTO-1)):]
		}
		if recent && n.mac != "" && n.addr.IsValid() {
			out = append(out, n)
		}
	}
	return out, nil
}
