// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// readVLANs returns the VLAN ID of each VLAN interface, by index. It needs no
// rights and sends nothing.
func readVLANs() (map[int]int, error) {
	dump, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("VLAN interfaces: %w", err)
	}
	return parseVLANs(dump)
}

func parseVLANs(dump []byte) (map[int]int, error) {
	msgs, err := syscall.ParseNetlinkMessage(dump)
	if err != nil {
		return nil, fmt.Errorf("VLAN interfaces: %w", err)
	}
	out := map[int]int{}
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWLINK || len(m.Data) < unix.SizeofIfInfomsg {
			continue
		}
		index := int(int32(binary.NativeEndian.Uint32(m.Data[4:])))
		eachAttr(m.Data[unix.SizeofIfInfomsg:], func(kind uint16, info []byte) {
			if kind != unix.IFLA_LINKINFO {
				return
			}
			isVLAN, id := false, 0
			eachAttr(info, func(kind uint16, v []byte) {
				switch kind {
				case unix.IFLA_INFO_KIND:
					isVLAN = strings.TrimRight(string(v), "\x00") == "vlan"
				case unix.IFLA_INFO_DATA:
					eachAttr(v, func(kind uint16, v []byte) {
						if kind == unix.IFLA_VLAN_ID && len(v) == 2 {
							id = int(binary.NativeEndian.Uint16(v))
						}
					})
				}
			})
			if isVLAN && id != 0 {
				out[index] = id
			}
		})
	}
	return out, nil
}

// attrFlags are the bits of an attribute type that do not name it.
const attrFlags = unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER

// eachAttr calls fn for each netlink attribute in b, up to the first that is not
// whole.
func eachAttr(b []byte, fn func(kind uint16, value []byte)) {
	for len(b) >= unix.SizeofRtAttr {
		size := int(binary.NativeEndian.Uint16(b))
		if size < unix.SizeofRtAttr || size > len(b) {
			return
		}
		fn(binary.NativeEndian.Uint16(b[2:])&^attrFlags, b[unix.SizeofRtAttr:size])
		b = b[min(len(b), (size+unix.RTA_ALIGNTO-1)&^(unix.RTA_ALIGNTO-1)):]
	}
}
