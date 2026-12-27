// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/binary"
	"maps"
	"testing"

	"golang.org/x/sys/unix"
)

func rtAttr(kind uint16, value []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(unix.SizeofRtAttr+len(value)))
	b = append(binary.NativeEndian.AppendUint16(b, kind), value...)
	for len(b)%unix.RTA_ALIGNTO != 0 {
		b = append(b, 0)
	}
	return b
}

func linkMessage(index int32, attrs ...[]byte) []byte {
	b := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	for _, a := range attrs {
		b = append(b, a...)
	}
	h := binary.NativeEndian.AppendUint32(nil, uint32(unix.SizeofNlMsghdr+len(b)))
	h = binary.NativeEndian.AppendUint16(h, unix.RTM_NEWLINK)
	return append(append(h, make([]byte, unix.SizeofNlMsghdr-len(h))...), b...)
}

func linkInfo(kind string, id uint16) []byte {
	data := rtAttr(unix.IFLA_VLAN_ID, binary.NativeEndian.AppendUint16(nil, id))
	return rtAttr(unix.IFLA_LINKINFO|unix.NLA_F_NESTED, append(
		rtAttr(unix.IFLA_INFO_KIND, append([]byte(kind), 0)), rtAttr(unix.IFLA_INFO_DATA|unix.NLA_F_NESTED, data)...))
}

func TestParseVLANs(t *testing.T) {
	name := rtAttr(unix.IFLA_IFNAME, []byte("eth0.20\x00"))
	dump := append(linkMessage(2, name), linkMessage(3, name, linkInfo("vlan", 20))...)
	dump = append(dump, linkMessage(4, linkInfo("bridge", 30))...)
	got, err := parseVLANs(dump)
	if want := map[int]int{3: 20}; err != nil || !maps.Equal(got, want) {
		t.Errorf("parseVLANs = %v, %v, want %v", got, err, want)
	}
	for n := range len(dump) { // no panic on a short answer
		_, _ = parseVLANs(dump[:n])
	}
	if _, err := readVLANs(); err != nil {
		t.Errorf("readVLANs: %v", err)
	}
}
