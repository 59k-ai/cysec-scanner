// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzParse(f *testing.F) {
	for _, fx := range fixtures {
		frame := loadHex(f, fx.name)
		f.Add(frame)
		f.Add(tag(frame, 0x8100_0064))
	}
	sources := " arp dhcp ndp mld mdns llmnr netbios ssdp lldp cdp stp icmpv6 "
	f.Fuzz(func(t *testing.T, frame []byte) {
		s, ok := Parse("eth0", frame)
		if !ok {
			return
		}
		hw, err := net.ParseMAC(s.MAC)
		if err != nil || len(hw) != 6 || hw[0]&1 != 0 || s.MAC != strings.ToLower(s.MAC) || s.MAC == "00:00:00:00:00:00" {
			t.Errorf("MAC %q", s.MAC)
		}
		if !strings.Contains(sources, " "+s.Source+" ") || s.VLAN < 0 || s.VLAN > 4095 || s.Probed {
			t.Errorf("sighting %+v", s)
		}
		for _, a := range s.Addrs {
			if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.Is4In6() || a.Zone() != "" || a.Is4() && (a.As4()[0] == 0 || a.As4()[0] >= 240) {
				t.Errorf("address %q", a)
			}
		}
		if u := s.Unconfirmed; u != (netip.Addr{}) {
			if len(s.Addrs) > 0 || !u.Is4() || u.IsUnspecified() || u.IsMulticast() || u.IsLoopback() || u.As4()[0] >= 240 {
				t.Errorf("unconfirmed %q with %v", u, s.Addrs)
			}
		}
		unsafe := func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029
		}
		for _, n := range []string{s.Hostname, s.ChassisID} {
			if !utf8.ValidString(n) || strings.ContainsFunc(n, unsafe) {
				t.Errorf("name %q", n)
			}
		}
		id := s.ChassisID
		if id != "" && !strings.HasPrefix(id, "mac:") && !strings.HasPrefix(id, "lldp:") && !strings.HasPrefix(id, "cdp:device:") {
			t.Errorf("chassis ID %q", id)
		}
		if len(s.Hostname) > 253 || len(id) > 600 {
			t.Errorf("too long: %d, %d", len(s.Hostname), len(id))
		}
	})
}
