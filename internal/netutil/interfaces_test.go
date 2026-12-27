// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package netutil

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
)

// hwAddr parses s as a hardware address for an interface fixture.
func hwAddr(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	hw, err := net.ParseMAC(s)
	if err != nil {
		t.Fatalf("ParseMAC(%q): %v", s, err)
	}
	return hw
}

// TestLocalLANInterfacesFrom proves the interface-aware listing keeps the iface
// name per network, applies the same exclusion rules as localLANNetworksFrom
// (overlay tun0 and loopback dropped) and sorts by CIDR (SGUI-02).
func TestLocalLANInterfacesFrom(t *testing.T) {
	t.Parallel()
	views := []ifaceView{
		{name: "wlan0", flags: net.FlagUp | net.FlagBroadcast, addrs: []*net.IPNet{ifAddr(t, "198.51.100.9/24")}},
		{name: "lo", flags: net.FlagUp | net.FlagLoopback, addrs: []*net.IPNet{ifAddr(t, "127.0.0.1/8")}},
		{name: "tun0", flags: net.FlagUp, addrs: []*net.IPNet{ifAddr(t, "203.0.113.2/24")}},
		{name: "eth0", flags: net.FlagUp | net.FlagBroadcast, addrs: []*net.IPNet{ifAddr(t, "192.0.2.5/24")}},
	}
	got := localLANInterfacesFrom(views)
	want := []LANNetwork{
		{Interface: "eth0", CIDR: "192.0.2.0/24"},
		{Interface: "wlan0", CIDR: "198.51.100.0/24"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("localLANInterfacesFrom = %v, want %v", got, want)
	}
	if nets := localLANNetworksFrom(views); !reflect.DeepEqual(nets, []string{"192.0.2.0/24", "198.51.100.0/24"}) {
		t.Fatalf("localLANNetworksFrom projection = %v", nets)
	}
}

// TestLocalLANInterfacesSameCIDRTwoIfaces proves two interfaces on the same
// network both appear (sorted by interface) while the CIDR projection
// de-duplicates them, keeping LocalLANNetworks' legacy output unchanged.
func TestLocalLANInterfacesSameCIDRTwoIfaces(t *testing.T) {
	t.Parallel()
	views := []ifaceView{
		{name: "eth1", flags: net.FlagUp | net.FlagBroadcast, addrs: []*net.IPNet{ifAddr(t, "192.0.2.7/24")}},
		{name: "eth0", flags: net.FlagUp | net.FlagBroadcast, addrs: []*net.IPNet{ifAddr(t, "192.0.2.5/24"), ifAddr(t, "192.0.2.6/24")}},
	}
	got := localLANInterfacesFrom(views)
	want := []LANNetwork{
		{Interface: "eth0", CIDR: "192.0.2.0/24"},
		{Interface: "eth1", CIDR: "192.0.2.0/24"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("localLANInterfacesFrom = %v, want %v", got, want)
	}
	if nets := localLANNetworksFrom(views); !reflect.DeepEqual(nets, []string{"192.0.2.0/24"}) {
		t.Fatalf("localLANNetworksFrom projection = %v", nets)
	}
}

// TestLocalLANInterfacesHost smoke-tests the host path: it never returns an
// entry with an empty CIDR.
func TestLocalLANInterfacesHost(t *testing.T) {
	t.Parallel()
	for _, n := range LocalLANInterfaces() {
		if n.CIDR == "" {
			t.Fatalf("empty CIDR in %v", n)
		}
	}
}

// TestLocalInterfaceMACsFrom proves the own-address -> MAC map: IPv4 only, MAC
// canonicalised to lower case, loopback and interfaces without a usable unicast
// 48-bit address (tunnel, macOS placeholder, group, all-zero, IPoIB) dropped,
// and a shared IP resolved to the lowest interface name whatever the input
// order.
func TestLocalInterfaceMACsFrom(t *testing.T) {
	t.Parallel()
	views := []ifaceView{
		{name: "wlan0", flags: net.FlagUp | net.FlagBroadcast, hw: hwAddr(t, "3c:22:fb:12:34:56"),
			addrs: []*net.IPNet{ifAddr(t, "192.168.1.30/24"), ifAddr(t, "fe80::1/64")}},
		{name: "eth0", flags: net.FlagUp | net.FlagBroadcast, hw: hwAddr(t, "00:1A:2B:3C:4D:5E"),
			addrs: []*net.IPNet{ifAddr(t, "192.0.2.5/24"), ifAddr(t, "192.0.2.6/24")}},
		{name: "lo", flags: net.FlagUp | net.FlagLoopback, addrs: []*net.IPNet{ifAddr(t, "127.0.0.1/8")}},
		{name: "tun0", flags: net.FlagUp | net.FlagPointToPoint, addrs: []*net.IPNet{ifAddr(t, "10.8.0.2/24")}},
		{name: "en0", flags: net.FlagUp | net.FlagBroadcast, hw: hwAddr(t, "02:00:00:00:00:00"),
			addrs: []*net.IPNet{ifAddr(t, "198.51.100.7/24")}},
		{name: "grp0", flags: net.FlagUp | net.FlagBroadcast, hw: hwAddr(t, "01:00:5e:00:00:01"),
			addrs: []*net.IPNet{ifAddr(t, "198.51.100.8/24")}},
		{name: "zero0", flags: net.FlagUp | net.FlagBroadcast, hw: hwAddr(t, "00:00:00:00:00:00"),
			addrs: []*net.IPNet{ifAddr(t, "198.51.100.9/24")}},
		{name: "ib0", flags: net.FlagUp | net.FlagBroadcast,
			hw:    hwAddr(t, "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01"),
			addrs: []*net.IPNet{ifAddr(t, "198.51.100.10/24")}},
		{name: "br1", flags: net.FlagUp | net.FlagBroadcast, hw: hwAddr(t, "aa:bb:cc:00:00:02"),
			addrs: []*net.IPNet{ifAddr(t, "203.0.113.9/24")}},
		{name: "br0", flags: net.FlagUp | net.FlagBroadcast, hw: hwAddr(t, "aa:bb:cc:00:00:01"),
			addrs: []*net.IPNet{ifAddr(t, "203.0.113.9/24")}},
	}
	got := localInterfaceMACsFrom(views)
	want := map[string]string{
		"192.168.1.30": "3c:22:fb:12:34:56",
		"192.0.2.5":    "00:1a:2b:3c:4d:5e",
		"192.0.2.6":    "00:1a:2b:3c:4d:5e",
		"203.0.113.9":  "aa:bb:cc:00:00:01",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("localInterfaceMACsFrom = %v, want %v", got, want)
	}
	if empty := localInterfaceMACsFrom(nil); empty == nil || len(empty) != 0 {
		t.Fatalf("localInterfaceMACsFrom(nil) = %#v, want a non-nil empty map", empty)
	}
}

// TestLocalInterfaceMACsHost smoke-tests the host path: a non-nil map whose keys
// are non-loopback IPv4 addresses and whose values are canonical MACs.
func TestLocalInterfaceMACsHost(t *testing.T) {
	t.Parallel()
	got := LocalInterfaceMACs()
	if got == nil {
		t.Fatal("LocalInterfaceMACs returned nil, want a non-nil map")
	}
	for ip, mac := range got {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() {
			t.Errorf("key %q is not an IPv4 address", ip)
			continue
		}
		if a.IsLoopback() {
			t.Errorf("key %q is a loopback address", ip)
		}
		if norm, ok := normalizeMAC(mac); !ok || norm != mac {
			t.Errorf("value %q for %s is not a canonical MAC (normalizeMAC = %q, %v)", mac, ip, norm, ok)
		}
	}
}

// TestLocalLANNetworksReport proves the single-/24 fallback is told apart from a
// real enumeration, both when listing fails and when it finds nothing usable.
func TestLocalLANNetworksReport(t *testing.T) {
	prevList, prevFallback := listIfaceViews, fallback
	t.Cleanup(func() { listIfaceViews, fallback = prevList, prevFallback })
	fallback = func() []string { return []string{"192.168.7.0/24"} }

	eth0 := ifaceView{name: "eth0", flags: net.FlagUp | net.FlagBroadcast, addrs: []*net.IPNet{ifAddr(t, "192.0.2.5/24")}}
	for _, tc := range []struct {
		name     string
		views    []ifaceView
		err      error
		want     []string
		fellBack bool
	}{
		{"listed", []ifaceView{eth0}, nil, []string{"192.0.2.0/24"}, false},
		{"listing failed", nil, errors.New("denied"), []string{"192.168.7.0/24"}, true},
		{"nothing usable", nil, nil, []string{"192.168.7.0/24"}, true},
	} {
		listIfaceViews = func() ([]ifaceView, error) { return tc.views, tc.err }
		got, fellBack := LocalLANNetworksReport()
		if !reflect.DeepEqual(got, tc.want) || fellBack != tc.fellBack {
			t.Errorf("%s: = %v, %t, want %v, %t", tc.name, got, fellBack, tc.want, tc.fellBack)
		}
		if plain := LocalLANNetworks(); !reflect.DeepEqual(plain, tc.want) {
			t.Errorf("%s: LocalLANNetworks = %v, want %v", tc.name, plain, tc.want)
		}
	}
}

// TestPhysicalInterfacesFrom: the exclusions of the LAN listing, but an
// interface without an IPv4 address, without any address or without a carrier, stays in.
func TestPhysicalInterfacesFrom(t *testing.T) {
	t.Parallel()
	up := net.FlagUp | net.FlagBroadcast
	views := []ifaceView{
		{name: "eth1.20", index: 5, flags: up, hw: hwAddr(t, "00:00:5e:00:53:03"), addrs: []*net.IPNet{ifAddr(t, "fe80::3/64")}},
		{name: "eth1", index: 3, flags: up | net.FlagRunning, hw: hwAddr(t, "00:00:5e:00:53:02")},
		{name: "eth0", index: 2, flags: up, hw: hwAddr(t, "00:00:5e:00:53:01"),
			addrs: []*net.IPNet{ifAddr(t, "192.0.2.5/24"), ifAddr(t, "fe80::1/64")}},
		{name: "lo", index: 1, flags: net.FlagUp | net.FlagLoopback, addrs: []*net.IPNet{ifAddr(t, "127.0.0.1/8")}},
		{name: "eth2", index: 4, flags: net.FlagBroadcast, hw: hwAddr(t, "00:00:5e:00:53:04")},
		{name: "wwan0", index: 6, flags: up | net.FlagPointToPoint, addrs: []*net.IPNet{ifAddr(t, "192.0.2.77/32")}},
		{name: "docker0", index: 7, flags: up, hw: hwAddr(t, "00:00:5e:00:53:05"), addrs: []*net.IPNet{ifAddr(t, "172.17.0.1/16")}},
	}
	want := []Interface{
		{Name: "eth0", Index: 2, MAC: hwAddr(t, "00:00:5e:00:53:01"),
			Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.5/24"), netip.MustParsePrefix("fe80::1/64")}},
		{Name: "eth1", Index: 3, Running: true, MAC: hwAddr(t, "00:00:5e:00:53:02")},
		{Name: "eth1.20", Index: 5, MAC: hwAddr(t, "00:00:5e:00:53:03"), Addrs: []netip.Prefix{netip.MustParsePrefix("fe80::3/64")}},
	}
	if got := physicalInterfacesFrom(views); !reflect.DeepEqual(got, want) {
		t.Fatalf("physicalInterfacesFrom = %v, want %v", got, want)
	}
}

// Not parallel: it replaces listIfaceViews.
func TestPhysicalInterfacesError(t *testing.T) {
	old := listIfaceViews
	t.Cleanup(func() { listIfaceViews = old })
	listIfaceViews = func() ([]ifaceView, error) { return nil, errors.New("no list") }
	if got, err := PhysicalInterfaces(); err == nil || got != nil {
		t.Fatalf("PhysicalInterfaces = %v, %v; want an error", got, err)
	}
}
