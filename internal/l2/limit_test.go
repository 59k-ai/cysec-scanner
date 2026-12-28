// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/59k-ai/cysec-scanner/payload"
)

// mergeAll is Merge without its limits.
func mergeAll(t *Table, in MergeInput) []Change {
	c, _ := merge(t, in, math.MaxInt, math.MaxInt)
	return c
}

func newIDs(cs []Change) []string {
	var out []string
	for _, c := range cs {
		if c.Existing == "" {
			out = append(out, c.Asset.ExternalID)
		}
	}
	return out
}

func TestLimitKeepsTheLikelyDevices(t *testing.T) {
	tab := tableOf(
		seen(nthMAC(90), "stp", ""), // seen first
		seen(nthMAC(1), "stp", "", on("eth1")),
		seen(nthMAC(2), "stp", "", on("eth2")),
		// One device with many addresses in the scope has one asset for each.
		seen(nthMAC(3), "arp", "192.168.10.61 192.168.10.62 192.168.10.63"),
		seen(nthMAC(80), "arp", "172.16.5.4", probed),
		seen(nthMAC(70), "arp", inScope),
	)
	in := MergeInput{Scope: prefixes("192.168.10.0/24"), Assets: []payload.AssetItem{known("swept", "192.168.10.99", nthMAC(50))}}
	tab.Add(seen(nthMAC(50), "arp", "192.168.10.99")) // never counts
	id := func(n int) string { return "mac:" + nthMAC(n) }
	order := []string{id(3), id(80), id(70), id(90), id(1), id(2), "ip:192.168.10.62", "ip:192.168.10.63"}
	lost := [][]string{{"eth0", "eth1", "eth2"}, {"eth0", "eth1", "eth2"}, {"eth0", "eth1", "eth2"}, {"eth0", "eth1", "eth2"}, {"eth0", "eth1", "eth2"}, {"eth0", "eth2"}, {"eth0"}, {"eth0"}, nil}
	for n := range len(order) + 1 {
		got, full := merge(tab, in, n, math.MaxInt)
		want := slices.Sorted(slices.Values(order[:n]))
		if !slices.Equal(newIDs(got), want) || !slices.Equal(full, lost[n]) {
			t.Errorf("limit %d: %v, lost on %v, want %v and %v", n, newIDs(got), full, want, lost[n])
		}
		if !slices.ContainsFunc(got, func(c Change) bool { return c.Existing == "swept" }) {
			t.Errorf("limit %d: the swept asset lost its evidence", n)
		}
	}
}

func TestLimitCoversTheRun(t *testing.T) {
	tab := tableOf(seen(nthMAC(1), "arp", foreign), seen(nthMAC(2), "stp", ""))
	for used, want := range map[int]int{0: 2, maxNewAssets - 1: 1, maxNewAssets: 0, maxNewAssets + 1: 0} {
		if got, full := Merge(tab, MergeInput{NewAssets: used}); len(got) != want || (len(full) == 0) != (want == 2) {
			t.Errorf("%d used: %d new, lost on %v", used, len(got), full)
		}
	}
	tab.Add(seen(nthMAC(1), "ndp", "fd00::1"))
	for used, want := range map[int]int{0: 1, maxNewAliases: 0, maxNewAliases + 1: 0} {
		got, full := Merge(tab, MergeInput{NewAliases: used})
		if len(got[0].Asset.NetworkAliases) != want || (len(full) == 0) != (want == 1) {
			t.Errorf("%d aliases used: %v, lost on %v", used, got[0].Asset.NetworkAliases, full)
		}
	}
}

// TestAliasLimitIsShared: every device gets its first alias before one gets a
// second.
func TestAliasLimitIsShared(t *testing.T) {
	many := []string{}
	for i := range 20 {
		many = append(many, fmt.Sprintf("fd00::1:%x", i+1))
	}
	tab := tableOf(
		seen(nthMAC(1), "ndp", strings.Join(many, " ")),
		seen(nthMAC(2), "ndp", "fd00::2:1 fd00::2:2 fd00::2:3", on("eth1")),
		seen(hostMAC, "ndp", "fd00::3:1", on("eth2")),
	)
	inventoried := []payload.AssetItem{known("mac:"+hostMAC, inScope, hostMAC)}
	in := MergeInput{Assets: inventoried}
	got, full := merge(tab, in, math.MaxInt, 5)
	count := map[string]int{}
	for _, c := range got {
		count[c.Existing+c.Asset.ExternalID] = len(c.Asset.NetworkAliases)
	}
	if count[inventoried[0].ExternalID] != 1 || count["mac:"+nthMAC(1)] != 2 || count["mac:"+nthMAC(2)] != 2 || !slices.Equal(full, []string{"eth0"}) {
		t.Errorf("aliases %v, lost on %v", count, full)
	}
	// A change that says nothing any more is none.
	in.Assets = apply(in.Assets, got)
	if got, _ := merge(tab, in, math.MaxInt, 0); len(got) != 0 {
		t.Errorf("without room: %s", showAll(got))
	}
}

func TestExcludedIPv4StopsIPv6Scan(t *testing.T) {
	host := []Sighting{seen(hostMAC, "ndp", "fe80::9 fd00::9")}
	for name, tc := range map[string]struct {
		exclude []netip.Prefix
		scope   string
		late    bool
		dial    string
		skip    string
	}{
		"nothing excluded":     {nil, inScope + "/24", false, "fe80::9%eth0", ""},
		"IPv6 excluded":        {prefixes("fd77::/64"), inScope + "/24", false, "fe80::9%eth0", ""},
		"all IPv6 but it":      {prefixes("fd00:1::/32", "2001:db8::/32"), inScope + "/24", false, "fe80::9%eth0", ""},
		"IPv4 excluded":        {prefixes("192.168.10.9/32"), inScope + "/24", false, "", "foreign_range"},
		"mapped IPv4 excluded": {prefixes("::ffff:192.168.10.9/128"), inScope + "/24", false, "", "foreign_range"},
		"both":                 {prefixes("fd77::/64", "192.168.10.9/32"), inScope + "/24", false, "", "foreign_range"},
		"late":                 {prefixes("192.168.10.9/32"), inScope + "/24", true, "", "foreign_range"},
		"IPv6 in the scope":    {prefixes("192.168.10.9/32"), "fd00::/64", false, "", "foreign_range"},
	} {
		got := mergeAll(tableOf(host...), MergeInput{Scope: []netip.Prefix{netip.MustParsePrefix(tc.scope).Masked()}, ExcludePrefixes: tc.exclude, Late: tc.late})
		if len(got) != 1 || got[0].DialAddr != tc.dial || got[0].SkipReason != tc.skip {
			t.Errorf("%s: %s", name, showAll(got))
		}
	}
	// An address in the scope shows that it is not the excluded one.
	got := mergeAll(tableOf(append(host, seen(hostMAC, "arp", inScope))...), MergeInput{Scope: prefixes("192.168.10.0/24"), ExcludePrefixes: prefixes("192.168.10.9/32")})
	if len(got) != 1 || got[0].SkipReason != "" || *got[0].Asset.IPAddress != inScope {
		t.Errorf("host with another IPv4 address: %s", showAll(got))
	}
}

func TestCoverageWithTableFull(t *testing.T) {
	for in, want := range map[Coverage]Coverage{
		full("a"):                                                       partial("a", "table_full"),
		partial("a", "arp_budget"):                                      partial("a", "table_full"),
		partial("a", "echo_excluded"):                                   partial("a", "table_full"),
		partial("a", "platform_limited"):                                partial("a", "table_full"),
		partial("a", "table_full"):                                      partial("a", "table_full"),
		partial("a", "frames_dropped"):                                  partial("a", "frames_dropped"),
		partial("a", "stopped_early"):                                   partial("a", "stopped_early"),
		partial("a", "no_carrier"):                                      partial("a", "no_carrier"),
		partial("a", "socket_error"):                                    partial("a", "socket_error"),
		{Interface: "a", Level: "unavailable", Reason: "no_permission"}: {Interface: "a", Level: "unavailable", Reason: "no_permission"},
	} {
		if got := in.TableFull(); got != want {
			t.Errorf("%+v becomes %+v", in, got)
		}
	}
}
