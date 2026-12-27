// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/59k-ai/cysec-scanner/payload"
)

func TestExclusion(t *testing.T) {
	asset := func(id, ip, mac string, aliases ...string) payload.AssetItem {
		a := payload.AssetItem{ExternalID: id}
		if ip != "" {
			a.IPAddress = &ip
		}
		if mac != "" {
			a.MACAddress = &mac
		}
		for _, al := range aliases {
			a.NetworkAliases = append(a.NetworkAliases, payload.NetworkAliasItem{Address: al})
		}
		return a
	}
	selfReported := asset("ip:10.1.0.6", "10.1.0.6", nthMAC(1))
	selfReported.Classification = &payload.ClassificationEvidence{Evidence: map[string]string{evidenceMACSource: macSelfReported}}
	x := NewExclusion(Options{
		ExcludeMACs:     []string{nthMAC(1)},
		ExcludePrefixes: []netip.Prefix{netip.MustParsePrefix("10.1.0.9/32"), netip.MustParsePrefix("fd00::/64")},
	})
	for name, tc := range map[string]struct {
		a    payload.AssetItem
		want bool
	}{
		"MAC":               {asset("x", "10.1.0.1", nthMAC(1)), true},
		"MAC in the id":     {asset("mac:"+nthMAC(1), "", ""), true},
		"self-reported MAC": {selfReported, true},
		"address":           {asset("x", "10.1.0.9", nthMAC(2)), true},
		"mapped address":    {asset("x", "::ffff:10.1.0.9", ""), true},
		"alias":             {asset("x", "10.1.0.2", nthMAC(2), "fd00::7"), true},
		"other":             {asset("x", "10.1.0.2", nthMAC(2), "fd01::7"), false},
		"nothing known":     {asset("x", "", ""), false},
	} {
		if got := x.Asset(tc.a); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}

	tab := NewTable()
	tab.Add(Sighting{MAC: nthMAC(1), Source: "arp", Addrs: addrs("10.1.0.3")})
	tab.Add(Sighting{MAC: nthMAC(1), Source: "netbios", Unconfirmed: netip.MustParseAddr("10.1.0.4")}) // maybe forwarded
	tab.Add(Sighting{MAC: nthMAC(2), Source: "arp", Addrs: addrs("10.1.0.5", "10.1.0.9")})
	got := x.HeldBy(tab, []payload.AssetItem{
		asset("a", "10.1.0.3", ""), asset("b", "10.1.0.3", nthMAC(3)), asset("c", "10.1.0.4", ""), asset("d", "10.1.0.5", ""), asset("e", "", ""),
	})
	if !slices.Equal(got, []string{"a"}) {
		t.Errorf("HeldBy = %v, want a", got)
	}
}
