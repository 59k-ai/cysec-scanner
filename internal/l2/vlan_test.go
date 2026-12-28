// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/59k-ai/cysec-scanner/payload"
)

// TestVLANSeenOnSubInterfaceAndParent: the parent hears a frame with its tag,
// and the VLAN interface hears the same frame without.
func TestVLANSeenOnSubInterfaceAndParent(t *testing.T) {
	for name, both := range map[string]bool{"both": true, "VLAN interface only": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0(), nic("eth0.20", ownMAC, "172.16.20.5/24"), nic("eth1", ownMAC2))
				f.host.links[0].Index, f.host.links[1].Index, f.host.links[2].Index = 2, 3, 4
				f.host.vlans = map[int]int{3: 20}
				f.neighbour = []neighbour{{iface: 3, mac: nthMAC(1), addr: netip.MustParseAddr("fe80::1")}}
				tab := NewTable()
				s := start(t.Context(), Options{Listen: time.Minute}, tab, f.system())
				frame := announce(nthMAC(1), "172.16.20.7")
				if both {
					f.links["eth0"].in <- taggedFrame{20, frame}
				}
				f.links["eth0.20"].in <- frame
				// Really in two networks: tagged on one, untagged on another.
				f.links["eth0"].in <- taggedFrame{20, announce(nthMAC(2), "172.16.20.8")}
				f.links["eth1"].in <- announce(nthMAC(2), "172.16.30.8")
				// A tag inside the VLAN does not change which VLAN it is.
				f.links["eth0.20"].in <- tag(announce(nthMAC(3), "172.16.40.9"), 0x81000005)
				// But its sender is in the inner network, not on our link.
				f.links["eth0.20"].in <- tag(announce(nthMAC(4), "172.16.20.9"), 0x81000005)
				s.WaitWindow(t.Context())
				s.Stop()

				got := map[string]Change{}
				for _, c := range mergeAll(tab, MergeInput{Scope: []netip.Prefix{netip.MustParsePrefix("172.16.20.0/24")}}) {
					got[c.Asset.ExternalID] = c
				}
				for id, want := range map[string]string{nthMAC(1): "20", nthMAC(2): "", nthMAC(3): "20"} {
					c := got["mac:"+id]
					if c.Asset.Classification == nil || c.Asset.Classification.Evidence[evidenceVLAN] != want {
						t.Errorf("%s: %+v, want VLAN %q", id, c.Asset.Classification, want)
					}
				}
				if c := got["mac:"+nthMAC(4)]; c.SkipReason != payload.PortScanReasonForeignRange {
					t.Errorf("host behind an inner tag = %+v", c)
				}
				// It is on a link of ours, so it is scanned like any other host.
				if c := got["mac:"+nthMAC(1)]; c.SkipReason != "" || c.Asset.IPAddress == nil || *c.Asset.IPAddress != "172.16.20.7" {
					t.Errorf("host in our VLAN = %+v", c)
				}
			})
		})
	}
}
