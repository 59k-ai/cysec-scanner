// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/59k-ai/cysec-scanner/internal/scope"
	"github.com/59k-ai/cysec-scanner/payload"
)

// CheckPrefix returns an error for an excluded prefix whose meaning is not clear:
// one that mixes IPv4-mapped and other IPv6 addresses.
func CheckPrefix(p netip.Prefix) error {
	if _, ok := plainPrefix(p); !ok {
		return errors.New("not one IPv4 or IPv6 range")
	}
	return nil
}

// CheckMAC returns an error unless s is the MAC of one station.
func CheckMAC(s string) error {
	if _, ok := canonicalMAC(s); !ok {
		return errors.New("not the MAC address of a device")
	}
	return nil
}

// Exclusion applies the exclusions of Options to assets that something other
// than this package found, such as the sweep.
//
// It is narrower than what Merge does with a device seen only here: an excluded
// address excludes the asset that has it, not the others with the same MAC.
// Otherwise an excluded address on a router would take in-scope hosts out of the
// scan, and a device could do that to itself by claiming one.
type Exclusion struct{ x exclusions }

// NewExclusion reads the exclusions of o.
func NewExclusion(o Options) Exclusion { return Exclusion{readExclusions(o)} }

// HasMACs reports whether a MAC is excluded, so that an asset without one may
// still turn out to be excluded.
func (e Exclusion) HasMACs() bool { return len(e.x.macs) > 0 }

// Addr reports whether a is excluded.
func (e Exclusion) Addr(a netip.Addr) bool { return scope.Contains(e.x.prefixes, plain(a)) }

// Asset reports whether a has an excluded MAC, also one it only reported about
// itself, or an excluded address or alias.
func (e Exclusion) Asset(a payload.AssetItem) bool {
	if e.x.macs[assetMAC(a)] {
		return true
	}
	if a.MACAddress != nil {
		if mac, ok := canonicalMAC(*a.MACAddress); ok && e.x.macs[mac] {
			return true
		}
	}
	return e.Addr(assetAddr(a)) || slices.ContainsFunc(a.NetworkAliases, func(al payload.NetworkAliasItem) bool {
		ip, err := netip.ParseAddr(al.Address)
		return err == nil && e.Addr(ip)
	})
}

// HeldBy returns the external_id of each asset without a proven MAC whose address
// an excluded MAC claims in t.
func (e Exclusion) HeldBy(t *Table, assets []payload.AssetItem) []string {
	if !e.HasMACs() {
		return nil
	}
	held := map[netip.Addr]bool{}
	t.mu.Lock()
	for mac := range e.x.macs {
		if entry := t.macs[mac]; entry != nil {
			for a := range entry.addrs {
				held[a] = true
			}
		}
	}
	t.mu.Unlock()
	var out []string
	for _, a := range assets {
		if assetMAC(a) == "" && held[assetAddr(a)] {
			out = append(out, a.ExternalID)
		}
	}
	return out
}
