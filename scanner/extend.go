// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/59k-ai/cysec-scanner/internal/fingerprint"
	"github.com/59k-ai/cysec-scanner/internal/portscan"
	"github.com/59k-ai/cysec-scanner/internal/scope"
	"github.com/59k-ai/cysec-scanner/payload"
)

// Errors a stage gets from the ScanContext methods below, matched via errors.Is.
var (
	// ErrOutsideScope refuses an address outside ScanContext.Scope.
	ErrOutsideScope = errors.New("scanner: address outside the approved scope")
	// ErrAssetExists refuses a second asset with a known ExternalID or a known
	// primary IP address.
	ErrAssetExists = errors.New("scanner: asset already recorded")
	// ErrAssetNotFound reports an ExternalID no recorded asset has.
	ErrAssetNotFound = errors.New("scanner: no such asset")
)

// StageReplacements swaps built-in stages for a consumer's own. A nil field
// keeps the built-in stage. A replacement runs at the same position and under
// the same progress name ("discovery", "port", "fingerprint"), and only after
// the scope guard has accepted the scope.
//
// A replacement gets none of the Config values of the stage it replaces
// (Timing, Ports, ProbeFragile): the consumer already has them. A stage that
// opens its own connections must keep to ScanContext.Scope.
//
// A Port replacement that does not call the built-in port stage must mark the
// assets it did not finish itself ("port_scan" evidence): an asset without that
// key reads as fully scanned.
//
// With Config.L2 the recorded assets include hosts outside Scope. A Port
// replacement asks ScanContext.PortTarget where to connect for each asset, and
// calls RecordOpenPorts for each it finished, also without a port. An IPv6 host
// that L2 discovery found is reported as not scanned if the replacement says
// nothing about it.
type StageReplacements struct {
	Discovery   Stage
	Port        Stage
	Fingerprint Stage
}

// OpenPort is one open TCP port that a tool other than the built-in port stage
// found.
type OpenPort struct {
	// Port is the TCP port number.
	Port int
	// Service is what the tool knows about the service; the zero value is valid.
	// Its Port may stay 0 and its Protocol empty, otherwise they must be Port
	// and "tcp". An empty ServiceName or ExposureLevel gets the built-in
	// default. A tool that names a product should also set
	// ServiceIdentitySource, or the identity is labelled as our own light parse.
	Service payload.ServiceItem
	// Banner is the text the service sent, if any. It is treated as untrusted
	// (control characters removed, length capped), feeds the classifier and the
	// fingerprint stage, and never reaches the payload.
	Banner string
}

// Scope returns a copy of the prefixes the scope guard approved for this run,
// canonical and de-duplicated. It is never nil; empty means nothing may be
// scanned. An address the caller wants excluded is one its Config.CIDRs leave
// out, so it is outside these prefixes too.
func (sc *ScanContext) Scope() []string {
	return append([]string{}, sc.approvedText...)
}

// AddAsset records an asset the consumer discovered. It returns ErrOutsideScope
// when the IP address or any alias address is outside Scope, or is not a plain
// IP address. It returns ErrAssetExists when a recorded asset has the same
// ExternalID or the same IPAddress, compared in canonical form, so one host
// cannot be recorded under two ids. An asset that L2Config excludes counts as
// outside Scope. Aliases do not count, and neither does an
// IPv6 link-local address: two devices on two links may both have it, so there
// only the ExternalID decides. A refused asset leaves no trace.
//
// An asset without any address is accepted: a device seen only on layer 2 has
// none, and nothing can connect to it. The asset is copied in depth, so later
// writes to a do not reach the record. An IPv4-mapped IPv6 address is recorded
// in its IPv4 form. Safe for concurrent stages.
func (sc *ScanContext) AddAsset(a payload.AssetItem) error {
	if a.ExternalID == "" {
		return errors.New("scanner: asset has no external id")
	}
	if a.IPAddress != nil {
		ip, err := sc.approvedAddress(*a.IPAddress)
		if err != nil {
			return fmt.Errorf("asset %q: %w", a.ExternalID, err)
		}
		a.IPAddress = nil
		if ip != "" {
			a.IPAddress = &ip
		}
	}
	aliases := make([]payload.NetworkAliasItem, 0, len(a.NetworkAliases))
	for _, al := range a.NetworkAliases {
		ip, err := sc.approvedAddress(al.Address)
		if err != nil {
			return fmt.Errorf("asset %q, alias: %w", a.ExternalID, err)
		}
		aliases = append(aliases, payload.NetworkAliasItem{Hostname: al.Hostname, Address: ip})
	}
	a.NetworkAliases = aliases
	if !sc.st.AddAssetIfNew(a) {
		if sc.st.Excluded(a) {
			return fmt.Errorf("asset %q: %w: it is excluded", a.ExternalID, ErrOutsideScope)
		}
		return fmt.Errorf("%w: external id %q or its address", ErrAssetExists, a.ExternalID)
	}
	return nil
}

// approvedAddress returns s in canonical form when it lies in the approved
// scope. "" means no address and passes.
func (sc *ScanContext) approvedAddress(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !sc.inScope(addr) {
		return "", fmt.Errorf("%w: %q", ErrOutsideScope, s)
	}
	return addr.Unmap().String(), nil
}

// PortTarget returns the address a port stage connects to for a recorded asset,
// or the port_scan_reason why it must not connect to it; one of them is empty.
// The built-in stage follows the same answer. The address is the asset's own if
// it is in Scope. For an IPv6 host that L2 discovery found on the link it can be
// outside Scope, and has a zone if it is link-local: fe80::1%eth0. Both are empty
// for an unknown externalID.
func (sc *ScanContext) PortTarget(externalID string) (dialAddress, skipReason string) {
	a, ok := sc.st.Asset(externalID)
	if !ok {
		return "", ""
	}
	return portscan.Target(sc.st, a, sc.inScope)
}

// inScope reports whether addr lies in the prefixes the guard approved.
func (sc *ScanContext) inScope(addr netip.Addr) bool {
	return scope.Contains(sc.approved, addr)
}

// RecordOpenPorts runs the built-in classifier on ports another tool found on a
// recorded asset, so asset_type, security_flags and the evidence are the same
// as if the built-in port stage had found them. Calling it again for the same
// asset merges: ports are united, and the verdict and security flags are
// recomputed over all of them, never duplicated. For a port already recorded,
// empty fields are filled in, and a service identity that names its source
// replaces one that does not; use UpdateAsset for any other preference.
//
// It returns ErrAssetNotFound for an unknown externalID. It returns
// ErrOutsideScope for an asset that PortTarget gives a skip reason for: one
// without an address, outside Scope, or with an address in Scope that was seen
// only in another VLAN, where the ports would be those of another machine. An
// error means nothing was recorded. An empty list says that the asset was scanned
// and has no open port; it changes nothing else. It does not touch
// the port_scan evidence keys: the caller knows whether its scan was complete.
// Banners recorded after the fingerprint stage are classified but no longer
// matched against its database. Safe for concurrent stages.
func (sc *ScanContext) RecordOpenPorts(externalID string, ports []OpenPort) error {
	found := make([]portscan.Found, 0, len(ports))
	for _, p := range ports {
		s := p.Service
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("scanner: asset %q: invalid port %d", externalID, p.Port)
		}
		if s.Port != 0 && s.Port != p.Port {
			return fmt.Errorf("scanner: asset %q: port %d carries a service for port %d", externalID, p.Port, s.Port)
		}
		if s.Protocol != "" && s.Protocol != "tcp" {
			return fmt.Errorf("scanner: asset %q: port %d: protocol %q is not tcp", externalID, p.Port, s.Protocol)
		}
		s.Port = p.Port
		found = append(found, portscan.Found{Service: s, Banner: p.Banner})
	}
	dial, skip := sc.st.PortTarget(externalID)
	known, err := portscan.Record(sc.st, externalID, found, func(a *payload.AssetItem) error {
		if skip != "" { // the address may lead to another machine
			return fmt.Errorf("asset %q: %w: %s", externalID, ErrOutsideScope, skip)
		}
		if dial != "" { // this engine saw the host on the link
			return nil
		}
		if a.IPAddress == nil || *a.IPAddress == "" {
			return fmt.Errorf("asset %q: %w: no address", externalID, ErrOutsideScope)
		}
		if _, err := sc.approvedAddress(*a.IPAddress); err != nil {
			return fmt.Errorf("asset %q: %w", externalID, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !known {
		return fmt.Errorf("%w: %q", ErrAssetNotFound, externalID)
	}
	sc.st.SetPortScanned(externalID)
	return nil
}

// IsFragile reports whether a is gear that intrusive probing (service or OS
// detection) should leave alone: a printer, IoT or network device, or one whose
// MAC vendor makes them. It is the engine's own gate without the
// Config.ProbeFragile override, which the caller applies itself.
func IsFragile(a payload.AssetItem) bool { return fingerprint.IsFragile(a) }

// LocalNetworks returns the networks an empty Config.CIDRs resolves to.
// fellBack is true when they are not a real enumeration: the interfaces could
// not be listed, or none carries a usable IPv4 network, and cidrs is at most the
// /24 around the primary address, so other attached networks may be missing.
func LocalNetworks() (cidrs []string, fellBack bool) { return localNetworks() }
