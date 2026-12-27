// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package scanstate holds the in-progress v5 payload that scan stages
// contribute to as the pipeline runs.
//
// It is the accumulator seam (Phase-3 discretion decision): the discovery stage
// writes discovered assets here, later scanning stages (port, fingerprint)
// enrich the same accumulator, and main.go snapshots it after the pipeline to
// marshal the wire payload. The pipeline control-flow package is left untouched
// — stage closures built in main.go capture a *ScanState — so the existing
// order/cancel/gating tests pass verbatim (ENG-01).
//
// The sweep is concurrent, so every mutation is guarded by a mutex (the race
// detector gate is the proof this holds).
package scanstate

import (
	"maps"
	"net/netip"
	"slices"
	"sync"

	"github.com/59k-ai/cysec-scanner/payload"
)

// ScanState is the shared, thread-safe accumulator for the in-progress payload.
type ScanState struct {
	mu sync.Mutex
	pl payload.Payload
	// serviceBanners is an OFF-WIRE side-channel keyed by asset external_id,
	// holding the text banners the port stage captured per open port. The
	// fingerprint stage reads it to match an already-captured banner without
	// re-dialing. It is internal state only and is NEVER serialized into the
	// payload (raw banners stay off the wire — size + privacy).
	serviceBanners map[string]map[int]string
	// portTargets is OFF-WIRE state keyed by asset external_id: where the port
	// stage connects for an asset, or why it does not. See SetPortTarget.
	portTargets map[string]portTarget
	// portScanned is OFF-WIRE state: the assets whose ports were probed. See
	// SetPortScanned.
	portScanned map[string]bool
	// exclude reports an asset that must not be recorded, or is nil. See
	// SetExclude.
	exclude func(payload.AssetItem) bool
	// removed holds the ids of removed assets: neither an asset nor a row with one
	// is recorded any more.
	removed map[string]bool
	// refused holds the ids of assets that were only refused. Rows with one are
	// dropped until a valid asset with that id is added; those dropped before that
	// are not brought back.
	refused map[string]bool
	// obs is the optional live-progress observer (set once before stages run).
	obs *Observer
}

// portTarget is one SetPortTarget record.
type portTarget struct{ dialAddress, skipReason string }

// Observer receives live accumulator activity for opt-in detailed progress
// (D-05). Every func is optional; a nil Observer or nil func is a no-op. All
// callbacks run WITHOUT the ScanState lock held, so they may call back into
// ScanState, and OnAsset always receives an isolated copy.
type Observer struct {
	OnAsset    func(payload.AssetItem)
	OnProgress func(stage string, done, total int)
	OnHostSeen func(ip string)
	OnLog      func(level, msg string)
}

// SetObserver installs o as the live-progress observer. Call it once before any
// stage runs; nil disables observation.
func (s *ScanState) SetObserver(o *Observer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs = o
}

// observer returns the installed observer under lock.
func (s *ScanState) observer() *Observer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.obs
}

// ReportProgress forwards a per-stage done/total count to the observer.
func (s *ScanState) ReportProgress(stage string, done, total int) {
	if o := s.observer(); o != nil && o.OnProgress != nil {
		o.OnProgress(stage, done, total)
	}
}

// ReportHostSeen forwards a responsive-host notification to the observer.
func (s *ScanState) ReportHostSeen(ip string) {
	if o := s.observer(); o != nil && o.OnHostSeen != nil {
		o.OnHostSeen(ip)
	}
}

// ReportLog forwards a log line to the observer.
func (s *ScanState) ReportLog(level, msg string) {
	if o := s.observer(); o != nil && o.OnLog != nil {
		o.OnLog(level, msg)
	}
}

// copyAsset returns a deep copy of a: the result shares no slice, map or pointer
// with the original.
func copyAsset(a payload.AssetItem) payload.AssetItem {
	if a.Services != nil {
		services := make([]payload.ServiceItem, len(a.Services))
		for i, s := range a.Services {
			services[i] = CopyService(s)
		}
		a.Services = services
	}
	if a.NetworkAliases != nil {
		a.NetworkAliases = append([]payload.NetworkAliasItem{}, a.NetworkAliases...)
	}
	a.IPAddress = clonePtr(a.IPAddress)
	a.MACAddress, a.MACVendor = clonePtr(a.MACAddress), clonePtr(a.MACVendor)
	a.OSGuess, a.OSGuessSource = clonePtr(a.OSGuess), clonePtr(a.OSGuessSource)
	a.OSGuessConfidence = clonePtr(a.OSGuessConfidence)
	a.OSBuild, a.UBR = clonePtr(a.OSBuild), clonePtr(a.UBR)
	if a.InstalledKbs != nil {
		a.InstalledKbs = &payload.InstalledKbs{Status: a.InstalledKbs.Status, Kbs: slices.Clone(a.InstalledKbs.Kbs)}
	}
	a.Classification = CopyClassification(a.Classification)
	return a
}

// clonePtr returns a pointer to a copy of *p, or nil.
func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// CopyService returns a deep copy of s.
func CopyService(s payload.ServiceItem) payload.ServiceItem {
	s.ServiceVersion, s.Product, s.CPE = clonePtr(s.ServiceVersion), clonePtr(s.Product), clonePtr(s.CPE)
	s.ServiceIdentitySource = clonePtr(s.ServiceIdentitySource)
	s.ServiceIdentityConfidence = clonePtr(s.ServiceIdentityConfidence)
	return s
}

// CopyClassification returns a deep copy of c; nil stays nil, for the
// classification and for each container in it.
func CopyClassification(c *payload.ClassificationEvidence) *payload.ClassificationEvidence {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Evidence = maps.Clone(c.Evidence)
	cp.SecurityFlags = slices.Clone(c.SecurityFlags)
	return &cp
}

// New returns a ScanState seeded with an empty-ish strict-valid payload (the
// given payload_type and collector_version; every required slice already an
// empty literal).
func New(payloadType, collectorVersion string) *ScanState {
	return &ScanState{
		pl:             payload.NewEmpty(payloadType, collectorVersion),
		serviceBanners: map[string]map[int]string{},
		portTargets:    map[string]portTarget{},
		portScanned:    map[string]bool{},
		removed:        map[string]bool{},
		refused:        map[string]bool{},
	}
}

// SetExclude installs a rule for assets that must leave no trace: one that
// matches is not added, and one that matches after an update is removed as by
// RemoveAssets, both without a call to OnAsset. Call it once before any stage runs. fn runs under
// the lock, so it must not call back into ScanState.
func (s *ScanState) SetExclude(fn func(payload.AssetItem) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exclude = fn
}

// Excluded reports whether the rule of SetExclude matches a, or an asset with its
// ExternalID was removed.
func (s *ScanState) Excluded(a payload.AssetItem) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.excluded(a)
}

func (s *ScanState) excluded(a payload.AssetItem) bool {
	return s.removed[a.ExternalID] || s.exclude != nil && s.exclude(a)
}

// refuse reports whether a must not be added. The rows that name it are then
// dropped too, unless the id belongs to a recorded asset. The id stays free: the
// same device may be added again with an allowed address.
func (s *ScanState) refuse(a payload.AssetItem) bool {
	if !s.excluded(a) {
		return false
	}
	if !slices.ContainsFunc(s.pl.Assets, func(b payload.AssetItem) bool { return b.ExternalID == a.ExternalID }) {
		s.refused[a.ExternalID] = true
	}
	return true
}

// dropsRows reports whether a row that names this asset must not be recorded.
func (s *ScanState) dropsRows(externalID string) bool {
	return s.removed[externalID] || s.refused[externalID]
}

// RemoveAssets removes the assets with these ids, and every row of the payload
// that names one. Later assets and rows with such an id are ignored.
func (s *ScanState) RemoveAssets(externalIDs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remove(externalIDs...)
}

// remove builds new slices, so that a snapshot handed out before keeps its
// content.
func (s *ScanState) remove(externalIDs ...string) {
	if len(externalIDs) == 0 {
		return
	}
	gone := map[string]bool{}
	for _, id := range externalIDs {
		gone[id], s.removed[id] = true, true
		delete(s.serviceBanners, id)
		delete(s.portTargets, id)
		delete(s.portScanned, id)
	}
	p := &s.pl
	p.Assets = without(p.Assets, gone, func(r payload.AssetItem) string { return r.ExternalID })
	p.ServiceExposures = without(p.ServiceExposures, gone, func(r payload.ServiceExposureItem) string { return r.AssetExternalID })
	p.Vulnerabilities = without(p.Vulnerabilities, gone, func(r payload.VulnerabilityItem) string { return r.AssetExternalID })
	p.ConfigurationChecks = without(p.ConfigurationChecks, gone, func(r payload.ConfigurationCheckItem) string { return r.AssetExternalID })
	p.SoftwareInventory = without(p.SoftwareInventory, gone, func(r payload.SoftwareInventoryItem) string { return r.AssetExternalID })
	p.MissingKbs = without(p.MissingKbs, gone, func(r payload.MissingKbItem) string { return r.AssetExternalID })
	p.TLSProbes = without(p.TLSProbes, gone, func(r payload.TLSProbeItem) string { return r.AssetExternalID })
}

// without returns the rows whose id is not in gone, in a new slice.
func without[T any](rows []T, gone map[string]bool, id func(T) string) []T {
	kept := make([]T, 0, len(rows))
	for _, r := range rows {
		if !gone[id(r)] {
			kept = append(kept, r)
		}
	}
	return kept
}

// AddAsset appends one discovered asset to the accumulated payload. Safe for
// concurrent callers.
func (s *ScanState) AddAsset(a payload.AssetItem) {
	s.mu.Lock()
	if s.refuse(a) {
		s.mu.Unlock()
		return
	}
	s.pl.Assets = append(s.pl.Assets, a)
	delete(s.refused, a.ExternalID)
	obs := s.obs
	var cp payload.AssetItem
	if obs != nil && obs.OnAsset != nil {
		cp = copyAsset(a)
	}
	s.mu.Unlock()
	if obs != nil && obs.OnAsset != nil {
		obs.OnAsset(cp)
	}
}

// AddAssetIfNew is AddAsset for an asset that may already be recorded: it
// reports false, and changes nothing, when an asset has the same ExternalID or
// the same primary address (see primaryAddress; aliases do not count). The check
// and the append are one step under the lock. The asset is copied. An excluded
// asset is refused the same way.
func (s *ScanState) AddAssetIfNew(a payload.AssetItem) bool {
	a = copyAsset(a)
	addr := primaryAddress(a)
	s.mu.Lock()
	if s.refuse(a) {
		s.mu.Unlock()
		return false
	}
	for i := range s.pl.Assets {
		known := &s.pl.Assets[i]
		if known.ExternalID == a.ExternalID || (addr.IsValid() && primaryAddress(*known) == addr) {
			s.mu.Unlock()
			return false
		}
	}
	s.pl.Assets = append(s.pl.Assets, a)
	delete(s.refused, a.ExternalID)
	obs := s.obs
	cp := copyAsset(a)
	s.mu.Unlock()
	if obs != nil && obs.OnAsset != nil {
		obs.OnAsset(cp)
	}
	return true
}

// primaryAddress returns the canonical IPAddress of a (IPv4-mapped IPv6 as IPv4)
// when it identifies one device in the whole scan, else the zero Addr. An IPv6
// link-local address does not: two devices on two links may both have it.
func primaryAddress(a payload.AssetItem) netip.Addr {
	if a.IPAddress == nil {
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(*a.IPAddress)
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if addr.Is6() && addr.IsLinkLocalUnicast() {
		return netip.Addr{}
	}
	return addr
}

// SetPortTarget tells the port stage how to treat one asset: a non-empty
// skipReason means it is not scanned and says why (a port_scan_reason value);
// otherwise a non-empty dialAddress is connected to instead of the asset's
// IPAddress. The last call wins; two empty strings restore the default.
//
// Only a stage of this engine that saw the host on the link itself may set a
// dial address outside the approved prefixes, for example a zoned link-local
// address. It is deliberately not reachable from the public ScanContext, so a
// consumer cannot widen its scope with it. As a second barrier the port stage
// refuses a public address outside the scope whoever set it. It cannot tell an
// excluded private address from any other one outside the prefixes, so the
// setting stage must leave excluded hosts out itself.
func (s *ScanState) SetPortTarget(externalID, dialAddress, skipReason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.portTargets[externalID] = portTarget{dialAddress, skipReason}
}

// PortTarget returns what SetPortTarget recorded for an asset, or two empty
// strings.
func (s *ScanState) PortTarget(externalID string) (dialAddress, skipReason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.portTargets[externalID]
	return t.dialAddress, t.skipReason
}

// SetPortScanned records that ports of an asset were probed, whatever was found.
func (s *ScanState) SetPortScanned(externalID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.portScanned[externalID] = true
}

// PortScanned reports whether SetPortScanned was called for an asset.
func (s *ScanState) PortScanned(externalID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.portScanned[externalID]
}

// AddSoftwareInventory appends one installed-software row to the accumulated
// payload's top-level software_inventory slice. It mirrors AddAsset exactly
// (mutex-guarded append) and is safe for concurrent callers. The later scanning
// stage that emits these rows is the single caller; its readers return facts and
// its merge point does the append through here (readers never call ScanState).
func (s *ScanState) AddSoftwareInventory(item payload.SoftwareInventoryItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropsRows(item.AssetExternalID) {
		return
	}
	s.pl.SoftwareInventory = append(s.pl.SoftwareInventory, item)
}

// AddMissingKb appends one missing-KB row to the accumulated payload's top-level
// missing_kbs slice. Mutex-guarded append, mirroring AddAsset.
func (s *ScanState) AddMissingKb(item payload.MissingKbItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropsRows(item.AssetExternalID) {
		return
	}
	s.pl.MissingKbs = append(s.pl.MissingKbs, item)
}

// AddConfigurationCheck appends one configuration-check row to the accumulated
// payload's top-level configuration_checks slice. Mutex-guarded append,
// mirroring AddAsset.
func (s *ScanState) AddConfigurationCheck(item payload.ConfigurationCheckItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropsRows(item.AssetExternalID) {
		return
	}
	s.pl.ConfigurationChecks = append(s.pl.ConfigurationChecks, item)
}

// AddIdentity appends one identity row to the accumulated payload's top-level
// identities slice. Mutex-guarded append, mirroring AddAsset.
func (s *ScanState) AddIdentity(item payload.IdentityItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pl.Identities = append(s.pl.Identities, item)
}

// AddPasswordPolicy appends one password-policy row to the accumulated payload's
// top-level password_policies slice. Mutex-guarded append, mirroring AddAsset.
func (s *ScanState) AddPasswordPolicy(item payload.PasswordPolicyItem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pl.PasswordPolicies = append(s.pl.PasswordPolicies, item)
}

// Payload returns a snapshot of the accumulated payload with its asset slice
// copied, so the caller can mutate/Normalize the result without racing ongoing
// writers or aliasing internal state.
func (s *ScanState) Payload() payload.Payload {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.pl
	snap.Assets = append([]payload.AssetItem(nil), s.pl.Assets...)
	return snap
}

// Assets returns a snapshot copy of the accumulated asset slice under lock, so a
// later scanning stage (port, fingerprint) can read the hosts the
// discovery stage recorded without racing concurrent writers or aliasing the
// internal slice. The copy is shallow: the AssetItem values are safe to inspect,
// but writing enrichment back MUST go through UpdateAsset so the mutation is
// applied under the same lock.
func (s *ScanState) Assets() []payload.AssetItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]payload.AssetItem(nil), s.pl.Assets...)
}

// Asset returns the asset with this ExternalID, a shallow copy as in Assets.
func (s *ScanState) Asset(externalID string) (payload.AssetItem, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.pl.Assets {
		if s.pl.Assets[i].ExternalID == externalID {
			return s.pl.Assets[i], true
		}
	}
	return payload.AssetItem{}, false
}

// UpdateAssets is UpdateAsset for many assets in one pass: fn gets each asset and
// reports whether it changed it. An asset keeps its ExternalID. One that the
// rule of SetExclude matches after its change is removed.
func (s *ScanState) UpdateAssets(fn func(*payload.AssetItem) bool) {
	var changed []payload.AssetItem
	obs := func() *Observer {
		s.mu.Lock()
		defer s.mu.Unlock()
		var gone []string
		for i := range s.pl.Assets {
			a := &s.pl.Assets[i]
			if !fn(a) {
				continue
			}
			if s.excluded(*a) {
				gone = append(gone, a.ExternalID)
			} else if s.obs != nil && s.obs.OnAsset != nil {
				changed = append(changed, copyAsset(*a))
			}
		}
		s.remove(gone...)
		return s.obs
	}()
	for _, a := range changed {
		obs.OnAsset(a)
	}
}

// UpdateAsset locates the accumulated asset whose ExternalID matches and applies
// fn to it in place under lock; it is a no-op when no asset matches. This is the
// merge seam a later stage uses to enrich a discovered asset (add services,
// merge a refined classification) without replacing the accumulator or touching
// the pipeline control-flow package. fn runs while the lock is held, so it must
// not call back into ScanState (which would deadlock). When an observer is set,
// OnAsset receives a copy of the updated asset after the lock is released.
func (s *ScanState) UpdateAsset(externalID string, fn func(*payload.AssetItem)) {
	_, _ = s.UpdateAssetBanners(externalID, func(a *payload.AssetItem, _ map[int]string) error {
		fn(a)
		return nil
	})
}

// UpdateAssetBanners is UpdateAsset for a stage that must change an asset and
// its service banners in one step: fn also gets the asset's stored banner map
// (never nil) and may write to it. found reports whether the asset exists. When
// fn returns an error it must have changed nothing; the error is passed on and
// the observer is not notified.
func (s *ScanState) UpdateAssetBanners(externalID string, fn func(a *payload.AssetItem, banners map[int]string) error) (found bool, err error) {
	obs, cp, found, err := func() (*Observer, payload.AssetItem, bool, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i := range s.pl.Assets {
			if s.pl.Assets[i].ExternalID != externalID {
				continue
			}
			banners := s.serviceBanners[externalID]
			if banners == nil {
				banners = map[int]string{}
			}
			if err := fn(&s.pl.Assets[i], banners); err != nil {
				return nil, payload.AssetItem{}, true, err
			}
			if s.excluded(s.pl.Assets[i]) {
				s.remove(externalID)
				return nil, payload.AssetItem{}, true, nil
			}
			if len(banners) > 0 {
				s.serviceBanners[externalID] = banners
			}
			if s.obs != nil && s.obs.OnAsset != nil {
				return s.obs, copyAsset(s.pl.Assets[i]), true, nil
			}
			return nil, payload.AssetItem{}, true, nil
		}
		return nil, payload.AssetItem{}, false, nil
	}()
	if obs != nil {
		obs.OnAsset(cp)
	}
	return found, err
}

// ServiceBanners returns a copy of the text banners recorded for one asset, or an
// empty map when none were captured. The copy prevents the caller from aliasing
// internal state.
func (s *ScanState) ServiceBanners(externalID string) map[int]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.serviceBanners[externalID]
	out := make(map[int]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// SetRecogDBVersion records, under lock, the pinned service-fingerprint database
// version for this run into the payload's scan_metadata block (v6, FPRINT-04),
// allocating the block on first write. A later stage sets OSSignatureDBVersion
// through the same accessor pattern.
func (s *ScanState) SetRecogDBVersion(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pl.ScanMetadata == nil {
		s.pl.ScanMetadata = &payload.ScanMetadata{}
	}
	v := version
	s.pl.ScanMetadata.RecogDBVersion = &v
}

// SetScanStatus records, under lock, the v7 top-level scan_status marker
// (D-25). It mirrors SetRecogDBVersion: the value is copied and its pointer
// assigned, so a nil marker (complete scan) stays distinct from a set one.
func (s *ScanState) SetScanStatus(status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := status
	s.pl.ScanStatus = &v
}

// SetOSSignatureDBVersion records, under lock, the pinned self-authored OS
// signature database version for this run into the payload's scan_metadata block
// (v6, FPRINT-04), allocating the block on first write. It mirrors
// SetRecogDBVersion exactly so both fingerprint-database provenance values are
// recorded through the same accessor pattern.
func (s *ScanState) SetOSSignatureDBVersion(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pl.ScanMetadata == nil {
		s.pl.ScanMetadata = &payload.ScanMetadata{}
	}
	v := version
	s.pl.ScanMetadata.OSSignatureDBVersion = &v
}
