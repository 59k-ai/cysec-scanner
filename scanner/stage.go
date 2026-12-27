// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net/netip"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
)

// Stage is a public pipeline stage (D-04): a unit of scan work that runs against
// the narrow ScanContext facade. Run executes the built-in default stages first,
// or their Config.Replace replacements, then every Config.ExtraStages in declared
// order (D-06).
type Stage func(ctx context.Context, sc *ScanContext) error

// ScanContext is the narrow public facade a Stage sees (D-04). It exposes ONLY
// the accumulator accessors a stage needs plus the immutable runtime
// Capabilities; the internal accumulator stays hidden behind it and owns the
// lock — the facade adds no locking of its own, it forwards.
type ScanContext struct {
	st *scanstate.ScanState
	// Capabilities is the immutable runtime capability snapshot detected once at
	// the start of Run (ENG-06), surfaced read-only. It is a value, not a pointer:
	// a stage cannot mutate the detected truth.
	Capabilities capabilities.Capabilities
	// scope is the discovery scope the scan scope guard approved for this run.
	// DefaultStages' discovery stage sweeps it, so appending that stage as an
	// extra stage cannot bypass the guard by auto-detecting again.
	scope []string
	// approved holds the prefixes the guard approved (ScopeDecision.Authorised),
	// parsed for address checks; approvedText is the same list as text. Neither
	// changes after Run built the context, so they are read without a lock.
	approved     []netip.Prefix
	approvedText []string
}

// Assets returns a snapshot copy of the accumulated assets. The copy is shallow:
// the values are safe to inspect, but writing enrichment back MUST go through
// UpdateAsset so the mutation applies under the accumulator lock.
func (sc *ScanContext) Assets() []payload.AssetItem {
	return sc.st.Assets()
}

// UpdateAsset locates the accumulated asset whose ExternalID matches and applies
// fn to it in place under the accumulator lock; it is a no-op when no asset
// matches. fn runs while the lock is held, so it MUST NOT call back into
// ScanContext (which would deadlock).
func (sc *ScanContext) UpdateAsset(externalID string, fn func(*payload.AssetItem)) {
	sc.st.UpdateAsset(externalID, fn)
}

// AddSoftwareInventory appends one installed-software row to the payload's
// top-level software_inventory slice. Safe for concurrent stages: the
// accumulator owns the lock.
func (sc *ScanContext) AddSoftwareInventory(it payload.SoftwareInventoryItem) {
	sc.st.AddSoftwareInventory(it)
}

// AddMissingKb appends one missing-update row to the payload's top-level
// missing_kbs slice. Safe for concurrent stages: the accumulator owns the lock.
func (sc *ScanContext) AddMissingKb(it payload.MissingKbItem) {
	sc.st.AddMissingKb(it)
}

// AddConfigurationCheck appends one configuration-check row to the payload's
// top-level configuration_checks slice. Safe for concurrent stages: the
// accumulator owns the lock.
func (sc *ScanContext) AddConfigurationCheck(it payload.ConfigurationCheckItem) {
	sc.st.AddConfigurationCheck(it)
}

// AddPasswordPolicy appends one password-policy row to the payload's top-level
// password_policies slice. Safe for concurrent stages: the accumulator owns the
// lock.
func (sc *ScanContext) AddPasswordPolicy(it payload.PasswordPolicyItem) {
	sc.st.AddPasswordPolicy(it)
}

// AddIdentity appends one identity row to the payload's top-level identities
// slice. Safe for concurrent stages: the accumulator owns the lock.
func (sc *ScanContext) AddIdentity(it payload.IdentityItem) {
	sc.st.AddIdentity(it)
}
