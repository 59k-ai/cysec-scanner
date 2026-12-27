// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"errors"

	"github.com/59k-ai/cysec-scanner/internal/discovery"
	"github.com/59k-ai/cysec-scanner/internal/fingerprint"
	"github.com/59k-ai/cysec-scanner/internal/netutil"
	"github.com/59k-ai/cysec-scanner/internal/portscan"
	"github.com/59k-ai/cysec-scanner/internal/scope"
)

// localNetworks resolves the auto-detected scope and reports whether it is only
// the single-/24 fallback; a package var so tests can substitute a fixed answer
// without touching host interfaces.
var localNetworks = netutil.LocalLANNetworksReport

// discoveryRun is the discovery stage body; a package var so tests can observe
// the scope it is handed. It never re-resolves the scope (discovery.RunScope).
var discoveryRun = discovery.RunScope

// portRun and fingerprintRun are the other two built-in stage bodies; package
// vars so tests can observe whether, and with what, they run.
var (
	portRun        = portscan.Run
	fingerprintRun = fingerprint.Run
)

// ErrScopeNotPrivate is matched (via errors.Is) by every refusal of the scan
// scope guard.
var ErrScopeNotPrivate = errors.New("scanner: scope contains non-private address space")

// ScopeError is returned when the scope holds non-private address space and
// the override is not set. Refused lists only the non-private prefixes.
type ScopeError struct {
	Refused []string
}

func (e *ScopeError) Error() string {
	return (&scope.RefusedError{Refused: e.Refused}).Error()
}

// Is makes errors.Is(err, ErrScopeNotPrivate) true for a *ScopeError.
func (e *ScopeError) Is(target error) bool { return target == ErrScopeNotPrivate }

// ScopeDecision is the outcome of an accepted scope check.
type ScopeDecision struct {
	// Authorised is every scannable prefix, canonical, in input order.
	Authorised []string
	// Public is the subset of Authorised outside private address space.
	Public []string
	// OverrideUsed is true when the override was set AND a public entry needed it.
	OverrideUsed bool
	// AutoDetected is true when the scope came from the local interfaces.
	AutoDetected bool
	// AutoDetectFallback is true when the scope was auto-detected but the local
	// interfaces could not be listed (or none was usable), so Authorised is at
	// most one /24 around the primary address. An explicit scope never sets it.
	AutoDetectFallback bool
}

// CheckScope is the scan scope guard (external security review, finding F4).
// Only private address space (RFC 1918, RFC 6598, IPv4/IPv6 link-local,
// loopback, IPv6 unique local) is accepted unless allowPublic is true; a list
// with one non-private entry is refused as a whole. An empty cidrs list is
// resolved through auto-detect first, so a publicly addressed host cannot
// sweep its public subnet by default. Unparseable entries are skipped: they
// scan nothing and Run keeps warning about them in detailed mode.
//
// The zero-value Config is fail-closed. Consumers (the CLI, the private
// Collector) may call CheckScope before Run to log the decision; Run always
// re-checks, so a caller cannot skip it.
func CheckScope(cidrs []string, allowPublic bool) (ScopeDecision, error) {
	tokens := cidrs
	auto, fellBack := false, false
	if len(tokens) == 0 {
		tokens, fellBack = localNetworks()
		auto = true
	}
	d, err := scope.Check(tokens, allowPublic)
	if err != nil {
		var re *scope.RefusedError
		if errors.As(err, &re) {
			return ScopeDecision{}, &ScopeError{Refused: re.Refused}
		}
		return ScopeDecision{}, err
	}
	return ScopeDecision{
		Authorised:         d.Authorised,
		Public:             d.Public,
		OverrideUsed:       d.OverrideUsed,
		AutoDetected:       auto,
		AutoDetectFallback: fellBack,
	}, nil
}
