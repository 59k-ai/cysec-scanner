// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package netutil

// resolve.go holds reverse-DNS hostname resolution plus the shared hostname
// sanitizer. Every name returned here crosses a trust boundary (a PTR record is
// influenceable by whoever controls the reverse zone), so it is length-capped and
// stripped of control characters before it can reach an asset or a log line
// (V5/V7 — no log/display injection).

import (
	"context"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxHostnameLen caps a resolved hostname. A DNS name is at most 253 characters;
// anything longer is truncated rather than trusted as-is.
const maxHostnameLen = 253

// lookupAddr is the injectable reverse-DNS seam (the stdlib resolver by default)
// so tests drive resolution deterministically without real network lookups.
var lookupAddr = net.DefaultResolver.LookupAddr

// ReverseDNS returns a PTR name for a resolvable IP, sanitized, and "" for an
// unresolvable IP or on timeout. With several PTR names it returns the
// alphabetically first that is not empty after sanitizing: a DNS server may
// reorder its answers between queries, and repeated scans of the same network
// must agree on a host's name. The lookup runs under the smaller of the caller's
// context deadline and the given per-lookup timeout, so one slow host never
// stalls the sweep.
func ReverseDNS(ctx context.Context, ip string, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := lookupAddr(ctx, ip)
	if err != nil {
		return ""
	}
	best := ""
	for _, n := range names {
		if s := sanitizeHostname(n); s != "" && (best == "" || s < best) {
			best = s
		}
	}
	return best
}

// SanitizeHostname is the hostname sanitiser for names learned outside this
// package, such as from discovery frames.
func SanitizeHostname(name string) string { return sanitizeHostname(name) }

// sanitizeHostname makes an untrusted hostname safe to carry on an asset: it
// trims surrounding whitespace and the trailing root dot, strips control
// characters (C0, DEL and C1), format characters (Cf: bidirectional overrides,
// zero-width) and the Unicode line and paragraph separators, and caps the length
// without splitting a multi-byte rune. A name of only those collapses to "".
func sanitizeHostname(name string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	var b strings.Builder
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			continue // strip what could rewrite a log line or a display
		}
		if b.Len()+utf8.RuneLen(r) > maxHostnameLen {
			break // length cap, rune-aware
		}
		b.WriteRune(r)
	}
	return b.String()
}
