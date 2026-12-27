// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package scope classifies scan-scope tokens as private or public address
// space. It is the pure core of the scan-scope guard (external security
// review, finding F4): by default the scanner only probes private ranges, so
// an accidental scan of third-party address space cannot happen through a
// typo or through auto-detect on a publicly addressed host.
//
// The package uses only net/netip and holds no state.
package scope

import (
	"fmt"
	"net/netip"
	"strings"
)

// Class is the verdict for one scope token.
type Class int

const (
	// Invalid tokens cannot be parsed and therefore scan nothing. They are
	// neither private nor refused; the engine keeps its drop-and-warn path.
	Invalid Class = iota
	// Private tokens lie wholly inside one allowed range.
	Private
	// Public is everything else, including documentation, multicast and
	// default-route prefixes.
	Public
)

// String returns the lower-case name of the class.
func (c Class) String() string {
	switch c {
	case Private:
		return "private"
	case Public:
		return "public"
	default:
		return "invalid"
	}
}

// allowed is the private address space the scanner may probe without an
// explicit override: RFC 1918 (10/8, 172.16/12, 192.168/16), RFC 6598 shared
// address space (100.64/10), RFC 3927 IPv4 link-local (169.254/16), IPv4
// loopback (127/8, kept because discovery already enumerates it), RFC 4193
// IPv6 unique local (fc00::/7), and RFC 4291 IPv6 link-local (fe80::/10) and
// loopback (::1). External review F4.
var allowed = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("::1/128"),
}

// Classify parses token as a prefix (or a bare address, taken as a single
// host) and returns its canonical masked prefix and class. An IPv4-mapped
// IPv6 token is unmapped first and judged by its IPv4 address; a mapped
// prefix shorter than /96 covers more than the mapped block and is Public.
// Zoned addresses (fe80::1%en0) are rejected by net/netip and come back
// Invalid, which is safe: invalid tokens scan nothing.
func Classify(token string) (netip.Prefix, Class) {
	p, err := netip.ParsePrefix(token)
	if err != nil {
		addr, aerr := netip.ParseAddr(token)
		if aerr != nil || addr.Zone() != "" {
			return netip.Prefix{}, Invalid
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	p = p.Masked()
	if p.Addr().Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			return p, Public
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), bits)
	}
	for _, r := range allowed {
		if r.Contains(p.Addr()) && p.Bits() >= r.Bits() {
			return p, Private
		}
	}
	return p, Public
}

// Decision is the outcome of a successful Check. Prefixes are canonical
// strings in input order, de-duplicated.
type Decision struct {
	// Authorised is every scannable prefix the caller may probe.
	Authorised []string
	// Public is the subset of Authorised that lies outside private space.
	Public []string
	// OverrideUsed is true only when the override was given AND needed.
	OverrideUsed bool
}

// RefusedError reports the non-private prefixes that caused a refusal.
type RefusedError struct {
	Refused []string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("scope refused: %d non-private entr%s (%s); non-private address space needs the explicit override",
		len(e.Refused), plural(len(e.Refused)), strings.Join(e.Refused, ", "))
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// Check classifies every token. Invalid tokens are skipped. If any token is
// Public and allowPublic is false, the whole list is refused (fail closed)
// with the zero Decision and a *RefusedError naming only the public entries.
func Check(tokens []string, allowPublic bool) (Decision, error) {
	var d Decision
	seen := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		p, class := Classify(tok)
		if class == Invalid {
			continue
		}
		s := p.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		d.Authorised = append(d.Authorised, s)
		if class == Public {
			d.Public = append(d.Public, s)
		}
	}
	if len(d.Public) > 0 && !allowPublic {
		return Decision{}, &RefusedError{Refused: d.Public}
	}
	d.OverrideUsed = allowPublic && len(d.Public) > 0
	return d, nil
}

// IsPrivate reports whether one address lies in the private address space the
// guard accepts without the override. An IPv4-mapped IPv6 address is judged by
// its IPv4 address, and a zone is ignored: it names the link, not the range.
func IsPrivate(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	_, class := Classify(addr.WithZone("").String())
	return class == Private
}

// Contains reports whether addr lies in one of prefixes. An IPv4-mapped IPv6
// address is judged by its IPv4 address. A zoned address is never contained: a
// prefix does not say which link it means.
func Contains(prefixes []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
