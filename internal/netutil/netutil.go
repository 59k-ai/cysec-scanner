// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package netutil holds the low-level network primitives the discovery stage
// orchestrates: local-subnet auto-detection, the bounded ICMP sweep with its
// pro-bing -> system-ping fallback, and shape helpers for IP/MAC strings.
//
// The primitives are kept separate from the stage that sequences them so each
// gets a narrow table test with mocked OS calls. Every value read off the wire
// (a ping reply, a reply TTL) is treated as untrusted: a garbage or absent
// signal collapses to "not live" / zero, never a crash (V5/V7).
package netutil

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// overlayPrefixes are interface-name prefixes that denote virtual/overlay links
// (loopback, tunnels, VPNs, container bridges, veth pairs, point-to-point WAN).
// A local-LAN sweep must exclude them: their addresses are not a physical
// segment we want to probe.
var overlayPrefixes = []string{
	"lo", "tun", "tap", "wg", "nebula", "tailscale", "docker", "br-", "veth",
	"virbr", "ppp", "sit", "ipip", "gre", "gretap", "ham", "utm",
}

// isOverlayName reports whether an interface name begins with a known
// overlay/virtual prefix (case-insensitive).
func isOverlayName(name string) bool {
	n := strings.ToLower(name)
	for _, p := range overlayPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// ifaceView is the minimal shape of a network interface the LAN enumeration
// needs. Extracting it from net.Interface lets tests drive the enumeration with
// fixtures instead of the host's real interfaces.
type ifaceView struct {
	name  string
	index int
	flags net.Flags
	addrs []*net.IPNet
	hw    net.HardwareAddr // the link's hardware address (nil for tunnels, loopback)
}

// LANNetwork is one local LAN network together with the interface it was
// found on. It is the shape the CLI's --describe document reports (SGUI-02), so
// a GUI can label each auto-detected subnet with its interface name.
type LANNetwork struct {
	Interface string `json:"interface"`
	CIDR      string `json:"cidr"`
}

// LocalLANNetworks enumerates the real LAN networks attached to this host for
// use as the default sweep scope when no explicit --cidr is given. It excludes
// loopback, down, point-to-point and overlay/virtual interfaces, and
// link-local/loopback addresses, returning the IPv4 network/prefix (e.g.
// "192.168.1.0/24") of each remaining address. On enumeration failure or an
// empty result it returns a best-effort single-/24 fallback.
func LocalLANNetworks() []string {
	cidrs, _ := LocalLANNetworksReport()
	return cidrs
}

// listIfaceViews and fallback are package vars so tests can fail the interface
// listing without touching the host.
var (
	listIfaceViews = hostIfaceViews
	fallback       = fallbackNetworks
)

// LocalLANNetworksReport is LocalLANNetworks that also says whether the result
// is the fallback: fellBack is true when the interfaces could not be listed or
// none carries a usable IPv4 network. The fallback is at most one /24, so a
// caller must not present it as everything this host is attached to.
func LocalLANNetworksReport() (cidrs []string, fellBack bool) {
	views, err := listIfaceViews()
	if err != nil {
		return fallback(), true
	}
	out := localLANNetworksFrom(views)
	if len(out) == 0 {
		return fallback(), true
	}
	return out, false
}

// LocalLANInterfaces is LocalLANNetworks with the interface name kept per
// network. It applies the same exclusion rules and the same fallback; fallback
// entries carry an empty Interface because the route lookup names no link.
func LocalLANInterfaces() []LANNetwork {
	views, err := hostIfaceViews()
	var out []LANNetwork
	if err == nil {
		out = localLANInterfacesFrom(views)
	}
	if len(out) == 0 {
		fb := fallbackNetworks()
		out = make([]LANNetwork, 0, len(fb))
		for _, c := range fb {
			out = append(out, LANNetwork{CIDR: c})
		}
	}
	return out
}

// hostIfaceViews reads the host's real interfaces into the injectable shape.
func hostIfaceViews() ([]ifaceView, error) {
	real, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	views := make([]ifaceView, 0, len(real))
	for _, ifc := range real {
		addrs, _ := ifc.Addrs()
		nets := make([]*net.IPNet, 0, len(addrs))
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				nets = append(nets, ipnet)
			}
		}
		views = append(views, ifaceView{name: ifc.Name, index: ifc.Index, flags: ifc.Flags, addrs: nets, hw: ifc.HardwareAddr})
	}
	return views, nil
}

// localLANInterfacesFrom is the pure core of LocalLANInterfaces over an
// injectable interface list, so the exclusion rules can be tested
// deterministically. The result is sorted by CIDR, then interface name, and
// de-duplicated on the (interface, CIDR) pair.
func localLANInterfacesFrom(views []ifaceView) []LANNetwork {
	seen := map[LANNetwork]struct{}{}
	var out []LANNetwork
	for _, v := range views {
		if !v.physical() {
			continue
		}
		for _, ipnet := range v.addrs {
			ip4 := ipnet.IP.To4()
			if ip4 == nil {
				continue // IPv4-only sweep (FUT-02 defers IPv6 discovery)
			}
			if ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			network := &net.IPNet{IP: ip4.Mask(ipnet.Mask), Mask: ipnet.Mask}
			n := LANNetwork{Interface: v.name, CIDR: network.String()}
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CIDR != out[j].CIDR {
			return out[i].CIDR < out[j].CIDR
		}
		return out[i].Interface < out[j].Interface
	})
	return out
}

// physical reports whether the interface is up and not a loopback,
// point-to-point or overlay link.
func (v ifaceView) physical() bool {
	return v.flags&net.FlagUp != 0 && v.flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 && !isOverlayName(v.name)
}

// Interface is a network interface of this host.
type Interface struct {
	Name  string
	Index int
	// Running means that the link has a carrier.
	Running bool
	MAC     net.HardwareAddr
	Addrs   []netip.Prefix // the interface's own addresses, each with its prefix length
}

// PhysicalInterfaces returns the interfaces that are up and not a loopback,
// point-to-point or overlay link, with or without an IP address or a carrier, by
// name. VLAN interfaces are among them.
func PhysicalInterfaces() ([]Interface, error) {
	views, err := listIfaceViews()
	if err != nil {
		return nil, err
	}
	return physicalInterfacesFrom(views), nil
}

func physicalInterfacesFrom(views []ifaceView) []Interface {
	var out []Interface
	for _, v := range views {
		if !v.physical() {
			continue
		}
		i := Interface{Name: v.name, Index: v.index, Running: v.flags&net.FlagRunning != 0, MAC: v.hw}
		for _, n := range v.addrs {
			if a, ok := netip.AddrFromSlice(n.IP); ok {
				bits, _ := n.Mask.Size()
				i.Addrs = append(i.Addrs, netip.PrefixFrom(a.Unmap(), bits))
			}
		}
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// localLANNetworksFrom projects localLANInterfacesFrom onto its unique CIDRs,
// in the same lexical order LocalLANNetworks has always returned.
func localLANNetworksFrom(views []ifaceView) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, n := range localLANInterfacesFrom(views) {
		if _, dup := seen[n.CIDR]; dup {
			continue
		}
		seen[n.CIDR] = struct{}{}
		out = append(out, n.CIDR)
	}
	return out
}

// LocalInterfaceMACs maps each of this host's own IPv4 addresses (dotted form)
// to the canonical MAC of the interface that carries it. The scanning host's
// own addresses never appear in its own neighbour cache, so this is the
// authoritative MAC for a result that is one of this host's IPs. It reads only
// the OS interface list: no packets, no raw socket, no elevated rights, and the
// same code path on every platform. On an enumeration error it returns an empty
// non-nil map, never a panic.
func LocalInterfaceMACs() map[string]string {
	views, err := hostIfaceViews()
	if err != nil {
		return map[string]string{}
	}
	return localInterfaceMACsFrom(views)
}

// localInterfaceMACsFrom is the pure core of LocalInterfaceMACs over an
// injectable interface list. Interfaces are visited in name order so an address
// carried by two interfaces resolves to the same MAC on every run.
//
// The overlay-name and point-to-point exclusions of localLANInterfacesFrom are
// deliberately not applied: they define the sweep scope, not identity. A bridge
// with a real MAC is still this host's MAC on that segment, and a tunnel has no
// hardware address, so the MAC check below drops it anyway.
func localInterfaceMACsFrom(views []ifaceView) map[string]string {
	sorted := make([]ifaceView, len(views))
	copy(sorted, views)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })

	out := map[string]string{}
	for _, v := range sorted {
		if v.flags&net.FlagLoopback != 0 {
			continue
		}
		// Same shape-before-trust gate as the ARP cache: an empty, non-48-bit,
		// all-zero, group or macOS-placeholder address is never reported.
		mac, ok := normalizeMAC(v.hw.String())
		if !ok {
			continue
		}
		for _, ipnet := range v.addrs {
			ip4 := ipnet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
				continue
			}
			key := ip4.String()
			if _, taken := out[key]; taken {
				continue
			}
			out[key] = mac
		}
	}
	return out
}

// fallbackNetworks returns a best-effort single /24 around the host's primary
// outbound IPv4 address, discovered via a route lookup that sends no packets. It
// returns an empty slice when no primary address can be determined — an empty
// scope yields zero live hosts but still a complete, valid payload (ENG-06).
func fallbackNetworks() []string {
	// Dialing a UDP socket to a documentation-range address performs the local
	// route+bind without transmitting anything, revealing the primary source IP.
	c, err := net.Dial("udp4", "192.0.2.1:9") // TEST-NET-1 (RFC 5737), no traffic
	if err != nil {
		return []string{}
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return []string{}
	}
	ip4 := ua.IP.To4()
	if ip4 == nil {
		return []string{}
	}
	network := &net.IPNet{IP: ip4.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}
	return []string{network.String()}
}

// looksLikeMAC reports whether s has the shape of a colon-separated 48-bit MAC.
// Used to filter kernel ARP-cache rows (shape validation before trust, V5).
func looksLikeMAC(s string) bool {
	_, err := net.ParseMAC(s)
	return err == nil
}

// ParseScopeToken parses one scope token exactly as discovery does: an IPv4
// CIDR prefix (masked), or a bare IPv4 address treated as a /32. Non-IPv4 and
// malformed tokens return ok=false. Exported so the scanner can report the
// entries discovery would otherwise drop silently.
func ParseScopeToken(token string) (netip.Prefix, bool) {
	return parsePrefixOrAddr(token)
}

// parsePrefixOrAddr parses a scope token as an IPv4 CIDR prefix, or as a bare
// IPv4 address treated as a /32. Non-IPv4 and malformed tokens return ok=false.
func parsePrefixOrAddr(token string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(token); err == nil {
		if !p.Addr().Is4() {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(token); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.Prefix{}, false
}
