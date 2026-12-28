// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
	"github.com/59k-ai/cysec-scanner/internal/scope"
)

// Coverage says how much of the segment behind one interface a session saw.
type Coverage struct {
	Interface string
	Level     string // full, partial or unavailable
	// Reason is empty for full. For unavailable it is no_permission,
	// platform_limited or socket_error. For partial it is the first that applies
	// of:
	//
	//	 1. socket_error
	//	 2. no_carrier
	//	 3. stopped_early
	//	 4. frames_dropped
	//	 5. table_full
	//	 6. no_ipv4_address
	//	 7. arp_budget
	//	 8. echo_excluded
	//	 9. tagged_ranges
	//	10. no_ipv6_echo
	//
	// The first five mean that frames were missed, the others that not every
	// quiet device was asked.
	Reason         string
	RandomisedMACs int
	// Neighbours with an unconfirmed entry that were not asked by unicast and not
	// found otherwise: because of an exclusion, of maxUnicastEchoes, or of the end
	// of the session, when they were still in the queue. A device counts once, for
	// the first of these that applies.
	UnaskedExcluded, UnaskedLimit, UnaskedQueued int
}

// TableFull returns c for an interface with devices or addresses that Merge had
// no room for. A reason that comes before table_full stays.
func (c Coverage) TableFull() Coverage {
	switch c.Reason {
	case reasonSocket, reasonNoCarrier, reasonStoppedEarly, reasonDropped:
		return c
	}
	if c.Level != levelUnavailable {
		c.Level, c.Reason = levelPartial, reasonTableFull
	}
	return c
}

// Values of Coverage.Level and Coverage.Reason.
const (
	levelFull        = "full"
	levelPartial     = "partial"
	levelUnavailable = "unavailable"

	// The process may not open the socket, by its rights or by its sandbox.
	reasonNoPermission = "no_permission"
	// The system or the kind of interface does not allow it.
	reasonPlatform = "platform_limited"
	// A socket failed, the interface went down for a time, or the system did not
	// say which interfaces or neighbours it has.
	reasonSocket = "socket_error"
	// The interface had no carrier, or was gone, at some point. One that came up
	// just before the start can still count as without, as the system reports the
	// carrier a moment late. It is used from the next look at the interfaces on,
	// but the reason stays for the whole session.
	reasonNoCarrier = "no_carrier"
	// The session ended before Options.Listen had passed.
	reasonStoppedEarly = "stopped_early"
	// The kernel had more frames than this process could read.
	reasonDropped = "frames_dropped"
	// Table.Dropped: the table had no room for something. Or Merge left out
	// something, see Coverage.TableFull.
	reasonTableFull = "table_full"
	// Without an own IPv4 address the session only listens there.
	reasonNoIPv4 = "no_ipv4_address"
	// Addresses worth an ARP request were not asked for: there were more than one
	// run may ask for, the session ended before it got to them, or an extra range
	// is not a private IPv4 range.
	reasonARPBudget = "arp_budget"
	// Exclusions rule out the echo request to all IPv6 hosts. With an exclusion
	// that cannot be read, no ARP request was sent either.
	reasonEchoExcluded = "echo_excluded"
	// Some range was seen only in frames with a VLAN tag, so it was not swept.
	reasonTagged = "tagged_ranges"
	// No echo request went out, for want of an IPv6 link-local address.
	reasonNoEcho = "no_ipv6_echo"
)

const (
	defaultListen       = 120 * time.Second
	defaultARPPerSecond = 10
	maxARPPerSecond     = 50 // a switch may shut a port that sends more
	// refreshEvery is how often the session looks at its own interfaces and at
	// the ranges seen so far.
	refreshEvery = 5 * time.Second
	// maxUnicastEchoes is how many neighbours one session asks by unicast, over
	// all interfaces.
	maxUnicastEchoes = 256
	// settleTime is how long Stop waits for the system to finish checking an
	// entry. It takes 5 seconds to begin and then asks 3 times, a second apart.
	settleTime = 8 * time.Second
)

// Options sets up a session.
type Options struct {
	Listen       time.Duration  // the window of WaitWindow; 0 means 120 seconds
	ARPPerSecond int            // over all interfaces and sessions of the process; 0 means 10, the most is 50
	ExtraRanges  []netip.Prefix // private IPv4 ranges to ask for besides those seen
	// Never probed. Any exclusion rules out the echo request to all IPv6 hosts,
	// and one that cannot be read rules out every probe.
	ExcludePrefixes []netip.Prefix
	ExcludeMACs     []string
}

// link is a socket on one interface. Its methods can be called at the same time.
type link interface {
	// read waits for a frame and returns its length, and the VLAN ID if the
	// system took the tag out of it. After errLinkDown it can be called again.
	read(buf []byte) (n, vlan int, err error)
	send(frame []byte) error
	// dropped reports whether the system lost frames that read should have had.
	dropped() bool
	close() // ends a waiting read
}

var (
	errLinkDown   = errors.New("the interface is down")
	errNoPlatform = errors.New("not supported on this system")
)

// neighbour is an entry of the kernel's neighbour table.
type neighbour struct {
	iface int // index
	mac   string
	addr  netip.Addr
	// stale: it may be old, so it counts only if the address answered an echo
	// request of ours. Otherwise a device that is long gone would look present.
	stale bool
	// waiting: the system has just used an old entry and is checking it. Any packet
	// to the address has this effect, also if the device is gone, so it proves no
	// more than a stale one. A device that is there becomes neither within seconds.
	waiting bool
}

// echoLink is the link of the reduced version: it sees no frames. It sends the
// echo request itself and remembers who answered.
type echoLink interface {
	link
	echo(src netip.Addr) error   // to all IPv6 hosts on the link
	echoTo(dst netip.Addr) error // to one link-local address
	answered(netip.Addr) bool
	openError() error // why it can send nothing, or nil
}

// system is what a session needs from the operating system.
type system struct {
	host       func() (hostView, error)
	open       func(netutil.Interface) (link, error)
	neighbours func() ([]neighbour, error)
	pace       *pacer
	// reduced: no frames to listen to and no ARP, only the echo request and the
	// neighbour table (Windows and macOS).
	reduced bool
}

// pacer spaces the ARP requests of everyone who shares it.
type pacer struct {
	mu   sync.Mutex
	next time.Time
}

// processPace is shared by all sessions of the process: the switch counts what
// comes out of the port, whoever sent it.
var processPace pacer

// do runs send if it is time for a request, and then keeps the next one back for
// interval. send reports whether it sent. do returns when the next request may
// go out, and whether it ran send.
func (p *pacer) do(interval time.Duration, send func() bool) (next time.Time, ran bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.next) {
		return p.next, false
	}
	if send() {
		p.next = time.Now().Add(interval)
	}
	return p.next, true
}

// hostSystem is the machine we run on. openLink and readNeighbours differ by
// operating system.
func hostSystem() system {
	return system{host: readHost, open: openLink, neighbours: readNeighbours, pace: &processPace, reduced: runtime.GOOS != "linux"}
}

// nearbyOnly reports a macOS interface for direct wireless links to devices
// nearby.
func nearbyOnly(name string) bool {
	return strings.HasPrefix(name, "awdl") || strings.HasPrefix(name, "llw") || strings.HasPrefix(name, "nan")
}

// wsaEACCES is how Windows refuses a socket; Go does not take it for a
// permission error.
const wsaEACCES = syscall.Errno(10013)

// socketError makes a refused socket an fs.ErrPermission.
func socketError(err error) error {
	if errors.Is(err, wsaEACCES) {
		return fmt.Errorf("%w: %w", fs.ErrPermission, err)
	}
	return err
}

func readHost() (hostView, error) {
	h := hostView{macs: map[string]bool{}, addrs: map[netip.Addr]bool{}}
	var err error
	if h.links, err = netutil.PhysicalInterfaces(); err != nil {
		return hostView{}, err
	}
	if runtime.GOOS == "darwin" {
		// Apple's direct wireless links reach devices nearby, not this segment.
		h.links = slices.DeleteFunc(h.links, func(l netutil.Interface) bool { return nearbyOnly(l.Name) })
	}
	all, err := net.Interfaces()
	if err != nil {
		return hostView{}, err
	}
	for _, i := range all {
		h.macs[i.HardwareAddr.String()] = true
	}
	// Without the VLANs a device seen in two ways just gets no l2_vlan.
	h.vlans, _ = readVLANs()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return hostView{}, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				h.addrs[ip.Unmap()] = true
			}
		}
	}
	return h, nil
}

// Session listens on the physical interfaces of this machine and asks for quiet
// hosts. What it sees goes into the table given to Start.
//
// It sends two things only, and neither with a VLAN tag: ARP requests from the
// interface's own IPv4 address, at a limited rate, and one ICMPv6 echo request
// to ff02::1 for each interface. An interface without an IPv4 address only
// listens. Interfaces that come up later are not used.
//
// On Windows and macOS it does not listen to frames and sends no ARP request:
// it sends the echo request and reads the neighbour table. An old entry there
// says nothing yet, and the reply to ff02::1 may not reach us: Windows can drop
// it before the socket. So each such neighbour that has not answered gets one echo
// request of its own, at the rate of the ARP requests; see unconfirmed.
type Session struct {
	opt     Options
	exclude exclusions
	table   *Table
	sys     system
	started time.Time
	ctx     context.Context // ends with Stop too
	cancel  context.CancelFunc
	ports   []*port // by interface name
	wg      sync.WaitGroup
	view    atomic.Pointer[hostView] // the last one read; never nil

	noNeighbours atomic.Bool // the neighbour table could not be read
	tableRead    atomic.Bool // it was read at least once
	tableDenied  atomic.Bool // for want of rights

	// Only for the probe goroutine, and for Stop once that has ended.
	asked     map[arpTarget]bool
	unicast   map[arpTarget]bool   // neighbours asked by unicast
	targetMAC map[arpTarget]string // of those in the queue or asked
	unasked   map[arpTarget]unasked
	over      map[string]bool // interfaces that had addresses beyond the budget
	tagged    map[string]bool // arpPlan.taggedOnly of the last plan
	noHost    bool            // the interfaces could not be read at some point
	ended     time.Time

	stop   sync.Once
	result []Coverage
}

// port is one interface of a session.
type port struct {
	name   string
	index  int
	link   link   // nil if it could not be opened
	reason string // why not

	failed atomic.Bool // some socket call failed
	dead   atomic.Bool // the reader has ended

	// Like the last fields of Session.
	lost       bool
	noCarrier  bool // at some point
	echoed     bool // the echo request went out
	echoedAt   time.Time
	echoFailed bool // the last try did
}

// Start opens a socket on every physical interface, listens on it and starts to
// probe. It returns at once and never fails: Stop says what could not be done.
// The caller ends the session with Stop or by ending ctx; either closes every
// socket and ends every goroutine.
func Start(ctx context.Context, o Options, t *Table) *Session {
	return start(ctx, o, t, hostSystem())
}

func start(ctx context.Context, o Options, t *Table, sys system) *Session {
	if o.Listen <= 0 {
		o.Listen = defaultListen
	}
	if o.ARPPerSecond <= 0 {
		o.ARPPerSecond = defaultARPPerSecond
	}
	o.ARPPerSecond = min(o.ARPPerSecond, maxARPPerSecond)
	s := &Session{opt: o, exclude: readExclusions(o), table: t, sys: sys, started: time.Now(), asked: map[arpTarget]bool{}, unicast: map[arpTarget]bool{}, targetMAC: map[arpTarget]string{}, unasked: map[arpTarget]unasked{}, over: map[string]bool{}}
	s.ctx, s.cancel = context.WithCancel(ctx)
	host, err := sys.host()
	s.view.Store(&host)
	if err != nil {
		s.ports = []*port{{reason: reasonSocket}}
		s.cancel()
		return s
	}
	listening := false
	for _, l := range host.links {
		p := &port{name: l.Name, index: l.Index}
		s.ports = append(s.ports, p)
		if len(l.MAC) != 6 { // not Ethernet, so other frames than Parse reads
			p.reason = reasonPlatform
			continue
		}
		if p.link, err = sys.open(l); err != nil {
			p.link = nil
			switch {
			case errors.Is(err, fs.ErrPermission):
				p.reason = reasonNoPermission
			case errors.Is(err, errNoPlatform):
				p.reason = reasonPlatform
			default:
				p.reason = reasonSocket
			}
			continue
		}
		listening = true
	}
	s.started = time.Now()
	if !listening {
		s.cancel()
		return s
	}
	for _, p := range s.ports {
		if p.link != nil {
			s.wg.Go(func() { s.listen(p) })
		}
	}
	s.wg.Go(func() {
		s.readNeighbours()
		s.probe()
		s.ended = time.Now()
		// Once more, for a cable pulled since the last refresh. A carrier that
		// was gone for less than refreshEvery between two looks is not seen.
		if host, err := s.sys.host(); err != nil {
			s.noHost = true
		} else {
			s.checkCarrier(host)
		}
		for _, p := range s.ports {
			if p.link != nil {
				p.lost = p.link.dropped()
				p.link.close()
			}
		}
	})
	return s
}

// WaitWindow returns when the session has listened for Options.Listen since
// Start, or earlier if ctx or the session ends, or if no interface could be
// opened. The session goes on until Stop.
func (s *Session) WaitWindow(ctx context.Context) {
	timer := time.NewTimer(time.Until(s.started.Add(s.opt.Listen)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-s.ctx.Done():
	case <-timer.C:
		s.readNeighbours()
	}
}

// Stop ends the session and returns the coverage of each physical interface, by
// name. If the interfaces could not be listed there is one entry without a name.
// A second call returns the same. It can take settleTime, unless ctx ends.
func (s *Session) Stop() []Coverage {
	s.stop.Do(func() {
		if s.ctx.Err() == nil {
			s.settle()
		}
		s.cancel()
		s.wg.Wait()
		s.result = s.coverage()
	})
	return append([]Coverage(nil), s.result...)
}

// OwnMACs returns the MACs of this machine's interfaces, for Merge.
func (s *Session) OwnMACs() map[string]bool { return s.view.Load().macs }

func (s *Session) coverage() []Coverage {
	hasIPv4 := map[string]bool{}
	host := *s.view.Load()
	for _, l := range host.links {
		_, hasIPv4[l.Name] = ownIPv4(l, netip.Addr{})
	}
	if !s.sys.reduced {
		for _, target := range s.pending(host) {
			s.over[target.iface] = true
		}
	}
	var out []Coverage
	for _, p := range s.ports {
		c := Coverage{Interface: p.name, Level: levelPartial, RandomisedMACs: s.table.RandomisedMACs(p.name)}
		switch {
		case p.link == nil:
			c.Level, c.Reason = levelUnavailable, p.reason
		case s.sys.reduced:
			c.Level, c.Reason = s.reducedCoverage(p)
			n := s.countUnasked(p.name)
			c.UnaskedExcluded, c.UnaskedLimit, c.UnaskedQueued = n[unaskedExcluded], n[unaskedLimit], n[unaskedQueued]
		case p.failed.Load() || p.echoFailed || s.noNeighbours.Load() || s.noHost:
			c.Reason = reasonSocket
		case p.noCarrier:
			c.Reason = reasonNoCarrier
		case s.ended.Sub(s.started) < s.opt.Listen:
			c.Reason = reasonStoppedEarly
		case p.lost:
			c.Reason = reasonDropped
		case s.table.Dropped(p.name):
			c.Reason = reasonTableFull
		case !hasIPv4[p.name]:
			c.Reason = reasonNoIPv4
		case s.over[p.name]:
			c.Reason = reasonARPBudget
		case s.exclude.any:
			c.Reason = reasonEchoExcluded
		case s.tagged[p.name]:
			c.Reason = reasonTagged
		case !p.echoed:
			c.Reason = reasonNoEcho
		default:
			c.Level = levelFull
		}
		out = append(out, c)
	}
	return out
}

// reducedCoverage is partial whatever else happened. Without the neighbour
// table nothing is recorded, also if the echo request went out.
func (s *Session) reducedCoverage(p *port) (level, reason string) {
	e, ok := p.link.(echoLink)
	if s.tableRead.Load() {
		// Not asked, or something was missed.
		if p.failed.Load() || p.echoFailed || s.noNeighbours.Load() || s.noHost || ok && e.openError() != nil {
			return levelPartial, reasonSocket
		}
		return levelPartial, reasonPlatform
	}
	if s.tableDenied.Load() || ok && errors.Is(e.openError(), fs.ErrPermission) {
		return levelUnavailable, reasonNoPermission
	}
	return levelUnavailable, reasonSocket
}

// listen puts what arrives at p into the table until the session ends.
func (s *Session) listen(p *port) {
	defer p.dead.Store(true)
	buf := make([]byte, maxFrame)
	for {
		n, vlan, err := p.link.read(buf)
		switch {
		case err == nil:
			s.observe(p, buf[:n], vlan)
		case s.ctx.Err() != nil: // the socket was closed
			return
		case errors.Is(err, errLinkDown):
			p.failed.Store(true)
		default:
			p.failed.Store(true)
			return
		}
	}
}

func (s *Session) observe(p *port, frame []byte, vlan int) {
	host := s.view.Load()
	own := host.macs
	seen, ok := Parse(p.name, frame)
	if !ok || own[seen.MAC] {
		return
	}
	if vlan != 0 { // the system takes out the outer tag, which names the VLAN
		seen.VLAN = vlan
	}
	seen.LinkVLAN = host.vlans[p.index]
	seen.Probed = isAnswer(frame, own)
	s.table.Add(seen)
}

// readNeighbours adds the kernel's IPv6 neighbours. Such an entry says that
// this machine asked for the address, so it counts as an answer. It returns the
// whole table.
func (s *Session) readNeighbours() []neighbour {
	list, err := s.sys.neighbours()
	if err != nil {
		s.noNeighbours.Store(true)
		if errors.Is(err, fs.ErrPermission) {
			s.tableDenied.Store(true)
		}
		return nil
	}
	s.tableRead.Store(true)
	host := s.view.Load()
	own := host.macs
	for _, n := range list {
		for _, p := range s.ports {
			if p.index == n.iface && p.link != nil && !own[n.mac] && present(p, n) {
				s.table.Add(Sighting{Interface: p.name, MAC: n.mac, LinkVLAN: host.vlans[p.index], Source: "neighbour", Addrs: []netip.Addr{n.addr}, Probed: true})
			}
		}
	}
	return list
}

// present reports whether an entry shows that the neighbour is there now.
func present(p *port, n neighbour) bool {
	return !n.stale && !n.waiting || answered(p.link, n.addr)
}

// checking reports whether the system is still checking an entry that would add
// something to the table.
func (s *Session) checking(list []neighbour) bool {
	own := s.view.Load().macs
	return slices.ContainsFunc(list, func(n neighbour) bool {
		return n.waiting && !own[n.mac] && !s.table.has(n.mac, n.addr) && slices.ContainsFunc(s.ports, func(p *port) bool {
			return p.index == n.iface && p.link != nil && !present(p, n)
		})
	})
}

// settle reads the neighbours for the last time. If the system is just checking
// one, it reads again until that has an outcome, for at most settleTime.
func (s *Session) settle() {
	end := time.Now().Add(settleTime)
	for s.checking(s.readNeighbours()) && time.Now().Before(end) {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// unasked is why a neighbour was not asked by unicast.
type unasked struct {
	mac    string
	reason unaskedReason
}

type unaskedReason int

// For a device with several addresses the highest one counts.
const (
	unaskedQueued   unaskedReason = iota + 1 // the session ended first
	unaskedLimit                             // maxUnicastEchoes
	unaskedExcluded                          // it is or may be excluded
)

// unconfirmed returns the neighbours to ask by unicast: those with an entry that
// proves nothing and that did not answer the echo request to ff02::1, once each
// and at most maxUnicastEchoes in a session.
//
// Only link-local addresses, as these cannot leave the link or the interface,
// and every IPv6 host has one. A device that is or may be excluded is not asked.
// With an excluded IPv4 address that is one without a known IPv4 address. With an
// excluded IPv6 range beyond link-local it is every one: a host has several such
// addresses, so those we know do not rule out another.
func (s *Session) unconfirmed(host hostView, list []neighbour) []arpTarget {
	macs, addrs := s.table.excludedDevices(s.exclude)
	hasIPv4 := map[string]bool{}
	for _, n := range list { // unconfirmed entries too, which are not in the table
		hasIPv4[n.mac] = hasIPv4[n.mac] || n.addr.Is4()
		if s.exclude.macs[n.mac] || scope.Contains(s.exclude.prefixes, n.addr) {
			macs[n.mac] = true
		}
	}
	for _, n := range list {
		if macs[n.mac] {
			addrs[n.addr] = true
		}
	}
	noIPv4, nobody := false, s.exclude.unreadable
	for _, p := range s.exclude.prefixes {
		switch {
		case p.Addr().Is4():
			noIPv4 = true
		case !linkLocal6(p.Addr()) || p.Bits() < 10: // fe80::/10
			nobody = true
		}
	}
	// The queue is made anew, without the entries that are gone.
	maps.DeleteFunc(s.unasked, func(_ arpTarget, u unasked) bool { return u.reason == unaskedQueued })
	var out []arpTarget
	for _, i := range host.links {
		p, l := s.sender(host, i.Name)
		if p == nil {
			continue
		}
		e, ok := p.link.(echoLink)
		if _, may := echoSource(l); !ok || !may || e.openError() != nil {
			continue
		}
		// The replies to ff02::1 come first, and save most of these requests.
		if !s.exclude.any && (!p.echoed || time.Since(p.echoedAt) < refreshEvery) {
			continue
		}
		for _, n := range list {
			target := arpTarget{iface: p.name, addr: n.addr}
			_, done := s.unicast[target]
			switch {
			case n.iface != p.index || !linkLocal6(n.addr) || host.macs[n.mac] || host.addrs[n.addr]:
			case done || present(p, n):
			case nobody || addrs[n.addr] || noIPv4 && !hasIPv4[n.mac]:
				s.unasked[target] = unasked{n.mac, unaskedExcluded}
			case len(s.unicast)+len(out) >= maxUnicastEchoes:
				s.unasked[target] = unasked{n.mac, unaskedLimit}
			default:
				s.targetMAC[target] = n.mac
				s.unasked[target] = unasked{n.mac, unaskedQueued} // until it is sent
				out = append(out, target)
			}
		}
	}
	return out
}

// askNeighbour sends one echo request by unicast, and reports whether it did. A
// device that turned out to be excluded since the queue was made is left out.
func (s *Session) askNeighbour(target arpTarget) bool {
	p, _ := s.sender(*s.view.Load(), target.iface)
	if p == nil || answered(p.link, target.addr) {
		return false
	}
	e, ok := p.link.(echoLink)
	if !ok {
		return false
	}
	// By MAC too: an unconfirmed address is not in the table.
	mac := s.targetMAC[target]
	if macs, _ := s.table.excludedDevices(s.exclude); macs[mac] || s.table.heldByExcluded(target.addr, s.exclude) {
		s.unasked[target] = unasked{mac, unaskedExcluded}
		return false
	}
	s.unicast[target] = true
	delete(s.unasked, target)
	if err := e.echoTo(target.addr); err != nil && !unreachable(err) {
		p.failed.Store(true)
	}
	return true
}

// countUnasked counts the devices on iface that were not asked and not found
// otherwise, by reason.
func (s *Session) countUnasked(iface string) map[unaskedReason]int {
	why := map[string]unaskedReason{} // by MAC
	for target, u := range s.unasked {
		if target.iface == iface && !s.table.has(u.mac, target.addr) {
			why[u.mac] = max(why[u.mac], u.reason)
		}
	}
	n := map[unaskedReason]int{}
	for _, reason := range why {
		n[reason]++
	}
	return n
}

// unreachable reports an error that is about one destination and not about the
// socket.
func unreachable(err error) bool {
	return slices.ContainsFunc([]syscall.Errno{
		syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN,
		10051, 10064, 10065, // the same on Windows: WSAENETUNREACH, WSAEHOSTDOWN, WSAEHOSTUNREACH
	}, func(e syscall.Errno) bool { return errors.Is(err, e) })
}

func answered(l link, a netip.Addr) bool {
	e, ok := l.(echoLink)
	return ok && e.answered(a)
}

// probe sends the echo requests and the ARP requests until the session ends.
func (s *Session) probe() {
	// Rounded up, so that no second has more requests than allowed.
	interval := (time.Second + time.Duration(s.opt.ARPPerSecond) - 1) / time.Duration(s.opt.ARPPerSecond)
	ask := s.ask
	if s.sys.reduced {
		ask = s.askNeighbour
	}
	var queue []arpTarget
	var nextARP, nextRefresh time.Time
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
		}
		if s.ctx.Err() != nil {
			return
		}
		if !time.Now().Before(nextRefresh) {
			queue = nil
			if host, err := s.sys.host(); err != nil {
				s.noHost = true // so we do not know our own addresses
			} else {
				s.view.Store(&host)
				s.checkCarrier(host)
				s.echo(host)
				if s.sys.reduced {
					// Often, as an entry is fresh for seconds only.
					queue = s.unconfirmed(host, s.readNeighbours())
				} else {
					queue = s.pending(host)
				}
			}
			nextRefresh = time.Now().Add(refreshEvery)
		}
		if len(queue) > 0 && !time.Now().Before(nextARP) {
			var ran bool
			if nextARP, ran = s.sys.pace.do(interval, func() bool { return ask(queue[0]) }); ran {
				queue = queue[1:]
			}
		}
		wake := nextRefresh
		if len(queue) > 0 && nextARP.Before(wake) {
			wake = nextARP
		}
		timer.Reset(time.Until(wake))
	}
}

// checkCarrier marks the interfaces that have no carrier now, or are gone.
func (s *Session) checkCarrier(host hostView) {
	for _, p := range s.ports {
		p.noCarrier = p.noCarrier || !slices.ContainsFunc(host.links, func(l netutil.Interface) bool {
			return l.Name == p.name && l.Index == p.index && l.Running
		})
	}
}

// pending returns the addresses still to ask for, within the budget of the run,
// and marks the interfaces with more than that.
func (s *Session) pending(host hostView) []arpTarget {
	plan := arpTargets(s.table, s.opt, host)
	s.tagged = plan.taggedOnly
	for iface := range plan.overBudget {
		s.over[iface] = true
	}
	var out []arpTarget
	for _, target := range plan.targets {
		switch {
		case s.asked[target]:
		case len(s.asked)+len(out) == maxARPTargets:
			s.over[target.iface] = true
		default:
			out = append(out, target)
		}
	}
	return out
}

// ask sends one ARP request, and reports whether it did. An address that an
// excluded device was seen with since the plan was made is left out.
func (s *Session) ask(target arpTarget) bool {
	p, l := s.sender(*s.view.Load(), target.iface)
	if p == nil || s.table.heldByExcluded(target.addr, s.exclude) {
		return false
	}
	src, ok := ownIPv4(l, target.addr)
	if !ok {
		return false
	}
	s.asked[target] = true
	if err := p.link.send(arpRequest(l.MAC, src, target.addr)); err != nil {
		p.failed.Store(true)
	}
	return true
}

// echo sends the echo request on each interface that had none yet.
func (s *Session) echo(host hostView) {
	if s.exclude.any {
		return
	}
	for _, i := range host.links {
		p, l := s.sender(host, i.Name)
		if p == nil || p.echoed {
			continue
		}
		src, ok := echoSource(l)
		if !ok {
			continue
		}
		var err error
		if e, ok := p.link.(echoLink); ok {
			err = e.echo(src)
		} else {
			var frame []byte
			if frame, err = echoRequest(l.MAC, src, rand.IntN(1<<16)); err == nil {
				err = p.link.send(frame)
			}
		}
		if p.echoFailed = err != nil; p.echoFailed { // it is tried again
			continue
		}
		p.echoed, p.echoedAt = true, time.Now()
	}
}

// echoSource returns the link-local address of l. An interface without an IPv4
// address sends nothing.
func echoSource(l netutil.Interface) (netip.Addr, bool) {
	if _, ok := ownIPv4(l, netip.Addr{}); !ok {
		return netip.Addr{}, false
	}
	return ownLinkLocal(l)
}

// sender returns the port to send on and the interface as it is now, or nil if
// nothing can be sent there.
func (s *Session) sender(host hostView, name string) (*port, netutil.Interface) {
	for _, p := range s.ports {
		if p.name != name || p.link == nil || p.dead.Load() {
			continue
		}
		for _, l := range host.links {
			if l.Name == name && l.Index == p.index && len(l.MAC) == 6 && l.Running {
				return p, l
			}
		}
	}
	return nil, netutil.Interface{}
}
