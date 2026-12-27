// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"context"
	"errors"
	"io/fs"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// Coverage says how much of the segment behind one interface a session saw.
type Coverage struct {
	Interface string
	Level     string // full, partial or unavailable
	// Reason is empty for full. Of several reasons, the first in the order of
	// the constants below is given.
	Reason         string
	RandomisedMACs int
}

// Values of Coverage.Level and Coverage.Reason. An unavailable interface has
// no_permission, platform_limited or socket_error.
const (
	levelFull        = "full"
	levelPartial     = "partial"
	levelUnavailable = "unavailable"

	// The process may not open the socket, by its rights or by its sandbox.
	reasonNoPermission = "no_permission"
	// The system or the kind of interface does not allow it.
	reasonPlatform = "platform_limited"
	// A socket failed, or the interface went down for a time.
	reasonSocket = "socket_error"
	// The kernel had more frames than this process could read.
	reasonDropped = "frames_dropped"
	// Table.Dropped: the table had no room for something.
	reasonTableFull = "table_full"
	// Without an own IPv4 address the session only listens there.
	reasonNoIPv4 = "no_ipv4_address"
	// Addresses worth an ARP request were not asked for: more than one run may
	// ask for, or the session stopped before it got to them.
	reasonARPBudget = "arp_budget"
	// An exclusion forbids the echo request to all IPv6 hosts (echoExcluded).
	reasonEchoExcluded = "echo_excluded"
)

const (
	defaultListen       = 120 * time.Second
	defaultARPPerSecond = 10
	// refreshEvery is how often the session looks at its own addresses and at
	// the ranges seen so far.
	refreshEvery = 5 * time.Second
)

// Options sets up a session.
type Options struct {
	Listen          time.Duration  // the window of WaitWindow; 0 means 120 seconds
	ARPPerSecond    int            // over all interfaces together; 0 means 10
	ExtraRanges     []netip.Prefix // private IPv4 ranges to ask for besides those seen
	ExcludePrefixes []netip.Prefix // never probed
	ExcludeMACs     []string       // never probed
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

// neighbour is an entry of the kernel's IPv6 neighbour table.
type neighbour struct {
	iface int // index
	mac   string
	addr  netip.Addr
}

// system is what a session needs from the operating system.
type system struct {
	host       func() (hostView, error)
	open       func(netutil.Interface) (link, error)
	neighbours func() ([]neighbour, error)
}

// hostSystem is the machine we run on. openLink and readNeighbours differ by
// operating system.
func hostSystem() system {
	return system{host: readHost, open: openLink, neighbours: readNeighbours}
}

func readHost() (hostView, error) {
	h := hostView{macs: map[string]bool{}, addrs: map[netip.Addr]bool{}}
	var err error
	if h.links, err = netutil.PhysicalInterfaces(); err != nil {
		return hostView{}, err
	}
	all, err := net.Interfaces()
	if err != nil {
		return hostView{}, err
	}
	for _, i := range all {
		h.macs[i.HardwareAddr.String()] = true
	}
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
type Session struct {
	opt     Options
	table   *Table
	sys     system
	started time.Time
	ctx     context.Context // ends with Stop too
	cancel  context.CancelFunc
	ports   []*port // by interface name
	wg      sync.WaitGroup
	view    atomic.Pointer[hostView] // the last one read; never nil

	noNeighbours atomic.Bool // the neighbour table could not be read

	// Only for the probe goroutine, and for Stop once that has ended.
	asked map[arpTarget]bool
	over  map[string]bool // interfaces with addresses beyond the budget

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
	lost   bool        // set before the end of the probe goroutine
	echoed bool        // only for the probe goroutine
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
	s := &Session{opt: o, table: t, sys: sys, started: time.Now(), asked: map[arpTarget]bool{}, over: map[string]bool{}}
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
// A second call returns the same.
func (s *Session) Stop() []Coverage {
	s.stop.Do(func() {
		if s.ctx.Err() == nil {
			s.readNeighbours()
		}
		s.cancel()
		s.wg.Wait()
		s.result = s.coverage()
	})
	return append([]Coverage(nil), s.result...)
}

func (s *Session) coverage() []Coverage {
	hasIPv4, hasLinkLocal := map[string]bool{}, map[string]bool{}
	host := *s.view.Load()
	for _, l := range host.links {
		_, hasIPv4[l.Name] = ownIPv4(l, netip.Addr{})
		_, hasLinkLocal[l.Name] = ownLinkLocal(l)
	}
	for _, target := range s.pending(host) {
		s.over[target.iface] = true
	}
	noEcho := echoExcluded(s.opt)
	var out []Coverage
	for _, p := range s.ports {
		c := Coverage{Interface: p.name, Level: levelPartial, RandomisedMACs: s.table.RandomisedMACs(p.name)}
		switch {
		case p.link == nil:
			c.Level, c.Reason = levelUnavailable, p.reason
		case p.failed.Load() || s.noNeighbours.Load():
			c.Reason = reasonSocket
		case p.lost:
			c.Reason = reasonDropped
		case s.table.Dropped(p.name):
			c.Reason = reasonTableFull
		case !hasIPv4[p.name]:
			c.Reason = reasonNoIPv4
		case s.over[p.name]:
			c.Reason = reasonARPBudget
		case noEcho && hasLinkLocal[p.name]:
			c.Reason = reasonEchoExcluded
		default:
			c.Level = levelFull
		}
		out = append(out, c)
	}
	return out
}

// listen puts what arrives at p into the table until the session ends.
func (s *Session) listen(p *port) {
	defer p.dead.Store(true)
	buf := make([]byte, maxFrame)
	for {
		n, vlan, err := p.link.read(buf)
		switch {
		case err == nil:
			s.observe(p.name, buf[:n], vlan)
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

func (s *Session) observe(iface string, frame []byte, vlan int) {
	own := s.view.Load().macs
	seen, ok := Parse(iface, frame)
	if !ok || own[seen.MAC] {
		return
	}
	if vlan != 0 { // the system takes out the outer tag, which names the VLAN
		seen.VLAN = vlan
	}
	seen.Probed = isAnswer(frame, own)
	s.table.Add(seen)
}

// readNeighbours adds the kernel's IPv6 neighbours. Such an entry says that
// this machine asked for the address, so it counts as an answer.
func (s *Session) readNeighbours() {
	list, err := s.sys.neighbours()
	if err != nil {
		s.noNeighbours.Store(true)
		return
	}
	own := s.view.Load().macs
	for _, n := range list {
		for _, p := range s.ports {
			if p.index == n.iface && p.link != nil && !own[n.mac] {
				s.table.Add(Sighting{Interface: p.name, MAC: n.mac, Source: "neighbour", Addrs: []netip.Addr{n.addr}, Probed: true})
			}
		}
	}
}

// probe sends the echo requests and the ARP requests until the session ends.
func (s *Session) probe() {
	// Rounded up, so that no second has more requests than allowed.
	interval := (time.Second + time.Duration(s.opt.ARPPerSecond) - 1) / time.Duration(s.opt.ARPPerSecond)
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
			if host, err := s.sys.host(); err == nil {
				s.view.Store(&host)
				s.echo(host)
				queue = s.pending(host)
			}
			nextRefresh = time.Now().Add(refreshEvery)
		}
		if len(queue) > 0 && !time.Now().Before(nextARP) {
			if s.ask(queue[0]) {
				nextARP = time.Now().Add(interval)
			}
			queue = queue[1:]
		}
		wake := nextRefresh
		if len(queue) > 0 && nextARP.Before(wake) {
			wake = nextARP
		}
		timer.Reset(time.Until(wake))
	}
}

// pending returns the addresses still to ask for, within the budget of the run,
// and marks the interfaces with more than that.
func (s *Session) pending(host hostView) []arpTarget {
	targets, over := arpTargets(s.table, s.opt, host)
	for iface := range over {
		s.over[iface] = true
	}
	var out []arpTarget
	for _, target := range targets {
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
// excluded MAC has claimed since the plan was made is left out.
func (s *Session) ask(target arpTarget) bool {
	p, l := s.sender(*s.view.Load(), target.iface)
	if p == nil || s.table.addrsOf(excludedMACs(s.opt))[target.addr] {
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
	if echoExcluded(s.opt) {
		return
	}
	for _, i := range host.links {
		p, l := s.sender(host, i.Name)
		if p == nil || p.echoed {
			continue
		}
		_, hasIPv4 := ownIPv4(l, netip.Addr{})
		src, ok := ownLinkLocal(l)
		if !ok || !hasIPv4 {
			continue
		}
		p.echoed = true
		frame, err := echoRequest(l.MAC, src, rand.IntN(1<<16))
		if err == nil {
			err = p.link.send(frame)
		}
		if err != nil {
			p.failed.Store(true)
		}
	}
}

// sender returns the port to send on and the interface as it is now, or nil if
// nothing can be sent there.
func (s *Session) sender(host hostView, name string) (*port, netutil.Interface) {
	for _, p := range s.ports {
		if p.name != name || p.link == nil || p.dead.Load() {
			continue
		}
		for _, l := range host.links {
			if l.Name == name && l.Index == p.index && len(l.MAC) == 6 {
				return p, l
			}
		}
	}
	return nil, netutil.Interface{}
}
