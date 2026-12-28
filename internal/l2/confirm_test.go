// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

func staleEntry(l netutil.Interface, mac, addr string) neighbour {
	return neighbour{iface: l.Index, mac: mac, addr: netip.MustParseAddr(addr), stale: true}
}

// setNeighbours replaces the neighbour table.
func (f *fakeSystem) setNeighbours(list ...neighbour) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.neighbour = list
}

func (l *fakeEcho) unicasts() []netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.asked)
}

// The replies to ff02::1 do not arrive, as can happen on Windows: a host
// with a stale entry is found by asking it alone.
func TestStaleNeighbourIsAsked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		f.setNeighbours(staleEntry(f.host.links[0], hostMAC, "fe80::1"))
		sys, echoes := reducedSystem(f, nil)
		echoes["eth0"].onAsk = func(netip.Addr) (bool, error) { return true, nil }
		table := NewTable()
		s := start(t.Context(), Options{Listen: time.Minute}, table, sys)
		s.WaitWindow(t.Context())
		wantCoverage(t, s.Stop(), partial("eth0", "platform_limited"))
		if got := echoes["eth0"].unicasts(); len(got) != 1 || got[0] != netip.MustParseAddr("fe80::1") {
			t.Errorf("asked %v, want fe80::1 once", got)
		}
		if snap := table.snapshot(); len(snap) != 1 || snap[hostMAC] == nil {
			t.Errorf("table has %v, want %s", snap, hostMAC)
		}
	})
}

// Our request makes the system check the entry. Until that has an outcome the
// entry is no longer stale, but the device may be gone.
func TestAskingDoesNotMakeAnAbsentDevicePresent(t *testing.T) {
	for name, c := range map[string]struct {
		after []neighbour // what the check leaves behind
		found bool
	}{
		"gone":      {nil, false},
		"confirmed": {[]neighbour{{mac: hostMAC, addr: netip.MustParseAddr("fe80::1")}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				index := f.host.links[0].Index
				f.setNeighbours(staleEntry(f.host.links[0], hostMAC, "fe80::1"))
				sys, echoes := reducedSystem(f, nil)
				echoes["eth0"].onAsk = func(a netip.Addr) (bool, error) {
					f.setNeighbours(neighbour{iface: index, mac: hostMAC, addr: a, waiting: true})
					return false, nil
				}
				table := NewTable()
				s := start(t.Context(), Options{Listen: time.Minute}, table, sys)
				time.Sleep(20 * time.Second)
				synctest.Wait()
				if n := len(echoes["eth0"].unicasts()); n != 1 {
					t.Errorf("asked %d times, want 1", n)
				}
				if snap := table.snapshot(); len(snap) != 0 {
					t.Errorf("an entry being checked counts as present: %v", snap)
				}
				for i := range c.after {
					c.after[i].iface = index
				}
				f.setNeighbours(c.after...)
				s.WaitWindow(t.Context())
				s.Stop()
				if got := table.snapshot()[hostMAC] != nil; got != c.found {
					t.Errorf("found: %v, want %v", got, c.found)
				}
			})
		})
	}
}

func TestWhoIsNotAsked(t *testing.T) {
	const v4, v4b, link = "192.168.10.9", "192.168.10.10", "fe80::1"
	host := eth0()
	stale := func(mac, addr string) neighbour { return staleEntry(host, mac, addr) }
	fresh := func(mac, addr string) neighbour {
		n := stale(mac, addr)
		n.stale = false
		return n
	}
	down, noIPv4 := eth0(), nic("eth0", ownMAC, ownLink+"/64")
	down.Running = false
	for name, c := range map[string]struct {
		link    netutil.Interface
		opt     Options
		list    []neighbour
		replied []string
		want    int
	}{
		"control":                      {link: host, list: []neighbour{stale(hostMAC, link)}, want: 1},
		"answered the multicast echo":  {link: host, list: []neighbour{stale(hostMAC, link)}, replied: []string{link}},
		"fresh":                        {link: host, list: []neighbour{fresh(hostMAC, link)}},
		"ourselves":                    {link: host, list: []neighbour{stale(ownMAC, link)}},
		"another interface":            {link: host, list: []neighbour{{iface: 999, mac: hostMAC, addr: netip.MustParseAddr(link), stale: true}}},
		"IPv4":                         {link: host, list: []neighbour{stale(hostMAC, v4)}},
		"not link-local":               {link: host, list: []neighbour{stale(hostMAC, "2001:db8::1"), stale(hostMAC, "fd00::1")}},
		"no carrier":                   {link: down, list: []neighbour{stale(hostMAC, link)}},
		"no own IPv4 address":          {link: noIPv4, list: []neighbour{stale(hostMAC, link)}},
		"unreadable exclusion":         {link: host, opt: Options{ExcludePrefixes: []netip.Prefix{{}}}, list: []neighbour{stale(hostMAC, link)}},
		"excluded MAC":                 {link: host, opt: Options{ExcludeMACs: []string{hostMAC}}, list: []neighbour{stale(hostMAC, link)}},
		"another MAC excluded":         {link: host, opt: Options{ExcludeMACs: []string{otherMAC}}, list: []neighbour{stale(hostMAC, link)}, want: 1},
		"address of an excluded MAC":   {link: host, opt: Options{ExcludeMACs: []string{otherMAC}}, list: []neighbour{stale(hostMAC, link), stale(otherMAC, link)}},
		"excluded address":             {link: host, opt: Options{ExcludePrefixes: prefixes(link + "/128")}, list: []neighbour{stale(hostMAC, link)}},
		"another address excluded":     {link: host, opt: Options{ExcludePrefixes: prefixes("fe80::7/128")}, list: []neighbour{stale(hostMAC, link)}, want: 1},
		"excluded by a stale address":  {link: host, opt: Options{ExcludePrefixes: prefixes("2001:db8::1/128")}, list: []neighbour{stale(hostMAC, link), stale(hostMAC, "2001:db8::1")}},
		"excluded by its IPv4 address": {link: host, opt: Options{ExcludePrefixes: prefixes(v4 + "/32")}, list: []neighbour{stale(hostMAC, link), stale(hostMAC, v4b), stale(hostMAC, v4)}},
		"may have the excluded IPv4":   {link: host, opt: Options{ExcludePrefixes: prefixes(v4 + "/32")}, list: []neighbour{stale(hostMAC, link)}},
		"has another IPv4 address":     {link: host, opt: Options{ExcludePrefixes: prefixes(v4 + "/32")}, list: []neighbour{stale(hostMAC, link), stale(hostMAC, v4b)}, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(c.link)
				list := slices.Clone(c.list)
				for i := range list {
					if list[i].iface != 999 {
						list[i].iface = f.host.links[0].Index
					}
				}
				f.setNeighbours(list...)
				sys, echoes := reducedSystem(f, nil, c.replied...)
				c.opt.Listen = time.Minute
				s := start(t.Context(), c.opt, NewTable(), sys)
				s.WaitWindow(t.Context())
				s.Stop()
				if got := echoes["eth0"].unicasts(); len(got) != c.want {
					t.Errorf("asked %v, want %d", got, c.want)
				}
			})
		})
	}
}

func manyStale(l netutil.Interface, n int) []neighbour {
	var list []neighbour
	for i := range n {
		list = append(list, staleEntry(l, fmt.Sprintf("00:11:22:33:%02x:%02x", i>>8, i&0xff), fmt.Sprintf("fe80::1:%x", i+1)))
	}
	return list
}

func TestUnicastEchoesAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		f.setNeighbours(manyStale(f.host.links[0], maxUnicastEchoes+50)...)
		sys, echoes := reducedSystem(f, nil)
		s := start(t.Context(), Options{Listen: 5 * time.Minute, ARPPerSecond: 7}, NewTable(), sys)
		s.WaitWindow(t.Context())
		s.Stop()
		e := echoes["eth0"]
		if len(e.asked) != maxUnicastEchoes {
			t.Errorf("asked %d, want %d", len(e.asked), maxUnicastEchoes)
		}
		if n := busiest(e.askedAt); n > 7 {
			t.Errorf("%d in one second, want at most 7", n)
		}
	})
}

func TestCancelEndsTheUnicastEchoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		f.setNeighbours(manyStale(f.host.links[0], 200)...)
		sys, echoes := reducedSystem(f, nil)
		ctx, cancel := context.WithCancel(t.Context())
		s := start(ctx, Options{Listen: time.Minute}, NewTable(), sys)
		time.Sleep(refreshEvery + time.Second)
		cancel()
		synctest.Wait()
		n := len(echoes["eth0"].unicasts())
		time.Sleep(10 * time.Second)
		s.Stop()
		if got := len(echoes["eth0"].unicasts()); n == 0 || n > 12 || got != n {
			t.Errorf("%d requests before the cancel and %d after it", n, got-n)
		}
	})
}

// A refused or failing socket shows in the coverage, also where an exclusion
// keeps the echo request back.
func TestReducedSocketCoverage(t *testing.T) {
	broken := errors.New("broken")
	for name, c := range map[string]struct {
		openErr, askErr error
		opt             Options
	}{
		"refused":                    {openErr: fs.ErrPermission},
		"refused, with an exclusion": {openErr: fs.ErrPermission, opt: Options{ExcludeMACs: []string{otherMAC}}},
		"broken":                     {openErr: broken},
		"unicast fails":              {askErr: broken},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				f.setNeighbours(staleEntry(f.host.links[0], hostMAC, "fe80::1"))
				sys, echoes := reducedSystem(f, c.openErr)
				echoes["eth0"].onAsk = func(netip.Addr) (bool, error) { return false, c.askErr }
				c.opt.Listen = time.Minute
				s := start(t.Context(), c.opt, NewTable(), sys)
				s.WaitWindow(t.Context())
				wantCoverage(t, s.Stop(), partial("eth0", "socket_error"))
				if n := len(echoes["eth0"].unicasts()); c.openErr != nil && n != 0 {
					t.Errorf("%d requests without a socket", n)
				}
			})
		})
	}
}
