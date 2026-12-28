// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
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
		"control":                        {link: host, list: []neighbour{stale(hostMAC, link)}, want: 1},
		"answered the multicast echo":    {link: host, list: []neighbour{stale(hostMAC, link)}, replied: []string{link}},
		"fresh":                          {link: host, list: []neighbour{fresh(hostMAC, link)}},
		"ourselves":                      {link: host, list: []neighbour{stale(ownMAC, link)}},
		"another interface":              {link: host, list: []neighbour{{iface: 999, mac: hostMAC, addr: netip.MustParseAddr(link), stale: true}}},
		"being checked":                  {link: host, list: []neighbour{{mac: hostMAC, addr: netip.MustParseAddr(link), waiting: true}}, want: 1},
		"may have the excluded IPv6":     {link: host, opt: Options{ExcludePrefixes: prefixes("2001:db8::5/128")}, list: []neighbour{stale(hostMAC, link)}},
		"has another global address":     {link: host, opt: Options{ExcludePrefixes: prefixes("2001:db8::5/128")}, list: []neighbour{stale(hostMAC, link), stale(hostMAC, "2001:db8::6")}},
		"wider than link-local excluded": {link: host, opt: Options{ExcludePrefixes: prefixes("fe00::/9")}, list: []neighbour{stale(hostMAC, "fe80::1")}},
		"IPv4":                           {link: host, list: []neighbour{stale(hostMAC, v4)}},
		"not link-local":                 {link: host, list: []neighbour{stale(hostMAC, "2001:db8::1"), stale(hostMAC, "fd00::1")}},
		"no carrier":                     {link: down, list: []neighbour{stale(hostMAC, link)}},
		"no own IPv4 address":            {link: noIPv4, list: []neighbour{stale(hostMAC, link)}},
		"unreadable exclusion":           {link: host, opt: Options{ExcludePrefixes: []netip.Prefix{{}}}, list: []neighbour{stale(hostMAC, link)}},
		"excluded MAC":                   {link: host, opt: Options{ExcludeMACs: []string{hostMAC}}, list: []neighbour{stale(hostMAC, link)}},
		"another MAC excluded":           {link: host, opt: Options{ExcludeMACs: []string{otherMAC}}, list: []neighbour{stale(hostMAC, link)}, want: 1},
		"address of an excluded MAC":     {link: host, opt: Options{ExcludeMACs: []string{otherMAC}}, list: []neighbour{stale(hostMAC, link), stale(otherMAC, link)}},
		"excluded address":               {link: host, opt: Options{ExcludePrefixes: prefixes(link + "/128")}, list: []neighbour{stale(hostMAC, link)}},
		"another address excluded":       {link: host, opt: Options{ExcludePrefixes: prefixes("fe80::7/128")}, list: []neighbour{stale(hostMAC, link)}, want: 1},
		"excluded by a stale address":    {link: host, opt: Options{ExcludePrefixes: prefixes("2001:db8::1/128")}, list: []neighbour{stale(hostMAC, link), stale(hostMAC, "2001:db8::1")}},
		"excluded by its IPv4 address":   {link: host, opt: Options{ExcludePrefixes: prefixes(v4 + "/32")}, list: []neighbour{stale(hostMAC, link), stale(hostMAC, v4b), stale(hostMAC, v4)}},
		"may have the excluded IPv4":     {link: host, opt: Options{ExcludePrefixes: prefixes(v4 + "/32")}, list: []neighbour{stale(hostMAC, link)}},
		"has another IPv4 address":       {link: host, opt: Options{ExcludePrefixes: prefixes(v4 + "/32")}, list: []neighbour{stale(hostMAC, link), stale(hostMAC, v4b)}, want: 1},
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

// An entry that the system is checking proves nothing, whoever used it: a packet
// of the sweep to a host that is off has this effect too.
func TestEntryBeingCheckedIsNotPresent(t *testing.T) {
	for _, addr := range []string{"192.168.10.9", "fe80::1"} {
		for _, alive := range []bool{false, true} {
			t.Run(fmt.Sprint(addr, alive), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := newFakeSystem(eth0())
					n := staleEntry(f.host.links[0], hostMAC, addr)
					n.stale, n.waiting = false, true
					f.setNeighbours(n)
					sys, _ := reducedSystem(f, nil)
					table := NewTable()
					s := start(t.Context(), Options{Listen: 12 * time.Second}, table, sys)
					s.WaitWindow(t.Context())
					if snap := table.snapshot(); len(snap) != 0 {
						t.Errorf("counts as present: %v", snap)
					}
					// The outcome comes only after Stop has begun.
					time.AfterFunc(6*time.Second, func() {
						n.waiting = false
						if alive {
							f.setNeighbours(n)
						} else {
							f.setNeighbours()
						}
					})
					began := time.Now()
					s.Stop()
					if took := time.Since(began); took > settleTime {
						t.Errorf("Stop took %v", took)
					}
					if got := table.snapshot()[hostMAC] != nil; got != alive {
						t.Errorf("found: %v, want %v", got, alive)
					}
				})
			})
		}
	}
}

func TestStopWaitsOnlyForOpenChecks(t *testing.T) {
	for name, c := range map[string]struct {
		known, cancel bool
		want          time.Duration
	}{
		"never settled": {want: settleTime},
		"known already": {known: true},
		"cancelled":     {cancel: true, want: 2 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				n := staleEntry(f.host.links[0], hostMAC, "192.168.10.9")
				n.stale = false
				if c.known {
					f.setNeighbours(n)
				}
				sys, _ := reducedSystem(f, nil)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := start(ctx, Options{Listen: time.Second}, NewTable(), sys)
				s.WaitWindow(t.Context())
				n.waiting = true
				f.setNeighbours(n)
				if c.cancel {
					time.AfterFunc(2*time.Second, cancel)
				}
				began := time.Now()
				s.Stop()
				if took := time.Since(began); took != c.want {
					t.Errorf("Stop took %v, want %v", took, c.want)
				}
			})
		})
	}
}

// A device that turns out to be excluded after the queue was made is not asked.
func TestExclusionIsCheckedBeforeSending(t *testing.T) {
	const third = "00:00:5e:00:53:33"
	for name, add := range map[string]neighbour{
		"its excluded address shows": {mac: third, addr: netip.MustParseAddr("192.168.10.66")},
		"an excluded MAC has it":     {mac: "00:00:5e:00:53:66", addr: netip.MustParseAddr("fe80::3")},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				l := f.host.links[0]
				var list []neighbour
				for i, mac := range []string{hostMAC, otherMAC, third} {
					list = append(list, staleEntry(l, mac, fmt.Sprintf("fe80::%d", i+1)), staleEntry(l, mac, fmt.Sprintf("192.168.10.%d", i+20)))
				}
				f.setNeighbours(list...)
				sys, echoes := reducedSystem(f, nil)
				o := Options{Listen: 1500 * time.Millisecond, ARPPerSecond: 1, ExcludeMACs: []string{"00:00:5e:00:53:66"}, ExcludePrefixes: prefixes("192.168.10.66/32")}
				s := start(t.Context(), o, NewTable(), sys)
				time.Sleep(1200 * time.Millisecond)
				add.iface = l.Index
				f.setNeighbours(append(list, add)...)
				s.WaitWindow(t.Context()) // reads the table again
				time.Sleep(3 * time.Second)
				s.Stop()
				if got := echoes["eth0"].unicasts(); len(got) != 2 || slices.Contains(got, netip.MustParseAddr("fe80::3")) {
					t.Errorf("asked %v, want fe80::1 and fe80::2", got)
				}
			})
		})
	}
}

func TestUnaskedAreCounted(t *testing.T) {
	for name, c := range map[string]struct {
		opt             Options
		n               int
		excluded, limit int
	}{
		"exclusion":            {opt: Options{ExcludePrefixes: prefixes("2001:db8::5/128")}, n: 3, excluded: 3},
		"unreadable exclusion": {opt: Options{ExcludePrefixes: []netip.Prefix{{}}}, n: 3, excluded: 3},
		"limit":                {n: maxUnicastEchoes + 50, limit: 50},
		"all asked":            {n: 3},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				f.setNeighbours(manyStale(f.host.links[0], c.n)...)
				sys, _ := reducedSystem(f, nil)
				c.opt.Listen = time.Minute
				s := start(t.Context(), c.opt, NewTable(), sys)
				s.WaitWindow(t.Context())
				want := partial("eth0", "platform_limited")
				want.UnaskedExcluded, want.UnaskedLimit = c.excluded, c.limit
				wantCoverage(t, s.Stop(), want)
			})
		})
	}
}

// What is lost during the session shows, also after a good start.
func TestReducedLossesDuringTheSession(t *testing.T) {
	broken := errors.New("broken")
	for name, lose := range map[string]func(*fakeSystem, error){
		"interfaces": func(f *fakeSystem, err error) { f.hostErr = err },
		"neighbours": func(f *fakeSystem, err error) { f.neighErr = err },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				sys, _ := reducedSystem(f, nil)
				s := start(t.Context(), Options{Listen: time.Minute}, NewTable(), sys)
				set := func(err error) {
					f.mu.Lock()
					defer f.mu.Unlock()
					lose(f, err)
				}
				time.Sleep(12 * time.Second)
				set(broken)
				time.Sleep(6 * time.Second)
				set(nil)
				s.WaitWindow(t.Context())
				wantCoverage(t, s.Stop(), partial("eth0", "socket_error"))
			})
		})
	}
}

func TestEchoFailures(t *testing.T) {
	for name, c := range map[string]struct {
		echo, unicast error
		recovers      bool
		want          string
	}{
		"echo made good":       {echo: errors.New("broken"), recovers: true, want: "platform_limited"},
		"echo keeps failing":   {echo: errors.New("broken"), want: "socket_error"},
		"no route":             {unicast: &net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.EHOSTUNREACH)}, want: "platform_limited"},
		"no route, on Windows": {unicast: &net.OpError{Op: "write", Err: os.NewSyscallError("wsasendto", syscall.Errno(10065))}, want: "platform_limited"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				f.setNeighbours(staleEntry(f.host.links[0], hostMAC, "fe80::1"))
				sys, echoes := reducedSystem(f, nil)
				e := echoes["eth0"]
				e.echoErr = c.echo
				e.onAsk = func(netip.Addr) (bool, error) { return false, c.unicast }
				s := start(t.Context(), Options{Listen: time.Minute}, NewTable(), sys)
				time.Sleep(7 * time.Second)
				if c.recovers {
					e.mu.Lock()
					e.echoErr = nil
					e.mu.Unlock()
				}
				s.WaitWindow(t.Context())
				wantCoverage(t, s.Stop(), partial("eth0", c.want))
			})
		})
	}
}

// Those still in the queue when the session ends were not asked either.
func TestQueuedAtTheEndAreCounted(t *testing.T) {
	const listen = refreshEvery + 3500*time.Millisecond // 4 requests at one per second
	for name, c := range map[string]struct {
		cancel bool
		gone   bool // the entries leave the table while they wait
		n      int
		want   Coverage
	}{
		"stopped":         {n: 20, want: Coverage{UnaskedQueued: 16}},
		"cancelled":       {n: 20, cancel: true, want: Coverage{UnaskedQueued: 16}},
		"no longer there": {n: 20, gone: true},
		"with the limit":  {n: maxUnicastEchoes + 10, want: Coverage{UnaskedLimit: 10, UnaskedQueued: maxUnicastEchoes - 4}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				f.setNeighbours(manyStale(f.host.links[0], c.n)...)
				sys, echoes := reducedSystem(f, nil)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := start(ctx, Options{Listen: listen, ARPPerSecond: 1}, NewTable(), sys)
				s.WaitWindow(t.Context())
				if n := len(echoes["eth0"].unicasts()); n != 4 {
					t.Fatalf("asked %d, want 4", n)
				}
				if c.gone {
					f.setNeighbours()
					time.Sleep(refreshEvery)
				}
				if c.cancel {
					cancel()
				}
				c.want.Interface, c.want.Level, c.want.Reason = "eth0", "partial", "platform_limited"
				wantCoverage(t, s.Stop(), c.want)
			})
		})
	}
}

// A device with addresses left out for different reasons counts once.
func TestUnaskedDeviceCountsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		list := manyStale(f.host.links[0], maxUnicastEchoes+10)
		for i := range list {
			list[i].mac = hostMAC
		}
		f.setNeighbours(list...)
		sys, _ := reducedSystem(f, nil)
		s := start(t.Context(), Options{Listen: refreshEvery + 500*time.Millisecond, ARPPerSecond: 1}, NewTable(), sys)
		s.WaitWindow(t.Context())
		want := partial("eth0", "platform_limited")
		want.UnaskedLimit = 1
		wantCoverage(t, s.Stop(), want)
	})
}
