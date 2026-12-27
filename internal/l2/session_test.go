// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// fakeLink is a socket without a network. Inside a synctest bubble the time of
// each sent frame comes from the fake clock.
type fakeLink struct {
	in      chan any // []byte, taggedFrame or error
	closed  chan struct{}
	lost    bool
	sendErr error

	mu     sync.Mutex
	sent   []sentFrame
	closes int
}

type taggedFrame struct {
	vlan  int
	frame []byte
}

type sentFrame struct {
	at    time.Time
	frame []byte
}

func (l *fakeLink) read(buf []byte) (int, int, error) {
	select {
	case v := <-l.in:
		switch v := v.(type) {
		case []byte:
			return copy(buf, v), 0, nil
		case taggedFrame:
			return copy(buf, v.frame), v.vlan, nil
		default:
			return 0, 0, v.(error)
		}
	case <-l.closed:
		return 0, 0, fs.ErrClosed
	}
}

func (l *fakeLink) send(frame []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closes > 0 {
		return fs.ErrClosed
	}
	l.sent = append(l.sent, sentFrame{time.Now(), slices.Clone(frame)})
	return l.sendErr
}

func (l *fakeLink) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sent)
}

func (l *fakeLink) dropped() bool { return l.lost }

func (l *fakeLink) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closes++; l.closes == 1 {
		close(l.closed)
	}
}

// arps returns the targets of the ARP requests sent, and checks their sender.
func (l *fakeLink) arps(t *testing.T, sender string) (targets []string, at []time.Time) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.sent {
		if binary.BigEndian.Uint16(s.frame[12:]) != etherARP {
			continue
		}
		if got := netip.AddrFrom4([4]byte(s.frame[28:32])).String(); got != sender {
			t.Fatalf("ARP sender %s, want %s", got, sender)
		}
		targets = append(targets, netip.AddrFrom4([4]byte(s.frame[38:42])).String())
		at = append(at, s.at)
	}
	return targets, at
}

func (l *fakeLink) echoes() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.sent {
		if binary.BigEndian.Uint16(s.frame[12:]) == etherIPv6 {
			n++
		}
	}
	return n
}

// fakeSystem is a machine with the given interfaces.
type fakeSystem struct {
	mu        sync.Mutex
	host      hostView
	hostErr   error
	openErr   map[string]error
	links     map[string]*fakeLink
	neighbour []neighbour
	neighErr  error
	pace      *pacer
}

func newFakeSystem(links ...netutil.Interface) *fakeSystem {
	f := &fakeSystem{host: hostWith(links...), openErr: map[string]error{}, links: map[string]*fakeLink{}, pace: &pacer{}}
	for _, l := range links {
		f.links[l.Name] = &fakeLink{in: make(chan any), closed: make(chan struct{})}
	}
	return f
}

func (f *fakeSystem) set(links ...netutil.Interface) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.host = hostWith(links...)
}

func (f *fakeSystem) system() system {
	return system{
		pace: f.pace,
		host: func() (hostView, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.host, f.hostErr
		},
		open: func(i netutil.Interface) (link, error) {
			if err := f.openErr[i.Name]; err != nil {
				return nil, err
			}
			return f.links[i.Name], nil
		},
		neighbours: func() ([]neighbour, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.neighbour, f.neighErr
		},
	}
}

func full(iface string) Coverage { return Coverage{Interface: iface, Level: "full"} }
func partial(iface, reason string) Coverage {
	return Coverage{Interface: iface, Level: "partial", Reason: reason}
}

func wantCoverage(t *testing.T, got []Coverage, want ...Coverage) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("coverage %+v, want %+v", got, want)
	}
}

func eth0() netutil.Interface { return nic("eth0", ownMAC, "192.168.10.5/24", ownLink+"/64") }

func announce(mac, addr string) []byte { return arpFrame(mac, mac, addr, 1) }

// busiest returns the most requests within one second.
func busiest(at []time.Time) int {
	slices.SortFunc(at, time.Time.Compare)
	most := 0
	for i := range at {
		n := 0
		for _, u := range at[i:] {
			if u.Sub(at[i]) < time.Second {
				n++
			}
		}
		most = max(most, n)
	}
	return most
}

// The limit is one for the process, however many sessions run.
func TestARPRateOfTwoSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var all []time.Time
		var sessions []*Session
		one, two := newFakeSystem(eth0()), newFakeSystem(eth0())
		two.pace = one.pace
		for _, f := range []*fakeSystem{one, two} {
			sessions = append(sessions, start(t.Context(), Options{Listen: time.Minute, ExtraRanges: prefixes("10.1.0.0/24")}, NewTable(), f.system()))
		}
		for i, f := range []*fakeSystem{one, two} {
			sessions[i].WaitWindow(t.Context())
			sessions[i].Stop()
			_, at := f.links["eth0"].arps(t, "192.168.10.5")
			if len(at) < 200 {
				t.Errorf("session %d sent only %d of 254 requests", i, len(at))
			}
			all = append(all, at...)
		}
		if most := busiest(all); most > 10 {
			t.Errorf("%d ARP requests in one second", most)
		}
	})
	if a, b := hostSystem().pace, hostSystem().pace; a == nil || a != b {
		t.Error("the sessions of this process do not share their pace")
	}
}

// At most ten ARP requests in any second, over all interfaces together.
func TestARPRate(t *testing.T) {
	for _, tc := range []struct{ set, want int }{{0, 10}, {-1, 10}, {10, 10}, {3, 3}, {25, 25}, {50, 50}, {51, 50}, {1 << 40, 50}} {
		t.Run(fmt.Sprint(tc.set), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0(), nic("eth1", ownMAC2, "192.168.11.5/24"), nic("eth2", otherMAC, "192.168.12.5/24"))
				s := start(t.Context(), Options{Listen: 2 * time.Minute, ARPPerSecond: tc.set, ExtraRanges: prefixes("10.1.0.0/24")}, NewTable(), f.system())
				time.Sleep(time.Second)
				// A second range appears during the first.
				f.links["eth1"].in <- announce(hostMAC, "172.16.5.10")
				s.WaitWindow(t.Context())
				s.Stop()
				var all []time.Time
				for i, sender := range []string{"192.168.10.5", "192.168.11.5", "192.168.12.5"} {
					targets, at := f.links[fmt.Sprintf("eth%d", i)].arps(t, sender)
					if len(targets) == 0 && tc.want >= 10 {
						t.Errorf("no ARP on eth%d", i)
					}
					all = append(all, at...)
				}
				slices.SortFunc(all, time.Time.Compare)
				if most := busiest(all); most > tc.want {
					t.Errorf("%d ARP requests in one second, limit %d", most, tc.want)
				}
				if least := min(1016, tc.want*120-tc.want); len(all) < least {
					t.Errorf("only %d requests in two minutes, want at least %d", len(all), least)
				}
			})
		})
	}
}

func TestBudgetIsPerRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		s := start(t.Context(), Options{Listen: 15 * time.Minute}, NewTable(), f.system())
		in := f.links["eth0"].in
		for i := range 20 {
			in <- announce(nthMAC(i), fmt.Sprintf("172.16.%d.1", i))
		}
		time.Sleep(392 * time.Second) // between two looks at the table
		// A range with more hosts goes first now, but the total stays the same.
		in <- announce(nthMAC(30), "172.17.5.1")
		in <- announce(nthMAC(31), "172.17.5.2")
		s.WaitWindow(t.Context())
		wantCoverage(t, s.Stop(), partial("eth0", "arp_budget"))
		targets, _ := f.links["eth0"].arps(t, "192.168.10.5")
		if len(targets) != 4096 {
			t.Errorf("%d addresses asked, want 4096", len(targets))
		}
		if at := slices.Index(targets, "172.17.5.1"); at < 3890 || at > 4000 {
			t.Errorf("the range with more hosts starts at request %d, want about 3900", at)
		}
		slices.Sort(targets)
		if n := len(slices.Compact(targets)); n != 4096 {
			t.Errorf("%d different addresses, want 4096", n)
		}
	})
}

func TestSessionSightings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0(), nic("eth1", ownMAC2))
		f.host.links[0].Index, f.host.links[1].Index = 2, 3
		f.neighbour = []neighbour{
			{iface: 2, mac: otherMAC, addr: netip.MustParseAddr("fe80::2")},
			{iface: 2, mac: ownMAC2, addr: netip.MustParseAddr("fe80::3")}, // our own
			{iface: 9, mac: nthMAC(9), addr: netip.MustParseAddr("fe80::9")},
		}
		tab := NewTable()
		s := start(t.Context(), Options{Listen: time.Minute}, tab, f.system())
		in := f.links["eth0"].in
		answer := func(mac, addr string) []byte { return reply(2, ownMAC, mac, addr, ownMAC, "192.168.10.5") }

		in <- announce(nthMAC(1), "172.16.5.1") // starts the sweep of its range
		time.Sleep(40 * time.Second)
		asked, _ := f.links["eth0"].arps(t, "192.168.10.5")
		if !slices.Contains(asked, "172.16.5.2") || !slices.Contains(asked, "172.16.5.3") {
			t.Fatalf("not asked yet: %v", asked)
		}
		in <- answer(nthMAC(2), "172.16.5.2")
		in <- reply(2, bcast, nthMAC(3), "172.16.5.3", bcast, "172.16.5.3") // unprompted, from an address we asked for
		in <- answer(nthMAC(4), "172.16.5.4")
		in <- announce(nthMAC(4), "172.16.5.4") // both
		in <- ip6Frame("fe80::5", ownLink, 58, 64, []byte{129, 0, 0, 0, 0, 1, 0, 1})
		in <- taggedFrame{7, announce(nthMAC(6), "172.16.7.6")}
		in <- taggedFrame{9, tag(announce(nthMAC(7), "172.16.7.7"), 0x81000005)} // the outer tag counts
		in <- announce(ownMAC, "192.168.10.5")
		in <- announce(ownMAC2, "172.16.9.9") // our other interface on the same segment
		in <- []byte{1, 2, 3}
		f.links["eth1"].in <- loadHex(t, "stp")
		s.WaitWindow(t.Context())
		s.Stop()

		show := map[string]string{}
		for mac, e := range tab.snapshot() {
			line := fmt.Sprintf("%v%v vlan %d", e.ifaces, e.sources, e.vlan)
			for _, a := range slices.SortedFunc(maps.Keys(e.addrs), netip.Addr.Compare) {
				line += fmt.Sprintf(" %s", a)
				if onlyProbed(e.addrs[a]) {
					line += " probed"
				}
			}
			show[mac] = line
		}
		want := map[string]string{
			nthMAC(1): "[eth0][arp] vlan 0 172.16.5.1",
			nthMAC(2): "[eth0][arp] vlan 0 172.16.5.2 probed",
			nthMAC(3): "[eth0][arp] vlan 0 172.16.5.3",
			nthMAC(4): "[eth0][arp] vlan 0 172.16.5.4",
			nthMAC(6): "[eth0][arp] vlan 7 172.16.7.6",
			nthMAC(7): "[eth0][arp] vlan 9 172.16.7.7",
			hostMAC:   "[eth0 eth1][icmpv6 stp] vlan 0 fe80::5 probed",
			otherMAC:  "[eth0][neighbour] vlan 0 fe80::2 probed",
		}
		if !reflect.DeepEqual(show, want) {
			t.Errorf("table\n%v, want\n%v", show, want)
		}
	})
}

func TestSessionProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// eth1 has no IPv4 address: it only listens, whatever is seen there.
		f := newFakeSystem(eth0(), nic("eth1", ownMAC2, "fe80::f1/64"), nic("eth2", otherMAC, "192.168.12.5/24"))
		s := start(t.Context(), Options{Listen: time.Minute, ExtraRanges: prefixes("10.1.0.0/29")}, NewTable(), f.system())
		f.links["eth1"].in <- announce(hostMAC, "172.16.5.10")
		s.WaitWindow(t.Context())
		// eth2 has no link-local address to send the echo from.
		wantCoverage(t, s.Stop(), full("eth0"), partial("eth1", "no_ipv4_address"), partial("eth2", "no_ipv6_echo"))
		if n := f.links["eth1"].count(); n != 0 {
			t.Errorf("%d frames sent on an interface without IPv4", n)
		}
		if a, b := f.links["eth0"].echoes(), f.links["eth2"].echoes(); a != 1 || b != 0 {
			t.Errorf("echo requests: eth0 %d, eth2 without a link-local address %d; want 1, 0", a, b)
		}
		for i, sender := range map[string]string{"eth0": "192.168.10.5", "eth2": "192.168.12.5"} {
			if targets, _ := f.links[i].arps(t, sender); len(targets) != 6 {
				t.Errorf("%s asked for %v, want 6 addresses", i, targets)
			}
		}
	})
}

// The address of an interface can change during the run. We never use one that is
// no longer ours, because another machine may have it by then.
func TestSessionFollowsAddressChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(nic("eth0", ownMAC))
		s := start(t.Context(), Options{Listen: 4 * time.Minute, ExtraRanges: prefixes("10.1.0.0/24")}, NewTable(), f.system())
		time.Sleep(20 * time.Second)
		l := f.links["eth0"]
		if l.count() != 0 {
			t.Fatal("sent without an address")
		}
		f.set(eth0())
		time.Sleep(20 * time.Second)
		before, _ := l.arps(t, "192.168.10.5")
		if len(before) < 100 || l.echoes() != 1 {
			t.Fatalf("%d requests, %d echoes after the address came", len(before), l.echoes())
		}
		f.set(nic("eth0", ownMAC))
		time.Sleep(refreshEvery + time.Millisecond) // past the next look at the addresses
		sent := l.count()
		time.Sleep(time.Minute)
		if l.count() != sent {
			t.Errorf("%d frames sent after the address was gone", l.count()-sent)
		}
		f.mu.Lock()
		f.host, f.hostErr = hostWith(eth0()), errors.New("no list")
		f.mu.Unlock()
		time.Sleep(time.Minute)
		if l.count() != sent {
			t.Error("sent although the addresses are unknown")
		}
		wantCoverage(t, s.Stop(), partial("eth0", "socket_error"))
	})
}

func TestExclusionsAreNotProbed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		s := start(t.Context(), Options{Listen: time.Minute, ExtraRanges: prefixes("10.1.0.0/26"),
			ExcludeMACs: []string{hostMAC}, ExcludePrefixes: prefixes("10.1.0.2/32")}, NewTable(), f.system())
		time.Sleep(time.Millisecond)
		// Seen after the plan was made.
		f.links["eth0"].in <- announce(hostMAC, "10.1.0.5")
		f.links["eth0"].in <- announce(otherMAC, "10.1.0.7")
		f.links["eth0"].in <- announce(otherMAC, "10.1.0.2")
		s.WaitWindow(t.Context())
		// Every IPv6 host answers an echo to ff02::1, the excluded one too.
		wantCoverage(t, s.Stop(), partial("eth0", "echo_excluded"))
		if n := f.links["eth0"].echoes(); n != 0 {
			t.Errorf("%d echo requests with an excluded MAC", n)
		}
		targets, _ := f.links["eth0"].arps(t, "192.168.10.5")
		if len(targets) != 59 || slices.ContainsFunc(targets, func(a string) bool { return a == "10.1.0.2" || a == "10.1.0.5" || a == "10.1.0.7" }) {
			t.Errorf("asked for %v", targets)
		}
	})
}

// One echo reaches every device, so any exclusion rules it out. An exclusion
// that cannot be read rules out every probe.
func TestExclusionsStopTheEcho(t *testing.T) {
	for name, tc := range map[string]struct {
		opt  Options
		arps int
	}{
		"IPv4 prefix":               {Options{ExcludePrefixes: prefixes("10.200.0.0/16")}, 6},
		"IPv6 prefix":               {Options{ExcludePrefixes: prefixes("2001:db8::/32")}, 6},
		"MAC":                       {Options{ExcludeMACs: []string{hostMAC}}, 6},
		"unreadable MAC":            {Options{ExcludeMACs: []string{hostMAC, "printer"}}, 0},
		"unreadable prefix":         {Options{ExcludePrefixes: make([]netip.Prefix, 1)}, 0},
		"unreadable, bad range too": {Options{ExcludeMACs: []string{""}, ExtraRanges: prefixes("8.8.8.0/24")}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0(), nic("eth1", ownMAC2, "192.168.11.5/24"))
				tc.opt.Listen, tc.opt.ExtraRanges = time.Minute, append(tc.opt.ExtraRanges, prefixes("10.1.0.0/29")...)
				s := start(t.Context(), tc.opt, NewTable(), f.system())
				f.links["eth0"].in <- announce(nthMAC(1), "192.168.10.9")
				s.WaitWindow(t.Context())
				wantCoverage(t, s.Stop(), partial("eth0", "echo_excluded"), partial("eth1", "echo_excluded"))
				for _, l := range f.links {
					if l.echoes() != 0 || l.count() != tc.arps {
						t.Errorf("%d echoes, %d frames; want 0, %d", l.echoes(), l.count(), tc.arps)
					}
				}
			})
		})
	}
}

// What counts is whether the echo went out.
func TestEchoCoverage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		noV6 := nic("eth0", ownMAC, "192.168.10.5/24")
		f := newFakeSystem(noV6)
		s := start(t.Context(), Options{Listen: time.Minute}, NewTable(), f.system())
		time.Sleep(7 * time.Second)
		f.set(eth0()) // the address comes later, and goes again
		time.Sleep(7 * time.Second)
		f.set(noV6)
		s.WaitWindow(t.Context())
		wantCoverage(t, s.Stop(), full("eth0"))
		if n := f.links["eth0"].echoes(); n != 1 {
			t.Errorf("%d echoes", n)
		}
	})
}

func TestCarrier(t *testing.T) {
	for name, tc := range map[string]struct {
		before, during, after []netutil.Interface
		want                  Coverage
	}{
		"at the start":   {[]netutil.Interface{unplugged(eth0())}, []netutil.Interface{eth0()}, []netutil.Interface{eth0()}, partial("eth0", "no_carrier")},
		"for a time":     {[]netutil.Interface{eth0()}, []netutil.Interface{unplugged(eth0())}, []netutil.Interface{eth0()}, partial("eth0", "no_carrier")},
		"interface gone": {[]netutil.Interface{eth0()}, nil, []netutil.Interface{eth0()}, partial("eth0", "no_carrier")},
		"always there":   {[]netutil.Interface{eth0()}, []netutil.Interface{eth0()}, []netutil.Interface{eth0()}, full("eth0")},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(tc.before...)
				s := start(t.Context(), Options{Listen: time.Minute, ExtraRanges: prefixes("10.1.0.0/25")}, NewTable(), f.system())
				time.Sleep(2 * time.Millisecond)
				if !tc.before[0].Running && f.links["eth0"].count() != 0 {
					t.Error("sent without a carrier")
				}
				f.set(tc.during...)
				time.Sleep(refreshEvery)
				sent := f.links["eth0"].count()
				time.Sleep(2 * time.Second)
				if off := len(tc.during) == 0 || !tc.during[0].Running; off != (f.links["eth0"].count() == sent) {
					t.Errorf("%d frames sent, carrier off = %t", f.links["eth0"].count()-sent, off)
				}
				f.set(tc.after...)
				s.WaitWindow(t.Context())
				wantCoverage(t, s.Stop(), tc.want)
				if targets, _ := f.links["eth0"].arps(t, "192.168.10.5"); len(targets) != 126 {
					t.Errorf("%d addresses asked once the carrier was back, want all 126", len(targets))
				}
			})
		})
	}
}

func TestStoppedEarly(t *testing.T) {
	for _, tc := range []struct {
		after time.Duration
		by    string
		want  Coverage
	}{
		{59 * time.Second, "stop", partial("eth0", "stopped_early")},
		{59 * time.Second, "cancel", partial("eth0", "stopped_early")},
		{time.Minute, "stop", full("eth0")},
		{2 * time.Minute, "cancel", full("eth0")},
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := newFakeSystem(eth0())
			s := start(ctx, Options{Listen: time.Minute}, NewTable(), f.system())
			time.Sleep(tc.after)
			if tc.by == "cancel" {
				cancel()
				time.Sleep(time.Hour) // Stop comes long after the end
			}
			wantCoverage(t, s.Stop(), tc.want)
		})
	}
}

func TestTaggedRanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		s := start(t.Context(), Options{Listen: time.Minute}, NewTable(), f.system())
		f.links["eth0"].in <- taggedFrame{7, announce(hostMAC, "172.16.5.10")}
		s.WaitWindow(t.Context())
		wantCoverage(t, s.Stop(), partial("eth0", "tagged_ranges"))
		if targets, _ := f.links["eth0"].arps(t, "192.168.10.5"); len(targets) != 0 {
			t.Errorf("asked for %v", targets)
		}
	})
}

func TestSocketErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		infini := nic("ib0", ownMAC, "192.168.13.5/24")
		infini.MAC = append(infini.MAC, make([]byte, 14)...)
		f := newFakeSystem(eth0(), nic("eth1", ownMAC2, "192.168.11.5/24"), nic("eth2", otherMAC, "192.168.12.5/24"), infini)
		f.openErr["eth0"] = &fs.PathError{Op: "socket", Err: fs.ErrPermission}
		f.openErr["eth1"] = errors.New("other")
		f.openErr["eth2"] = errNoPlatform
		begin := time.Now()
		s := start(t.Context(), Options{Listen: time.Minute}, NewTable(), f.system())
		s.WaitWindow(t.Context())
		if time.Since(begin) != 0 {
			t.Error("waits although nothing listens")
		}
		wantCoverage(t, s.Stop(),
			Coverage{Interface: "eth0", Level: "unavailable", Reason: "no_permission"},
			Coverage{Interface: "eth1", Level: "unavailable", Reason: "socket_error"},
			Coverage{Interface: "eth2", Level: "unavailable", Reason: "platform_limited"},
			Coverage{Interface: "ib0", Level: "unavailable", Reason: "platform_limited"})
	})
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem()
		f.host, f.hostErr = hostView{}, errors.New("no list")
		s := start(t.Context(), Options{}, NewTable(), f.system())
		begin := time.Now()
		s.WaitWindow(t.Context())
		if time.Since(begin) != 0 {
			t.Error("waits although nothing listens")
		}
		wantCoverage(t, s.Stop(), Coverage{Level: "unavailable", Reason: "socket_error"})
	})
}

// With several reasons the first of a fixed order is reported.
func TestCoverageOrder(t *testing.T) {
	type fault func(*fakeSystem, *Table)
	steps := []struct {
		reason string
		add    fault
	}{
		{"no_ipv6_echo", func(*fakeSystem, *Table) {}},
		{"tagged_ranges", func(f *fakeSystem, _ *Table) {
			f.links["eth0"].in <- taggedFrame{7, announce(nthMAC(1), "172.16.6.10")}
		}},
		{"echo_excluded", nil}, // set with the options below
		{"arp_budget", func(f *fakeSystem, _ *Table) { f.links["eth0"].in <- announce(nthMAC(2), "172.16.5.10") }},
		{"no_ipv4_address", func(f *fakeSystem, _ *Table) {
			f.set(nic("eth0", ownMAC))
			time.Sleep(refreshEvery)
		}},
		{"table_full", func(_ *fakeSystem, tab *Table) {
			for i := range maxNamesPerMAC + 1 {
				tab.Add(seen(hostMAC, "mdns", "", called(fmt.Sprint(i))))
			}
		}},
		{"frames_dropped", func(f *fakeSystem, _ *Table) { f.links["eth0"].lost = true }},
		{"stopped_early", nil}, // set below
		{"no_carrier", func(f *fakeSystem, _ *Table) {
			f.set(unplugged(nic("eth0", ownMAC)))
			time.Sleep(refreshEvery)
		}},
		{"socket_error", func(f *fakeSystem, _ *Table) { f.links["eth0"].in <- errLinkDown }},
	}
	for n := range steps {
		t.Run(steps[n].reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, tab := newFakeSystem(nic("eth0", ownMAC, "192.168.10.5/24")), NewTable()
				o := Options{Listen: time.Second}
				for _, step := range steps[:n+1] {
					switch step.reason {
					case "echo_excluded":
						o.ExcludeMACs = []string{otherMAC}
					case "stopped_early":
						o.Listen = time.Hour
					}
				}
				s := start(t.Context(), o, tab, f.system())
				time.Sleep(time.Second)
				for _, step := range steps[:n+1] {
					if step.add != nil {
						step.add(f, tab)
						synctest.Wait()
					}
				}
				wantCoverage(t, s.Stop(), partial("eth0", steps[n].reason))
			})
		})
	}
}

func TestLinkFaults(t *testing.T) {
	for name, tc := range map[string]struct {
		fault func(*fakeSystem)
		sends bool // still sends ARP afterwards
	}{
		"link down, then up": {func(f *fakeSystem) { f.links["eth0"].in <- errLinkDown }, true},
		"socket dead":        {func(f *fakeSystem) { f.links["eth0"].in <- errors.New("dead") }, false},
		"send fails":         {func(f *fakeSystem) { f.links["eth0"].sendErr = errors.New("no buffer") }, true},
		"no neighbour table": {func(f *fakeSystem) { f.neighErr = errors.New("no netlink") }, true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, tab := newFakeSystem(eth0()), NewTable()
				if name == "send fails" || name == "no neighbour table" {
					tc.fault(f)
				}
				s := start(t.Context(), Options{Listen: time.Minute, ExtraRanges: prefixes("10.1.0.0/28")}, tab, f.system())
				if name != "send fails" && name != "no neighbour table" {
					tc.fault(f)
				}
				if name == "link down, then up" {
					f.links["eth0"].in <- announce(hostMAC, "192.168.10.9")
				}
				s.WaitWindow(t.Context())
				wantCoverage(t, s.Stop(), partial("eth0", "socket_error"))
				if targets, _ := f.links["eth0"].arps(t, "192.168.10.5"); (len(targets) == 14) != tc.sends {
					t.Errorf("%d ARP requests, sends = %t", len(targets), tc.sends)
				}
				if name == "link down, then up" && len(tab.snapshot()) != 1 {
					t.Error("not listening after the link came back")
				}
			})
		})
	}
}

func TestRandomisedInCoverage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		s := start(t.Context(), Options{Listen: time.Second}, NewTable(), f.system())
		f.links["eth0"].in <- announce("02:00:5e:00:53:01", "192.168.10.9")
		f.links["eth0"].in <- announce("06:00:5e:00:53:01", "192.168.10.10")
		s.WaitWindow(t.Context())
		wantCoverage(t, s.Stop(), Coverage{Interface: "eth0", Level: "full", RandomisedMACs: 2})
	})
}

func TestWindow(t *testing.T) {
	for _, tc := range []struct{ set, want time.Duration }{{0, 2 * time.Minute}, {-1, 2 * time.Minute}, {time.Minute, time.Minute}, {time.Hour, time.Hour}} {
		synctest.Test(t, func(t *testing.T) {
			f, tab := newFakeSystem(eth0()), NewTable()
			begin := time.Now()
			s := start(t.Context(), Options{Listen: tc.set}, tab, f.system())
			time.Sleep(10 * time.Second) // the window counts from the start
			f.mu.Lock()
			f.neighbour = []neighbour{{iface: 0, mac: otherMAC, addr: netip.MustParseAddr("fe80::2")}}
			f.mu.Unlock()
			s.WaitWindow(t.Context())
			if d := time.Since(begin); d != tc.want {
				t.Errorf("Listen %v: returned after %v, want %v", tc.set, d, tc.want)
			}
			if len(tab.snapshot()) != 1 {
				t.Error("the neighbour table was not read before the window ended")
			}
			// It listens until Stop.
			f.links["eth0"].in <- announce(hostMAC, "192.168.10.9")
			s.WaitWindow(t.Context())
			first := s.Stop()
			wantCoverage(t, first, full("eth0"))
			wantCoverage(t, s.Stop(), first...)
			if len(tab.snapshot()) != 2 || f.links["eth0"].closes != 1 {
				t.Errorf("%d devices, closed %d times", len(tab.snapshot()), f.links["eth0"].closes)
			}
		})
	}
}

// synctest fails if a goroutine is left when the test function returns.
func TestCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		f := newFakeSystem(eth0(), nic("eth1", ownMAC2, "192.168.11.5/24"))
		s := start(ctx, Options{Listen: time.Hour, ExtraRanges: prefixes("10.1.0.0/16")}, NewTable(), f.system())
		begin := time.Now()
		time.AfterFunc(time.Minute, cancel)
		s.WaitWindow(context.Background())
		synctest.Wait()
		if d := time.Since(begin); d != time.Minute {
			t.Errorf("returned after %v", d)
		}
		for name, l := range f.links { // without Stop
			if l.closes != 1 {
				t.Errorf("%s closed %d times", name, l.closes)
			}
		}
		wantCoverage(t, s.Stop(), partial("eth0", "stopped_early"), partial("eth1", "stopped_early"))
	})
	synctest.Test(t, func(t *testing.T) { // the wait alone
		f := newFakeSystem(eth0())
		s := start(t.Context(), Options{Listen: time.Hour}, NewTable(), f.system())
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		s.WaitWindow(ctx)
		if f.links["eth0"].closes != 0 {
			t.Error("ending the wait stopped the listener")
		}
		s.Stop()
	})
	synctest.Test(t, func(t *testing.T) { // before the start
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		f := newFakeSystem(eth0())
		s := start(ctx, Options{ExtraRanges: prefixes("10.1.0.0/24")}, NewTable(), f.system())
		s.WaitWindow(context.Background())
		s.Stop()
		if n := f.links["eth0"].count(); n != 0 {
			t.Errorf("%d frames sent after the end", n)
		}
	})
}
