// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"net/netip"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

func TestParseNeighbourNDP(t *testing.T) {
	// Written by hand in the layout of ndp -an.
	const out = `Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                     0:11:22:a:b:c        en0 23s       R  R
fe80::2%en0                     00:11:22:00:00:02    en0 20h1m2s   S
fe80::3%en0                     00:11:22:00:00:03    en0 5s        D
fe80::4%en0                     00:11:22:00:00:04    en0 1s        P      2
2001:db8::5                     00:11:22:00:00:05    en1 12m3s     R
fe80::6%en0                     (incomplete)         en0 expired   N
fe80::7%en0                     00:11:22:00:00:07    en0 permanent R
fe80::8%en0                     00:11:22:00:00:08    en0 expired   S
fe80::9%en0                     02:00:00:00:00:00    en0 23s       R
fe80::a%en0                     00:11:22:00:00:0a    en0 23s       R  p
fe80::b%en0                     00:11:22:00:00:0b    en0 3s        I      1
fe80::c%en9                     00:11:22:00:00:0c    en9 23s       R
not-an-address                  00:11:22:00:00:0d    en0 23s       R
fe80::e%en0                     00:11:22
`
	n := func(i int, mac, addr string, stale bool) neighbour {
		return neighbour{iface: i, mac: mac, addr: netip.MustParseAddr(addr), stale: stale}
	}
	waiting := func(n neighbour) neighbour { n.waiting = true; return n }
	want := []neighbour{
		n(4, "00:11:22:0a:0b:0c", "fe80::1", false),
		n(4, "00:11:22:00:00:02", "fe80::2", true),
		waiting(n(4, "00:11:22:00:00:03", "fe80::3", false)),
		waiting(n(4, "00:11:22:00:00:04", "fe80::4", false)),
		n(5, "00:11:22:00:00:05", "2001:db8::5", false),
	}
	index := map[string]int{"en0": 4, "en1": 5}
	if got, err := parseNeighbourNDP([]byte(out), index); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v; want %v", got, err, want)
	}
	// Without the right to see them, every MAC is the placeholder.
	const hidden = `Neighbor      Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0   2:0:0:0:0:0        en0 permanent R
`
	if got, err := parseNeighbourNDP([]byte(hidden), index); !errors.Is(err, fs.ErrPermission) || len(got) != 0 {
		t.Errorf("hidden table: got %v, %v; want a permission error", got, err)
	}
	if got, err := parseNeighbourNDP(nil, index); err != nil || len(got) != 0 {
		t.Errorf("empty table: got %v, %v", got, err)
	}
}

// ipNetRow builds a MIB_IPNET_ROW2.
func ipNetRow(index int, addr string, mac []byte, state uint32, flags byte) []byte {
	b := make([]byte, ipNetRowSize)
	a := netip.MustParseAddr(addr)
	if a.Is4() {
		binary.LittleEndian.PutUint16(b, winAFInet)
		copy(b[4:], a.AsSlice())
	} else {
		binary.LittleEndian.PutUint16(b, winAFInet6)
		copy(b[8:], a.AsSlice())
	}
	binary.LittleEndian.PutUint32(b[28:], uint32(index))
	copy(b[40:72], mac)
	binary.LittleEndian.PutUint32(b[72:], uint32(len(mac)))
	binary.LittleEndian.PutUint32(b[76:], state)
	b[80] = flags
	return b
}

func TestParseIPNetTable(t *testing.T) {
	m := mac(hostMAC)
	rows := [][]byte{
		ipNetRow(7, "192.168.10.9", m, 5, 1), // reachable, a router
		ipNetRow(7, "fe80::9", m, 4, 0),      // stale
		ipNetRow(7, "fe80::a", m, 3, 0),      // delay
		ipNetRow(7, "fe80::b", m, 2, 0),      // probe
		ipNetRow(7, "fe80::c", m, 0, 0),      // unreachable
		ipNetRow(7, "fe80::d", m, 1, 0),      // incomplete
		ipNetRow(7, "fe80::e", m, 6, 0),      // permanent
		ipNetRow(7, "fe80::f", m, 5, 2),      // flagged unreachable
		ipNetRow(7, "fe80::10", nil, 5, 0),
		ipNetRow(7, "fe80::11", make([]byte, 8), 5, 0),
	}
	long := ipNetRow(7, "fe80::12", m, 5, 0)
	binary.LittleEndian.PutUint32(long[72:], 4000)
	other := ipNetRow(7, "fe80::13", m, 5, 0)
	binary.LittleEndian.PutUint16(other, 99)
	rows = append(rows, long, other)
	table := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
	table = append(table, 0, 0, 0, 0)
	for _, r := range rows {
		table = append(table, r...)
	}
	n := func(addr string, stale bool) neighbour {
		return neighbour{iface: 7, mac: hostMAC, addr: netip.MustParseAddr(addr), stale: stale}
	}
	waiting := func(n neighbour) neighbour { n.waiting = true; return n }
	want := []neighbour{n("192.168.10.9", false), n("fe80::9", true), waiting(n("fe80::a", false)), waiting(n("fe80::b", false))}
	got, err := parseIPNetTable(table)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v; want %v", got, err, want)
	}
	for _, bad := range [][]byte{nil, table[:7], table[:len(table)-1], {0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}} {
		if _, err := parseIPNetTable(bad); err == nil {
			t.Errorf("a table of %d bytes was accepted", len(bad))
		}
	}
}

// fakeEcho is the reduced kind of link: it sends the echo request itself.
type fakeEcho struct {
	*fakeLink
	sources []netip.Addr        // guarded by mu
	replied map[netip.Addr]bool // guarded by mu
	openErr error
	echoErr error        // of echo alone, guarded by mu
	asked   []netip.Addr // by unicast, guarded by mu
	askedAt []time.Time
	onAsk   func(netip.Addr) (answers bool, err error) // may be nil
}

func (l *fakeEcho) echoTo(a netip.Addr) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, a)
	l.askedAt = append(l.askedAt, time.Now())
	if l.onAsk == nil {
		return nil
	}
	answers, err := l.onAsk(a)
	l.replied[a] = l.replied[a] || answers
	return err
}

func (l *fakeEcho) echo(src netip.Addr) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.echoErr != nil {
		return l.echoErr
	}
	if l.openErr == nil {
		l.sources = append(l.sources, src)
	}
	return l.openErr
}
func (l *fakeEcho) answered(a netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.replied[a]
}
func (l *fakeEcho) openError() error { return l.openErr }

func (l *fakeEcho) echoed() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sources)
}

func reducedSystem(f *fakeSystem, openErr error, replied ...string) (system, map[string]*fakeEcho) {
	sys := f.system()
	sys.reduced = true
	echoes := map[string]*fakeEcho{}
	for name, l := range f.links {
		e := &fakeEcho{fakeLink: l, replied: map[netip.Addr]bool{}, openErr: openErr}
		for _, a := range replied {
			e.replied[netip.MustParseAddr(a)] = true
		}
		echoes[name] = e
	}
	sys.open = func(i netutil.Interface) (link, error) { return echoes[i.Name], nil }
	return sys, echoes
}

func TestReducedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0(), nic("eth1", ownMAC2, "fe80::f1/64"))
		f.neighbour = []neighbour{
			{iface: f.host.links[0].Index, mac: hostMAC, addr: netip.MustParseAddr("fe80::1"), stale: true},
			{iface: f.host.links[0].Index, mac: otherMAC, addr: netip.MustParseAddr("fe80::2"), stale: true},
			{iface: f.host.links[0].Index, mac: ownMAC, addr: netip.MustParseAddr("fe80::3")},
		}
		sys, echoes := reducedSystem(f, nil, "fe80::1")
		table := NewTable()
		s := start(t.Context(), Options{Listen: time.Minute, ExtraRanges: prefixes("10.1.0.0/29")}, table, sys)
		s.WaitWindow(t.Context())
		wantCoverage(t, s.Stop(), partial("eth0", "platform_limited"), partial("eth1", "platform_limited"))
		if a, b := echoes["eth0"].echoed(), echoes["eth1"].echoed(); a != 1 || b != 0 {
			t.Errorf("echo requests: %d, without IPv4 %d; want 1, 0", a, b)
		}
		if n := f.links["eth0"].count() + f.links["eth1"].count(); n != 0 {
			t.Errorf("%d frames sent; no ARP on this system", n)
		}
		// A stale entry counts only if its address answered the echo.
		snap := table.snapshot()
		if len(snap) != 1 || snap[hostMAC] == nil {
			t.Errorf("table has %v, want only %s", snap, hostMAC)
		}
	})
}

func TestReducedExclusions(t *testing.T) {
	for _, o := range []Options{
		{ExcludeMACs: []string{hostMAC}}, {ExcludePrefixes: []netip.Prefix{{}}},
		{ExcludePrefixes: prefixes("192.168.10.7/32")}, {ExcludePrefixes: prefixes("fe80::7/128")},
	} {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeSystem(eth0())
			sys, echoes := reducedSystem(f, nil)
			o.Listen = time.Second
			s := start(t.Context(), o, NewTable(), sys)
			s.WaitWindow(t.Context())
			wantCoverage(t, s.Stop(), partial("eth0", "platform_limited"))
			if n := echoes["eth0"].echoed(); n != 0 {
				t.Errorf("%d echo requests despite an exclusion", n)
			}
		})
	}
}

func TestReducedFailures(t *testing.T) {
	denied, broken := fs.ErrPermission, errors.New("broken")
	for name, c := range map[string]struct {
		socket, table error
		want          Coverage
	}{
		"no socket":       {denied, nil, partial("eth0", "socket_error")},
		"no table":        {nil, broken, Coverage{Interface: "eth0", Level: "unavailable", Reason: "socket_error"}},
		"table forbidden": {nil, denied, Coverage{Interface: "eth0", Level: "unavailable", Reason: "no_permission"}},
		"neither":         {denied, broken, Coverage{Interface: "eth0", Level: "unavailable", Reason: "no_permission"}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeSystem(eth0())
				f.neighErr = c.table
				sys, _ := reducedSystem(f, c.socket)
				s := start(t.Context(), Options{Listen: time.Second}, NewTable(), sys)
				s.WaitWindow(t.Context())
				wantCoverage(t, s.Stop(), c.want)
			})
		})
	}
}

// A cable pulled after the last refresh still shows in the coverage.
func TestCarrierLostAtTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		s := start(t.Context(), Options{Listen: time.Second}, NewTable(), f.system())
		time.Sleep(2 * time.Second)
		down := eth0()
		down.Running = false
		f.set(down)
		wantCoverage(t, s.Stop(), partial("eth0", "no_carrier"))
	})
}

func TestReducedReaderStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeSystem(eth0())
		sys, _ := reducedSystem(f, nil)
		s := start(t.Context(), Options{Listen: time.Second}, NewTable(), sys)
		f.links["eth0"].in <- errors.New("broken")
		s.WaitWindow(t.Context())
		wantCoverage(t, s.Stop(), partial("eth0", "socket_error"))
	})
}
