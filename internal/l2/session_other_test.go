// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package l2

import (
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"testing/synctest"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

// fakeConn returns the given results in turn, and then net.ErrClosed.
type fakeConn struct {
	echoConn       // the methods read does not use
	results  []any // error, or []byte from fe80::1
	reads    int
}

func (c *fakeConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.reads >= len(c.results) {
		return 0, nil, net.ErrClosed
	}
	r := c.results[c.reads]
	c.reads++
	if err, ok := r.(error); ok {
		return 0, nil, err
	}
	return copy(b, r.([]byte)), &net.UDPAddr{IP: net.ParseIP("fe80::1")}, nil
}

func TestEchoReadGoesOnAfterErrors(t *testing.T) {
	reply, err := (&icmp.Message{Type: ipv6.ICMPTypeEchoReply, Body: &icmp.Echo{ID: 7, Seq: 1}}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	oversize := &net.OpError{Op: "read", Err: os.NewSyscallError("wsarecvfrom", errOversize)}
	other := errors.New("unreachable")
	var large []any
	for range 100 {
		large = append(large, oversize)
	}
	var run []any
	for range maxReadErrors - 1 {
		run = append(run, other)
	}
	// Errors short of a run, a datagram between them, and oversized ones.
	results := append(append(append(append(large, run...), []byte{0}), run...), reply)
	broken := make([]any, 100)
	for i := range broken {
		broken[i] = other
	}
	for _, c := range []struct {
		results []any
		reads   int
		want    error
		replies int
	}{
		{results, len(results), net.ErrClosed, 1},
		{broken, maxReadErrors, other, 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			conn := &fakeConn{results: c.results}
			l := newICMPLink("eth0")
			l.id, l.conn = 7, conn
			_, _, err := l.read(make([]byte, maxFrame))
			if !errors.Is(err, c.want) || conn.reads != c.reads || len(l.replies) != c.replies {
				t.Errorf("error %v after %d reads with %d replies; want %v, %d, %d", err, conn.reads, len(l.replies), c.want, c.reads, c.replies)
			}
		})
	}
}

func TestEchoMessage(t *testing.T) {
	l := newICMPLink("eth0")
	l.id = 7
	for _, dst := range []string{"ff02::1", "fe80::1"} {
		b, to, err := l.echoMessage(netip.MustParseAddr(dst))
		if err != nil {
			t.Fatal(err)
		}
		// The zone keeps the request on the interface.
		if to.String() != dst+"%eth0" && to.String() != "["+dst+"%eth0]:0" {
			t.Errorf("sent to %v, want %s on eth0", to, dst)
		}
		m, err := icmp.ParseMessage(protoICMPv6, b)
		if err != nil {
			t.Fatal(err)
		}
		if e, ok := m.Body.(*icmp.Echo); !ok || m.Type != ipv6.ICMPTypeEchoRequest || e.ID != 7 {
			t.Errorf("message to %s: %+v", dst, m)
		}
	}
}

func TestEchoToLinkLocalOnly(t *testing.T) {
	l := newICMPLink("eth0")
	l.conn = &fakeConn{} // a write would panic
	for _, dst := range []string{"2001:db8::1", "fd00::1", "192.0.2.1", "ff02::1"} {
		if err := l.echoTo(netip.MustParseAddr(dst)); !errors.Is(err, errNotLinkLocal) {
			t.Errorf("%s: %v", dst, err)
		}
	}
}

// The socket is on the loopback address and sends nothing.
func TestEchoStaysOnTheLink(t *testing.T) {
	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 here:", err)
	}
	defer func() { _ = c.Close() }()
	p := ipv6.NewPacketConn(c)
	if err := stayOnLink(p); err != nil {
		t.Fatal(err)
	}
	one, err1 := p.HopLimit()
	many, err2 := p.MulticastHopLimit()
	if one != 1 || many != 1 || err1 != nil || err2 != nil {
		t.Errorf("hop limits %d (%v) and %d (%v), want 1", one, err1, many, err2)
	}
}

func TestSocketDenied(t *testing.T) {
	denied := &net.OpError{Op: "listen", Err: os.NewSyscallError("socket", syscall.Errno(10013))}
	if err := socketError(denied); !errors.Is(err, fs.ErrPermission) || !errors.Is(err, denied) {
		t.Errorf("WSAEACCES gives %v", err)
	}
	if err := socketError(errors.New("other")); errors.Is(err, fs.ErrPermission) {
		t.Errorf("another error gives %v", err)
	}
	if socketError(nil) != nil {
		t.Error("no error becomes one")
	}
}

func TestNearbyOnly(t *testing.T) {
	for name, want := range map[string]bool{"awdl0": true, "llw0": true, "nan0": true, "en0": false, "bridge0": false} {
		if nearbyOnly(name) != want {
			t.Errorf("nearbyOnly(%q) = %v", name, !want)
		}
	}
}
