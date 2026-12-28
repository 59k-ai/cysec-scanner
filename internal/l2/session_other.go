// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package l2

import (
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

const (
	// maxReplies bounds the addresses kept of those that answered.
	maxReplies = 1 << 16
	// The reader gives up after maxReadErrors errors in a row, readErrorPause
	// apart.
	maxReadErrors  = 10
	readErrorPause = 100 * time.Millisecond
)

var errNotLinkLocal = errors.New("not a link-local address")

// echoConn is what an icmpLink needs of its *icmp.PacketConn.
type echoConn interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
	IPv6PacketConn() *ipv6.PacketConn
	Close() error
}

// icmpLink is an ICMPv6 socket for one interface. It has no port and accepts no
// connection. Only replies to its own echo request are kept, and of those the
// address alone.
type icmpLink struct {
	iface  string
	conn   echoConn // nil if it could not be opened
	err    error    // why not
	id     int
	closed chan struct{}
	once   sync.Once

	mu      sync.Mutex
	replies map[netip.Addr]bool
}

// openLink never fails: without the socket the neighbour table is still read.
func openLink(i netutil.Interface) (link, error) {
	l := newICMPLink(i.Name)
	conn, err := icmp.ListenPacket(echoNetwork, "::")
	if err != nil {
		l.err = socketError(err)
	} else {
		l.conn = conn // only here, so that a failed one stays a nil interface
	}
	return l, nil
}

func newICMPLink(iface string) *icmpLink {
	return &icmpLink{iface: iface, id: rand.IntN(1 << 16), closed: make(chan struct{}), replies: map[netip.Addr]bool{}}
}

func (l *icmpLink) openError() error { return l.err }

// echo leaves the source to the system, which picks the link-local address, and
// the checksum too.
func (l *icmpLink) echo(netip.Addr) error {
	if l.conn == nil {
		return l.err
	}
	i, err := net.InterfaceByName(l.iface)
	if err != nil {
		return err
	}
	if err := l.conn.IPv6PacketConn().SetMulticastInterface(i); err != nil {
		return err
	}
	return l.request(allNodes)
}

// echoTo needs no interface to be set: the zone of a link-local address names it.
func (l *icmpLink) echoTo(dst netip.Addr) error {
	if l.conn == nil {
		return l.err
	}
	if !linkLocal6(dst) {
		return errNotLinkLocal
	}
	return l.request(dst)
}

// request sends an echo request that does not leave the link.
func (l *icmpLink) request(dst netip.Addr) error {
	if err := stayOnLink(l.conn.IPv6PacketConn()); err != nil {
		return err
	}
	msg, to, err := l.echoMessage(dst)
	if err != nil {
		return err
	}
	_, err = l.conn.WriteTo(msg, to)
	return err
}

func stayOnLink(p *ipv6.PacketConn) error {
	if err := p.SetMulticastHopLimit(1); err != nil {
		return err
	}
	return p.SetHopLimit(1)
}

func (l *icmpLink) echoMessage(dst netip.Addr) ([]byte, net.Addr, error) {
	msg, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: l.id, Seq: 1, Data: make([]byte, 8)},
	}).Marshal(nil) // the system fills in the checksum
	if echoNetwork == "udp6" {
		return msg, &net.UDPAddr{IP: dst.AsSlice(), Zone: l.iface}, err
	}
	return msg, &net.IPAddr{IP: dst.AsSlice(), Zone: l.iface}, err
}

// read takes in the replies until the socket is closed or keeps failing. It
// returns no frame, as there is none to parse. A datagram larger than buf is an
// error on Windows: it is gone, and says nothing about the next one.
func (l *icmpLink) read(buf []byte) (int, int, error) {
	if l.conn == nil {
		<-l.closed
		return 0, 0, net.ErrClosed
	}
	for failed := 0; ; {
		n, peer, err := l.conn.ReadFrom(buf)
		switch {
		case err == nil:
			failed = 0
			l.reply(buf[:n], peer)
		case errors.Is(err, errOversize):
		case errors.Is(err, net.ErrClosed):
			return 0, 0, err
		default:
			if failed++; failed == maxReadErrors {
				return 0, 0, err
			}
			select {
			case <-l.closed:
				return 0, 0, net.ErrClosed
			case <-time.After(readErrorPause):
			}
		}
	}
}

// reply keeps the address of a reply to our request that came in on the
// interface of the link.
func (l *icmpLink) reply(b []byte, peer net.Addr) {
	m, err := icmp.ParseMessage(protoICMPv6, b)
	if err != nil || m.Type != ipv6.ICMPTypeEchoReply {
		return
	}
	if e, ok := m.Body.(*icmp.Echo); !ok || e.ID != l.id {
		return
	}
	var ip net.IP
	var zone string
	switch a := peer.(type) {
	case *net.UDPAddr:
		ip, zone = a.IP, a.Zone
	case *net.IPAddr:
		ip, zone = a.IP, a.Zone
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok || zone != "" && zone != l.iface {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.replies) < maxReplies {
		l.replies[a] = true
	}
}

func (l *icmpLink) answered(a netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.replies[a]
}

func (l *icmpLink) send([]byte) error { return errNoPlatform } // no ARP here
func (l *icmpLink) dropped() bool     { return false }

func (l *icmpLink) close() {
	l.once.Do(func() {
		close(l.closed)
		if l.conn != nil {
			_ = l.conn.Close()
		}
	})
}
