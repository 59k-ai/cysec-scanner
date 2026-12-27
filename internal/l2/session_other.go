// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package l2

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// maxReplies bounds the addresses kept of those that answered.
const maxReplies = 1 << 16

// icmpLink is an ICMPv6 socket for one interface. It has no port and accepts no
// connection. Only replies to its own echo request are kept, and of those the
// address alone.
type icmpLink struct {
	iface  string
	conn   *icmp.PacketConn // nil if it could not be opened
	err    error            // why not
	id     int
	closed chan struct{}
	once   sync.Once

	mu      sync.Mutex
	replies map[netip.Addr]bool
}

// openLink never fails: without the socket the neighbour table is still read.
func openLink(i netutil.Interface) (link, error) {
	l := &icmpLink{iface: i.Name, id: rand.IntN(1 << 16), closed: make(chan struct{}), replies: map[netip.Addr]bool{}}
	l.conn, l.err = icmp.ListenPacket(echoNetwork, "::")
	return l, nil
}

func (l *icmpLink) openError() error { return l.err }

// echo leaves the source to the system, which picks the link-local address.
func (l *icmpLink) echo(netip.Addr) error {
	if l.conn == nil {
		return l.err
	}
	i, err := net.InterfaceByName(l.iface)
	if err != nil {
		return err
	}
	p := l.conn.IPv6PacketConn()
	if err := p.SetMulticastInterface(i); err != nil {
		return err
	}
	if err := p.SetMulticastHopLimit(1); err != nil {
		return err
	}
	msg, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: l.id, Seq: 1, Data: make([]byte, 8)},
	}).Marshal(nil) // the system fills in the checksum
	if err != nil {
		return err
	}
	var to net.Addr = &net.IPAddr{IP: allNodes.AsSlice(), Zone: l.iface}
	if echoNetwork == "udp6" {
		to = &net.UDPAddr{IP: allNodes.AsSlice(), Zone: l.iface}
	}
	_, err = l.conn.WriteTo(msg, to)
	return err
}

// read takes in the replies until the socket is closed or fails. It returns no
// frame, as there is none to parse.
func (l *icmpLink) read(buf []byte) (int, int, error) {
	if l.conn == nil {
		<-l.closed
		return 0, 0, net.ErrClosed
	}
	for {
		n, peer, err := l.conn.ReadFrom(buf)
		if err != nil {
			return 0, 0, err
		}
		l.reply(buf[:n], peer)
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
