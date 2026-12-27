// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// packetLink is an AF_PACKET socket on one interface. It receives a copy of the
// frames that arrive there and accepts no connection.
type packetLink struct {
	file *os.File // in the runtime poller, so that close ends a waiting read
	conn syscall.RawConn
	oob  []byte // for read, which has one caller
}

// openLink opens a packet socket on i. The interface gets no promiscuous mode:
// PACKET_MR_ALLMULTI brings in frames to every multicast group, as LLDP needs,
// and the kernel takes it back when the socket closes.
func openLink(i netutil.Interface) (link, error) {
	// Protocol 0 receives nothing until bind, so no frame gets past the filter.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if errors.Is(err, unix.EAFNOSUPPORT) {
		// What a service unit without AF_PACKET in RestrictAddressFamilies gets.
		return nil, fmt.Errorf("packet socket: %w: %w", fs.ErrPermission, err)
	}
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	if err := setUp(fd, i.Index); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	l := &packetLink{file: os.NewFile(uintptr(fd), "packet:"+i.Name), oob: make([]byte, unix.CmsgSpace(int(unsafe.Sizeof(unix.TpacketAuxdata{}))))}
	if l.conn, err = l.file.SyscallConn(); err != nil {
		_ = l.file.Close()
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	return l, nil
}

func setUp(fd, index int) error {
	raw, err := bpf.Assemble(socketFilter())
	if err != nil {
		return fmt.Errorf("socket filter: %w", err)
	}
	prog := make([]unix.SockFilter, len(raw))
	for n, r := range raw {
		prog[n] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}); err != nil {
		return fmt.Errorf("socket filter: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		return fmt.Errorf("VLAN data: %w", err)
	}
	mreq := unix.PacketMreq{Ifindex: int32(index), Type: unix.PACKET_MR_ALLMULTI}
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
		return fmt.Errorf("multicast frames: %w", err)
	}
	// More room for a burst; the system's own limit applies.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	all := binary.NativeEndian.Uint16([]byte{unix.ETH_P_ALL >> 8, unix.ETH_P_ALL & 0xff})
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: index}); err != nil {
		return fmt.Errorf("bind: %w", err)
	}
	return nil
}

// socketFilter is protocolFilter for frames that came in for us, by broadcast or
// by multicast. It leaves out what this machine sends, and what is for another
// host, which arrives if some other program has set promiscuous mode.
func socketFilter() []bpf.Instruction {
	return append([]bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtType},
		bpf.JumpIf{Cond: bpf.JumpGreaterOrEqual, Val: unix.PACKET_OTHERHOST, SkipFalse: 1},
		bpf.RetConstant{Val: 0},
	}, protocolFilter()...)
}

func (l *packetLink) read(buf []byte) (n, vlan int, err error) {
	var oobn int
	if e := l.conn.Read(func(fd uintptr) bool {
		for {
			n, oobn, _, _, err = unix.Recvmsg(int(fd), buf, l.oob, 0)
			if !errors.Is(err, unix.EINTR) {
				return !errors.Is(err, unix.EAGAIN)
			}
		}
	}); e != nil {
		return 0, 0, e
	}
	if errors.Is(err, unix.ENETDOWN) {
		return 0, 0, errLinkDown
	}
	if err != nil {
		return 0, 0, err
	}
	return n, vlanOf(l.oob[:oobn]), nil
}

// vlanOf returns the VLAN ID the kernel took out of the frame, 0 if none.
func vlanOf(oob []byte) int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		// struct tpacket_auxdata: the status first, the tag at offset 16.
		if m.Header.Level == unix.SOL_PACKET && m.Header.Type == unix.PACKET_AUXDATA && len(m.Data) >= 18 &&
			binary.NativeEndian.Uint32(m.Data)&unix.TP_STATUS_VLAN_VALID != 0 {
			return int(binary.NativeEndian.Uint16(m.Data[16:]) & 0x0fff)
		}
	}
	return 0
}

func (l *packetLink) send(frame []byte) error {
	var err error
	if e := l.conn.Control(func(fd uintptr) { _, err = unix.Write(int(fd), frame) }); e != nil {
		return e
	}
	return err
}

// dropped can be asked once: reading the counter resets it.
func (l *packetLink) dropped() bool {
	var stats *unix.TpacketStats
	var err error
	if e := l.conn.Control(func(fd uintptr) {
		stats, err = unix.GetsockoptTpacketStats(int(fd), unix.SOL_PACKET, unix.PACKET_STATISTICS)
	}); e != nil || err != nil {
		return true // unknown, so not reported as complete
	}
	return stats.Drops > 0
}

func (l *packetLink) close() { _ = l.file.Close() }
