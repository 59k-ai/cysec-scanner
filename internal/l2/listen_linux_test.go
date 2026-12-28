// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// neighbourMsg builds one RTM_NEWNEIGH message.
func neighbourMsg(family uint8, index int, state uint16, flags uint8, attrs map[uint16][]byte) []byte {
	b := make([]byte, unix.SizeofNlMsghdr+unix.SizeofNdMsg)
	b[unix.SizeofNlMsghdr] = family
	binary.NativeEndian.PutUint32(b[unix.SizeofNlMsghdr+4:], uint32(index))
	binary.NativeEndian.PutUint16(b[unix.SizeofNlMsghdr+8:], state)
	b[unix.SizeofNlMsghdr+10] = flags
	for _, typ := range []uint16{unix.NDA_DST, unix.NDA_LLADDR, unix.NDA_CACHEINFO} {
		if v := attrs[typ]; v != nil {
			b = binary.NativeEndian.AppendUint16(b, uint16(4+len(v)))
			b = binary.NativeEndian.AppendUint16(b, typ)
			b = append(b, v...)
			b = append(b, make([]byte, (4-len(v)%4)%4)...)
		}
	}
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], unix.RTM_NEWNEIGH)
	return b
}

// cacheInfo is the age of an entry: since it was confirmed, used and changed.
func cacheInfo(confirmed, used, updated time.Duration) []byte {
	var b []byte
	for _, d := range []time.Duration{confirmed, used, updated} {
		b = binary.NativeEndian.AppendUint32(b, uint32(d/(10*time.Millisecond)))
	}
	return append(b, 1, 0, 0, 0)
}

func TestParseNeighbours(t *testing.T) {
	entry := func(last byte) map[uint16][]byte {
		a := ip6("fe80::")
		a[15] = last
		return map[uint16][]byte{unix.NDA_DST: a, unix.NDA_LLADDR: mac(hostMAC), unix.NDA_CACHEINFO: cacheInfo(0, 0, 0)}
	}
	var dump []byte
	for i, state := range []uint16{unix.NUD_REACHABLE, unix.NUD_STALE, unix.NUD_DELAY, unix.NUD_PROBE,
		unix.NUD_INCOMPLETE, unix.NUD_FAILED, unix.NUD_NOARP, unix.NUD_PERMANENT, unix.NUD_NONE} {
		dump = append(dump, neighbourMsg(unix.AF_INET6, 2, state, unix.NTF_ROUTER, entry(byte(i+1)))...)
	}
	noMAC, longMAC, shortAddr := entry(20), entry(21), entry(22)
	delete(noMAC, unix.NDA_LLADDR)
	longMAC[unix.NDA_LLADDR] = make([]byte, 20)
	shortAddr[unix.NDA_DST] = []byte{1, 2, 3, 4}
	// The kernel keeps an entry long after the device has gone.
	gone, noAge := entry(26), entry(27)
	gone[unix.NDA_CACHEINFO] = cacheInfo(61*time.Minute, 0, 61*time.Minute)
	delete(noAge, unix.NDA_CACHEINFO)
	dump = append(dump, neighbourMsg(unix.AF_INET6, 2, unix.NUD_INCOMPLETE, 0, noMAC)...)
	for _, m := range []map[uint16][]byte{noMAC, longMAC, shortAddr, gone, noAge} {
		dump = append(dump, neighbourMsg(unix.AF_INET6, 2, unix.NUD_REACHABLE, 0, m)...)
	}
	dump = append(dump, neighbourMsg(unix.AF_INET, 2, unix.NUD_REACHABLE, 0, entry(23))...)
	dump = append(dump, neighbourMsg(unix.AF_INET6, 2, unix.NUD_REACHABLE, unix.NTF_PROXY, entry(24))...)
	dump = append(dump, neighbourMsg(unix.AF_INET6, 3, unix.NUD_REACHABLE, 0, entry(25))...)

	confirmed, changed := entry(28), entry(29)
	confirmed[unix.NDA_CACHEINFO] = cacheInfo(59*time.Minute, 5*time.Hour, 5*time.Hour)
	changed[unix.NDA_CACHEINFO] = cacheInfo(5*time.Hour, 5*time.Hour, 59*time.Minute)
	dump = append(dump, neighbourMsg(unix.AF_INET6, 3, unix.NUD_STALE, 0, confirmed)...)
	dump = append(dump, neighbourMsg(unix.AF_INET6, 3, unix.NUD_STALE, 0, changed)...)

	got, err := parseNeighbours(dump, unix.AF_INET6)
	var want []neighbour
	for i := 1; i <= 4; i++ {
		want = append(want, neighbour{iface: 2, mac: hostMAC, addr: netip.MustParseAddr(fmt.Sprintf("fe80::%x", i))})
	}
	for _, a := range []string{"fe80::19", "fe80::1c", "fe80::1d"} {
		want = append(want, neighbour{iface: 3, mac: hostMAC, addr: netip.MustParseAddr(a)})
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v\nwant %v", got, err, want)
	}
	for n := range dump { // no panic on any length
		_, _ = parseNeighbours(dump[:n:n], unix.AF_INET6)
	}
	if _, err := readNeighbours(); err != nil {
		t.Errorf("reading the kernel table: %v", err)
	}
}

func TestParseIPv4Neighbours(t *testing.T) {
	entry := func(last byte) map[uint16][]byte {
		return map[uint16][]byte{unix.NDA_DST: {192, 0, 2, last}, unix.NDA_LLADDR: mac(hostMAC), unix.NDA_CACHEINFO: cacheInfo(0, 0, 0)}
	}
	var dump []byte
	for i, state := range []uint16{unix.NUD_REACHABLE, unix.NUD_STALE, unix.NUD_DELAY, unix.NUD_PROBE,
		unix.NUD_INCOMPLETE, unix.NUD_FAILED, unix.NUD_NOARP, unix.NUD_PERMANENT, unix.NUD_NONE} {
		dump = append(dump, neighbourMsg(unix.AF_INET, 2, state, 0, entry(byte(i+1)))...)
	}
	// Asked again after a failure: the kernel reports no MAC.
	again, empty := entry(10), entry(11)
	delete(again, unix.NDA_LLADDR)
	delete(empty, unix.NDA_LLADDR)
	dump = append(dump, neighbourMsg(unix.AF_INET, 2, unix.NUD_INCOMPLETE, 0, again)...)
	dump = append(dump, neighbourMsg(unix.AF_INET, 2, unix.NUD_REACHABLE, 0, empty)...)
	longAddr := entry(20)
	longAddr[unix.NDA_DST] = ip6("fe80::")
	dump = append(dump, neighbourMsg(unix.AF_INET, 2, unix.NUD_REACHABLE, 0, longAddr)...)
	dump = append(dump, neighbourMsg(unix.AF_INET6, 2, unix.NUD_REACHABLE, 0, longAddr)...)

	n := func(addr string, stale, waiting bool) neighbour {
		return neighbour{iface: 2, mac: hostMAC, addr: netip.MustParseAddr(addr), stale: stale, waiting: waiting}
	}
	want := []neighbour{n("192.0.2.1", false, false), n("192.0.2.2", true, false), n("192.0.2.3", false, true), n("192.0.2.4", false, true), n("192.0.2.5", false, true), n("192.0.2.10", false, true)}
	want[5].mac = ""
	if got, err := parseNeighbours(dump, unix.AF_INET); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v\nwant %v", got, err, want)
	}
	if _, err := IPv4Neighbours(); err != nil {
		t.Errorf("reading the kernel table: %v", err)
	}
}

func TestStartWithoutPermission(t *testing.T) {
	if fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0); err == nil {
		_ = unix.Close(fd)
		t.Skip("this process may open packet sockets")
	}
	links, err := netutil.PhysicalInterfaces()
	if err != nil || len(links) == 0 {
		t.Skipf("no interface: %v", err)
	}
	s := Start(t.Context(), Options{Listen: time.Minute}, NewTable())
	begin := time.Now()
	s.WaitWindow(t.Context())
	got := s.Stop()
	if time.Since(begin) > 10*time.Second {
		t.Error("waited although nothing listens")
	}
	if len(got) != len(links) {
		t.Errorf("%d entries for %d interfaces", len(got), len(links))
	}
	for _, c := range got {
		if c.Level != "unavailable" || c.Reason != "no_permission" {
			t.Errorf("%+v, want unavailable/no_permission", c)
		}
	}
}

// TestLive runs a session on the real interfaces of the machine. It sends what a
// session sends, so it needs L2_LIVE=<seconds> in the environment.
func TestLive(t *testing.T) {
	d, err := time.ParseDuration(os.Getenv("L2_LIVE") + "s")
	if err != nil {
		t.Skip("L2_LIVE is not set")
	}
	tab := NewTable()
	o := Options{Listen: d}
	if r := os.Getenv("L2_LIVE_RANGE"); r != "" {
		o.ExtraRanges = prefixes(r)
	}
	s := Start(t.Context(), o, tab)
	s.WaitWindow(t.Context())
	for _, c := range s.Stop() {
		t.Logf("%+v", c)
	}
	for mac, e := range tab.snapshot() {
		t.Logf("%s %v %v vlan %d %v names %d", mac, e.ifaces, e.sources, e.vlan, e.addrs, len(e.names))
	}
}

// inNamespace runs the calling test again as root of a new network namespace, so
// that nothing it does touches the machine. It reports whether this is that run.
// Without root it tries a user namespace. With L2_REQUIRE_SOCKETS=1, as in CI, a
// test that cannot run fails.
func inNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(namespaceEnv) != "" {
		return true
	}
	cannot := func(why string) {
		t.Helper()
		why += "; to run this test: go test -c ./internal/l2 && sudo ./l2.test -test.run " + t.Name()
		if os.Getenv("L2_REQUIRE_SOCKETS") != "" {
			t.Fatal(why)
		}
		t.Skip(why)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		cannot("the ip command is missing")
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), namespaceEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	if os.Getuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}}
	}
	out, err := cmd.CombinedOutput()
	switch {
	case cmd.Process == nil:
		cannot(fmt.Sprintf("no network namespace here: %v", err))
	case err != nil:
		t.Errorf("%v\n%s", err, out)
	case bytes.Contains(out, []byte("--- SKIP")):
		cannot("this system gives a network namespace, but no rights in it")
	}
	return false
}

const namespaceEnv = "L2_TEST_NAMESPACE"

// cable makes a virtual cable between eth7 and far7.
func cable(t *testing.T) {
	t.Helper()
	// Ubuntu lets any user make a user namespace, but may withhold its rights.
	if fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0); err != nil {
		t.Skipf("no rights in the namespace: %v", err)
	} else {
		_ = unix.Close(fd)
	}
	ip(t, "link add eth7 address "+ownMAC+" type veth peer name far7 address "+ownMAC2)
}

func ip(t *testing.T, args string) {
	t.Helper()
	if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v\n%s", args, err, out)
	}
}

// waitRunning waits until the system shows iface with or without a carrier. It
// says so a moment after the change.
func waitRunning(t *testing.T, iface string, want bool) {
	t.Helper()
	waitFor(t, fmt.Sprintf("%s running = %t", iface, want), func() bool {
		i, err := net.InterfaceByName(iface)
		if err != nil {
			t.Fatal(err)
		}
		return i.Flags&net.FlagRunning != 0 == want
	})
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not within 10 seconds: %s", what)
		}
	}
}

// openFDs counts the open files of this process.
func openFDs(t *testing.T) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(fds)
}

// The session is on eth7, the test plays the devices on the other end of the
// cable.
func TestSessionOnRealSockets(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	cable(t)
	ip(t, "addr add 192.168.10.5/24 dev eth7")
	ip(t, "addr add "+ownLink+"/64 dev eth7 nodad")
	ip(t, "link set eth7 up")
	view := func() (hostView, error) {
		h, err := readHost()
		h.links = slices.DeleteFunc(h.links, func(i netutil.Interface) bool { return i.Name != "eth7" })
		return h, err
	}
	// Without the other end up there is no carrier.
	waitRunning(t, "eth7", false)
	if h, err := view(); err != nil || len(h.links) != 1 || h.links[0].Running {
		t.Fatalf("before the cable is in: %+v, %v", h, err)
	}
	ip(t, "link set far7 up")
	waitRunning(t, "eth7", true)
	waitRunning(t, "far7", true)
	h, err := view()
	if err != nil || len(h.links) != 1 || !h.links[0].Running {
		t.Fatalf("%+v, %v", h, err)
	}
	peer, err := net.InterfaceByName("far7")
	if err != nil {
		t.Fatal(err)
	}
	far, err := openLink(netutil.Interface{Name: "far7", Index: peer.Index, MAC: peer.HardwareAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer far.close()
	heard := make(chan []byte, 1000)
	go func() {
		buf := make([]byte, maxFrame)
		for {
			n, _, err := far.read(buf)
			if err != nil {
				return
			}
			heard <- bytes.Clone(buf[:n])
		}
	}()

	before := openFDs(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tab := NewTable()
	sys := hostSystem()
	sys.host = view
	s := start(ctx, Options{Listen: 3 * time.Second, ARPPerSecond: 50}, tab, sys)
	if n := promiscuity(t, "eth7"); n != "0" {
		t.Errorf("promiscuity %s", n)
	}
	put := func(f []byte) {
		t.Helper()
		if err := far.send(f); err != nil {
			t.Fatal(err)
		}
	}
	put(announce(nthMAC(1), "192.168.10.9"))
	put(tag(announce(nthMAC(2), "192.168.77.2"), 0x81000064))
	put(tag(announce(nthMAC(3), "192.168.77.3"), 0x88a80065, 0x81000066))
	put(loadHex(t, "stp")) // to a group address no one here joined
	put(loadHex(t, "lldp"))
	put(append(mac("00:00:5e:00:53:77"), announce(nthMAC(4), "192.168.10.44")[6:]...)) // unicast to another host
	put(udp4(ownMAC, "192.168.10.9", "192.168.10.5", 53, 40000, nil))                  // not a discovery protocol
	put(ip6Frame("fe80::5", ownLink, 58, 64, []byte{129, 0, 0, 0, 0, 1, 0, 1}))
	put(append(mac(ownMAC), announce(nthMAC(5), "192.168.10.45")[6:]...))
	put(reply(2, ownMAC, nthMAC(6), "192.168.10.46", ownMAC, "192.168.10.5"))
	s.WaitWindow(t.Context())

	echo := false
	for len(heard) > 0 {
		f := <-heard
		if got, ok := Parse("far7", f); ok && got.MAC == ownMAC && got.Source == "icmpv6" && f[54] == 128 {
			echo = true
		}
	}
	if !echo {
		t.Error("no echo request on the wire")
	}

	got := map[string]string{}
	for mac, e := range tab.snapshot() {
		line := fmt.Sprintf("%v%d", e.sources, e.vlan)
		for a, sp := range e.addrs {
			line += fmt.Sprintf(" %s %t", a, onlyProbed(sp))
		}
		got[mac] = line
	}
	want := map[string]string{
		nthMAC(1): "[arp]0 192.168.10.9 false",
		nthMAC(2): "[arp]100 192.168.77.2 false",
		nthMAC(3): "[arp]101 192.168.77.3 false",
		nthMAC(5): "[arp]0 192.168.10.45 false",
		nthMAC(6): "[arp]0 192.168.10.46 true",
		hostMAC:   "[icmpv6 lldp stp]0 fe80::5 true",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("table\n%v, want\n%v", got, want)
	}

	// A range seen untagged is swept: its hosts get ARP requests from our address.
	put(announce(nthMAC(7), "10.20.30.7"))
	asked := map[string]bool{}
	timeout := time.After(20 * time.Second)
	for len(asked) < 254 {
		select {
		case f := <-heard:
			if binary.BigEndian.Uint16(f[12:]) != etherARP || net.HardwareAddr(f[6:12]).String() != ownMAC {
				continue
			}
			target := netip.AddrFrom4([4]byte(f[38:42])).String()
			if !strings.HasPrefix(target, "10.20.30.") {
				continue // the kernel's own
			}
			if sender := netip.AddrFrom4([4]byte(f[28:32])).String(); sender != "192.168.10.5" {
				t.Fatalf("ARP sender %s", sender)
			}
			asked[target] = true
			if target == "10.20.30.8" {
				put(reply(2, ownMAC, nthMAC(8), target, ownMAC, "192.168.10.5"))
			}
		case <-timeout:
			t.Fatalf("only %d addresses asked", len(asked))
		}
	}
	waitFor(t, "the answer in the table", func() bool { return tab.snapshot()[nthMAC(8)] != nil })
	if spots := tab.snapshot()[nthMAC(8)].addrs[netip.MustParseAddr("10.20.30.8")]; spots == nil || !onlyProbed(spots) {
		t.Errorf("the answer to our probe: %+v", spots)
	}
	wantCoverage(t, s.Stop(), partial("eth7", "tagged_ranges"))
	if after := openFDs(t); after != before {
		t.Errorf("%d open files, %d before the session", after, before)
	}
}

// promiscuity returns how many users have the interface in promiscuous mode.
func promiscuity(t *testing.T, iface string) string {
	t.Helper()
	out, err := exec.Command("ip", "-d", "link", "show", iface).Output()
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(out), " promiscuity ")
	if !found {
		t.Fatalf("no promiscuity in %q", out)
	}
	return strings.Fields(after)[0]
}

func TestDropsAreCounted(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	cable(t)
	ip(t, "link set eth7 up")
	ip(t, "link set far7 up")
	waitRunning(t, "eth7", true)
	waitRunning(t, "far7", true)
	var ends [2]link
	for i, name := range []string{"eth7", "far7"} {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if ends[i], err = openLink(netutil.Interface{Name: name, Index: ifi.Index, MAC: ifi.HardwareAddr}); err != nil {
			t.Fatal(err)
		}
		defer ends[i].close()
	}
	frame := append(announce(hostMAC, "192.168.10.9"), make([]byte, 1400)...)
	for range 100 {
		_ = ends[1].send(frame)
	}
	if ends[0].dropped() {
		t.Error("drops after 100 frames")
	}
	for range 50000 {
		_ = ends[1].send(frame)
	}
	if !ends[0].dropped() {
		t.Error("no drops after 50,000 frames that nobody read")
	}
	// Closing ends a read that waits.
	done := make(chan error)
	go func() {
		buf := make([]byte, maxFrame)
		for {
			if _, _, err := ends[0].read(buf); err != nil {
				done <- err
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	ends[0].close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("read still waits after close")
	}
}
