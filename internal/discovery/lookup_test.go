// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// fakeResolvers replaces the three resolver seams with table answers and
// records the timeout each saw, per resolver.
type fakeResolvers struct {
	mu       sync.Mutex
	rdns     map[string]string
	mdns     map[string]string
	netbios  map[string]netutil.NetBIOSStatus
	timeouts map[string][]time.Duration
}

func installFakeResolvers(t *testing.T, f *fakeResolvers) {
	t.Helper()
	f.timeouts = map[string][]time.Duration{}
	origR, origM, origN := resolveRDNS, resolveMDNS, resolveNetBIOS
	t.Cleanup(func() { resolveRDNS, resolveMDNS, resolveNetBIOS = origR, origM, origN })
	note := func(which string, d time.Duration) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.timeouts[which] = append(f.timeouts[which], d)
	}
	resolveRDNS = func(_ context.Context, ip string, d time.Duration) string {
		note("rdns", d)
		return f.rdns[ip]
	}
	resolveMDNS = func(_ context.Context, ip string, d time.Duration) string {
		note("mdns", d)
		return f.mdns[ip]
	}
	resolveNetBIOS = func(_ context.Context, ip string, d time.Duration) netutil.NetBIOSStatus {
		note("netbios", d)
		return f.netbios[ip]
	}
}

func TestLookupNameOrderAndHits(t *testing.T) {
	f := &fakeResolvers{
		rdns: map[string]string{"10.0.0.1": "a.example"},
		mdns: map[string]string{"10.0.0.1": "a.local", "10.0.0.2": "b.local"},
		netbios: map[string]netutil.NetBIOSStatus{
			"10.0.0.1": {Name: "A-PC"},
			"10.0.0.2": {Name: "B-PC"},
			"10.0.0.3": {Name: "C-PC", MAC: "00:11:22:33:44:55"},
		},
	}
	installFakeResolvers(t, f)
	cases := []struct {
		ip   string
		want Name
	}{
		{"10.0.0.1", Name{Name: "a.example", RDNS: true, MDNS: true, NetBIOS: true}},
		{"10.0.0.2", Name{Name: "b.local", MDNS: true, NetBIOS: true}},
		{"10.0.0.3", Name{Name: "C-PC", NetBIOS: true, NetBIOSMAC: "00:11:22:33:44:55"}},
		{"10.0.0.4", Name{}},
	}
	for _, c := range cases {
		if got := LookupName(context.Background(), c.ip); got != c.want {
			t.Errorf("LookupName(%s) = %+v, want %+v", c.ip, got, c.want)
		}
	}
	for _, which := range []string{"rdns", "mdns", "netbios"} {
		got := f.timeouts[which]
		if len(got) != len(cases) {
			t.Errorf("%s asked %d times, want %d", which, len(got), len(cases))
		}
		for _, d := range got {
			if d != 500*time.Millisecond {
				t.Errorf("%s timeout = %v, want 500ms", which, d)
			}
		}
	}
}

func TestLookupNameIPv6AsksDNSOnly(t *testing.T) {
	f := &fakeResolvers{
		rdns:    map[string]string{"2001:db8::1": "v6.example"},
		mdns:    map[string]string{"2001:db8::1": "v6.local"},
		netbios: map[string]netutil.NetBIOSStatus{"2001:db8::1": {Name: "V6-PC"}},
	}
	installFakeResolvers(t, f)
	got := LookupName(context.Background(), "2001:db8::1")
	if want := (Name{Name: "v6.example", RDNS: true}); got != want {
		t.Errorf("LookupName(v6) = %+v, want %+v", got, want)
	}
	if n := len(f.timeouts["mdns"]) + len(f.timeouts["netbios"]); n != 0 {
		t.Errorf("mDNS or NetBIOS asked %d times for an IPv6 address, want 0", n)
	}
	if n := len(f.timeouts["rdns"]); n != 1 {
		t.Errorf("reverse DNS asked %d times, want 1", n)
	}
}
