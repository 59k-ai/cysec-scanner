// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/discovery"
	"github.com/59k-ai/cysec-scanner/payload"
)

// fakeLookup replaces lookupOne with table answers and counts the calls per
// address and the lookups in flight.
type fakeLookup struct {
	mu       sync.Mutex
	answers  map[string]discovery.Name
	asked    map[string]int
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	hold     time.Duration
}

func installLookup(t *testing.T, f *fakeLookup) {
	t.Helper()
	f.asked = map[string]int{}
	orig := lookupOne
	t.Cleanup(func() { lookupOne = orig })
	lookupOne = func(_ context.Context, ip string) discovery.Name {
		n := f.inFlight.Add(1)
		for {
			m := f.maxSeen.Load()
			if n <= m || f.maxSeen.CompareAndSwap(m, n) {
				break
			}
		}
		defer f.inFlight.Add(-1)
		if f.hold > 0 {
			time.Sleep(f.hold)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.asked[ip]++
		return f.answers[ip]
	}
}

func TestLookupNamesNamesAStageAsset(t *testing.T) {
	installLookup(t, &fakeLookup{answers: map[string]discovery.Name{
		"192.168.7.20": {Name: "printer-3.local", MDNS: true},
	}})
	var got map[string]HostName
	pl := runStage(t, []string{"192.168.7.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("p", "192.168.7.20"))
		got = sc.LookupNames(context.Background(), []string{"p"}, NameLookup{})
		for id, n := range got {
			sc.UpdateAsset(id, func(a *payload.AssetItem) {
				a.Hostname, a.FQDN = n.Name, n.Name
			})
		}
	})
	if want := (HostName{Name: "printer-3.local", MDNS: true}); got["p"] != want {
		t.Errorf("LookupNames = %+v, want %+v", got["p"], want)
	}
	if len(pl.Assets) != 1 {
		t.Fatalf("assets = %d, want 1", len(pl.Assets))
	}
	if a := pl.Assets[0]; a.Hostname != "printer-3.local" || a.FQDN != "printer-3.local" {
		t.Errorf("hostname, fqdn = %q, %q, want printer-3.local twice", a.Hostname, a.FQDN)
	}
}

func TestLookupNamesAsksOnlyRecordedAddresses(t *testing.T) {
	f := &fakeLookup{answers: map[string]discovery.Name{
		"10.0.0.5": {Name: "a.example", RDNS: true, NetBIOS: true},
		"10.0.0.7": {},
	}}
	installLookup(t, f)
	runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("a", "10.0.0.5"))
		mustAdd(t, sc, host("silent", "10.0.0.7"))
		mustAdd(t, sc, host("l2", ""))
		got := sc.LookupNames(context.Background(), []string{"a", "l2", "missing", "a", "silent"}, NameLookup{})
		if len(got) != 1 {
			t.Errorf("result = %+v, want only a", got)
		}
		if want := (HostName{Name: "a.example", ReverseDNS: true, NetBIOS: true}); got["a"] != want {
			t.Errorf("a = %+v, want %+v", got["a"], want)
		}
	})
	if f.asked["10.0.0.5"] != 1 || f.asked["10.0.0.7"] != 1 || len(f.asked) != 2 {
		t.Errorf("asked = %v, want 10.0.0.5 and 10.0.0.7 once each", f.asked)
	}
}

func TestLookupNamesBoundsWorkers(t *testing.T) {
	for _, c := range []struct {
		workers, want int
	}{{0, 16}, {4, 4}} {
		t.Run(fmt.Sprint(c.workers), func(t *testing.T) {
			f := &fakeLookup{answers: map[string]discovery.Name{}, hold: 5 * time.Millisecond}
			for i := 1; i <= 100; i++ {
				f.answers[fmt.Sprintf("10.0.0.%d", i)] = discovery.Name{Name: fmt.Sprintf("h%d", i), RDNS: true}
			}
			installLookup(t, f)
			runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
				ids := make([]string, 0, 100)
				for i := 1; i <= 100; i++ {
					id := fmt.Sprintf("h%d", i)
					mustAdd(t, sc, host(id, fmt.Sprintf("10.0.0.%d", i)))
					ids = append(ids, id)
				}
				got := sc.LookupNames(context.Background(), ids, NameLookup{Workers: c.workers})
				if len(got) != 100 {
					t.Errorf("names = %d, want 100", len(got))
				}
				for _, id := range ids {
					if got[id].Name != id {
						t.Errorf("%s named %q", id, got[id].Name)
					}
				}
			})
			if m := int(f.maxSeen.Load()); m > c.want || m < 1 {
				t.Errorf("lookups at a time = %d, want 1..%d", m, c.want)
			}
		})
	}
}

// blockingLookup ignores its context and blocks until released, as a system
// resolver may.
func blockingLookup(t *testing.T) (started *atomic.Int32) {
	t.Helper()
	started = &atomic.Int32{}
	release := make(chan struct{})
	orig := lookupOne
	t.Cleanup(func() {
		close(release)
		lookupOne = orig
	})
	lookupOne = func(context.Context, string) discovery.Name {
		started.Add(1)
		<-release
		return discovery.Name{Name: "late", RDNS: true}
	}
	return started
}

func TestLookupNamesStopsAtLimitAndOnCancel(t *testing.T) {
	setup := func(sc *ScanContext) []string {
		ids := make([]string, 0, 40)
		for i := 1; i <= 40; i++ {
			id := fmt.Sprintf("h%d", i)
			mustAdd(t, sc, host(id, fmt.Sprintf("10.0.0.%d", i)))
			ids = append(ids, id)
		}
		return ids
	}
	check := func(name string, started *atomic.Int32, want int, call func() map[string]HostName) {
		t.Helper()
		begin := time.Now()
		got := call()
		if d := time.Since(begin); d > 3*time.Second {
			t.Errorf("%s: returned after %v", name, d)
		}
		if len(got) != 0 {
			t.Errorf("%s: result = %v, want empty", name, got)
		}
		// The started lookups may still be on their way into the fake.
		for wait := time.Now().Add(2 * time.Second); int(started.Load()) < want && time.Now().Before(wait); {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		if n := int(started.Load()); n != want {
			t.Errorf("%s: lookups started = %d, want %d", name, n, want)
		}
	}
	t.Run("limit", func(t *testing.T) {
		started := blockingLookup(t)
		runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
			ids := setup(sc)
			check("limit", started, 16, func() map[string]HostName {
				return sc.LookupNames(context.Background(), ids, NameLookup{Limit: 50 * time.Millisecond})
			})
		})
	})
	t.Run("cancel", func(t *testing.T) {
		started := blockingLookup(t)
		runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
			ids := setup(sc)
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(50*time.Millisecond, cancel)
			check("cancel", started, 4, func() map[string]HostName {
				return sc.LookupNames(ctx, ids, NameLookup{Workers: 4})
			})
		})
	})
	t.Run("cancelled before", func(t *testing.T) {
		started := blockingLookup(t)
		runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
			ids := setup(sc)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			check("cancelled before", started, 0, func() map[string]HostName {
				return sc.LookupNames(ctx, ids, NameLookup{})
			})
		})
	})
}
