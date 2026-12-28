// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/l2"
	"github.com/59k-ai/cysec-scanner/internal/portscan"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
)

const (
	macA = "00:11:22:00:00:0a"
	macB = "00:11:22:00:00:0b"
	macC = "00:11:22:00:00:0c"
)

// fakeL2 is a listener that hears what a test puts into its table.
type fakeL2 struct {
	table    *l2.Table
	opts     l2.Options
	starts   int
	stops    int
	wait     func(context.Context) // nil: the window has passed
	onStop   func()
	coverage []l2.Coverage
}

func (f *fakeL2) WaitWindow(ctx context.Context) {
	if f.wait != nil {
		f.wait(ctx)
	}
}

func (f *fakeL2) Stop() []l2.Coverage {
	if f.stops++; f.stops == 1 && f.onStop != nil {
		f.onStop()
	}
	return f.coverage
}

func (f *fakeL2) OwnMACs() map[string]bool { return map[string]bool{"00:11:22:00:00:01": true} }

// useL2 makes Run use f, which has heard the sightings when it starts.
func useL2(t *testing.T, f *fakeL2, heard ...l2.Sighting) *fakeL2 {
	t.Helper()
	orig := startL2
	t.Cleanup(func() { startL2 = orig })
	f.coverage = []l2.Coverage{{Interface: "eth0", Level: "full", RandomisedMACs: 3}}
	startL2 = func(_ context.Context, o l2.Options, table *l2.Table) l2Session {
		f.starts++
		f.opts, f.table = o, table
		for _, s := range heard {
			table.Add(s)
		}
		return f
	}
	return f
}

func heard(mac, source string, addrs ...string) l2.Sighting {
	s := l2.Sighting{Interface: "eth0", MAC: mac, Source: source}
	for _, a := range addrs {
		s.Addrs = append(s.Addrs, netip.MustParseAddr(a))
	}
	return s
}

func withMAC(a payload.AssetItem, mac string) payload.AssetItem {
	a.MACAddress = &mac
	return a
}

// sweep makes the built-in discovery find assets.
func sweep(assets ...payload.AssetItem) {
	discoveryRun = func(_ context.Context, st *scanstate.ScanState, _ capabilities.Capabilities, _ []string) error {
		for _, a := range assets {
			st.ReportHostSeen(*a.IPAddress)
			st.AddAsset(a)
		}
		return nil
	}
}

// recordDials runs the real port stage without a network: every connection is
// refused and its address kept.
func recordDials(t *testing.T) func() []string {
	t.Helper()
	real := portRun
	countBuiltins(t)
	var mu sync.Mutex
	var dials []string
	portRun = func(ctx context.Context, st *scanstate.ScanState, c capabilities.Capabilities, o portscan.Options) error {
		o.Ports = []int{22}
		o.Dial = func(_ context.Context, _, address string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials = append(dials, address)
			return nil, errors.New("refused")
		}
		return real(ctx, st, c, o)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		slices.Sort(dials)
		return slices.Clone(dials)
	}
}

func l2Config() Config { return Config{CIDRs: []string{"10.1.0.0/24"}, L2: &L2Config{}} }

func mustRun(t *testing.T, cfg Config) payload.Payload {
	t.Helper()
	pl, err := Run(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return pl
}

func ids(pl payload.Payload) []string {
	out := []string{}
	for _, a := range pl.Assets {
		out = append(out, a.ExternalID)
	}
	slices.Sort(out)
	return out
}

func wantIDs(t *testing.T, pl payload.Payload, want ...string) {
	t.Helper()
	if got := ids(pl); !reflect.DeepEqual(got, append([]string{}, want...)) {
		t.Errorf("assets = %v, want %v", got, want)
	}
}

func byID(t *testing.T, pl payload.Payload, id string) payload.AssetItem {
	t.Helper()
	for _, a := range pl.Assets {
		if a.ExternalID == id {
			return a
		}
	}
	t.Fatalf("no asset %s in %v", id, ids(pl))
	return payload.AssetItem{}
}

func note(a payload.AssetItem, key string) string {
	if a.Classification == nil {
		return ""
	}
	return a.Classification.Evidence[key]
}

func wantNotes(t *testing.T, a payload.AssetItem, wantGap, wantOnly string) {
	t.Helper()
	if gap(a) != wantGap || note(a, "l2_only") != wantOnly {
		t.Errorf("%s: port_scan %q, l2_only %q, want %q and %q", a.ExternalID, gap(a), note(a, "l2_only"), wantGap, wantOnly)
	}
}

func wantDials(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("dialled %v, want %v", got, want)
	}
}

func TestL2OffStartsNoListener(t *testing.T) {
	countBuiltins(t)
	f := useL2(t, &fakeL2{})
	cfg := l2Config()
	cfg.L2 = nil
	if pl := mustRun(t, cfg); f.starts != 0 || pl.ScanScope.L2 != nil {
		t.Errorf("%d starts, coverage %v", f.starts, pl.ScanScope.L2)
	}
}

func TestL2RunsWithReplacedDiscovery(t *testing.T) {
	dials := recordDials(t)
	f := useL2(t, &fakeL2{}, heard(macA, "arp", "10.1.0.7"), heard(macB, "arp", "10.1.0.8"))
	cfg := l2Config()
	cfg.Replace.Discovery = func(_ context.Context, sc *ScanContext) error {
		mustAdd(t, sc, host("ip:10.1.0.7", "10.1.0.7"))
		return nil
	}
	pl := mustRun(t, cfg)
	wantIDs(t, pl, "ip:10.1.0.7", "mac:"+macB)
	a := byID(t, pl, "ip:10.1.0.7")
	if note(a, "l2_source") != "arp" || note(a, "l2_macs") != macA {
		t.Errorf("evidence = %v", a.Classification.Evidence)
	}
	wantDials(t, dials(), "10.1.0.7:22", "10.1.0.8:22")
	want := []payload.L2Coverage{{Interface: "eth0", Level: "full", RandomisedMACs: 3}}
	if !reflect.DeepEqual(pl.ScanScope.L2, want) || f.stops == 0 {
		t.Errorf("coverage %v, %d stops", pl.ScanScope.L2, f.stops)
	}
}

func TestIPv6HostIsPortScannedOnZonedAddress(t *testing.T) {
	dials := recordDials(t)
	useL2(t, &fakeL2{}, heard(macA, "ndp", "fe80::a"))
	pl := mustRun(t, l2Config())
	a := byID(t, pl, "mac:"+macA)
	if *a.IPAddress != "fe80::a" {
		t.Errorf("ip_address = %s, want no zone", *a.IPAddress)
	}
	wantDials(t, dials(), "[fe80::a%eth0]:22")
	wantNotes(t, a, "", "")
}

func TestForeignHostIsNeverDialled(t *testing.T) {
	dials := recordDials(t)
	const macTagged = "00:11:22:00:00:0e" // in another VLAN with the same addresses as the scope
	inVLAN := heard(macTagged, "arp", "10.1.0.30")
	inVLAN.VLAN = 30
	useL2(t, &fakeL2{},
		heard(macA, "arp", "192.168.77.10"), heard(macB, "arp", "203.0.113.9"), heard(macC, "stp"),
		heard("00:11:22:00:00:0d", "arp", "10.1.0.7", "192.168.77.11"), inVLAN)
	sweep(sweepOne("mac:00:11:22:00:00:0d", "10.1.0.7", "00:11:22:00:00:0d"))
	pl := mustRun(t, l2Config())
	wantDials(t, dials(), "10.1.0.7:22")
	wantNotes(t, byID(t, pl, "mac:"+macA), "not_scanned/foreign_range", "true")
	wantNotes(t, byID(t, pl, "mac:"+macB), "not_scanned/public_address", "true")
	wantNotes(t, byID(t, pl, "mac:"+macC), "not_scanned/no_address", "true")
	wantNotes(t, byID(t, pl, "mac:"+macTagged), "not_scanned/foreign_range", "true")
	known := byID(t, pl, "mac:00:11:22:00:00:0d")
	wantNotes(t, known, "", "")
	if len(known.NetworkAliases) != 1 || known.NetworkAliases[0].Address != "192.168.77.11" {
		t.Errorf("aliases = %v", known.NetworkAliases)
	}
}

func sweepOne(id, ip, mac string) payload.AssetItem { return withMAC(host(id, ip), mac) }

func TestLateHostGetsSeenLate(t *testing.T) {
	dials := recordDials(t)
	f := useL2(t, &fakeL2{})
	cfg := l2Config()
	cfg.ExtraStages = []Stage{func(context.Context, *ScanContext) error {
		f.table.Add(heard(macA, "arp", "10.1.0.7"))
		f.table.Add(heard(macB, "ndp", "fe80::b"))
		return nil
	}}
	f.onStop = func() { f.table.Add(heard(macC, "arp", "192.168.77.10")) } // the last frame before the end
	pl := mustRun(t, cfg)
	wantDials(t, dials())
	wantNotes(t, byID(t, pl, "mac:"+macA), "not_scanned/seen_late", "")
	wantNotes(t, byID(t, pl, "mac:"+macB), "not_scanned/seen_late", "true")
	wantNotes(t, byID(t, pl, "mac:"+macC), "not_scanned/foreign_range", "true")
}

func TestCancelDuringWindowReturnsPartial(t *testing.T) {
	dials := recordDials(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := useL2(t, &fakeL2{}, heard(macA, "ndp", "fe80::a"), heard(macB, "arp", "10.1.0.8"), heard(macC, "arp", "192.168.77.10"))
	f.wait = func(ctx context.Context) {
		cancel()
		<-ctx.Done()
	}
	f.coverage = []l2.Coverage{{Interface: "eth0", Level: "partial", Reason: "stopped_early"}}
	start := time.Now()
	pl, err := Run(ctx, l2Config(), nil)
	if !errors.Is(err, context.Canceled) || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	wantDials(t, dials())
	wantNotes(t, byID(t, pl, "mac:"+macA), "not_scanned/failed", "true")
	wantNotes(t, byID(t, pl, "mac:"+macB), "not_scanned/failed", "")
	wantNotes(t, byID(t, pl, "mac:"+macC), "not_scanned/foreign_range", "true")
	if len(pl.ScanScope.L2) != 1 || pl.ScanScope.L2[0].Reason != "stopped_early" || pl.ScanStatus == nil {
		t.Errorf("coverage %v, status %v", pl.ScanScope.L2, pl.ScanStatus)
	}
}

func TestCancelDuringSweepKeepsWhatWasHeard(t *testing.T) {
	countBuiltins(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	useL2(t, &fakeL2{}, heard(macA, "arp", "192.168.77.10"))
	discoveryRun = func(ctx context.Context, _ *scanstate.ScanState, _ capabilities.Capabilities, _ []string) error {
		cancel()
		return ctx.Err()
	}
	pl, err := Run(ctx, l2Config(), nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	wantIDs(t, pl, "mac:"+macA)
}

// The listener may take seconds to stop. A cancel in that time is one of the run.
func TestCancelWhileTheListenerStops(t *testing.T) {
	countBuiltins(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := useL2(t, &fakeL2{}, heard(macA, "arp", "192.168.77.10"))
	f.onStop = cancel
	cfg := l2Config()
	cfg.DetailedEvents = true
	var ends []string
	pl, err := Run(ctx, cfg, func(ev progress.Event) {
		if ev.ScanEnd != nil {
			ends = append(ends, ev.ScanEnd.Status)
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want a cancel", err)
	}
	if !slices.Equal(ends, []string{"cancelled"}) {
		t.Errorf("scan_end %v, want cancelled", ends)
	}
	if pl.ScanStatus == nil || *pl.ScanStatus != payload.ScanStatusCancelled {
		t.Errorf("status %v, want cancelled", pl.ScanStatus)
	}
	if byID(t, pl, "mac:"+macA); pl.ScanScope == nil || len(pl.ScanScope.L2) != 1 {
		t.Errorf("scan scope %+v, want the coverage of one interface", pl.ScanScope)
	}
}

func TestCancelBeforeTheRunStartsNoListener(t *testing.T) {
	countBuiltins(t)
	f := useL2(t, &fakeL2{})
	pl, err := Run(cancelledCtx(), l2Config(), nil)
	if !errors.Is(err, context.Canceled) || f.starts != 0 || pl.ScanScope.L2 == nil || len(pl.ScanScope.L2) != 0 {
		t.Errorf("err %v, %d starts, coverage %#v", err, f.starts, pl.ScanScope.L2)
	}
}

func TestExcludedMACFromSweepIsNotPortScanned(t *testing.T) {
	dials := recordDials(t)
	// The sweep learnt no MAC for .8; its frames show it.
	useL2(t, &fakeL2{}, heard(macB, "arp", "10.1.0.8"))
	sweep(sweepOne("mac:"+macA, "10.1.0.7", macA), host("ip:10.1.0.8", "10.1.0.8"), host("ip:10.1.0.9", "10.1.0.9"), sweepOne("x", "10.1.0.10", macC))
	cfg := l2Config()
	cfg.DetailedEvents = true
	cfg.L2.ExcludeMACs = []string{"00-11-22-00-00-0A", macB}
	cfg.L2.ExcludePrefixes = []string{"10.1.0.10"}
	cfg.ExtraStages = []Stage{func(_ context.Context, sc *ScanContext) error {
		if err := sc.AddAsset(sweepOne("late", "10.1.0.11", macA)); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("AddAsset of an excluded MAC: %v", err)
		}
		mustAdd(t, sc, host("later", "10.1.0.12"))
		sc.UpdateAsset("later", func(a *payload.AssetItem) { m := macA; a.MACAddress = &m })
		return nil
	}}
	events, err := collect(t, context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	wantDials(t, dials(), "10.1.0.9:22")
	seen := false
	for _, ev := range events {
		if ev.Kind == progress.AgentDone && *ev.Agent != "extra0" {
			want := 1
			if *ev.Agent == "discovery" {
				want = 0 // no MAC yet, so it may be an excluded one
			}
			if ev.Assets != want {
				t.Errorf("%s counts %d assets, want %d", *ev.Agent, ev.Assets, want)
			}
		}
		if ev.Host == nil {
			continue
		}
		seen = seen || ev.Host.IP == "10.1.0.9"
		if ip := ev.Host.IP; ip != "10.1.0.9" && ip != "10.1.0.12" {
			t.Errorf("event for %s", ip)
		}
	}
	if !seen {
		t.Error("no event for the host that is not excluded")
	}
	wantIDs(t, mustRun(t, cfg), "ip:10.1.0.9")
}

func TestL2FailureDoesNotFailRun(t *testing.T) {
	dials := recordDials(t)
	f := useL2(t, &fakeL2{})
	f.coverage = []l2.Coverage{{Interface: "eth0", Level: "unavailable", Reason: "no_permission"}}
	sweep(host("a", "10.1.0.7"))
	pl := mustRun(t, l2Config())
	wantDials(t, dials(), "10.1.0.7:22")
	if len(pl.ScanScope.L2) != 1 || pl.ScanScope.L2[0].Level != "unavailable" {
		t.Errorf("coverage = %v", pl.ScanScope.L2)
	}
}

func TestListenerIsStoppedOnErrorAndPanic(t *testing.T) {
	for name, body := range map[string]Stage{
		"error": func(context.Context, *ScanContext) error { return errors.New("broken") },
		"panic": func(context.Context, *ScanContext) error { panic("broken") },
	} {
		t.Run(name, func(t *testing.T) {
			countBuiltins(t)
			f := useL2(t, &fakeL2{})
			cfg := l2Config()
			cfg.Replace.Discovery = body
			func() {
				defer func() { _ = recover() }()
				if pl, err := Run(context.Background(), cfg, nil); err == nil || pl.SchemaVersion != 0 {
					t.Errorf("Run = %v, %v", pl, err)
				}
			}()
			if f.stops == 0 {
				t.Error("still listening")
			}
		})
	}
}

// TestReplacedPortStageAndIPv6: an IPv6 host the replacement says nothing about
// was not scanned. RecordOpenPorts, also without a port, says that it was.
func TestReplacedPortStageAndIPv6(t *testing.T) {
	countBuiltins(t)
	const macTagged = "00:11:22:00:00:10"
	tagged := heard(macTagged, "arp", "10.1.0.30") // in scope by address, but in another VLAN
	tagged.VLAN = 30
	useL2(t, &fakeL2{}, heard(macA, "ndp", "fe80::a"), heard(macB, "ndp", "fe80::b"), heard(macC, "ndp", "fe80::c"),
		heard("00:11:22:00:00:0d", "arp", "192.168.77.10"), heard("00:11:22:00:00:0e", "ndp", "fe80::e"),
		heard("00:11:22:00:00:0f", "ndp", "fe80::f"), tagged)
	cfg := l2Config()
	cfg.Replace.Port = func(_ context.Context, sc *ScanContext) error {
		if dial, skip := sc.PortTarget("mac:" + macA); dial != "fe80::a%eth0" || skip != "" {
			t.Errorf("PortTarget = %q, %q", dial, skip)
		}
		if err := sc.RecordOpenPorts("mac:"+macA, openPorts(22)); err != nil {
			t.Errorf("RecordOpenPorts: %v", err)
		}
		if err := sc.RecordOpenPorts("mac:"+macB, nil); err != nil {
			t.Errorf("RecordOpenPorts without ports: %v", err)
		}
		if err := sc.RecordOpenPorts("mac:00:11:22:00:00:0d", openPorts(22)); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("foreign host: %v", err)
		}
		if err := sc.RecordOpenPorts("mac:"+macTagged, openPorts(22)); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("host in another VLAN: %v", err)
		}
		sc.UpdateAsset("mac:00:11:22:00:00:0f", func(a *payload.AssetItem) {
			a.Classification.Evidence["port_scan"] = "partial"
			a.Classification.Evidence["port_scan_reason"] = "host_timeout"
		})
		sc.UpdateAsset("mac:00:11:22:00:00:0e", func(a *payload.AssetItem) {
			a.Classification.Evidence["port_scan"] = "not_scanned"
			a.Classification.Evidence["port_scan_reason"] = "not_due"
		})
		return nil
	}
	pl := mustRun(t, cfg)
	wantNotes(t, byID(t, pl, "mac:"+macA), "", "")
	wantNotes(t, byID(t, pl, "mac:"+macB), "", "")
	wantNotes(t, byID(t, pl, "mac:"+macC), "not_scanned/failed", "true")
	wantNotes(t, byID(t, pl, "mac:00:11:22:00:00:0f"), "partial/host_timeout", "")
	if a := byID(t, pl, "mac:"+macTagged); len(a.Services) != 0 {
		t.Errorf("ports of another machine: %v", a.Services)
	}
	wantNotes(t, byID(t, pl, "mac:00:11:22:00:00:0e"), "not_scanned/not_due", "true")
}

func TestPortTarget(t *testing.T) {
	runStage(t, []string{"10.1.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("a", "10.1.0.7"))
		mustAdd(t, sc, host("none", ""))
		for id, want := range map[string][2]string{
			"a": {"10.1.0.7", ""}, "none": {"", "no_address"}, "unknown": {"", ""},
		} {
			if dial, skip := sc.PortTarget(id); dial != want[0] || skip != want[1] {
				t.Errorf("PortTarget(%s) = %q, %q", id, dial, skip)
			}
		}
	})
}

func TestL2ConfigIsChecked(t *testing.T) {
	for name, c := range map[string]L2Config{
		"rate":            {ARPPerSecond: 51},
		"negative rate":   {ARPPerSecond: -1},
		"negative listen": {Listen: -time.Second},
		"public range":    {ExtraRanges: []string{"203.0.113.0/24"}},
		"mixed range":     {ExtraRanges: []string{"::/64"}},
		"wide range":      {ExtraRanges: []string{"10.0.0.0/19"}},
		"IPv6 range":      {ExtraRanges: []string{"fd00::/120"}},
		"loopback range":  {ExtraRanges: []string{"127.0.0.0/24"}},
		"no range":        {ExtraRanges: []string{"office"}},
		"no prefix":       {ExcludePrefixes: []string{"printer"}},
		"mixed exclusion": {ExcludePrefixes: []string{"::/64"}},
		"empty exclusion": {ExcludePrefixes: []string{""}},
		"no MAC":          {ExcludeMACs: []string{"00:11:22"}},
		"group MAC":       {ExcludeMACs: []string{"01:00:5e:00:00:01"}},
	} {
		t.Run(name, func(t *testing.T) {
			calls := countBuiltins(t)
			f := useL2(t, &fakeL2{})
			cfg := l2Config()
			cfg.L2 = &c
			_, err := Run(context.Background(), cfg, func(ev progress.Event) { t.Errorf("event %s", ev.Kind) })
			if !errors.Is(err, ErrL2Config) || f.starts != 0 || calls.discovery != 0 {
				t.Errorf("err %v, %d starts", err, f.starts)
			}
		})
	}
}

func TestL2OptionsOfTheRun(t *testing.T) {
	for _, tc := range []struct{ in, want time.Duration }{
		{0, 120 * time.Second}, {time.Second, 120 * time.Second}, {5 * time.Minute, 5 * time.Minute},
	} {
		countBuiltins(t)
		f := useL2(t, &fakeL2{})
		cfg := l2Config()
		cfg.L2 = &L2Config{Listen: tc.in, ExtraRanges: []string{"192.168.77.5/24", "172.16.0.0/20"}, ExcludePrefixes: []string{"fd00::1", "::ffff:10.1.0.9"}}
		mustRun(t, cfg)
		want := l2.Options{Listen: tc.want, ARPPerSecond: 10,
			ExtraRanges:     []netip.Prefix{netip.MustParsePrefix("192.168.77.0/24"), netip.MustParsePrefix("172.16.0.0/20")},
			ExcludePrefixes: []netip.Prefix{netip.MustParsePrefix("fd00::1/128"), netip.MustParsePrefix("10.1.0.9/32")}}
		if !reflect.DeepEqual(f.opts, want) {
			t.Errorf("options = %+v, want %+v", f.opts, want)
		}
	}
}

func TestListeningReportsProgress(t *testing.T) {
	countBuiltins(t)
	orig := l2ProgressEvery
	l2ProgressEvery = time.Millisecond
	t.Cleanup(func() { l2ProgressEvery = orig })
	f := useL2(t, &fakeL2{})
	f.wait = func(context.Context) { time.Sleep(30 * time.Millisecond) }
	f.coverage = []l2.Coverage{{Interface: "eth0", Level: "partial", Reason: "arp_budget"}}
	cfg := l2Config()
	cfg.DetailedEvents = true
	events, err := collect(t, context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	var counts []progress.StageCounts
	logged := false
	for _, ev := range events {
		if ev.Agent != nil && *ev.Agent == "l2" {
			kinds = append(kinds, string(ev.Kind))
			if ev.Progress != nil {
				counts = append(counts, *ev.Progress)
			}
		}
		if ev.Scan != nil && !slices.Equal(ev.Scan.Stages, []string{"discovery", "l2", "port", "fingerprint"}) {
			t.Errorf("stages = %v", ev.Scan.Stages)
		}
		logged = logged || ev.Log != nil && strings.Contains(ev.Log.Message, "arp_budget")
	}
	if len(kinds) < 3 || kinds[0] != "agent_start" || kinds[len(kinds)-1] != "agent_done" {
		t.Errorf("events of the l2 stage = %v", kinds)
	}
	// The fake window ends at once, and the count must not claim 120 seconds.
	if len(counts) == 0 || counts[0].Total != 120 || counts[len(counts)-1].Done == 120 {
		t.Errorf("progress = %v", counts)
	}
	if !logged {
		t.Error("the coverage was not logged")
	}
}

// TestFloodDoesNotDelayTheResult: a table full of forged devices costs one pass,
// not one for each device.
func TestFloodDoesNotDelayTheResult(t *testing.T) {
	countBuiltins(t)
	f := useL2(t, &fakeL2{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var cut time.Time
	f.wait = func(context.Context) {
		for i := range 65536 {
			f.table.Add(heard(net.HardwareAddr{0, 0x11, 0x33, 0, byte(i >> 8), byte(i)}.String(), "ndp",
				netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 14: byte(i >> 8), 15: byte(i)}).String()))
		}
		cancel()
		cut = time.Now()
	}
	pl, err := Run(ctx, l2Config(), nil)
	if took := time.Since(cut); !errors.Is(err, context.Canceled) || took > 10*time.Second {
		t.Errorf("err %v, %v after the end", err, took)
	} else {
		t.Logf("%d assets, %v after the end", len(pl.Assets), took)
	}
}

// TestExcludedDeviceLeavesNoRows: what an inventory stage recorded for a device
// goes with it, however late it turns out to be an excluded one.
func TestExcludedDeviceLeavesNoRows(t *testing.T) {
	countBuiltins(t)
	f := useL2(t, &fakeL2{})
	sweep(host("late", "10.1.0.7"), host("learnt", "10.1.0.8"), host("kept", "10.1.0.9"))
	add := func(sc *ScanContext, id string) {
		sc.AddSoftwareInventory(payload.SoftwareInventoryItem{AssetExternalID: id})
		sc.AddMissingKb(payload.MissingKbItem{AssetExternalID: id})
		sc.AddConfigurationCheck(payload.ConfigurationCheckItem{AssetExternalID: id})
	}
	cfg := l2Config()
	cfg.L2.ExcludeMACs = []string{macA, macB}
	cfg.ExtraStages = []Stage{func(_ context.Context, sc *ScanContext) error {
		for _, id := range []string{"late", "learnt", "kept"} {
			add(sc, id)
		}
		sc.UpdateAsset("learnt", func(a *payload.AssetItem) { m := macB; a.MACAddress = &m })
		add(sc, "learnt")
		if err := sc.AddAsset(sweepOne("refused", "10.1.0.10", macA)); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("AddAsset: %v", err)
		}
		add(sc, "refused")
		f.table.Add(heard(macA, "arp", "10.1.0.7"))
		return nil
	}}
	pl := mustRun(t, cfg)
	wantIDs(t, pl, "kept")
	if len(pl.SoftwareInventory) != 1 || len(pl.MissingKbs) != 1 || len(pl.ConfigurationChecks) != 1 ||
		pl.SoftwareInventory[0].AssetExternalID != "kept" || pl.MissingKbs[0].AssetExternalID != "kept" || pl.ConfigurationChecks[0].AssetExternalID != "kept" {
		t.Errorf("rows left: %v %v %v", pl.SoftwareInventory, pl.MissingKbs, pl.ConfigurationChecks)
	}
}

// TestRefusedAssetDoesNotBlockItsID: one device can have an excluded and an
// allowed address, and a stage may add it under the same id for each.
func TestRefusedAssetDoesNotBlockItsID(t *testing.T) {
	excluded, allowed := sweepOne("mac:"+macA, "10.1.0.7", macA), sweepOne("mac:"+macA, "10.1.0.8", macA)
	aliased := allowed
	aliased.NetworkAliases = []payload.NetworkAliasItem{{Address: "10.1.0.7"}}
	for name, order := range map[string][]payload.AssetItem{
		"excluded first": {excluded, allowed}, "allowed first": {allowed, excluded}, "retry without the alias": {aliased, allowed},
	} {
		t.Run(name, func(t *testing.T) {
			dials := recordDials(t)
			useL2(t, &fakeL2{})
			cfg := l2Config()
			cfg.L2.ExcludePrefixes = []string{"10.1.0.7"}
			cfg.Replace.Discovery = func(_ context.Context, sc *ScanContext) error {
				for _, a := range order {
					err := sc.AddAsset(a)
					if ok := *a.IPAddress == "10.1.0.8" && len(a.NetworkAliases) == 0; ok != (err == nil) || !ok && !errors.Is(err, ErrOutsideScope) {
						t.Errorf("AddAsset(%s): %v", *a.IPAddress, err)
					}
				}
				sc.AddMissingKb(payload.MissingKbItem{AssetExternalID: "mac:" + macA})
				return nil
			}
			pl := mustRun(t, cfg)
			wantIDs(t, pl, "mac:"+macA)
			wantDials(t, dials(), "10.1.0.8:22")
			if len(pl.MissingKbs) != 1 {
				t.Errorf("rows = %v", pl.MissingKbs)
			}
		})
	}
}

func TestExcludedAddressSendsNoHostEvent(t *testing.T) {
	countBuiltins(t)
	useL2(t, &fakeL2{})
	sweep(host("a", "10.1.0.7"), host("b", "10.1.0.8"))
	cfg := l2Config()
	cfg.DetailedEvents = true
	cfg.L2.ExcludePrefixes = []string{"10.1.0.7"}
	events, err := collect(t, context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, ev := range events {
		if ev.Host != nil {
			seen[ev.Host.IP]++
		}
	}
	if !reflect.DeepEqual(seen, map[string]int{"10.1.0.8": 2}) { // it answered, and its asset
		t.Errorf("host events = %v", seen)
	}
}

// TestExcludedIPv4HostIsNotDialledOverIPv6: nothing links an excluded address to
// the IPv6 traffic of the same host, so no host known only by IPv6 is contacted.
func TestExcludedIPv4HostIsNotDialledOverIPv6(t *testing.T) {
	dials := recordDials(t)
	useL2(t, &fakeL2{}, heard(macA, "ndp", "fe80::9", "fd00::9"), heard(macB, "arp", "10.1.0.8"))
	cfg := l2Config()
	cfg.L2.ExcludePrefixes = []string{"10.1.0.9"}
	cfg.ExtraStages = []Stage{func(_ context.Context, sc *ScanContext) error {
		if dial, skip := sc.PortTarget("mac:" + macA); dial != "" || skip != "foreign_range" {
			t.Errorf("PortTarget = %q, %q", dial, skip)
		}
		if err := sc.RecordOpenPorts("mac:"+macA, openPorts(22)); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("RecordOpenPorts: %v", err)
		}
		return nil
	}}
	pl := mustRun(t, cfg)
	wantDials(t, dials(), "10.1.0.8:22")
	a := byID(t, pl, "mac:"+macA)
	wantNotes(t, a, "not_scanned/foreign_range", "true")
	if len(a.Services) != 0 {
		t.Errorf("services = %v", a.Services)
	}
}

// TestFloodDoesNotSwellThePayload: a device that invents others must not make the
// result too large to send, nor push out the real ones.
func TestFloodDoesNotSwellThePayload(t *testing.T) {
	const macLate = "00:11:22:00:00:0e"
	for name, perMAC := range map[string]int{"many MACs": 1, "many addresses": 60} {
		t.Run(name, func(t *testing.T) {
			countBuiltins(t)
			f := useL2(t, &fakeL2{}, heard(macA, "stp"))
			f.coverage = append(f.coverage, l2.Coverage{Interface: "eth1", Level: "full"})
			sweep(sweepOne("swept", "10.1.0.7", macB), host("swept too", "10.1.0.6"))
			flood := func(from byte, first, end int) {
				for i := first; i < end; i++ {
					s := heard(net.HardwareAddr{0, 0x11, 0x33, from, byte(i >> 8), byte(i)}.String(), "mdns")
					s.Hostname = strings.Repeat("<", 253) // six bytes each in JSON
					for k := range perMAC {
						s.Addrs = append(s.Addrs, netip.AddrFrom16([16]byte{0xfd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, byte(i >> 8), byte(i), from + 1, byte(k + 1)}))
					}
					f.table.Add(s)
				}
			}
			f.wait = func(context.Context) {
				flood(0, 0, 5000)
				// Real devices, after thousands of others.
				f.table.Add(heard(macC, "arp", "10.1.0.8"))
				answer := heard(macLate, "arp", "192.168.77.4")
				answer.Probed = true
				f.table.Add(answer)
				f.table.Add(heard(macB, "arp", "10.1.0.7"))
				flood(0, 5000, 60000)
			}
			cfg := l2Config()
			cfg.ExtraStages = []Stage{func(context.Context, *ScanContext) error {
				flood(1, 0, 60000) // the limit is for the run, not for each merge
				return nil
			}}
			pl := mustRun(t, cfg)
			if n := len(pl.Assets); n != 4096+2 {
				t.Errorf("%d assets, want 4096 and the 2 of the sweep", n)
			}
			for _, id := range []string{"swept", "swept too", "mac:" + macA, "mac:" + macC, "mac:" + macLate} {
				byID(t, pl, id)
			}
			want := []payload.L2Coverage{{Interface: "eth0", Level: "partial", Reason: "table_full", RandomisedMACs: 3}, {Interface: "eth1", Level: "full"}}
			if !reflect.DeepEqual(pl.ScanScope.L2, want) {
				t.Errorf("coverage = %+v", pl.ScanScope.L2)
			}
			aliases := 0
			for _, a := range pl.Assets {
				aliases += len(a.NetworkAliases)
			}
			if want := min(perMAC-1, 1) * 16384; aliases != want {
				t.Errorf("%d aliases, want %d", aliases, want)
			}
			raw, err := json.Marshal(pl)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%d assets, %d aliases, %.1f MB", len(pl.Assets), aliases, float64(len(raw))/1e6)
			if len(raw) > 15e6 {
				t.Errorf("payload has %d bytes", len(raw))
			}
		})
	}
}

// One line for the run, with numbers only.
func TestUnaskedNeighboursAreLoggedOnce(t *testing.T) {
	for name, c := range map[string]struct {
		excluded, limit, queued int
		want                    []string
	}{
		"none":        {},
		"some":        {2, 5, 4, []string{"3 because of an exclusion, 5 because of the limit of a run, 4 because the run ended first"}},
		"only queued": {queued: 1, want: []string{"0 because of an exclusion, 0 because of the limit of a run, 1 because the run ended first"}},
	} {
		t.Run(name, func(t *testing.T) {
			countBuiltins(t)
			f := useL2(t, &fakeL2{})
			f.coverage = []l2.Coverage{
				{Interface: "eth0", Level: "partial", Reason: "platform_limited", UnaskedExcluded: c.excluded, UnaskedLimit: c.limit, UnaskedQueued: c.queued},
				{Interface: "eth1", Level: "partial", Reason: "platform_limited", UnaskedExcluded: c.excluded / 2},
			}
			cfg := l2Config()
			cfg.DetailedEvents = true
			events, err := collect(t, context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ev := range events {
				if ev.Log != nil && strings.Contains(ev.Log.Message, "did not ask") {
					got = append(got, ev.Log.Message)
				}
			}
			if len(got) != len(c.want) || len(got) > 0 && !strings.Contains(got[0], c.want[0]) {
				t.Errorf("logged %q, want %q", got, c.want)
			}
		})
	}
}
