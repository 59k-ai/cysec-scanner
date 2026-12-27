// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package portscan

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/fingerprint"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
)

const recordIP = "10.0.0.5"

func evidenceOf(a payload.AssetItem) map[string]string { return existingEvidence(&a) }

// builtinRun is the built-in stage over one seeded asset with these banners.
func builtinRun(t *testing.T, banners map[int]string) payload.AssetItem {
	t.Helper()
	st := scanstate.New("full", "engine/test")
	seedAsset(st, recordIP)
	swapProbe(t, func(_ context.Context, _ string, port int, _ Tier) (probeOutcome, bannerResult) {
		if b, ok := banners[port]; ok {
			return outcomeOpen, bannerResult{Text: b}
		}
		return outcomeRefused, bannerResult{}
	})
	ports := []int{9999}
	for p := range banners {
		ports = append(ports, p)
	}
	if err := Run(context.Background(), st, capabilities.Capabilities{}, Options{Tier: fastTier, Ports: ports}); err != nil {
		t.Fatal(err)
	}
	return st.Assets()[0]
}

func found(banners map[int]string, ports ...int) []Found {
	var out []Found
	for _, p := range ports {
		out = append(out, Found{Service: payload.ServiceItem{Port: p}, Banner: banners[p]})
	}
	return out
}

func record(t *testing.T, st *scanstate.ScanState, f []Found) {
	t.Helper()
	if ok, err := Record(st, "ip:"+recordIP, f, nil); err != nil || !ok {
		t.Fatalf("Record = %t, %v", ok, err)
	}
}

// TestRecordMatchesBuiltin compares whole assets: ports recorded in one call, or
// split over two calls in either order, must give exactly the built-in result.
func TestRecordMatchesBuiltin(t *testing.T) {
	for name, banners := range map[string]map[int]string{
		"telnet":       {23: "login:"},
		"web and ssh":  {22: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", 80: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0", 443: ""},
		"router":       {21: "220 MikroTik FTP", 23: "RouterOS login", 80: ""},
		"windows":      {80: "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0", 445: "", 3389: ""},
		"smb then ssh": {22: "SSH-2.0-OpenSSH_9.6 Debian", 445: ""},
		"printer":      {80: "HP LaserJet", 9100: ""},
		"control char": {21: "220 ready"},
	} {
		t.Run(name, func(t *testing.T) {
			want := builtinRun(t, banners)
			var ports []int
			for p := range banners {
				ports = append(ports, p)
			}
			slices.Sort(ports)
			reversed := slices.Clone(ports)
			slices.Reverse(reversed)

			for order, seq := range map[string][][]int{
				"one call":  {ports},
				"ascending": {ports[:1], ports[1:]},
				"reversed":  {reversed[:1], reversed[1:]},
				"repeated":  {ports, ports},
			} {
				st := scanstate.New("full", "engine/test")
				seedAsset(st, recordIP)
				for _, part := range seq {
					record(t, st, found(banners, part...))
				}
				if got := st.Assets()[0]; !reflect.DeepEqual(got, want) {
					t.Errorf("%s:\n got %+v %+v\nwant %+v %+v", order, got, got.Classification, want, want.Classification)
				}
			}
		})
	}
}

func TestRecordSanitisesBanners(t *testing.T) {
	st := scanstate.New("full", "engine/test")
	seedAsset(st, recordIP)
	record(t, st, []Found{{Service: payload.ServiceItem{Port: 23}, Banner: "\x1b[31mhi\x00" + strings.Repeat("x", 2*maxBannerBytes)}})
	b := st.ServiceBanners("ip:" + recordIP)[23]
	if len(b) > maxBannerBytes || strings.ContainsAny(b, "\x1b\x00") || !strings.HasPrefix(b, "[31mhi") {
		t.Errorf("banner stored as %d bytes %.20q", len(b), b)
	}
}

// TestRecordServiceIdentity: an identity the other tool names with a source is
// kept and not relabelled, replaces our light parse, and is never replaced by it.
func TestRecordServiceIdentity(t *testing.T) {
	str := func(s string) *string { return &s }
	conf := 1.0
	named := Found{Service: payload.ServiceItem{Port: 22, ServiceName: "ssh-tool", Product: str("Dropbear"),
		ServiceVersion: str("2022"), ServiceIdentitySource: str("tool 1"), ServiceIdentityConfidence: &conf}}
	light := Found{Service: payload.ServiceItem{Port: 22}, Banner: "SSH-2.0-OpenSSH_9.6"}
	for name, seq := range map[string][]Found{"named only": {named}, "light first": {light, named}, "named first": {named, light}} {
		t.Run(name, func(t *testing.T) {
			st := scanstate.New("full", "engine/test")
			seedAsset(st, recordIP)
			for _, f := range seq {
				record(t, st, []Found{f})
			}
			a := st.Assets()[0]
			if len(a.Services) != 1 {
				t.Fatalf("services = %+v, want one", a.Services)
			}
			s := a.Services[0]
			if s.Product == nil || *s.Product != "Dropbear" || s.ServiceIdentitySource == nil || *s.ServiceIdentitySource != "tool 1" {
				t.Errorf("identity = %+v, want the named one", s)
			}
			if src, ok := evidenceOf(a)["service_identity_source:22"]; ok {
				t.Errorf("a sourced identity is labelled %q", src)
			}
		})
	}
}

// TestRecordKeepsForeignFlags: only this classifier's own flags are recomputed.
func TestRecordKeepsForeignFlags(t *testing.T) {
	st := scanstate.New("full", "engine/test")
	seedAsset(st, recordIP)
	st.UpdateAsset("ip:"+recordIP, func(a *payload.AssetItem) {
		a.Classification.SecurityFlags = []string{"445:smb1:high"}
	})
	record(t, st, found(nil, 80))
	record(t, st, found(nil, 443))
	if got, want := st.Assets()[0].Classification.SecurityFlags, []string{"445:smb1:high"}; !reflect.DeepEqual(got, want) {
		t.Errorf("security_flags = %v, want %v", got, want)
	}
}

// dialled runs the stage over st within 10.0.0.0/24 and returns every host dialled.
func dialled(t *testing.T, st *scanstate.ScanState) []string {
	t.Helper()
	var mu sync.Mutex
	var hosts []string
	swapProbe(t, func(_ context.Context, host string, _ int, _ Tier) (probeOutcome, bannerResult) {
		mu.Lock()
		defer mu.Unlock()
		hosts = append(hosts, host)
		return outcomeRefused, bannerResult{}
	})
	scope := netip.MustParsePrefix("10.0.0.0/24")
	err := Run(context.Background(), st, capabilities.Capabilities{}, Options{Tier: fastTier, Ports: []int{22}, InScope: scope.Contains})
	if err != nil {
		t.Fatal(err)
	}
	return hosts
}

// TestRunTargets covers what the stage dials, and that an asset it leaves out
// says so.
func TestRunTargets(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ip         string // "" = no address
		dial, skip string // port target
		want       string // dialled host, "" = none
		reason     string // port_scan_reason, "" = scanned
	}{
		{name: "in scope", ip: "10.0.0.5", want: "10.0.0.5"},
		{name: "mapped in scope", ip: "::ffff:10.0.0.5", want: "10.0.0.5"},
		{name: "outside, private", ip: "10.0.1.5", reason: "foreign_range"},
		{name: "outside, public", ip: "8.8.8.8", reason: "public_address"},
		{name: "outside, mapped public", ip: "::ffff:8.8.8.8", reason: "public_address"},
		{name: "no address", reason: "no_address"},
		{name: "not an address", ip: "example.org", reason: "no_address"},
		{name: "on-link target", ip: "fd00::5", dial: "fe80::1%eth0", want: "fe80::1%eth0"},
		{name: "on-link target, asset without address", dial: "fe80::1%eth0", want: "fe80::1%eth0"},
		{name: "public target", ip: "10.0.0.5", dial: "8.8.8.8", reason: "public_address"},
		{name: "mapped public target", ip: "10.0.0.5", dial: "::ffff:8.8.8.8", reason: "public_address"},
		{name: "public IPv6 target", ip: "10.0.0.5", dial: "2001:db8::1%eth0", reason: "public_address"},
		{name: "host name target", ip: "10.0.0.5", dial: "example.org", reason: "no_address"},
		{name: "skip reason", ip: "10.0.0.5", skip: "not_due", reason: "not_due"},
		{name: "skip reason beats target", ip: "10.0.0.5", dial: "10.0.0.6", skip: "seen_late", reason: "seen_late"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := scanstate.New("full", "engine/test")
			a := payload.AssetItem{ExternalID: "x"}
			if tc.ip != "" {
				a.IPAddress = &tc.ip
			}
			st.AddAsset(a)
			if tc.dial != "" || tc.skip != "" {
				st.SetPortTarget("x", tc.dial, tc.skip)
			}
			got := strings.Join(dialled(t, st), ",")
			if got != tc.want {
				t.Errorf("dialled %q, want %q", got, tc.want)
			}
			ev := evidenceOf(st.Assets()[0])
			status := ""
			if tc.reason != "" {
				status = "not_scanned"
			}
			if ev["port_scan"] != status || ev["port_scan_reason"] != tc.reason {
				t.Errorf("evidence = %v, want port_scan %q reason %q", ev, status, tc.reason)
			}
		})
	}
}

// TestRecordAfterFingerprintStage: the fingerprint stage stamps our light parse
// with a source of its own, which must not make it win over a named identity.
// Recording before or after that stage gives the same services.
func TestRecordAfterFingerprintStage(t *testing.T) {
	str := func(s string) *string { return &s }
	conf := 0.9
	banner := map[int]string{80: "HTTP/1.0 200 OK\r\nServer: Zzyzx-Unlisted"}
	named := []Found{{Service: payload.ServiceItem{Port: 80, Product: str("Zzyzx"), ServiceVersion: str("4"),
		ServiceIdentitySource: str("tool 1"), ServiceIdentityConfidence: &conf}}}
	run := func(steps ...func(*scanstate.ScanState)) payload.AssetItem {
		st := scanstate.New("full", "engine/test")
		seedAsset(st, recordIP)
		record(t, st, found(banner, 80))
		for _, step := range steps {
			step(st)
		}
		return st.Assets()[0]
	}
	fp := func(st *scanstate.ScanState) {
		if err := fingerprint.Run(context.Background(), st, capabilities.Capabilities{}, fingerprint.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	rec := func(st *scanstate.ScanState) { record(t, st, named) }

	if s := run(fp).Services[0]; s.ServiceIdentitySource == nil || *s.ServiceIdentitySource != classifySource {
		t.Fatalf("precondition: the fingerprint stage left %+v, want a %s identity", s, classifySource)
	}
	before, after := run(rec, fp), run(fp, rec)
	if !reflect.DeepEqual(after, before) {
		t.Errorf("recorded after: %+v %v\nrecorded before: %+v %v", after.Services, after.Classification, before.Services, before.Classification)
	}
	if s := after.Services[0]; s.Product == nil || *s.Product != "Zzyzx" || *s.ServiceIdentitySource != "tool 1" {
		t.Errorf("service = %+v, want the named identity", s)
	}
}

// TestRunClearsNotScanned: a completed scan ends an earlier "not scanned" note,
// with or without an open port; a cancelled one does not. An asset without the
// note gets no extra observer event.
func TestRunClearsNotScanned(t *testing.T) {
	for _, tc := range []struct {
		name         string
		noted, open  bool
		cancel       bool
		wantNote     bool
		wantNotified int
	}{
		{name: "open port", noted: true, open: true, wantNotified: 1},
		{name: "no open port", noted: true, wantNotified: 1},
		{name: "cancelled", noted: true, cancel: true, wantNote: true, wantNotified: 1},
		{name: "cancelled with an open port", noted: true, open: true, cancel: true, wantNote: true, wantNotified: 1},
		{name: "no note, no open port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			swapProbe(t, func(context.Context, string, int, Tier) (probeOutcome, bannerResult) {
				if tc.cancel {
					cancel()
				}
				if tc.open {
					return outcomeOpen, bannerResult{}
				}
				return outcomeRefused, bannerResult{}
			})
			st := scanstate.New("full", "engine/test")
			seedAsset(st, recordIP)
			if tc.noted {
				markNotScanned(st, "ip:"+recordIP, payload.PortScanReasonNotDue)
			}
			notified := 0
			st.SetObserver(&scanstate.Observer{OnAsset: func(payload.AssetItem) { notified++ }})
			if err := Run(ctx, st, capabilities.Capabilities{}, Options{Tier: fastTier, Ports: []int{22}}); err != nil {
				t.Fatal(err)
			}
			ev := evidenceOf(st.Assets()[0])
			_, status := ev["port_scan"]
			_, reason := ev["port_scan_reason"]
			if status != tc.wantNote || reason != tc.wantNote {
				t.Errorf("evidence = %v, want note %t", ev, tc.wantNote)
			}
			if ev["l2_segment"] != "routed" {
				t.Errorf("other evidence was lost: %v", ev)
			}
			if notified != tc.wantNotified {
				t.Errorf("observer notified %d times, want %d", notified, tc.wantNotified)
			}
		})
	}
}
