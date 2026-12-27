// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/fingerprint"
	"github.com/59k-ai/cysec-scanner/internal/portscan"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
)

// builtinCalls counts the built-in stage bodies that ran.
type builtinCalls struct {
	discovery, port, fingerprint int
	portOpts                     portscan.Options
}

// countBuiltins replaces every built-in stage body with a counter, so no test
// here sends a packet.
func countBuiltins(t *testing.T) *builtinCalls {
	t.Helper()
	c := &builtinCalls{}
	d, p, f := discoveryRun, portRun, fingerprintRun
	discoveryRun = func(context.Context, *scanstate.ScanState, capabilities.Capabilities, []string) error {
		c.discovery++
		return nil
	}
	portRun = func(_ context.Context, _ *scanstate.ScanState, _ capabilities.Capabilities, o portscan.Options) error {
		c.port++
		c.portOpts = o
		return nil
	}
	fingerprintRun = func(context.Context, *scanstate.ScanState, capabilities.Capabilities, fingerprint.Options) error {
		c.fingerprint++
		return nil
	}
	t.Cleanup(func() { discoveryRun, portRun, fingerprintRun = d, p, f })
	return c
}

// runStage runs body as the discovery replacement over cidrs, with no other
// stage doing any work.
func runStage(t *testing.T, cidrs []string, body func(sc *ScanContext)) payload.Payload {
	t.Helper()
	countBuiltins(t)
	pl, err := Run(context.Background(), Config{
		CIDRs: cidrs,
		Replace: StageReplacements{Discovery: func(_ context.Context, sc *ScanContext) error {
			body(sc)
			return nil
		}},
	}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return pl
}

// host is an asset with an address ("" = none).
func host(id, ip string) payload.AssetItem {
	a := payload.AssetItem{ExternalID: id, AssetType: "unknown"}
	if ip != "" {
		a.IPAddress = &ip
	}
	return a
}

func mustAdd(t *testing.T, sc *ScanContext, a payload.AssetItem) {
	t.Helper()
	if err := sc.AddAsset(a); err != nil {
		t.Errorf("AddAsset(%s): %v", a.ExternalID, err)
	}
}

func TestReplaceRunsInsteadOfBuiltin(t *testing.T) {
	names := []string{"discovery", "port", "fingerprint"}
	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			calls := countBuiltins(t)
			ran := 0
			stage := func(_ context.Context, sc *ScanContext) error {
				if sc == nil {
					t.Error("replacement got no ScanContext")
				}
				ran++
				return nil
			}
			cfg := Config{CIDRs: []string{"10.0.0.0/24"}}
			want := builtinCalls{discovery: 1, port: 1, fingerprint: 1}
			switch i {
			case 0:
				cfg.Replace.Discovery, want.discovery = stage, 0
			case 1:
				cfg.Replace.Port, want.port = stage, 0
			case 2:
				cfg.Replace.Fingerprint, want.fingerprint = stage, 0
			}
			events, err := collect(t, context.Background(), cfg)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if ran != 1 {
				t.Errorf("replacement ran %d times, want 1", ran)
			}
			if calls.discovery != want.discovery || calls.port != want.port || calls.fingerprint != want.fingerprint {
				t.Errorf("built-in calls = %d/%d/%d, want %d/%d/%d", calls.discovery, calls.port, calls.fingerprint,
					want.discovery, want.port, want.fingerprint)
			}
			var started []string
			for _, ev := range events {
				if ev.Kind == progress.AgentStart {
					started = append(started, *ev.Agent)
				}
			}
			if !reflect.DeepEqual(started, names) {
				t.Errorf("progress names = %v, want %v", started, names)
			}
		})
	}
}

func TestReplacementErrorStopsTheRun(t *testing.T) {
	calls := countBuiltins(t)
	boom := errors.New("boom")
	_, err := Run(context.Background(), Config{
		CIDRs:   []string{"10.0.0.0/24"},
		Replace: StageReplacements{Discovery: func(context.Context, *ScanContext) error { return boom }},
	}, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("Run err = %v, want boom", err)
	}
	if calls.port != 0 || calls.fingerprint != 0 {
		t.Errorf("later stages ran after a failed replacement: %+v", calls)
	}
}

func TestScopeGuardRunsBeforeReplacement(t *testing.T) {
	countBuiltins(t)
	ran := false
	stage := func(context.Context, *ScanContext) error { ran = true; return nil }
	assertRefused(t, Config{
		CIDRs:   []string{"8.8.8.0/24"},
		Replace: StageReplacements{Discovery: stage, Port: stage, Fingerprint: stage},
	}, []string{"8.8.8.0/24"})
	if ran {
		t.Error("a replacement stage ran on a refused scope")
	}
}

func TestScopeIsACopyOfTheApprovedPrefixes(t *testing.T) {
	runStage(t, []string{"10.0.0.7/24", "bogus", "192.168.1.5"}, func(sc *ScanContext) {
		want := []string{"10.0.0.0/24", "192.168.1.5/32"}
		got := sc.Scope()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Scope() = %v, want %v", got, want)
		}
		got[0] = "0.0.0.0/0"
		if again := sc.Scope(); !reflect.DeepEqual(again, want) {
			t.Errorf("Scope() after a caller write = %v, want %v", again, want)
		}
		if err := sc.AddAsset(host("x", "8.8.8.8")); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("AddAsset after a caller write = %v, want ErrOutsideScope", err)
		}
	})
}

// TestScopeCannotBeWidenedThroughConfig proves a stage that kept the caller's
// CIDRs slice cannot change what the run sweeps after the check.
func TestScopeCannotBeWidenedThroughConfig(t *testing.T) {
	countBuiltins(t)
	got := captureDiscovery(t)
	cidrs := []string{"10.0.0.0/24"}
	_, err := Run(context.Background(), Config{
		CIDRs: cidrs,
		Replace: StageReplacements{Discovery: func(ctx context.Context, sc *ScanContext) error {
			cidrs[0] = "8.8.8.0/24"
			return DefaultStages()[0](ctx, sc)
		}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{"10.0.0.0/24"}}; !reflect.DeepEqual(*got, want) {
		t.Errorf("swept %v, want %v", *got, want)
	}
}

func TestAddAssetRefusesOutsideScope(t *testing.T) {
	alias := func(addr string) payload.AssetItem {
		a := host("a", "10.0.0.5")
		a.NetworkAliases = []payload.NetworkAliasItem{{Hostname: "h", Address: addr}}
		return a
	}
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		for name, a := range map[string]payload.AssetItem{
			"private outside":        host("a", "10.0.1.5"),
			"public":                 host("a", "8.8.8.8"),
			"mapped public":          host("a", "::ffff:8.8.8.8"),
			"mapped outside":         host("a", "::ffff:10.0.1.5"),
			"IPv6":                   host("a", "fe80::1"),
			"zoned":                  host("a", "fe80::1%eth0"),
			"not an address":         host("a", "printer.example"),
			"alias outside":          alias("10.0.1.5"),
			"alias public":           alias("8.8.8.8"),
			"alias not an address":   alias("nope"),
			"no address, bad alias":  {ExternalID: "a", NetworkAliases: []payload.NetworkAliasItem{{Address: "8.8.8.8"}}},
			"prefix, not an address": host("a", "10.0.0.0/24"),
		} {
			if err := sc.AddAsset(a); !errors.Is(err, ErrOutsideScope) {
				t.Errorf("%s: err = %v, want ErrOutsideScope", name, err)
			}
		}
	})
	if len(pl.Assets) != 0 {
		t.Errorf("refused assets were recorded: %+v", pl.Assets)
	}
}

// TestAddAssetHonoursExclusions: a caller excludes an address by leaving it out
// of the scope, so the hole must be refused like any other outside address.
func TestAddAssetHonoursExclusions(t *testing.T) {
	runStage(t, []string{"10.0.0.0/30", "10.0.0.5", "10.0.0.6/31"}, func(sc *ScanContext) {
		if err := sc.AddAsset(host("x", "10.0.0.4")); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("excluded address: err = %v, want ErrOutsideScope", err)
		}
		mustAdd(t, sc, host("y", "10.0.0.5"))
	})
}

func TestAddAssetAcceptsInScope(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24", "fd00::/64"}, func(sc *ScanContext) {
		mapped := host("mapped", "::ffff:10.0.0.9")
		mapped.NetworkAliases = []payload.NetworkAliasItem{
			{Hostname: "v6", Address: "fd00::9"}, {Hostname: "name-only"},
		}
		mustAdd(t, sc, mapped)
		mustAdd(t, sc, host("v6", "fd00::1"))
	})
	if len(pl.Assets) != 2 {
		t.Fatalf("assets = %+v, want 2", pl.Assets)
	}
	if got := *pl.Assets[0].IPAddress; got != "10.0.0.9" {
		t.Errorf("mapped address recorded as %q, want the plain IPv4 form", got)
	}
}

// TestAddAssetWithoutAddress: a device seen only on layer 2 has no address to
// judge, and nothing can be dialled on it, so it is allowed.
func TestAddAssetWithoutAddress(t *testing.T) {
	mac := "00:1a:2b:3c:4d:5e"
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		a := host("mac:"+mac, "")
		a.MACAddress = &mac
		mustAdd(t, sc, a)
		empty := ""
		b := host("mac:2", "")
		b.IPAddress = &empty
		mustAdd(t, sc, b)
		if err := sc.RecordOpenPorts("mac:2", []OpenPort{{Port: 22}}); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("RecordOpenPorts without an address = %v, want ErrOutsideScope", err)
		}
	})
	if len(pl.Assets) != 2 {
		t.Fatalf("assets = %+v, want 2", pl.Assets)
	}
	for _, a := range pl.Assets {
		if a.IPAddress != nil {
			t.Errorf("%s: ip_address = %q, want nil", a.ExternalID, *a.IPAddress)
		}
	}
}

func TestAddAssetRefusesDuplicate(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("a", "10.0.0.5"))
		if err := sc.AddAsset(host("a", "10.0.0.6")); !errors.Is(err, ErrAssetExists) {
			t.Errorf("err = %v, want ErrAssetExists", err)
		}
		if err := sc.AddAsset(host("", "10.0.0.7")); err == nil {
			t.Error("an asset without an external id was accepted")
		}
	})
	if len(pl.Assets) != 1 || *pl.Assets[0].IPAddress != "10.0.0.5" {
		t.Errorf("assets = %+v, want only the first", pl.Assets)
	}
}

// TestAddAssetConcurrentDuplicates: check and append are one step.
func TestAddAssetConcurrentDuplicates(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		var wg sync.WaitGroup
		for i := range 64 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				n := i % 8
				err := sc.AddAsset(host(fmt.Sprintf("a%d", n), fmt.Sprintf("10.0.0.%d", n+1)))
				if err != nil && !errors.Is(err, ErrAssetExists) {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	})
	if len(pl.Assets) != 8 {
		t.Errorf("assets = %d, want 8", len(pl.Assets))
	}
}

// TestAddAssetRefusesKnownAddress: one primary address is one asset, whatever
// the ExternalID, except for link-local IPv6, which is only unique per link.
func TestAddAssetRefusesKnownAddress(t *testing.T) {
	withAlias := func(a payload.AssetItem, addr string) payload.AssetItem {
		a.NetworkAliases = []payload.NetworkAliasItem{{Address: addr}}
		return a
	}
	for _, tc := range []struct {
		name          string
		first, second payload.AssetItem
		exists        bool
	}{
		{"same IPv4", host("mac:aa", "10.0.0.5"), host("ip:10.0.0.5", "10.0.0.5"), true},
		{"mapped form of it", host("mac:aa", "10.0.0.5"), host("b", "::ffff:10.0.0.5"), true},
		{"IPv4 link-local", host("a", "169.254.1.1"), host("b", "169.254.1.1"), true},
		{"same IPv6, other spelling", host("a", "fd00::5"), host("b", "fd00:0:0::5"), true},
		{"IPv6 link-local", host("a", "fe80::1"), host("b", "fe80::1"), false},
		{"IPv6 link-local, same id", host("a", "fe80::1"), host("a", "fe80::1"), true},
		{"other address", host("a", "10.0.0.5"), host("b", "10.0.0.6"), false},
		{"new address is a known alias", withAlias(host("a", "10.0.0.5"), "10.0.0.6"), host("b", "10.0.0.6"), false},
		{"new alias is a known address", host("a", "10.0.0.5"), withAlias(host("b", "10.0.0.6"), "10.0.0.5"), false},
		{"no address twice", host("a", ""), host("b", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pl := runStage(t, []string{"10.0.0.0/24", "169.254.0.0/16", "fd00::/64", "fe80::/64"}, func(sc *ScanContext) {
				mustAdd(t, sc, tc.first)
				if err := sc.AddAsset(tc.second); errors.Is(err, ErrAssetExists) != tc.exists || (err != nil) != tc.exists {
					t.Errorf("second AddAsset = %v, want exists %t", err, tc.exists)
				}
			})
			want := 2
			if tc.exists {
				want = 1
			}
			if len(pl.Assets) != want {
				t.Errorf("assets = %d, want %d", len(pl.Assets), want)
			}
		})
	}
}

// TestAddAssetKnownAddressAsRecorded: discovery may have recorded the address in
// another form, so the recorded side is compared canonically too.
func TestAddAssetKnownAddressAsRecorded(t *testing.T) {
	runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		sc.st.AddAsset(host("mac:aa", "::ffff:10.0.0.5"))
		if err := sc.AddAsset(host("b", "10.0.0.5")); !errors.Is(err, ErrAssetExists) {
			t.Errorf("err = %v, want ErrAssetExists", err)
		}
	})
}

// TestAddAssetConcurrentSameAddress: exactly one of many ids wins an address.
func TestAddAssetConcurrentSameAddress(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		var wg sync.WaitGroup
		for i := range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := sc.AddAsset(host(fmt.Sprintf("a%d", i), "10.0.0.5")); err != nil && !errors.Is(err, ErrAssetExists) {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	})
	if len(pl.Assets) != 1 {
		t.Errorf("assets = %d, want 1", len(pl.Assets))
	}
}

// TestAddAssetTakesACopy: writing to the caller's value afterwards must not move
// the recorded asset out of the scope it was checked against.
func TestAddAssetTakesACopy(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		a := host("a", "10.0.0.5")
		a.NetworkAliases = []payload.NetworkAliasItem{{Address: "10.0.0.6"}}
		a.Classification = &payload.ClassificationEvidence{Evidence: map[string]string{"k": "v"}}
		mac, product, conf, late := "00:1a:2b:3c:4d:5e", "nginx", 0.9, "Dropbear"
		a.MACAddress = &mac
		a.Services = []payload.ServiceItem{{Port: 80, Protocol: "tcp", Product: &product, ServiceIdentityConfidence: &conf}}
		mustAdd(t, sc, a)
		if err := sc.RecordOpenPorts("a", []OpenPort{{Port: 22, Service: payload.ServiceItem{Product: &late}}}); err != nil {
			t.Error(err)
		}
		mac, product, conf, late = "changed", "changed", 0, "changed"
		*a.IPAddress = "8.8.8.8"
		a.NetworkAliases[0].Address = "8.8.8.8"
		a.Classification.Evidence["k"] = "changed"
	})
	a := pl.Assets[0]
	if *a.IPAddress != "10.0.0.5" || a.NetworkAliases[0].Address != "10.0.0.6" || a.Classification.Evidence["k"] != "v" {
		t.Errorf("recorded asset follows the caller's value: %+v", a)
	}
	if *a.MACAddress != "00:1a:2b:3c:4d:5e" {
		t.Errorf("MAC follows the caller's value: %q", *a.MACAddress)
	}
	if ssh, web := a.Services[0], a.Services[1]; *ssh.Product != "Dropbear" || *web.Product != "nginx" || *web.ServiceIdentityConfidence != 0.9 {
		t.Errorf("services follow the caller's values: %q %q %v", *ssh.Product, *web.Product, *web.ServiceIdentityConfidence)
	}
}

// TestPortStageGetsTheApprovedScope: a replacement discovery can still write any
// address through UpdateAsset, so the built-in port stage must be handed the
// approved scope, both in Run and through DefaultStages.
func TestPortStageGetsTheApprovedScope(t *testing.T) {
	calls := countBuiltins(t)
	check := func(where string) {
		t.Helper()
		in := calls.portOpts.InScope
		if in == nil {
			t.Fatalf("%s: port stage got no scope", where)
		}
		if !in(netip.MustParseAddr("10.0.0.5")) || in(netip.MustParseAddr("10.0.1.5")) || in(netip.MustParseAddr("8.8.8.8")) {
			t.Errorf("%s: port stage scope is not the approved one", where)
		}
	}
	cfg := Config{CIDRs: []string{"10.0.0.0/24"}}
	if _, err := Run(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	check("Run")
	calls.portOpts = portscan.Options{}
	cfg.Replace.Port = DefaultStages()[1]
	if _, err := Run(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	check("DefaultStages")
}

func openPorts(ports ...int) []OpenPort {
	out := make([]OpenPort, 0, len(ports))
	for _, p := range ports {
		out = append(out, OpenPort{Port: p})
	}
	return out
}

func servicePorts(a payload.AssetItem) []int {
	var out []int
	for _, s := range a.Services {
		out = append(out, s.Port)
	}
	return out
}

func TestRecordOpenPortsRaisesSameFlagsAsBuiltin(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("a", "10.0.0.5"))
		if err := sc.RecordOpenPorts("a", openPorts(23)); err != nil {
			t.Error(err)
		}
	})
	a := pl.Assets[0]
	if want := []string{"23:cleartext-management:high"}; !reflect.DeepEqual(a.Classification.SecurityFlags, want) {
		t.Errorf("security_flags = %v, want %v", a.Classification.SecurityFlags, want)
	}
	if s := a.Services[0]; s.Protocol != "tcp" || s.ServiceName != "telnet" || s.ExposureLevel != "internal" {
		t.Errorf("service = %+v, want the built-in defaults", s)
	}
	// The full comparison with a built-in run is in internal/portscan.
}

func TestRecordOpenPortsTwiceDoesNotDuplicate(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("a", "10.0.0.5"))
		for _, ports := range [][]int{{23, 80}, {23, 443}} {
			if err := sc.RecordOpenPorts("a", openPorts(ports...)); err != nil {
				t.Error(err)
			}
		}
	})
	a := pl.Assets[0]
	if got, want := servicePorts(a), []int{23, 80, 443}; !reflect.DeepEqual(got, want) {
		t.Errorf("services = %v, want %v", got, want)
	}
	if want := []string{"23:cleartext-management:high"}; !reflect.DeepEqual(a.Classification.SecurityFlags, want) {
		t.Errorf("security_flags = %v, want %v", a.Classification.SecurityFlags, want)
	}
}

func TestRecordOpenPortsRefusals(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		if err := sc.RecordOpenPorts("missing", openPorts(22)); !errors.Is(err, ErrAssetNotFound) {
			t.Errorf("unknown asset: err = %v, want ErrAssetNotFound", err)
		}
		mustAdd(t, sc, host("moved", "10.0.0.5"))
		sc.UpdateAsset("moved", func(a *payload.AssetItem) {
			ip := "8.8.8.8"
			a.IPAddress = &ip
		})
		if err := sc.RecordOpenPorts("moved", openPorts(22)); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("asset moved out of scope: err = %v, want ErrOutsideScope", err)
		}
		mustAdd(t, sc, host("a", "10.0.0.6"))
		for name, bad := range map[string]OpenPort{
			"port 0":        {Port: 0},
			"port 65536":    {Port: 65536},
			"udp":           {Port: 161, Service: payload.ServiceItem{Protocol: "udp"}},
			"port mismatch": {Port: 22, Service: payload.ServiceItem{Port: 23}},
		} {
			if err := sc.RecordOpenPorts("a", []OpenPort{{Port: 80}, bad}); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
	for _, a := range pl.Assets {
		if len(a.Services) != 0 {
			t.Errorf("%s: a refused call recorded %v", a.ExternalID, servicePorts(a))
		}
	}
}

// TestRecordOpenPortsConcurrent proves no port is lost between concurrent calls
// for one asset, and that snapshots taken meanwhile are safe to read.
func TestRecordOpenPortsConcurrent(t *testing.T) {
	ports := []int{21, 22, 23, 25, 80, 110, 143, 443, 445, 3389}
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("a", "10.0.0.5"))
		var wg sync.WaitGroup
		for _, p := range ports {
			wg.Add(2)
			go func() {
				defer wg.Done()
				if err := sc.RecordOpenPorts("a", []OpenPort{{Port: p, Banner: "b"}}); err != nil {
					t.Error(err)
				}
			}()
			go func() {
				defer wg.Done()
				for _, a := range sc.Assets() {
					IsFragile(a)
					servicePorts(a)
				}
			}()
		}
		wg.Wait()
	})
	if got := servicePorts(pl.Assets[0]); !reflect.DeepEqual(got, ports) {
		t.Errorf("services = %v, want %v", got, ports)
	}
	want := []string{"21:cleartext-ftp:medium", "23:cleartext-management:high"}
	if got := pl.Assets[0].Classification.SecurityFlags; !reflect.DeepEqual(got, want) {
		t.Errorf("security_flags = %v, want %v", got, want)
	}
}

func TestIsFragile(t *testing.T) {
	cisco := "Cisco Systems, Inc"
	withEvidence := payload.AssetItem{AssetType: "unknown", Classification: &payload.ClassificationEvidence{
		Evidence: map[string]string{"oui_vendor": "philips lighting bv"}}}
	for _, tc := range []struct {
		name string
		a    payload.AssetItem
		want bool
	}{
		{"printer", payload.AssetItem{AssetType: "printer"}, true},
		{"iot", payload.AssetItem{AssetType: "iot"}, true},
		{"network", payload.AssetItem{AssetType: "network"}, true},
		{"server", payload.AssetItem{AssetType: "server"}, false},
		{"unknown", payload.AssetItem{AssetType: "unknown"}, false},
		{"classified vendor", withEvidence, true},
		{"vendor before classification", payload.AssetItem{MACVendor: &cisco}, true},
	} {
		if got := IsFragile(tc.a); got != tc.want {
			t.Errorf("%s: IsFragile = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestFallbackIsReported(t *testing.T) {
	warnings := func(evs []progress.Event) (out []string) {
		for _, ev := range evs {
			if ev.Kind == progress.Log && ev.Log.Level == "warn" && strings.Contains(ev.Log.Message, "interfaces could not be listed") {
				out = append(out, ev.Log.Message)
			}
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		cidrs    []string
		nets     []string
		fellBack bool
		want     bool
	}{
		{"listing failed", nil, []string{"192.168.1.0/24"}, true, true},
		{"listing failed, no route either", nil, []string{}, true, true},
		{"listing worked", nil, []string{"192.168.1.0/24"}, false, false},
		{"explicit scope", []string{"10.0.0.0/24"}, []string{"192.168.1.0/24"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			countBuiltins(t)
			prev := localNetworks
			localNetworks = func() ([]string, bool) { return slices.Clone(tc.nets), tc.fellBack }
			t.Cleanup(func() { localNetworks = prev })

			d, err := CheckScope(tc.cidrs, false)
			if err != nil {
				t.Fatal(err)
			}
			if d.AutoDetectFallback != tc.want {
				t.Errorf("decision AutoDetectFallback = %t, want %t", d.AutoDetectFallback, tc.want)
			}
			var events []progress.Event
			pl, err := Run(context.Background(), Config{CIDRs: tc.cidrs, DetailedEvents: true},
				func(ev progress.Event) { events = append(events, ev) })
			if err != nil {
				t.Fatal(err)
			}
			if pl.ScanScope.AutoDetectFallback != tc.want {
				t.Errorf("payload AutoDetectFallback = %t, want %t", pl.ScanScope.AutoDetectFallback, tc.want)
			}
			n := 0
			if tc.want {
				n = 1
			}
			if got := warnings(events); len(got) != n {
				t.Errorf("fallback warnings = %v, want %d", got, n)
			}
			if out := strings.ToLower(v8JSON(t, pl)); strings.Contains(out, "fallback") {
				t.Errorf("v8 output carries the fallback flag: %s", out)
			}
			if tc.cidrs == nil {
				nets, fellBack := LocalNetworks()
				if !reflect.DeepEqual(nets, tc.nets) || fellBack != tc.fellBack {
					t.Errorf("LocalNetworks() = %v, %t", nets, fellBack)
				}
			}
		})
	}
}

// gap returns the port_scan evidence of a as "status/reason", or "".
func gap(a payload.AssetItem) string {
	if a.Classification == nil || a.Classification.Evidence["port_scan"] == "" {
		return ""
	}
	return a.Classification.Evidence["port_scan"] + "/" + a.Classification.Evidence["port_scan_reason"]
}

// TestReplacementTimeoutMarksGaps: a replacement may run the built-in port stage
// under its own limit. The run then ends without an error and without a scan
// status, so the assets themselves must say what was not probed. The limit hits
// right after the first real probe, driven by the stage's own progress event.
func TestReplacementTimeoutMarksGaps(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := ln.Addr().(*net.TCPAddr).Port
	realPort := portRun
	countBuiltins(t)

	cut := func() {}
	pl, err := Run(context.Background(), Config{
		CIDRs:          []string{"127.0.0.0/30"},
		DetailedEvents: true,
		Replace: StageReplacements{
			Discovery: func(_ context.Context, sc *ScanContext) error {
				mustAdd(t, sc, host("a", "127.0.0.1"))
				mustAdd(t, sc, host("b", "127.0.0.2"))
				return nil
			},
			Port: func(ctx context.Context, sc *ScanContext) error {
				own, cancel := context.WithCancel(ctx)
				defer cancel()
				cut = cancel
				tier := portscan.ResolveTier("")
				tier.Workers = 1
				return realPort(own, sc.st, sc.Capabilities, portscan.Options{Tier: tier, Ports: []int{open, 1}, InScope: sc.inScope})
			},
		},
	}, func(ev progress.Event) {
		if ev.Kind == progress.StageProgress && *ev.Agent == "port" {
			cut()
		}
	})
	if err != nil || pl.ScanStatus != nil {
		t.Fatalf("Run = %v, scan_status %v, want a run that looks complete", err, pl.ScanStatus)
	}
	if got := servicePorts(pl.Assets[0]); !reflect.DeepEqual(got, []int{open}) {
		t.Errorf("services = %v, want %d", got, open)
	}
	if got := gap(pl.Assets[0]); got != "partial/failed" {
		t.Errorf("partly probed: port_scan = %q", got)
	}
	if got := gap(pl.Assets[1]); got != "not_scanned/failed" {
		t.Errorf("never reached: port_scan = %q", got)
	}
}

// TestCancelBeforePortStageMarksGaps: a run cancelled during discovery never
// starts the port stage, built-in or replaced, so no recorded asset was scanned.
func TestCancelBeforePortStageMarksGaps(t *testing.T) {
	for _, returnsErr := range []bool{false, true} {
		calls := countBuiltins(t)
		ctx, cancel := context.WithCancel(context.Background())
		pl, err := Run(ctx, Config{
			CIDRs: []string{"10.0.0.0/24"},
			Replace: StageReplacements{Discovery: func(ctx context.Context, sc *ScanContext) error {
				mustAdd(t, sc, host("a", "10.0.0.5"))
				noted := host("b", "10.0.0.6")
				noted.Classification = &payload.ClassificationEvidence{
					Evidence: map[string]string{"port_scan": "not_scanned", "port_scan_reason": "not_due"}}
				mustAdd(t, sc, noted)
				cancel()
				if returnsErr {
					return ctx.Err()
				}
				return nil
			}},
		}, nil)
		if !errors.Is(err, context.Canceled) || calls.port != 0 {
			t.Fatalf("Run = %v, port stage calls %d", err, calls.port)
		}
		if got := gap(pl.Assets[0]); got != "not_scanned/failed" {
			t.Errorf("port_scan = %q, want not_scanned/failed", got)
		}
		if got := gap(pl.Assets[1]); got != "not_scanned/not_due" {
			t.Errorf("an asset with its own reason: port_scan = %q", got)
		}
	}
}

// TestCompletedRunHasNoGapMarker: a run that is not interrupted writes no key,
// also when it is cancelled only after the port stage.
func TestCompletedRunHasNoGapMarker(t *testing.T) {
	for _, late := range []bool{false, true} {
		countBuiltins(t)
		ctx, cancel := context.WithCancel(context.Background())
		pl, _ := Run(ctx, Config{
			CIDRs: []string{"10.0.0.0/24"},
			Replace: StageReplacements{
				Discovery: func(_ context.Context, sc *ScanContext) error {
					mustAdd(t, sc, host("a", "10.0.0.5"))
					return nil
				},
				Fingerprint: func(context.Context, *ScanContext) error {
					if late {
						cancel()
					}
					return nil
				},
			},
			ExtraStages: []Stage{func(context.Context, *ScanContext) error { return nil }},
		}, nil)
		cancel()
		if len(pl.Assets) != 1 || gap(pl.Assets[0]) != "" {
			t.Errorf("late cancel %t: assets %+v carry a gap marker", late, pl.Assets)
		}
	}
}
