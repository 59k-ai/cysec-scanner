// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
)

// withLocalNetworks replaces the auto-detect seam for one test.
func withLocalNetworks(t *testing.T, nets []string) {
	t.Helper()
	prev := localNetworks
	localNetworks = func() ([]string, bool) { return nets, false }
	t.Cleanup(func() { localNetworks = prev })
}

func cancelledCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// assertRefused runs cfg and checks the guard refused it before any event or
// stage, naming exactly want.
func assertRefused(t *testing.T, cfg Config, want []string) {
	t.Helper()
	stageCalls := 0
	cfg.ExtraStages = append(cfg.ExtraStages, func(context.Context, *ScanContext) error {
		stageCalls++
		return nil
	})
	sinkCalls := 0
	pl, err := Run(context.Background(), cfg, func(progress.Event) { sinkCalls++ })
	if !errors.Is(err, ErrScopeNotPrivate) {
		t.Fatalf("Run err = %v, want ErrScopeNotPrivate", err)
	}
	var se *ScopeError
	if !errors.As(err, &se) {
		t.Fatalf("Run err = %T, want *ScopeError", err)
	}
	if !reflect.DeepEqual(se.Refused, want) {
		t.Errorf("Refused = %v, want %v", se.Refused, want)
	}
	if !reflect.DeepEqual(pl, payload.Payload{}) {
		t.Errorf("payload on refusal is not the zero payload")
	}
	if sinkCalls != 0 {
		t.Errorf("sink called %d times on refusal, want 0", sinkCalls)
	}
	if stageCalls != 0 {
		t.Errorf("stage ran %d times on refusal, want 0", stageCalls)
	}
}

func TestRunRefusesPublicScope(t *testing.T) {
	assertRefused(t, Config{CIDRs: []string{"8.8.8.0/24"}, DetailedEvents: true}, []string{"8.8.8.0/24"})
}

func TestRunRefusesMixedScope(t *testing.T) {
	assertRefused(t, Config{CIDRs: []string{"192.168.1.0/24", "203.0.113.0/24"}}, []string{"203.0.113.0/24"})
}

func TestRunRefusesPublicAutoDetectedScope(t *testing.T) {
	withLocalNetworks(t, []string{"203.0.113.0/24"})
	assertRefused(t, Config{}, []string{"203.0.113.0/24"})
}

func TestRunPrivateAutoDetectedScopePasses(t *testing.T) {
	withLocalNetworks(t, []string{"192.168.1.0/24"})
	_, err := Run(cancelledCtx(), Config{}, nil)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrScopeNotPrivate) {
		t.Fatalf("Run err = %v, want context.Canceled (guard passed)", err)
	}
}

func TestRunPrivateScopePasses(t *testing.T) {
	_, err := Run(cancelledCtx(), Config{CIDRs: []string{"10.255.255.254/32"}}, nil)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrScopeNotPrivate) {
		t.Fatalf("Run err = %v, want context.Canceled (guard passed)", err)
	}
}

func TestRunOverrideLogsAuthorisedScope(t *testing.T) {
	events, err := collect(t, cancelledCtx(), Config{CIDRs: []string{"192.0.2.1/32"}, AllowPublicScope: true, DetailedEvents: true})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run err = %v, want context.Canceled", err)
	}
	var overrides []string
	for _, ev := range events {
		if ev.Kind == progress.Log && ev.Log != nil && strings.Contains(ev.Log.Message, "override") {
			if ev.Log.Level != "warn" {
				t.Errorf("override log level = %q, want warn", ev.Log.Level)
			}
			overrides = append(overrides, ev.Log.Message)
		}
	}
	if len(overrides) != 1 {
		t.Fatalf("override logs = %v, want exactly 1", overrides)
	}
	if !strings.Contains(overrides[0], "192.0.2.1/32") {
		t.Errorf("override log %q does not name the authorised scope", overrides[0])
	}
}

func TestRunOverrideLegacyModeHasNoLog(t *testing.T) {
	legacy, err := collect(t, cancelledCtx(), Config{CIDRs: []string{"10.0.0.1/32"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run err = %v", err)
	}
	overridden, err := collect(t, cancelledCtx(), Config{CIDRs: []string{"192.0.2.1/32"}, AllowPublicScope: true})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run err = %v", err)
	}
	kinds := func(evs []progress.Event) []progress.Kind {
		out := make([]progress.Kind, len(evs))
		for i, ev := range evs {
			out[i] = ev.Kind
		}
		return out
	}
	if !reflect.DeepEqual(kinds(legacy), kinds(overridden)) {
		t.Errorf("legacy kinds differ with override: %v vs %v", kinds(legacy), kinds(overridden))
	}
	for _, ev := range overridden {
		if ev.Kind == progress.Log {
			t.Errorf("legacy mode emitted a log event: %+v", ev)
		}
	}
}

func TestCheckScopeEmptyAutoDetect(t *testing.T) {
	withLocalNetworks(t, nil)
	d, err := CheckScope(nil, false)
	if err != nil {
		t.Fatalf("CheckScope err = %v, want nil", err)
	}
	if !d.AutoDetected || len(d.Authorised) != 0 {
		t.Errorf("decision = %+v, want AutoDetected and empty scope", d)
	}
}

func TestCheckScopeOverrideDecision(t *testing.T) {
	d, err := CheckScope([]string{"10.0.0.0/24", "8.8.8.0/24"}, true)
	if err != nil {
		t.Fatalf("CheckScope err = %v", err)
	}
	want := ScopeDecision{
		Authorised:   []string{"10.0.0.0/24", "8.8.8.0/24"},
		Public:       []string{"8.8.8.0/24"},
		OverrideUsed: true,
	}
	if !reflect.DeepEqual(d, want) {
		t.Errorf("decision = %+v, want %+v", d, want)
	}
}

// v8JSON is the payload as the CLI and the Collector put it on the wire.
func v8JSON(t *testing.T, pl payload.Payload) string {
	t.Helper()
	b, err := json.Marshal(pl)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRunRecordsTheScopeDecision proves Run hands the accepted scope decision to
// its caller on the returned payload (for a payload v9 emitter), on a run that was
// cancelled before any stage too, when scan_metadata is still null, and that the v8
// output never carries it.
func TestRunRecordsTheScopeDecision(t *testing.T) {
	cases := []struct {
		name     string
		local    []string
		cfg      Config
		want     []string
		override bool
	}{
		{
			name: "private, canonical, de-duplicated",
			cfg:  Config{CIDRs: []string{"192.168.1.7/24", "10.0.0.0/8", "192.168.1.0/24"}},
			want: []string{"192.168.1.0/24", "10.0.0.0/8"},
		},
		{
			name: "private with the override flag: not used",
			cfg:  Config{CIDRs: []string{"10.0.0.0/24"}, AllowPublicScope: true},
			want: []string{"10.0.0.0/24"},
		},
		{
			name:     "public with the override: used",
			cfg:      Config{CIDRs: []string{"10.0.0.0/24", "198.51.100.0/24"}, AllowPublicScope: true},
			want:     []string{"10.0.0.0/24", "198.51.100.0/24"},
			override: true,
		},
		{
			name:  "auto-detected",
			local: []string{"192.168.1.0/24"},
			want:  []string{"192.168.1.0/24"},
		},
		{
			name: "nothing scannable",
			cfg:  Config{CIDRs: []string{"not-a-cidr"}},
			want: []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.local != nil {
				withLocalNetworks(t, tc.local)
			}
			pl, err := Run(cancelledCtx(), tc.cfg, nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Run err = %v, want context.Canceled", err)
			}
			if pl.ScanScope == nil {
				t.Fatal("ScanScope is nil on an accepted run")
			}
			if pl.ScanScope.AuthorisedScope == nil || !reflect.DeepEqual(pl.ScanScope.AuthorisedScope, tc.want) {
				t.Errorf("AuthorisedScope = %#v, want %#v", pl.ScanScope.AuthorisedScope, tc.want)
			}
			if pl.ScanScope.ScopeOverrideUsed != tc.override {
				t.Errorf("ScopeOverrideUsed = %t, want %t", pl.ScanScope.ScopeOverrideUsed, tc.override)
			}
			// No stage ran, so the v8 block stays null: the record must not change that.
			if pl.ScanMetadata != nil {
				t.Errorf("ScanMetadata = %+v, want nil before the fingerprint stage", pl.ScanMetadata)
			}
			out := v8JSON(t, pl)
			if !strings.Contains(out, `"scan_metadata":null`) {
				t.Errorf("v8 output lost scan_metadata null: %s", out)
			}
			for _, key := range []string{"authorised_scope", "scope_override_used"} {
				if strings.Contains(out, key) {
					t.Errorf("v8 output carries %q: %s", key, out)
				}
			}
		})
	}
}

// TestRunCompletedRecordsTheScopeDecision covers a completed run, which also
// carries the fingerprint-database versions in scan_metadata.
func TestRunCompletedRecordsTheScopeDecision(t *testing.T) {
	pl, err := Run(context.Background(), Config{CIDRs: testScope, AllowPublicScope: true}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := &payload.ScanScope{AuthorisedScope: []string{"192.0.2.1/32"}, ScopeOverrideUsed: true}
	if !reflect.DeepEqual(pl.ScanScope, want) {
		t.Errorf("ScanScope = %+v, want %+v", pl.ScanScope, want)
	}
	if pl.ScanMetadata == nil {
		t.Fatal("ScanMetadata nil after a completed run")
	}
	out := v8JSON(t, pl)
	for _, key := range []string{"authorised_scope", "scope_override_used"} {
		if strings.Contains(out, key) {
			t.Errorf("v8 output carries %q", key)
		}
	}
}

// withShiftingLocalNetworks makes the auto-detect seam answer first on the
// first call and then on every later call, modelling an interface that comes
// up between the scope check and the sweep.
func withShiftingLocalNetworks(t *testing.T, first, then []string) {
	t.Helper()
	prev := localNetworks
	calls := 0
	localNetworks = func() ([]string, bool) {
		calls++
		if calls == 1 {
			return first, false
		}
		return then, false
	}
	t.Cleanup(func() { localNetworks = prev })
}

// captureDiscovery replaces the discovery seam and records every scope it is
// handed; the real sweep never runs.
func captureDiscovery(t *testing.T) *[][]string {
	t.Helper()
	prev := discoveryRun
	var got [][]string
	discoveryRun = func(_ context.Context, _ *scanstate.ScanState, _ capabilities.Capabilities, scope []string) error {
		got = append(got, append([]string{}, scope...))
		return nil
	}
	t.Cleanup(func() { discoveryRun = prev })
	return &got
}

// TestRunDiscoverySweepsOnlyCheckedScope proves the discovery stage receives
// exactly the scope the guard approved and never re-enumerates interfaces
// after the check (TOCTOU, external review F4 follow-up). The built-in stage
// and DefaultStages' discovery appended as an extra stage must agree.
func TestRunDiscoverySweepsOnlyCheckedScope(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, then []string
		cidrs       []string
		allowPublic bool
		want        []string
	}{
		{"auto private, public appears later", []string{"192.168.1.0/24"}, []string{"192.168.1.0/24", "203.0.113.0/24"}, nil, false, []string{"192.168.1.0/24"}},
		{"auto public with override, other public later", []string{"203.0.113.0/24"}, []string{"8.8.8.0/24"}, nil, true, []string{"203.0.113.0/24"}},
		{"auto empty, network appears later", nil, []string{"203.0.113.0/24"}, nil, false, []string{}},
		{"explicit scope passes through", []string{"203.0.113.0/24"}, []string{"8.8.8.0/24"}, []string{"10.0.0.1/32", "bogus"}, false, []string{"10.0.0.1/32", "bogus"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withShiftingLocalNetworks(t, tc.first, tc.then)
			got := captureDiscovery(t)
			cfg := Config{
				CIDRs:            tc.cidrs,
				AllowPublicScope: tc.allowPublic,
				ExtraStages:      []Stage{DefaultStages()[0]},
			}
			pl, err := Run(context.Background(), cfg, nil)
			if err != nil {
				t.Fatalf("Run err = %v", err)
			}
			if len(*got) != 2 {
				t.Fatalf("discovery ran %d times, want 2 (built-in + extra)", len(*got))
			}
			for i, scope := range *got {
				if !reflect.DeepEqual(scope, tc.want) {
					t.Errorf("discovery call %d swept %v, want %v", i, scope, tc.want)
				}
			}
			if tc.cidrs == nil {
				if pl.ScanScope == nil || !reflect.DeepEqual(append([]string{}, pl.ScanScope.AuthorisedScope...), tc.want) {
					t.Errorf("recorded scope %+v, want authorised %v", pl.ScanScope, tc.want)
				}
			}
		})
	}
}
