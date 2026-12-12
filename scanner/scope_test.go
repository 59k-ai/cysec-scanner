// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
)

// withLocalNetworks replaces the auto-detect seam for one test.
func withLocalNetworks(t *testing.T, nets []string) {
	t.Helper()
	prev := localNetworks
	localNetworks = func() []string { return nets }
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
