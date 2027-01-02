// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package consumer_test is an OUT-OF-MODULE proof (LIB-02): a separate Go module
// imports ONLY the public scanner/payload/progress packages and drives
// scanner.Run in-process with no proprietary knowledge and no credentials. It is
// the contract the whole v1.3 milestone sits on.
package consumer_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
	"github.com/59k-ai/cysec-scanner/scanner"
)

// consumerScope is a non-routable TEST-NET-1 (RFC 5737) single-host scope: the
// pipeline runs end-to-end but finds no live host, keeping the proof fast and
// deterministic and touching no real network host. TEST-NET-1 is non-routable
// but not private, so the run sets the explicit AllowPublicScope override.
var consumerScope = []string{"192.0.2.1/32"}

// assertStrictValid is the consumer-side copy of the objective's four-point
// strict-valid check: (1) schema_version == payload.SchemaVersion; (2) payload_type in the enum;
// (3) after Normalize every required top-level slice marshals as a JSON array
// (never null) and nested required containers are non-nil; (4) additive scalar
// pointer fields are present.
func assertStrictValid(t *testing.T, pl payload.Payload) {
	t.Helper()

	if pl.SchemaVersion != payload.SchemaVersion {
		t.Fatalf("schema_version = %d, want %d", pl.SchemaVersion, payload.SchemaVersion)
	}
	switch pl.PayloadType {
	case "discovery", "identity", "vulnerability", "configuration", "full":
	default:
		t.Fatalf("payload_type = %q, not a valid v6 enum member", pl.PayloadType)
	}

	pl.Normalize()
	raw, err := json.Marshal(pl)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal top-level: %v", err)
	}
	for _, key := range []string{
		"assets", "identities", "service_exposures", "vulnerabilities",
		"configuration_checks", "password_policies", "software_inventory",
		"missing_kbs", "tls_probes",
	} {
		v, ok := top[key]
		if !ok {
			t.Errorf("required top-level key %q missing", key)
			continue
		}
		s := strings.TrimSpace(string(v))
		if s == "null" {
			t.Errorf("required slice %q marshaled to null, want array", key)
		}
		if len(s) == 0 || s[0] != '[' {
			t.Errorf("required slice %q is not a JSON array: %s", key, s)
		}
	}

	var reparsed payload.Payload
	if err := json.Unmarshal(raw, &reparsed); err != nil {
		t.Fatalf("reparse payload: %v", err)
	}
	for i := range reparsed.Assets {
		a := reparsed.Assets[i]
		if a.Services == nil {
			t.Errorf("asset[%d].services is nil after Normalize", i)
		}
		if a.NetworkAliases == nil {
			t.Errorf("asset[%d].network_aliases is nil after Normalize", i)
		}
		if a.Classification != nil {
			if a.Classification.Evidence == nil {
				t.Errorf("asset[%d] classification evidence is nil", i)
			}
			if a.Classification.SecurityFlags == nil {
				t.Errorf("asset[%d] classification security_flags is nil", i)
			}
		}
	}

	for _, key := range []string{"payload_id_hash", "scan_metadata"} {
		if _, ok := top[key]; !ok {
			t.Errorf("additive pointer key %q missing from JSON", key)
		}
	}
}

// TestConsumerDrivesRun proves a separate module can import the public packages
// and drive scanner.Run with a ProgressSink, receiving a strict-valid v6 payload
// and a contiguous Seq from 0 — with no proprietary knowledge and no credentials.
func TestConsumerDrivesRun(t *testing.T) {
	var events []progress.Event
	sink := func(ev progress.Event) { events = append(events, ev) }

	cfg := scanner.Config{CIDRs: consumerScope, AllowPublicScope: true}
	pl, err := scanner.Run(context.Background(), cfg, sink)
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}

	assertStrictValid(t, pl)

	if len(events) == 0 {
		t.Fatal("expected progress events, got none")
	}
	for i, ev := range events {
		if ev.Seq != i {
			t.Errorf("event %d seq = %d, want %d (contiguous from 0, LIB-02)", i, ev.Seq, i)
		}
	}
	// First event is the phase_start of the collect phase (Run owns sequencing).
	if events[0].Kind != progress.PhaseStart || events[0].Seq != 0 {
		t.Errorf("first event = {kind:%q seq:%d}, want {phase_start 0}", events[0].Kind, events[0].Seq)
	}
}

// TestConsumerDefaultStages proves the public default order visible to a separate
// module is exactly the three non-proprietary stages (the proprietary stage
// absent, LIB-03).
func TestConsumerDefaultStages(t *testing.T) {
	if got := len(scanner.DefaultStages()); got != 3 {
		t.Fatalf("scanner.DefaultStages() = %d, want exactly 3", got)
	}
}

// TestConsumerReplacesStages proves a separate module can replace every built-in
// stage, add an asset and have its ports classified, within the approved scope.
func TestConsumerReplacesStages(t *testing.T) {
	ip := "10.0.0.5"
	noop := func(context.Context, *scanner.ScanContext) error { return nil }
	pl, err := scanner.Run(context.Background(), scanner.Config{
		CIDRs: []string{"10.0.0.0/24"},
		Replace: scanner.StageReplacements{
			Discovery: func(_ context.Context, sc *scanner.ScanContext) error {
				outside := "10.0.1.5"
				if err := sc.AddAsset(payload.AssetItem{ExternalID: "x", IPAddress: &outside}); !errors.Is(err, scanner.ErrOutsideScope) {
					t.Errorf("AddAsset outside %v = %v, want ErrOutsideScope", sc.Scope(), err)
				}
				return sc.AddAsset(payload.AssetItem{ExternalID: "ip:" + ip, IPAddress: &ip, AssetType: "unknown"})
			},
			Port: func(_ context.Context, sc *scanner.ScanContext) error {
				return sc.RecordOpenPorts("ip:"+ip, []scanner.OpenPort{{Port: 23}, {Port: 9100}})
			},
			Fingerprint: noop,
		},
	}, nil)
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}
	assertStrictValid(t, pl)
	if len(pl.Assets) != 1 || pl.Assets[0].AssetType != "printer" || !scanner.IsFragile(pl.Assets[0]) {
		t.Fatalf("assets = %+v, want one fragile printer", pl.Assets)
	}
	if got := pl.Assets[0].Classification.SecurityFlags; len(got) != 1 || got[0] != "23:cleartext-management:high" {
		t.Errorf("security_flags = %v", got)
	}
}

// TestPublicLookupsSendNothingHere proves a separate module can use the name
// lookup, the reply-TTL record and the HTTP banner read on an asset it recorded,
// in a run where none of them has anything to send: the lookup gets a context
// that has already ended, and the asset has no HTTP port.
func TestPublicLookupsSendNothingHere(t *testing.T) {
	ip := strings.TrimSuffix(consumerScope[0], "/32")
	id := "ip:" + ip
	noop := func(context.Context, *scanner.ScanContext) error { return nil }
	pl, err := scanner.Run(context.Background(), scanner.Config{
		CIDRs:            consumerScope,
		AllowPublicScope: true,
		Replace: scanner.StageReplacements{
			Discovery: func(ctx context.Context, sc *scanner.ScanContext) error {
				if err := sc.AddAsset(payload.AssetItem{ExternalID: id, IPAddress: &ip, AssetType: "unknown"}); err != nil {
					return err
				}
				if got := scanner.TTLFamily(64); got != "unix-like" {
					t.Errorf("TTLFamily(64) = %q, want unix-like", got)
				}
				if err := sc.RecordReplyTTL(id, 64); err != nil {
					t.Errorf("RecordReplyTTL: %v", err)
				}
				if err := sc.RecordOpenPorts(id, []scanner.OpenPort{{Port: 22}}); err != nil {
					t.Errorf("RecordOpenPorts: %v", err)
				}
				ended, cancel := context.WithCancel(ctx)
				cancel()
				if got := sc.LookupNames(ended, []string{id}, scanner.NameLookup{}); len(got) != 0 {
					t.Errorf("LookupNames with an ended context = %v, want empty", got)
				}
				if got := sc.ReadHTTPBanners(ctx, []string{id}); len(got) != 0 {
					t.Errorf("ReadHTTPBanners without an HTTP port = %v, want empty", got)
				}
				return nil
			},
			Port:        noop,
			Fingerprint: noop,
		},
	}, nil)
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}
	assertStrictValid(t, pl)
	if len(pl.Assets) != 1 || pl.Assets[0].AssetType != "server" {
		t.Fatalf("assets = %+v, want one server", pl.Assets)
	}
	if got := pl.Assets[0].OSFingerprintHint; got != "unix-like" {
		t.Errorf("os_fingerprint_hint = %q, want unix-like", got)
	}
}
