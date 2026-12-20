// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package payload

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// TestScanScopeIsNotOnTheV8Wire proves the scope guard record is in-process only:
// v8 has no key for it, so a payload carrying it marshals to exactly the bytes of
// the same payload without it, and both committed goldens still match.
func TestScanScopeIsNotOnTheV8Wire(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			without := tc.buildPayload()
			with := tc.buildPayload()
			with.ScanScope = &ScanScope{
				AuthorisedScope:   []string{"10.0.0.0/8", "198.51.100.0/24"},
				ScopeOverrideUsed: true,
			}

			got := canonicalBytes(t, with)
			if want := canonicalBytes(t, without); !bytes.Equal(got, want) {
				t.Fatalf("indented v8 bytes changed with ScanScope set:\n got %s\nwant %s", got, want)
			}
			golden, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatalf("read golden: %v", err)
			}
			if !bytes.Equal(got, golden) {
				t.Fatalf("v8 bytes with ScanScope set differ from %s", tc.path)
			}

			compactWith, err := json.Marshal(with)
			if err != nil {
				t.Fatal(err)
			}
			compactWithout, err := json.Marshal(without)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(compactWith, compactWithout) {
				t.Fatal("compact v8 bytes changed with ScanScope set")
			}
			for _, key := range []string{"authorised_scope", "scope_override_used", "ScanScope", "198.51.100.0/24"} {
				if bytes.Contains(compactWith, []byte(key)) {
					t.Errorf("v8 output carries %q", key)
				}
			}
		})
	}
}

// TestScanScopeNotDecodedFromV8 proves the record cannot be smuggled in through a
// decoded document: only the engine sets it.
func TestScanScopeNotDecodedFromV8(t *testing.T) {
	golden, err := os.ReadFile(goldenFullPath)
	if err != nil {
		t.Fatal(err)
	}
	var p Payload
	if err := json.Unmarshal(golden, &p); err != nil {
		t.Fatal(err)
	}
	if p.ScanScope != nil {
		t.Fatalf("ScanScope decoded from a v8 document: %+v", p.ScanScope)
	}
}
