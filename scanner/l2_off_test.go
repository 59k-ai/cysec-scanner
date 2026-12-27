// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/fingerprint"
	"github.com/59k-ai/cysec-scanner/internal/portscan"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
)

// TestL2OffIsByteIdentical compares runs without L2 discovery to what the engine
// wrote before it had any: testdata/l2_off.golden was recorded from that version.
func TestL2OffIsByteIdentical(t *testing.T) {
	d, p, f := discoveryRun, portRun, fingerprintRun
	t.Cleanup(func() { discoveryRun, portRun, fingerprintRun = d, p, f })
	discoveryRun = func(_ context.Context, st *scanstate.ScanState, _ capabilities.Capabilities, _ []string) error {
		st.ReportHostSeen("10.1.0.7")
		mac := "00:11:22:00:00:07"
		a, b := host("mac:"+mac, "10.1.0.7"), host("ip:10.1.0.8", "10.1.0.8")
		a.MACAddress = &mac
		st.AddAsset(a)
		st.AddAsset(b)
		st.ReportProgress("discovery", 254, 254)
		return nil
	}
	portRun = func(_ context.Context, st *scanstate.ScanState, _ capabilities.Capabilities, _ portscan.Options) error {
		_, err := portscan.Record(st, "ip:10.1.0.8", []portscan.Found{{Service: payload.ServiceItem{Port: 22}, Banner: "SSH-2.0-OpenSSH_9.6"}}, nil)
		return err
	}
	fingerprintRun = func(context.Context, *scanstate.ScanState, capabilities.Capabilities, fingerprint.Options) error {
		return nil
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	for _, detailed := range []bool{false, true} {
		pl, err := Run(context.Background(), Config{CIDRs: []string{"10.1.0.0/24"}, DetailedEvents: detailed}, func(ev progress.Event) {
			ev.TS = 0
			if ev.Scan != nil {
				ev.Scan.Capabilities = progress.CapabilityInfo{} // differs by machine
			}
			_ = enc.Encode(ev)
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = enc.Encode(pl)
		_ = enc.Encode(pl.ScanScope)
	}
	const golden = "testdata/l2_off.golden"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("output changed:\n%s\nwant:\n%s", out.Bytes(), want)
	}
}
