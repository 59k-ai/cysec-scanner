// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/scanner"
)

// runWith runs the CLI with a fake engine and returns the configuration it got,
// nil if it was not started.
func runWith(t *testing.T, args ...string) (got *scanner.Config, code int, stderr string) {
	t.Helper()
	prev := runScan
	t.Cleanup(func() { runScan = prev })
	runScan = func(_ context.Context, cfg scanner.Config, _ scanner.ProgressSink) (payload.Payload, error) {
		got = &cfg
		return payload.Payload{SchemaVersion: payload.SchemaVersion, ScanScope: &payload.ScanScope{
			L2: []payload.L2Coverage{{Interface: "eth0", Level: "partial", Reason: "arp_budget", RandomisedMACs: 4}},
		}}, nil
	}
	var out, errOut bytes.Buffer
	args = append([]string{"--cidr", "10.1.0.0/24", "--payload-out", filepath.Join(t.TempDir(), "p.json")}, args...)
	code = run(args, emptyStdin(), &out, &errOut)
	return got, code, errOut.String()
}

func TestL2Flags(t *testing.T) {
	if cfg, code, _ := runWith(t); code != 0 || cfg.L2 != nil {
		t.Errorf("without flags: exit %d, L2 %+v", code, cfg.L2)
	}
	cfg, code, stderr := runWith(t, "--l2")
	if code != 0 || !reflect.DeepEqual(cfg.L2, &scanner.L2Config{}) {
		t.Errorf("--l2: exit %d, L2 %+v", code, cfg.L2)
	}
	for _, want := range []string{"interface=eth0", "coverage=partial", "reason=arp_budget", "randomised_macs=4"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("coverage log lacks %q: %s", want, stderr)
		}
	}
	cfg, code, _ = runWith(t, "--l2", "--l2-listen", "5m", "--l2-range", "192.168.77.0/24", "--l2-range", "172.16.0.0/20", "--exclude-mac", "00:11:22:00:00:0a", "--exclude-mac", "00:11:22:00:00:0b")
	want := &scanner.L2Config{Listen: 5 * time.Minute, ExtraRanges: []string{"192.168.77.0/24", "172.16.0.0/20"}, ExcludeMACs: []string{"00:11:22:00:00:0a", "00:11:22:00:00:0b"}}
	if code != 0 || !reflect.DeepEqual(cfg.L2, want) {
		t.Errorf("exit %d, L2 %+v", code, cfg.L2)
	}
}

// An exclusion that has no effect would be worse than an error.
func TestL2FlagsNeedL2(t *testing.T) {
	for _, args := range [][]string{{"--l2-listen", "5m"}, {"--l2-range", "10.2.0.0/24"}, {"--exclude-mac", "00:11:22:00:00:0a"}} {
		cfg, code, stderr := runWith(t, args...)
		if cfg != nil || code != 2 || !strings.Contains(stderr, args[0]) || !strings.Contains(stderr, "--l2") {
			t.Errorf("%v: exit %d, started %v: %s", args, code, cfg != nil, stderr)
		}
	}
}

func TestL2BadValueExit2(t *testing.T) {
	for _, args := range [][]string{{"--l2-range", "203.0.113.0/24"}, {"--exclude-mac", "printer"}} {
		var out, errOut bytes.Buffer
		args = append([]string{"--l2", "--cidr", "10.1.0.0/24", "--payload-out", filepath.Join(t.TempDir(), "p.json")}, args...)
		if code := run(args, emptyStdin(), &out, &errOut); code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), args[len(args)-1]) {
			t.Errorf("%v: exit %d, stdout %q, stderr %s", args, code, out.String(), errOut.String())
		}
	}
}

func TestL2Help(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{"--help"}, emptyStdin(), &out, &errOut)
	for _, want := range []string{"off by default", "CAP_NET_RAW", "10 ARP requests per second", "120 seconds"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("help lacks %q", want)
		}
	}
}
