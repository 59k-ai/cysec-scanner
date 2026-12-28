// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/l2"
	"github.com/59k-ai/cysec-scanner/internal/netutil"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
)

const (
	macOne = "28:6f:b9:00:00:01"
	macTwo = "28:6f:b9:00:00:02"
)

// phase is the state of an entry from a point in time on, counted from the start
// of the run.
type phase struct {
	from  time.Duration
	state string // "confirmed", "checking", "stale", "failed", "empty" (asked, never answered), or "" for no entry
	mac   string
}

func always(state, mac string) []phase { return []phase{{0, state, mac}} }

// neighbourRun runs discovery over 10.0.0.0/24 with a neighbour table that
// changes over time.
type neighbourRun struct {
	live    []string
	sweep   time.Duration
	table   map[string][]phase
	readErr func(time.Duration) error // may be nil
	cancel  time.Duration             // 0 is never
	noPing  bool                      // the system has no way to ping

	reads int
	took  time.Duration // without the sweep
}

func (r *neighbourRun) run(t *testing.T) map[string]string {
	t.Helper()
	origSweep, origARP, origLocal, origNeighbours := sweepHosts, arpTable, localNetworks, neighbours
	defer func() {
		sweepHosts, arpTable, localNetworks, neighbours = origSweep, origARP, origLocal, origNeighbours
	}()
	got := map[string]string{}
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		now := func(ip string) (p phase) {
			for _, q := range r.table[ip] {
				if time.Since(began) >= q.from {
					p = q
				}
			}
			return p
		}
		sweepHosts = func(context.Context, []string, capabilities.Capabilities, netutil.PingFunc) []netutil.SweepResult {
			time.Sleep(r.sweep)
			var out []netutil.SweepResult
			for _, ip := range r.live {
				out = append(out, netutil.SweepResult{IP: ip, TTL: 64})
			}
			return out
		}
		arpTable = func() map[string]string {
			out := map[string]string{}
			for ip := range r.table {
				if p := now(ip); p.state != "" && p.state != "empty" {
					out[ip] = p.mac
				}
			}
			return out
		}
		localNetworks = func() []string { return []string{"10.0.0.0/24"} }
		neighbours = func() ([]l2.IPv4Neighbour, error) {
			r.reads++
			if r.readErr != nil {
				if err := r.readErr(time.Since(began)); err != nil {
					return nil, err
				}
			}
			var out []l2.IPv4Neighbour
			for ip := range r.table {
				// A failed entry has no MAC here, but Linux keeps it in the ARP table.
				if p := now(ip); p.state != "" && p.state != "failed" {
					out = append(out, l2.IPv4Neighbour{Addr: netip.MustParseAddr(ip), MAC: p.mac,
						Confirmed: p.state == "confirmed", Checking: p.state == "checking" || p.state == "empty"})
				}
			}
			return out, nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if r.cancel > 0 {
			time.AfterFunc(r.cancel, cancel)
		}
		st := scanstate.New("full", "engine/test")
		if err := RunScope(ctx, st, capabilities.Capabilities{ARPCache: true, SystemPing: !r.noPing}, []string{"10.0.0.0/24"}); err != nil {
			t.Fatalf("RunScope: %v", err)
		}
		r.took = time.Since(began) - r.sweep
		for _, a := range st.Assets() {
			got[*a.IPAddress] = a.ExternalID
		}
	})
	return got
}

func TestSilentHostNeedsConfirmation(t *testing.T) {
	const ip = "10.0.0.50"
	listed := map[string]string{ip: "mac:" + macOne}
	refused := errors.New("refused")
	for name, c := range map[string]struct {
		run  neighbourRun
		want map[string]string
		took time.Duration
	}{
		"gone": {
			run:  neighbourRun{table: map[string][]phase{ip: {{0, "checking", macOne}, {7 * time.Second, "", ""}}}},
			took: 7 * time.Second,
		},
		"live, confirmed after a few seconds": {
			run:  neighbourRun{table: map[string][]phase{ip: {{0, "checking", macOne}, {5 * time.Second, "confirmed", macOne}}}},
			want: listed, took: 5 * time.Second,
		},
		"the address has moved to another device": {
			run:  neighbourRun{table: map[string][]phase{ip: {{0, "checking", macTwo}, {5 * time.Second, "confirmed", macOne}}}},
			want: listed, took: 5 * time.Second,
		},
		"never settled": {
			run:  neighbourRun{table: map[string][]phase{ip: always("checking", macOne)}},
			took: l2.SettleTime,
		},
		"confirmed": {
			run:  neighbourRun{table: map[string][]phase{ip: always("confirmed", macOne)}},
			want: listed,
		},
		"failed in an earlier run": {
			run: neighbourRun{table: map[string][]phase{ip: always("failed", macOne)}},
		},
		"stale": {
			run: neighbourRun{table: map[string][]phase{ip: always("stale", macOne)}},
		},
		"confirmed at the start, stale before a short sweep ends": {
			run:  neighbourRun{sweep: 3 * time.Second, table: map[string][]phase{ip: {{0, "confirmed", macOne}, {2 * time.Second, "stale", macOne}}}},
			want: listed,
		},
		"confirmed at the start, stale before the second read": {
			run:  neighbourRun{sweep: 9 * time.Second, table: map[string][]phase{ip: {{0, "confirmed", macOne}, {2 * time.Second, "stale", macOne}}}},
			want: listed,
		},
		"stale, but nothing could be pinged": {
			run:  neighbourRun{table: map[string][]phase{ip: always("stale", macOne)}, noPing: true},
			want: listed,
		},
		"confirmed early in a long sweep, stale at its end": {
			run:  neighbourRun{sweep: time.Minute, table: map[string][]phase{ip: {{0, "confirmed", macOne}, {15 * time.Second, "stale", macOne}}}},
			want: listed,
		},
		"confirmed before a long sweep, then gone": {
			run: neighbourRun{sweep: time.Minute, table: map[string][]phase{
				ip: {{0, "confirmed", macOne}, {15 * time.Second, "stale", macOne}, {52 * time.Second, "checking", macOne}, {60 * time.Second, "failed", macOne}}}},
		},
		"cancelled while waiting": {
			run:  neighbourRun{table: map[string][]phase{ip: always("checking", macOne)}, cancel: 2500 * time.Millisecond},
			took: 2500 * time.Millisecond,
		},
		"cancelled during the sweep": {
			run: neighbourRun{sweep: 2 * time.Second, table: map[string][]phase{ip: always("checking", macOne)}, cancel: time.Second},
		},
		"state unreadable": {
			run:  neighbourRun{table: map[string][]phase{ip: always("stale", macOne)}, readErr: func(time.Duration) error { return refused }},
			want: listed,
		},
		"state unreadable from some point on": {
			run: neighbourRun{table: map[string][]phase{ip: always("checking", macOne)}, readErr: func(d time.Duration) error {
				if d >= 3*time.Second {
					return refused
				}
				return nil
			}},
			want: listed, took: 3 * time.Second,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := c.run.run(t); !maps.Equal(got, c.want) {
				t.Errorf("listed %v, want %v", got, c.want)
			}
			if c.run.took != c.took {
				t.Errorf("took %s after the sweep, want %s", c.run.took, c.took)
			}
		})
	}
}

// A host that answered keeps the MAC of its entry whatever the state, and neither
// it, nor an entry outside the scope, nor an address without a device makes the
// run wait.
func TestNothingToConfirm(t *testing.T) {
	for _, state := range []string{"confirmed", "stale", "checking"} {
		r := neighbourRun{live: []string{"10.0.0.5"}, table: map[string][]phase{
			"10.0.0.5": always(state, macOne), "192.168.1.50": always("checking", macTwo), "10.0.0.60": always("empty", ""),
		}}
		got := r.run(t)
		if want := map[string]string{"10.0.0.5": "mac:" + macOne}; !maps.Equal(got, want) {
			t.Errorf("%s: listed %v, want %v", state, got, want)
		}
		if r.took != 0 || r.reads != 1 { // the one before the sweep
			t.Errorf("%s: took %s and %d reads, want 0s and 1", state, r.took, r.reads)
		}
	}
}

// The wait for one host does not cost another its place or its MAC.
func TestConfirmationIsPerHost(t *testing.T) {
	r := neighbourRun{live: []string{"10.0.0.5"}, table: map[string][]phase{
		"10.0.0.5":  {{0, "stale", macTwo}, {time.Second, "", ""}},
		"10.0.0.50": {{0, "checking", macOne}, {4 * time.Second, "confirmed", macOne}},
		"10.0.0.51": {{0, "checking", "28:6f:b9:00:00:03"}, {6 * time.Second, "", ""}},
	}}
	got := r.run(t)
	want := map[string]string{"10.0.0.5": "mac:" + macTwo, "10.0.0.50": "mac:" + macOne}
	if !maps.Equal(got, want) {
		t.Errorf("listed %v, want %v", slices.Sorted(maps.Keys(got)), want)
	}
}

// An address can have an entry on two interfaces: confirmed on one is enough.
func TestAddressOnTwoInterfaces(t *testing.T) {
	orig := neighbours
	defer func() { neighbours = orig }()
	addr := netip.MustParseAddr("10.0.0.50")
	list := []l2.IPv4Neighbour{{Addr: addr, MAC: macOne, Confirmed: true}, {Addr: addr, MAC: macTwo, Checking: true}}
	for range 2 {
		neighbours = func() ([]l2.IPv4Neighbour, error) { return list, nil }
		c := confirmations{}
		checking, err := c.read()
		if err != nil || len(checking) != 0 || !maps.Equal(c, confirmations{"10.0.0.50": macOne}) {
			t.Errorf("%v: confirmed %v, checking %v, %v", list, c, checking, err)
		}
		slices.Reverse(list)
	}
}
