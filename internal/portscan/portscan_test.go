// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package portscan

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
)

// marshalToMap round-trips the accumulator payload through JSON so a required
// slice emitted as JSON null is distinguishable from an empty literal [] — the
// strict-v5 invariant. Mirrors the discovery stage's test helper.
func marshalToMap(t *testing.T, st *scanstate.ScanState) map[string]any {
	t.Helper()
	pl := st.Payload()
	pl.Normalize()
	data, err := json.Marshal(pl)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return m
}

// assertStrictValid asserts schema_version == payload.SchemaVersion and that assets is a JSON list.
func assertStrictValid(t *testing.T, m map[string]any) []any {
	t.Helper()
	if sv, _ := m["schema_version"].(float64); sv != float64(payload.SchemaVersion) {
		t.Fatalf("schema_version = %v, want %d", m["schema_version"], payload.SchemaVersion)
	}
	assets, ok := m["assets"].([]any)
	if !ok {
		t.Fatalf("assets is not a JSON list (got %T) — a null required slice is strict-invalid", m["assets"])
	}
	return assets
}

// seedAsset adds one discovery-shaped asset (IP-keyed, empty services, a routed
// l2_segment evidence key) so a merge can be checked for preservation.
func seedAsset(st *scanstate.ScanState, ip string) {
	addr := ip
	st.AddAsset(payload.AssetItem{
		ExternalID:     "ip:" + ip,
		IPAddress:      &addr,
		AssetType:      "unknown",
		Services:       []payload.ServiceItem{},
		NetworkAliases: []payload.NetworkAliasItem{},
		Classification: &payload.ClassificationEvidence{
			AssetType:     "unknown",
			Confidence:    0.1,
			RuleName:      "discovery-evidence-v1",
			Evidence:      map[string]string{"l2_segment": "routed"},
			SecurityFlags: []string{},
		},
	})
}

// TestTracerEndToEnd proves the whole vertical slice over the real connect+banner
// path: one open loopback port becomes exactly one strict-valid v5 ServiceItem
// with a merged classification that preserves discovery's evidence; and a
// zero-asset run mutates nothing and still yields a strict-valid payload.
func TestTracerEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("hello-banner\r\n"))
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	st := scanstate.New("full", "engine/test")
	seedAsset(st, "127.0.0.1")
	opts := Options{Tier: ResolveTier("polite"), Ports: []int{port}}
	if err := Run(context.Background(), st, capabilities.Capabilities{}, opts); err != nil {
		t.Fatalf("Run (live): %v", err)
	}

	assets := st.Assets()
	if len(assets) != 1 {
		t.Fatalf("got %d assets, want 1", len(assets))
	}
	a := assets[0]
	if len(a.Services) != 1 {
		t.Fatalf("got %d services, want exactly 1", len(a.Services))
	}
	svc := a.Services[0]
	if svc.Port != port {
		t.Errorf("service port = %d, want %d", svc.Port, port)
	}
	if svc.Protocol != "tcp" {
		t.Errorf("service protocol = %q, want tcp", svc.Protocol)
	}
	if svc.ExposureLevel != "internal" {
		t.Errorf("service exposure_level = %q, want internal", svc.ExposureLevel)
	}
	if a.Classification == nil || a.Classification.Evidence["l2_segment"] != "routed" {
		t.Errorf("merge did not preserve pre-existing evidence l2_segment=routed: %+v", a.Classification)
	}

	m := marshalToMap(t, st)
	outAssets := assertStrictValid(t, m)
	first := outAssets[0].(map[string]any)
	if _, ok := first["services"].([]any); !ok {
		t.Errorf("asset services is not a JSON list (got %T)", first["services"])
	}

	// Zero-asset run: nil, no mutation, no hang.
	st2 := scanstate.New("full", "engine/test")
	if err := Run(context.Background(), st2, capabilities.Capabilities{}, opts); err != nil {
		t.Fatalf("Run (zero): %v", err)
	}
	if assets2 := assertStrictValid(t, marshalToMap(t, st2)); len(assets2) != 0 {
		t.Fatalf("zero-asset run produced %d assets, want 0", len(assets2))
	}
}

// TestRunFeedsOutcomeWindow proves Run records every probe outcome into one
// shared window and invokes the adaptive-backoff hook — the seam a later plan
// fills. The probe seam returns a known mix across ports; the adjustRate seam is
// swapped for a recorder capturing the window and the call count.
func TestRunFeedsOutcomeWindow(t *testing.T) {
	origProbe, origAdjust := probe, adjustRate
	defer func() { probe, adjustRate = origProbe, origAdjust }()

	probe = func(_ context.Context, _ string, port int, _ Tier) (probeOutcome, bannerResult) {
		switch port {
		case 1:
			return outcomeOpen, bannerResult{Text: "x"}
		case 2:
			return outcomeRefused, bannerResult{}
		case 3:
			return outcomeTimeout, bannerResult{}
		default:
			return outcomeError, bannerResult{}
		}
	}

	var mu sync.Mutex
	var calls int
	var captured *outcomeWindow
	adjustRate = func(_ Tier, _ *rate.Limiter, w *outcomeWindow) {
		mu.Lock()
		calls++
		captured = w
		mu.Unlock()
	}

	st := scanstate.New("full", "engine/test")
	seedAsset(st, "127.0.0.1")
	tier := Tier{PPS: 100000, Burst: 1000, Workers: 8, BackoffWindow: 50}
	if err := Run(context.Background(), st, capabilities.Capabilities{}, Options{Tier: tier, Ports: []int{1, 2, 3, 4}}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if calls < 1 {
		t.Fatalf("adjustRate invoked %d times, want >=1", calls)
	}
	if captured == nil {
		t.Fatal("adjustRate never captured the window")
	}
	open, refused, timeout, errored, total := captured.counts()
	if open != 1 || refused != 1 || timeout != 1 || errored != 1 || total != 4 {
		t.Fatalf("window counts = open%d refused%d timeout%d errored%d total%d, want 1/1/1/1/4",
			open, refused, timeout, errored, total)
	}
}

// netTimeout is a synthetic net.Error whose Timeout() is true.
type netTimeout struct{}

func (netTimeout) Error() string   { return "i/o timeout" }
func (netTimeout) Timeout() bool   { return true }
func (netTimeout) Temporary() bool { return true }

// TestClassifyDialError proves the graded outcome mapping: a fast RST is refused
// (on POSIX via ECONNREFUSED and on Windows via WSAECONNREFUSED, including when
// wrapped in an *os.SyscallError chain the way net.Dialer surfaces it), a
// deadline / net-timeout is timeout, and anything else is error. The synthetic
// syscall.Errno(10061) case proves the Windows path deterministically without a
// Windows host — errors.Is(err, syscall.ECONNREFUSED) is false for it, so only
// the errno comparison in isConnRefused grades it refused.
func TestClassifyDialError(t *testing.T) {
	wsarefused := syscall.Errno(10061) // WSAECONNREFUSED, the Windows refused-connect code
	cases := []struct {
		name string
		err  error
		want probeOutcome
	}{
		{"refused", syscall.ECONNREFUSED, outcomeRefused},
		{"refused-wrapped", &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}, outcomeRefused},
		{"windows-refused", wsarefused, outcomeRefused},
		{"windows-refused-wrapped", &os.SyscallError{Syscall: "connect", Err: wsarefused}, outcomeRefused},
		{"ctx-deadline", context.DeadlineExceeded, outcomeTimeout},
		{"os-deadline", os.ErrDeadlineExceeded, outcomeTimeout},
		{"net-timeout", netTimeout{}, outcomeTimeout},
		{"generic", errors.New("boom"), outcomeError},
		{"nil", nil, outcomeOpen},
	}
	for _, tc := range cases {
		if got := classifyDialError(tc.err); got != tc.want {
			t.Errorf("%s: classifyDialError = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestAggregateHints proves ascending-port precedence: the lowest-numbered open
// port supplying a non-empty hint wins, independently for product and OS cue.
func TestAggregateHints(t *testing.T) {
	hint := func(p int) (string, string) {
		switch p {
		case 22:
			return "", "openssh-os"
		case 80:
			return "nginx", ""
		case 443:
			return "apache", "iis-os"
		}
		return "", ""
	}
	// Intentionally unsorted input to prove aggregateHints sorts it.
	ph, oc := aggregateHints([]int{443, 80, 22}, hint)
	if ph != "nginx" {
		t.Errorf("productHint = %q, want nginx (lowest non-empty is port 80)", ph)
	}
	if oc != "openssh-os" {
		t.Errorf("osCue = %q, want openssh-os (lowest non-empty is port 22)", oc)
	}
}

// TestServiceIdentityProvenance proves the D-08 labels are written only for a
// service that carries a parsed identity.
func TestServiceIdentityProvenance(t *testing.T) {
	prod := "nginx"
	services := []payload.ServiceItem{
		{Port: 80, Product: &prod},
		{Port: 22},
	}
	out := serviceIdentityProvenance(services)
	if out["service_identity_source:80"] != "port-banner-v1" {
		t.Errorf("source:80 = %q, want port-banner-v1", out["service_identity_source:80"])
	}
	if out["service_identity_confidence:80"] != "low" {
		t.Errorf("confidence:80 = %q, want low", out["service_identity_confidence:80"])
	}
	if _, ok := out["service_identity_source:22"]; ok {
		t.Errorf("port 22 (nil identity) must not get a provenance label")
	}
	if len(out) != 2 {
		t.Errorf("provenance map size = %d, want 2", len(out))
	}
}

// TestWorkerPoolBound enforces the PORT-02 worker-pool concurrency bound: the
// peak number of concurrent in-flight probes must never exceed the tier's Workers
// bound. PPS/Burst are set high so only the worker-pool semaphore bounds
// concurrency, making this a deterministic check that fails if the bound
// regresses.
func TestWorkerPoolBound(t *testing.T) {
	origProbe := probe
	defer func() { probe = origProbe }()

	const workers = 4
	var inFlight, peak int32
	probe = func(_ context.Context, _ string, _ int, _ Tier) (probeOutcome, bannerResult) {
		cur := atomic.AddInt32(&inFlight, 1)
		defer atomic.AddInt32(&inFlight, -1)
		for {
			p := atomic.LoadInt32(&peak)
			if cur <= p || atomic.CompareAndSwapInt32(&peak, p, cur) {
				break
			}
		}
		time.Sleep(3 * time.Millisecond)
		return outcomeRefused, bannerResult{}
	}

	ports := make([]int, 0, 200)
	for i := 1; i <= 200; i++ {
		ports = append(ports, i)
	}
	st := scanstate.New("full", "engine/test")
	seedAsset(st, "127.0.0.1")
	tier := Tier{PPS: 1e9, Burst: 100000, Workers: workers, BackoffWindow: 500}
	if err := Run(context.Background(), st, capabilities.Capabilities{}, Options{Tier: tier, Ports: ports}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := atomic.LoadInt32(&peak); got > workers {
		t.Fatalf("peak concurrent probes = %d, want <= %d (worker-pool bound regressed)", got, workers)
	}
	if got := atomic.LoadInt32(&peak); got == 0 {
		t.Fatal("no probes ran — the test did not exercise the pool")
	}
}

// oneWorker probes the work items strictly one after another, so a test decides
// exactly which probe an interruption hits.
var oneWorker = Tier{PPS: 1e9, Burst: 100000, Workers: 1, BackoffWindow: 500}

// gapOf returns the port_scan evidence of one asset as "status/reason", or "".
func gapOf(t *testing.T, st *scanstate.ScanState, id string) string {
	t.Helper()
	for _, a := range st.Assets() {
		if a.ExternalID != id {
			continue
		}
		ev := existingEvidence(&a)
		status, ok := ev["port_scan"]
		reason, hasReason := ev["port_scan_reason"]
		if ok != hasReason {
			t.Fatalf("%s: port_scan and its reason must come together: %v", id, ev)
		}
		if !ok {
			return ""
		}
		return status + "/" + reason
	}
	t.Fatalf("no asset %s", id)
	return ""
}

// TestInterruptedRunMarksGaps cuts the stage in the second probe of the second
// asset: the first asset was completed, the second partly probed, the third never
// reached. Absent evidence means "scanned", so the last two must say otherwise.
func TestInterruptedRunMarksGaps(t *testing.T) {
	const a, b, c, skipped = "ip:192.0.2.1", "ip:192.0.2.2", "ip:192.0.2.3", "ip:192.0.2.4"
	for _, tc := range []struct {
		name      string
		open      map[int]bool // ports answering open; the rest refuse
		cut       probeOutcome // what the interrupted probe returns
		services  int          // services recorded on the partly probed asset
		note      string       // earlier not_scanned reason on every asset
		wantReach string       // never-reached asset
	}{
		{name: "with an open port", open: map[int]bool{22: true}, cut: outcomeError, services: 1, wantReach: "not_scanned/failed"},
		{name: "without an open port", cut: outcomeTimeout, wantReach: "not_scanned/failed"},
		{name: "open port found while being cut", cut: outcomeOpen, services: 1, wantReach: "not_scanned/failed"},
		{name: "earlier note", cut: outcomeError, note: "not_due", wantReach: "not_scanned/failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			swapProbe(t, func(_ context.Context, host string, port int, _ Tier) (probeOutcome, bannerResult) {
				if host == "192.0.2.3" {
					t.Error("an asset was probed after the interruption")
				}
				if host == "192.0.2.2" && port == 80 {
					cancel()
					return tc.cut, bannerResult{}
				}
				if tc.open[port] {
					return outcomeOpen, bannerResult{}
				}
				return outcomeRefused, bannerResult{}
			})
			st := scanstate.New("full", "engine/test")
			for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
				seedAsset(st, ip)
				if tc.note != "" {
					markNotScanned(st, "ip:"+ip, tc.note)
				}
			}
			st.SetPortTarget(skipped, "", "foreign_range")
			if err := Run(ctx, st, capabilities.Capabilities{}, Options{Tier: oneWorker, Ports: []int{22, 80, 443}}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			for id, want := range map[string]string{
				a: "", b: "partial/failed", c: tc.wantReach, skipped: "not_scanned/foreign_range",
			} {
				if got := gapOf(t, st, id); got != want {
					t.Errorf("%s: port_scan = %q, want %q", id, got, want)
				}
			}
			if got := len(st.Assets()[1].Services); got != tc.services {
				t.Errorf("partly probed asset has %d services, want %d", got, tc.services)
			}
			if st.Assets()[2].Classification.Evidence["l2_segment"] != "routed" {
				t.Error("the marker replaced other evidence")
			}
		})
	}
}

// TestInterruptedInLastProbe: every item ran, but the last one was cut short, so
// its port is unknown and the asset is not complete.
func TestInterruptedInLastProbe(t *testing.T) {
	for _, tc := range []struct {
		ports []int
		want  string
	}{{[]int{22, 80}, "partial/failed"}, {[]int{80}, "not_scanned/failed"}} {
		ctx, cancel := context.WithCancel(context.Background())
		swapProbe(t, func(_ context.Context, _ string, port int, _ Tier) (probeOutcome, bannerResult) {
			if port == 80 {
				cancel()
				return outcomeError, bannerResult{}
			}
			return outcomeRefused, bannerResult{}
		})
		st := scanstate.New("full", "engine/test")
		seedAsset(st, "192.0.2.1")
		if err := Run(ctx, st, capabilities.Capabilities{}, Options{Tier: oneWorker, Ports: tc.ports}); err != nil {
			t.Fatal(err)
		}
		if got := gapOf(t, st, "ip:192.0.2.1"); got != tc.want {
			t.Errorf("ports %v: port_scan = %q, want %q", tc.ports, got, tc.want)
		}
		cancel()
	}
}

// TestRateLimiterEndsRunEarly: the limiter refuses a wait that would pass the
// deadline, which ends the stage while the context is still alive.
func TestRateLimiterEndsRunEarly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	swapProbe(t, openOn(22))
	tier := oneWorker
	tier.PPS, tier.Burst = 1e-6, 1
	st := scanstate.New("full", "engine/test")
	seedAsset(st, "192.0.2.1")
	seedAsset(st, "192.0.2.2")
	if err := Run(ctx, st, capabilities.Capabilities{}, Options{Tier: tier, Ports: []int{22, 80}}); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatal("precondition: the context must still be alive")
	}
	if got := gapOf(t, st, "ip:192.0.2.1"); got != "partial/failed" {
		t.Errorf("partly probed: port_scan = %q", got)
	}
	if got := gapOf(t, st, "ip:192.0.2.2"); got != "not_scanned/failed" {
		t.Errorf("never reached: port_scan = %q", got)
	}
}

// TestInterruptedSecondRunKeepsEarlierResult: ports from an earlier scan stay
// recorded, so a second scan cut before its first probe leaves "partial".
func TestInterruptedSecondRunKeepsEarlierResult(t *testing.T) {
	swapProbe(t, openOn(22))
	st := scanstate.New("full", "engine/test")
	seedAsset(st, "192.0.2.1")
	opts := Options{Tier: oneWorker, Ports: []int{22}}
	if err := Run(context.Background(), st, capabilities.Capabilities{}, opts); err != nil {
		t.Fatal(err)
	}
	if got := gapOf(t, st, "ip:192.0.2.1"); got != "" {
		t.Fatalf("completed run: port_scan = %q", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, st, capabilities.Capabilities{}, opts); err != nil {
		t.Fatal(err)
	}
	if got := gapOf(t, st, "ip:192.0.2.1"); got != "partial/failed" {
		t.Errorf("port_scan = %q, want partial/failed", got)
	}
}
