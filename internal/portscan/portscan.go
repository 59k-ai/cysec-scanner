// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package portscan is the pipeline's port-scan stage (PORT-01/PORT-02/PORT-04/
// PORT-05). It reads the live hosts the discovery stage recorded in the shared
// accumulator, connect-probes a curated set of TCP ports over an unprivileged
// dial (no raw socket, no CGO), grabs a bounded plaintext banner on each open
// port, classifies the host, and MERGES services plus a refined classification
// back into the same AssetItem the discovery stage populated.
//
// Load shaping (PORT-02, D-04): every connect passes a SINGLE scan-wide token
// bucket (one shared rate.Limiter, never per host) before acquiring a bounded
// worker-pool slot — the semaphore caps in-flight sockets, the limiter caps the
// packets-per-second rate, and both are required. Each probe reports a graded
// outcome (open/refused/timeout/error) into one shared sliding window that the
// adaptive-backoff hook reads (D-05), so a later plan fills the throttle-down
// logic in timing.go without re-touching this orchestrator.
//
// Provenance (D-08): every value this stage writes is low-confidence and
// source-labeled in the classification evidence map, so a later higher-fidelity
// stage can override it. The compliance verdict itself is never decided here.
//
// The pipeline control-flow package and its StageFunc signature are untouched
// (D-12): the stage is a closure built in main.go that captures the accumulator.
package portscan

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/time/rate"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/oui"
	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/internal/scope"
)

// Options carries the resolved per-scan settings: the timing tier (load budget)
// and the set of TCP ports to probe per host.
type Options struct {
	Tier  Tier
	Ports []int
	// InScope reports whether the scan scope guard approved an address. The
	// engine always sets it: an earlier stage may have been replaced or may have
	// rewritten an asset's address, so the stage checks again before it connects.
	// nil (tests of this package only) means every asset address is approved.
	InScope func(netip.Addr) bool
	// Dial opens the connections; nil means net.Dialer. For tests that need the
	// addresses.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// probe is the injectable connect-probe seam, mirroring discovery's sweep seam so
// tests can drive graded outcomes and banners without real packets. It returns a
// graded outcome and (on an open port) the captured banner.
var probe = dialProbe

// adjustRate is the injectable adaptive-backoff call site. The default delegates
// to the tier's Adjust hook; a test swaps it to observe that Run feeds the window
// and invokes the hook, and a later plan fills Tier.Adjust without touching Run.
var adjustRate = func(t Tier, l *rate.Limiter, w *outcomeWindow) { t.Adjust(l, w) }

// openPort is one open port on a host, carrying the banner captured from it.
type openPort struct {
	port   int
	banner bannerResult
}

// workItem is one (asset, host, port) probe target.
type workItem struct {
	assetID string
	host    string
	port    int
}

// Run executes the port stage over the accumulator's discovered assets. It
// returns nil on an empty asset set (no work, no mutation, no hang) so a
// fully-degraded run still yields a complete, strict-valid payload. Each open
// port becomes exactly one ServiceItem under its asset, emitted in ascending port
// order, and a merged classification is written back under the accumulator lock.
// An asset the stage does not probe (no address, outside the scope, or skipped by
// its port target) carries the reason in its evidence. When ctx ends the stage
// early Run still returns nil, and every asset it did not finish is marked
// port_scan partial or not_scanned.
func Run(ctx context.Context, st *scanstate.ScanState, caps capabilities.Capabilities, opts Options) error {
	_ = caps // capabilities reserved for later privileged probe paths

	assets := st.Assets()
	if len(assets) == 0 {
		return nil
	}

	// Build the flat (asset,host,port) work list from each asset's IP × ports.
	var items []workItem
	for _, a := range assets {
		host, skipReason := Target(st, a, opts.InScope)
		if skipReason != "" {
			markNotScanned(st, a.ExternalID, skipReason)
			continue
		}
		for _, p := range opts.Ports {
			items = append(items, workItem{assetID: a.ExternalID, host: host, port: p})
		}
	}
	if len(items) == 0 {
		return nil
	}

	probe := probe
	if opts.Dial != nil {
		probe = func(ctx context.Context, host string, port int, tier Tier) (probeOutcome, bannerResult) {
			return probeWith(ctx, opts.Dial, host, port, tier)
		}
	}

	// One shared token bucket (scan-wide PPS ceiling, D-04), one bounded worker
	// pool (in-flight socket cap), and one shared outcome window the backoff hook
	// reads. The semaphore alone is not a rate cap, so both gates are present.
	limiter := rate.NewLimiter(rate.Limit(opts.Tier.PPS), opts.Tier.Burst)
	sem := make(chan struct{}, opts.Tier.Workers)
	window := newOutcomeWindow(opts.Tier.BackoffWindow)

	var wg sync.WaitGroup
	var mu sync.Mutex
	openByAsset := map[string][]openPort{}

	// Per-asset remaining work-item counts drive live finalization (D-02): as soon
	// as the last item of an asset completes, that asset's services are merged so
	// its host row updates mid-stage instead of only after wg.Wait(). finalized
	// guards finalize-once; both are guarded by mu. The per-asset result is the
	// same either way (finalizeAsset sorts), so the payload is unchanged.
	remaining := map[string]int{}
	for _, it := range items {
		remaining[it.assetID]++
	}
	// totals is the read-only copy; probed counts the probes that completed, which
	// one cut short by the end of ctx did not (guarded by mu).
	totals := maps.Clone(remaining)
	probed := map[string]int{}
	finalized := map[string]bool{}
	var done atomic.Int64
	total := len(items)

	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		// Gate every connect on the scan-wide PPS ceiling BEFORE taking a worker
		// slot (D-04): the limiter is the rate, the pool is the fd bound.
		if err := limiter.Wait(ctx); err != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(it workItem) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			outcome, banner := probe(ctx, it.host, it.port, opts.Tier)
			cut := interrupted(ctx)
			mu.Lock()
			window.record(outcome)
			if !cut {
				probed[it.assetID]++
			}
			if outcome == outcomeOpen {
				openByAsset[it.assetID] = append(openByAsset[it.assetID], openPort{port: it.port, banner: banner})
			}
			// Drive the adaptive-backoff hook on the live limiter under the same
			// lock that guards the window (no-op this phase).
			adjustRate(opts.Tier, limiter, window)
			remaining[it.assetID]--
			var ready []openPort
			finalizeNow, completed := false, 0
			if remaining[it.assetID] == 0 && !finalized[it.assetID] {
				finalized[it.assetID] = true
				finalizeNow = true
				completed = probed[it.assetID]
				ready = append([]openPort(nil), openByAsset[it.assetID]...)
			}
			mu.Unlock()

			// Observer-facing calls happen outside mu (T-13-19): finalizeAsset
			// enters the accumulator lock and notifies the observer.
			if finalizeNow {
				finalizeAsset(st, it.assetID, ready, completed, totals[it.assetID])
			}
			st.ReportProgress("port", int(done.Add(1)), total)
		}(it)
	}
	wg.Wait()

	// Anything not finalized live (the stage was cut off with items unrun) is
	// committed with what was gathered, in deterministic order, exactly once — the
	// partial payload keeps its port data. That includes assets with no open port
	// and assets never reached: they must not read as scanned.
	var pending []string
	for id := range totals {
		if !finalized[id] {
			pending = append(pending, id)
		}
	}
	sort.Strings(pending)
	for _, id := range pending {
		finalized[id] = true
		finalizeAsset(st, id, openByAsset[id], probed[id], totals[id])
	}
	return nil
}

// Target returns the address to connect to for one asset, or the
// port_scan_reason why it must not be scanned.
//
// The port target wins over the asset's address. It may lie outside the approved
// scope, because an engine stage sets it for a host it saw on the link itself
// (scanstate.SetPortTarget), but never in public address space the guard did not
// approve. An asset's own address has to be in scope.
func Target(st *scanstate.ScanState, a payload.AssetItem, inScope func(netip.Addr) bool) (host, skipReason string) {
	dial, skip := st.PortTarget(a.ExternalID)
	if skip != "" {
		return "", skip
	}
	if dial == "" {
		if a.IPAddress == nil || *a.IPAddress == "" {
			return "", payload.PortScanReasonNoAddress
		}
		if inScope == nil {
			return *a.IPAddress, ""
		}
	}
	text := dial
	if text == "" {
		text = *a.IPAddress
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return "", payload.PortScanReasonNoAddress
	}
	addr = addr.Unmap()
	switch {
	case inScope != nil && inScope(addr):
	case !scope.IsPrivate(addr):
		return "", payload.PortScanReasonPublicAddress
	case dial == "":
		return "", payload.PortScanReasonForeignRange
	}
	return addr.String(), ""
}

// markNotScanned records on the asset that the stage left it out, and why.
func markNotScanned(st *scanstate.ScanState, externalID, reason string) {
	st.UpdateAsset(externalID, func(a *payload.AssetItem) {
		setGap(a, payload.PortScanNotScanned, reason)
	})
}

// MarkUnreached records on every asset without a port_scan note that it was not
// scanned. It is for a run that was interrupted before the port stage started:
// an asset without the note reads as scanned.
func MarkUnreached(st *scanstate.ScanState) {
	st.UpdateAssets(func(a *payload.AssetItem) bool {
		if gapStatus(a) != "" {
			return false
		}
		setInterrupted(a, false)
		return true
	})
}

// gapStatus returns the asset's port_scan value, "" when it has none.
func gapStatus(a *payload.AssetItem) string {
	if a.Classification == nil {
		return ""
	}
	return a.Classification.Evidence[payload.EvidencePortScan]
}

// setInterrupted notes that the scan of a was cut off. reached says that at
// least one of its ports was probed. Ports or a partial scan recorded earlier
// also make it partial: "not scanned" next to a list of services would be wrong.
func setInterrupted(a *payload.AssetItem, reached bool) {
	status := payload.PortScanNotScanned
	if reached || gapStatus(a) == payload.PortScanPartial || len(a.Services) > 0 {
		status = payload.PortScanPartial
	}
	setGap(a, status, payload.PortScanReasonFailed)
}

// setGap writes the port_scan note, creating the classification if needed. It
// replaces the classification, because snapshots share it.
func setGap(a *payload.AssetItem, status, reason string) {
	c := scanstate.CopyClassification(a.Classification)
	if c == nil {
		c = &payload.ClassificationEvidence{AssetType: assetTypeUnknown, SecurityFlags: []string{}}
		if a.AssetType != "" {
			c.AssetType = a.AssetType
		}
	}
	if c.Evidence == nil {
		c.Evidence = map[string]string{}
	}
	c.Evidence[payload.EvidencePortScan] = status
	c.Evidence[payload.EvidencePortScanReason] = reason
	a.Classification = c
}

// finalizeAsset hands one asset's open ports, as probed by this stage, to the
// shared merge (see mergeOpenPorts) and settles its port_scan note. probed and
// total count its probes: when all of them completed, a note left by an earlier
// stage or run is removed; otherwise the scan was cut off and the note says so.
// A completed asset without an open port or a note does not change, and the
// observer hears nothing.
func finalizeAsset(st *scanstate.ScanState, externalID string, ports []openPort, probed, total int) {
	found := make([]Found, 0, len(ports))
	for _, op := range ports {
		found = append(found, Found{
			Service: payload.ServiceItem{Port: op.port, TLSVersion: op.banner.TLSVersion},
			Banner:  op.banner.Text,
		})
	}
	if probed > 0 {
		st.SetPortScanned(externalID)
	}
	_, _ = st.UpdateAssetBanners(externalID, func(a *payload.AssetItem, banners map[int]string) error {
		complete := probed == total
		noted := gapStatus(a) != ""
		if complete && len(found) == 0 && !noted {
			return errUnchanged
		}
		if len(found) > 0 {
			mergeOpenPorts(a, banners, found)
		}
		switch {
		case !complete:
			setInterrupted(a, probed > 0 || len(found) > 0)
		case noted:
			a.Classification = scanstate.CopyClassification(a.Classification)
			delete(a.Classification.Evidence, payload.EvidencePortScan)
			delete(a.Classification.Evidence, payload.EvidencePortScanReason)
		}
		return nil
	})
}

// interrupted reports whether ctx has ended. The deadline is compared too,
// because a dial can hit it a moment before the context reports it.
func interrupted(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// errUnchanged tells the accumulator that an update changed nothing.
var errUnchanged = errors.New("portscan: asset unchanged")

// aggregateHints reduces the per-port banner hints to a single product hint and a
// single OS cue by ascending-port precedence: the lowest-numbered open port that
// supplies a non-empty hint wins for each, independently. The result is fully
// deterministic for a given open-port set (D-10).
func aggregateHints(openPorts []int, hint func(port int) (productHint, osCue string)) (productHint, osCue string) {
	sorted := append([]int(nil), openPorts...)
	sort.Ints(sorted)
	for _, p := range sorted {
		ph, oc := hint(p)
		if productHint == "" && ph != "" {
			productHint = ph
		}
		if osCue == "" && oc != "" {
			osCue = oc
		}
		if productHint != "" && osCue != "" {
			break
		}
	}
	return productHint, osCue
}

// serviceIdentityProvenance emits the D-08 source/confidence labels for every
// service that carries a parsed product or service version. A service whose
// identity names its own source is left out: it is not our parse. This is the
// single place the port stage labels a Phase-4 product/version value (low confidence,
// source "port-banner-v1") — written onto the classification evidence map, never
// a new wire field. It returns an empty map when nothing parsed, which is the
// reality until the banner parser is filled in a later plan.
func serviceIdentityProvenance(services []payload.ServiceItem) map[string]string {
	out := map[string]string{}
	for _, s := range services {
		if (s.Product == nil && s.ServiceVersion == nil) || namesSource(s) {
			continue
		}
		port := strconv.Itoa(s.Port)
		out["service_identity_source:"+port] = classifySource
		out["service_identity_confidence:"+port] = "low"
	}
	return out
}

// dialProbe is the default connect probe: it dials with the tier's connect
// deadline and, on success, grabs a bounded banner; on a dial error it grades the
// failure and never grabs a banner. It never raises — every error path returns a
// graded outcome. The host is one of our own scope-enumerated addresses passed as
// a discrete argument (no shell), so there is no injection surface.
func dialProbe(ctx context.Context, host string, port int, tier Tier) (probeOutcome, bannerResult) {
	d := net.Dialer{Timeout: tier.ConnectTimeout}
	return probeWith(ctx, d.DialContext, host, port, tier)
}

func probeWith(ctx context.Context, dial func(ctx context.Context, network, address string) (net.Conn, error), host string, port int, tier Tier) (probeOutcome, bannerResult) {
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return classifyDialError(err), bannerResult{}
	}
	defer conn.Close()
	return outcomeOpen, grabBanner(ctx, conn, host, port, tier)
}

// wsaeconnrefused is the winsock error code (WSAECONNREFUSED, 10061) a refused
// connect surfaces on Windows. The Go stdlib's syscall.ECONNREFUSED is a
// separate invented constant there and Errno.Is does not bridge the two, so a
// genuine Windows RST must be matched on the raw errno explicitly.
const wsaeconnrefused = syscall.Errno(10061)

// isConnRefused reports whether a dial error is a refused connection on any
// platform: errors.Is handles the POSIX ECONNREFUSED chain, and a direct errno
// comparison catches the Windows winsock code (WSAECONNREFUSED, 10061) that
// errors.Is does not map. The errno comparison is a plain integer check that
// compiles and runs on every platform, so the Windows path is testable on Linux.
func isConnRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == wsaeconnrefused
}

// classifyDialError grades a dial failure so the backoff can tell a healthy
// network from a stressed one: a fast RST (refused — POSIX ECONNREFUSED or
// Windows WSAECONNREFUSED, matched via isConnRefused) is a reachable closed
// port, a timeout (deadline or net.Error timeout) is filtered/ambiguous, and
// anything else is the genuine-stress bucket.
func classifyDialError(err error) probeOutcome {
	if err == nil {
		return outcomeOpen
	}
	if isConnRefused(err) {
		return outcomeRefused
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return outcomeTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return outcomeTimeout
	}
	return outcomeError
}

// vendorFor resolves the OUI vendor for an asset MAC, or nil when none.
func vendorFor(mac *string) *string {
	if mac == nil || *mac == "" {
		return nil
	}
	return oui.LookupVendor(*mac)
}

// existingEvidence returns a copy of the asset's current classification evidence
// (nil-safe), so the classifier can read discovery's signals without aliasing.
func existingEvidence(a *payload.AssetItem) map[string]string {
	if a.Classification == nil || a.Classification.Evidence == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(a.Classification.Evidence))
	for k, v := range a.Classification.Evidence {
		out[k] = v
	}
	return out
}
