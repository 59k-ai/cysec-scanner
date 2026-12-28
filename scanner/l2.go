// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/59k-ai/cysec-scanner/internal/l2"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/internal/scope"
	"github.com/59k-ai/cysec-scanner/payload"
)

// ErrL2Config is matched (via errors.Is) by every refusal of a Config.L2.
var ErrL2Config = errors.New("scanner: invalid L2 discovery setting")

// L2Config turns on L2 discovery: the run also inventories the devices that can
// be seen on its own network segments but are not in the scope, among them hosts
// in other address ranges, IPv6 hosts and devices without an address.
//
// On Linux it listens for discovery protocols on every physical interface, sends
// ARP requests at a limited rate to the ranges it sees, and one ICMPv6 echo
// request to ff02::1 on each interface. That needs root or CAP_NET_RAW. Windows
// and macOS have a reduced version. What it could not do is in
// payload.ScanScope.L2 and never makes the run fail.
//
// A host outside the scope is recorded, not port-scanned, because its address
// may belong to another machine once a router is on the way. The exception is an
// IPv6 host on the same link, unless an IPv4 address is excluded.
//
// A run adds at most 4096 assets and 16384 aliases from L2 discovery, so that a
// device that invents others cannot make the result too large to send. If there
// are more, the coverage of the interface is partial with table_full.
type L2Config struct {
	// Listen (not negative) is how long the run listens before it goes on to the port stage; the
	// sweep runs in this time. It goes on listening until the run ends. Anything
	// under 120 seconds is raised to that: switches announce themselves only once
	// a minute.
	Listen time.Duration
	// ARPPerSecond limits the ARP requests, over all interfaces; 0 means 10. More
	// than 50 is refused: a switch may shut a port that sends that many.
	ARPPerSecond int
	// ExtraRanges are private IPv4 ranges, /20 or smaller, to send ARP requests to
	// besides those seen on the wire.
	ExtraRanges []string
	// ExcludePrefixes (addresses or prefixes, IPv4 and IPv6) and ExcludeMACs name
	// devices that L2 discovery must not probe and the run must not record. What
	// another stage finds of them is dropped before the port stage. A device
	// recognised as excluded only later, for want of its MAC, was already
	// port-scanned and its events were already sent; its record is removed. They do
	// not narrow the sweep: leave the addresses out of Config.CIDRs as well.
	//
	// An excluded IPv4 address says nothing about the IPv6 addresses of the device.
	// With one set, a device without a known IPv4 address is therefore recorded,
	// but not port-scanned (port_scan_reason foreign_range). It can be the excluded
	// device, so exclude its MAC as well to keep it out of the results. For a device
	// with several ports exclude every port MAC and address.
	ExcludePrefixes []string
	ExcludeMACs     []string
}

const (
	minL2Listen      = 120 * time.Second
	defaultL2ARPRate = 10
	maxL2ARPRate     = 50
	minL2RangeBits   = 20
	l2StageName      = "l2"
	evidenceL2Only   = "l2_only" // as internal/l2 writes it
)

// l2ProgressEvery is how often the listening time is reported; a package var for
// the tests.
var l2ProgressEvery = time.Second

// options checks c and returns it in the form internal/l2 takes.
func (c *L2Config) options() (l2.Options, error) {
	o := l2.Options{Listen: max(c.Listen, minL2Listen), ARPPerSecond: c.ARPPerSecond, ExcludeMACs: slices.Clone(c.ExcludeMACs)}
	if c.Listen < 0 {
		return o, fmt.Errorf("%w: listening time %s is negative", ErrL2Config, c.Listen)
	}
	if c.ARPPerSecond < 0 || c.ARPPerSecond > maxL2ARPRate {
		return o, fmt.Errorf("%w: %d ARP requests per second, the most is %d", ErrL2Config, c.ARPPerSecond, maxL2ARPRate)
	}
	if o.ARPPerSecond == 0 {
		o.ARPPerSecond = defaultL2ARPRate
	}
	for _, s := range c.ExtraRanges {
		p, class := scope.Classify(s)
		if class != scope.Private || !p.Addr().Is4() || p.Addr().IsLoopback() || p.Bits() < minL2RangeBits {
			return o, fmt.Errorf("%w: extra range %q is not a private IPv4 range of /%d or smaller", ErrL2Config, s, minL2RangeBits)
		}
		o.ExtraRanges = append(o.ExtraRanges, p)
	}
	for _, s := range c.ExcludePrefixes {
		p, class := scope.Classify(s)
		if class == scope.Invalid {
			return o, fmt.Errorf("%w: excluded address %q cannot be read", ErrL2Config, s)
		}
		if err := l2.CheckPrefix(p); err != nil {
			return o, fmt.Errorf("%w: excluded address %q: %w", ErrL2Config, s, err)
		}
		o.ExcludePrefixes = append(o.ExcludePrefixes, p)
	}
	for _, s := range c.ExcludeMACs {
		if err := l2.CheckMAC(s); err != nil {
			return o, fmt.Errorf("%w: excluded MAC %q: %w", ErrL2Config, s, err)
		}
	}
	return o, nil
}

// l2Session is what a run needs of an *l2.Session.
type l2Session interface {
	WaitWindow(context.Context)
	Stop() []l2.Coverage
	OwnMACs() map[string]bool
}

// startL2 starts the listener; a package var so that tests can put their own
// sightings into the table and no socket is opened.
var startL2 = func(ctx context.Context, o l2.Options, t *l2.Table) l2Session { return l2.Start(ctx, o, t) }

// l2Run is the L2 discovery of one run.
type l2Run struct {
	opts    l2.Options
	exclude l2.Exclusion
	st      *scanstate.ScanState
	scope   []netip.Prefix
	table   *l2.Table
	session l2Session // nil until start
	started time.Time

	// What the merges have added, and the interfaces with more than the limit.
	newAssets, newAliases int
	full                  map[string]bool

	// While an asset without a MAC may still turn out to be an excluded device,
	// its events are held back.
	mu      sync.Mutex
	holding bool
	held    map[string]bool // external_ids
	em      *eventEmitter
}

func newL2Run(o l2.Options, st *scanstate.ScanState, approved []netip.Prefix, em *eventEmitter) *l2Run {
	r := &l2Run{opts: o, exclude: l2.NewExclusion(o), st: st, scope: approved, table: l2.NewTable(), held: map[string]bool{}, full: map[string]bool{}, em: em}
	r.holding = r.exclude.HasMACs()
	st.SetExclude(r.exclude.Asset)
	return r
}

// observer keeps what is or may be an excluded device out of obs.
func (r *l2Run) observer(obs *scanstate.Observer) *scanstate.Observer {
	seen, asset := obs.OnHostSeen, obs.OnAsset
	obs.OnHostSeen = func(ip string) {
		// The event says only that the address answered, before its MAC is known.
		// The asset follows with an event of its own.
		if a, err := netip.ParseAddr(ip); !r.exclude.HasMACs() && (err != nil || !r.exclude.Addr(a)) {
			seen(ip)
		}
	}
	obs.OnAsset = func(a payload.AssetItem) {
		r.mu.Lock()
		hold := r.holding && a.MACAddress == nil
		if hold {
			r.held[a.ExternalID] = true
		}
		r.mu.Unlock()
		if !hold {
			asset(a)
		}
	}
	return obs
}

// assets counts the assets that are known not to be excluded.
func (r *l2Run) assets() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, a := range r.st.Assets() {
		if a.MACAddress != nil || !r.held[a.ExternalID] {
			n++
		}
	}
	return n
}

func (r *l2Run) start(ctx context.Context) {
	r.started = time.Now()
	r.session = startL2(ctx, r.opts, r.table)
}

// stop ends the listener, if it runs. It can be called again.
func (r *l2Run) stop() []l2.Coverage {
	if r.session == nil {
		return nil
	}
	return r.session.Stop()
}

// listen is the l2 stage: it waits until the listening time is over and records
// what was heard, so that the port stage scans it.
func (r *l2Run) listen(ctx context.Context) error {
	total := int(r.opts.Listen / time.Second)
	report := func() {
		r.st.ReportProgress(l2StageName, min(int(time.Since(r.started)/time.Second), total), total)
	}
	ended := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(l2ProgressEvery)
		defer tick.Stop()
		for {
			report()
			select {
			case <-ended:
				return
			case <-tick.C:
			}
		}
	})
	func() {
		defer wg.Wait()
		defer close(ended)
		r.session.WaitWindow(ctx)
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	report() // less than the total if no interface could be listened on
	r.merge(false)
	return nil
}

// finish stops the listener and records what the run had not recorded yet. late
// means that the port stage is over, or was started.
func (r *l2Run) finish(late bool) []payload.L2Coverage {
	heard := r.stop()
	if r.session != nil {
		r.merge(late)
	}
	coverage := []payload.L2Coverage{}
	excluded, limit, queued := 0, 0, 0
	for _, c := range heard {
		if r.full[c.Interface] {
			c = c.TableFull()
		}
		coverage = append(coverage, payload.L2Coverage{Interface: c.Interface, Level: c.Level, Reason: c.Reason, RandomisedMACs: c.RandomisedMACs})
		if c.Level != "full" {
			r.em.log("warn", fmt.Sprintf("L2 discovery on %q is %s: %s", c.Interface, c.Level, c.Reason))
		}
		excluded += c.UnaskedExcluded
		limit += c.UnaskedLimit
		queued += c.UnaskedQueued
	}
	if excluded+limit+queued > 0 {
		r.em.log("warn", fmt.Sprintf("L2 discovery did not ask some IPv6 neighbours whether they are still there: "+
			"%d because of an exclusion, %d because of the limit of a run, %d because the run ended first", excluded, limit, queued))
	}
	return coverage
}

// merge removes the excluded devices and applies what the table says.
func (r *l2Run) merge(late bool) {
	r.st.RemoveAssets(r.exclude.HeldBy(r.table, r.st.Assets()))
	r.release()
	excluded := map[string]bool{}
	for _, mac := range r.opts.ExcludeMACs {
		excluded[mac] = true
	}
	additions := map[string]payload.AssetItem{}
	changes, full := l2.Merge(r.table, l2.MergeInput{
		Scope: r.scope, Assets: r.st.Assets(), OwnMACs: r.session.OwnMACs(),
		ExcludeMACs: excluded, ExcludePrefixes: r.opts.ExcludePrefixes, Late: late,
		NewAssets: r.newAssets, NewAliases: r.newAliases,
	})
	for _, iface := range full {
		r.full[iface] = true
	}
	for _, c := range changes {
		r.newAliases += len(c.Asset.NetworkAliases)
		if c.Existing != "" {
			additions[c.Existing] = c.Asset
			continue
		}
		r.newAssets++
		// Before the asset, so that no one sees it without.
		r.st.SetPortTarget(c.Asset.ExternalID, c.DialAddr, c.SkipReason)
		r.st.AddAsset(c.Asset) // Merge makes no duplicates
	}
	r.st.UpdateAssets(func(a *payload.AssetItem) bool {
		add, found := additions[a.ExternalID]
		if found {
			enrich(a, add)
		}
		return found
	})
}

// release sends the events that were held back.
func (r *l2Run) release() {
	r.mu.Lock()
	held := r.held
	r.holding, r.held = false, nil
	r.mu.Unlock()
	if len(held) == 0 {
		return
	}
	for _, a := range r.st.Assets() {
		if held[a.ExternalID] && a.IPAddress != nil && *a.IPAddress != "" {
			r.em.host(hostSummaryFromAsset(a))
		}
	}
}

// enrich adds the aliases and evidence of add to a. The evidence is a new map:
// snapshots of the asset share the old one.
func enrich(a *payload.AssetItem, add payload.AssetItem) {
	a.NetworkAliases = append(slices.Clip(a.NetworkAliases), add.NetworkAliases...)
	if add.Classification == nil {
		return
	}
	c := evidenceOf(a)
	for k, v := range add.Classification.Evidence {
		c.Evidence[k] = v
	}
	a.Classification = c
}

// evidenceOf returns a copy of the classification of a that has an evidence map.
func evidenceOf(a *payload.AssetItem) *payload.ClassificationEvidence {
	c := scanstate.CopyClassification(a.Classification)
	if c == nil {
		c = &payload.ClassificationEvidence{AssetType: "unknown", SecurityFlags: []string{}}
	}
	if c.Evidence == nil {
		c.Evidence = map[string]string{}
	}
	return c
}

// markUnscanned says on each host that only L2 discovery gave an address to
// connect to whether its port scan ran. One that no port stage reported on was
// not scanned: a replaced stage may not know such hosts.
func (r *l2Run) markUnscanned() {
	scanned := map[string]bool{} // only the assets with such an address
	for _, a := range r.st.Assets() {
		if dial, _ := r.st.PortTarget(a.ExternalID); dial != "" {
			scanned[a.ExternalID] = r.st.PortScanned(a.ExternalID)
		}
	}
	r.st.UpdateAssets(func(a *payload.AssetItem) bool {
		ran, ours := scanned[a.ExternalID]
		if !ours {
			return false
		}
		c := evidenceOf(a)
		state, only := c.Evidence[payload.EvidencePortScan], c.Evidence[evidenceL2Only]
		if ran || len(a.Services) > 0 || state == payload.PortScanPartial {
			delete(c.Evidence, evidenceL2Only)
		} else {
			c.Evidence[evidenceL2Only] = "true"
			if state == "" {
				c.Evidence[payload.EvidencePortScan] = payload.PortScanNotScanned
				c.Evidence[payload.EvidencePortScanReason] = payload.PortScanReasonFailed
			}
		}
		if c.Evidence[evidenceL2Only] == only && c.Evidence[payload.EvidencePortScan] == state {
			return false
		}
		a.Classification = c
		return true
	})
}
