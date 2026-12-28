// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package scanner is the public, importable entry point to the read-only scan
// engine. A consumer drives the whole pipeline in-process via Run with a typed
// Config, stage registration (DefaultStages / Config.ExtraStages), and context
// cancellation — with no proprietary knowledge (LIB-02/LIB-03).
//
// The surface is deliberately minimal (D-02): only Run, Config, Stage,
// DefaultStages, the ScanContext facade, and the ProgressSink alias are
// exported; the scanning stage bodies stay internal and run only via Run. The
// engine opens no inbound/listening socket — progress leaves only through the
// in-process ProgressSink callback (LIB-06).
package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/59k-ai/cysec-scanner/internal/capabilities"
	"github.com/59k-ai/cysec-scanner/internal/fingerprint"
	"github.com/59k-ai/cysec-scanner/internal/l2"
	"github.com/59k-ai/cysec-scanner/internal/netutil"
	"github.com/59k-ai/cysec-scanner/internal/portscan"
	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
)

// ProgressSink is the public progress callback (D-07). It aliases
// progress.ProgressSink so the locked Run signature reads in-package AND the
// identifier scanner.ProgressSink resolves for external consumers.
type ProgressSink = progress.ProgressSink

// collectorVersion stamps the payload's collector_version field for this engine.
const collectorVersion = "cysec-scanner-engine/0.0.0"

// fullPayloadType is the payload_type for a complete assessment run ("full" is a
// valid PayloadType enum member).
const fullPayloadType = "full"

// Config carries the typed, proprietary-agnostic knobs for a scan run. It names,
// sees, and carries no auth field of any kind (D-05): a stage that needs its own
// secret source captures it in a closure and is appended via ExtraStages.
type Config struct {
	// CIDRs is the scan scope; empty means auto-detect the local subnet.
	CIDRs []string
	// Timing is the scan timing-tier name ("polite"/"normal"/"aggressive"); empty
	// or unrecognized resolves to the safe polite tier.
	Timing string
	// Ports is the explicit TCP port set to probe; empty uses the curated default.
	Ports []int
	// ProbeFragile enables intrusive probing of fragile devices otherwise skipped.
	ProbeFragile bool
	// Replace swaps built-in stages for the consumer's own; a nil field keeps the
	// built-in stage, so the zero value changes nothing. The scope guard runs
	// first either way.
	Replace StageReplacements
	// ExtraStages run AFTER the three built-in default stages, in declared slice
	// order (D-06). The built-in defaults always run first.
	ExtraStages []Stage
	// DetailedEvents opts in to the detailed progress stream (D-05): scan_start,
	// stage_progress, host, log, agent_done and scan_end are emitted alongside
	// the legacy lifecycle events. Off by default so legacy consumers see a
	// byte-identical stream; the payload is never affected either way.
	DetailedEvents bool
	// AllowPublicScope is an explicit operator override that authorises
	// non-private address space in CIDRs (or in the auto-detected subnet).
	// The default false refuses such a scope with ErrScopeNotPrivate (external
	// review F4). When the override is used, Run records the authorised scope
	// in one detailed-mode warn log event. This is a scope authorisation flag,
	// not a credential: Config still carries no auth field (D-05).
	AllowPublicScope bool
	// L2 turns on L2 discovery (see L2Config); nil means off. It adds a stage
	// "l2" after the discovery stage, also after a replaced one, and records late
	// arrivals once the last stage is done. An invalid value makes Run return an
	// error that matches ErrL2Config before anything is sent.
	L2 *L2Config
}

// DefaultStages returns the three non-proprietary built-in stages (discovery,
// port, fingerprint) in order (LIB-03). The proprietary posture stage is NOT
// in the public default order; a consumer authors it against ScanContext and
// appends it via Config.ExtraStages. The returned stages carry curated default
// options; Run builds its own default closures from Config and does not call
// this — DefaultStages is the public, inspectable statement of the default order.
// Its discovery stage sweeps the scope the run's guard approved, never a fresh
// auto-detect.
func DefaultStages() []Stage {
	return []Stage{
		func(ctx context.Context, sc *ScanContext) error {
			return discoveryRun(ctx, sc.st, sc.Capabilities, sc.scope)
		},
		func(ctx context.Context, sc *ScanContext) error {
			return portRun(ctx, sc.st, sc.Capabilities, portscan.Options{
				Tier:    portscan.ResolveTier(""),
				Ports:   portscan.DefaultPortSet,
				InScope: sc.inScope,
			})
		},
		func(ctx context.Context, sc *ScanContext) error {
			return fingerprintRun(ctx, sc.st, sc.Capabilities, fingerprint.Options{})
		},
	}
}

const portStageName = "port"

// namedStage pairs a stage body with the agent name used for its progress event.
type namedStage struct {
	name string
	run  func(context.Context) error
}

// Run drives the staged scan to completion and returns the accumulated,
// Normalize()d payload. It detects runtime capabilities once (ENG-06), assembles
// the three built-in default stages against the internal accumulator directly
// (D-02), or their Config.Replace replacements, appends Config.ExtraStages
// wrapped against the public ScanContext facade in declared order (D-06), then
// runs them under one cancelable loop:
// ctx is checked BEFORE each stage, so a ctx canceled before the first stage
// runs zero stage bodies, and a stage error short-circuits the rest
// (feed-forward). Run OWNS progress sequencing (D-08): each Event gets a
// contiguous monotonic Seq from 0 and a wall-clock TS before the sink (when
// non-nil) is invoked; the sink is a pure serializer. Sequencing is
// mutex-guarded (D-26): stamping and delivery happen under one lock, so the
// sink is never called concurrently even when stages report from many
// goroutines. Detailed kinds are opt-in via Config.DetailedEvents (D-05).
//
// Cancellation (D-06 as amended by D-25): when ctx is cancelled or its deadline
// passes, Run returns the partial accumulated, Normalize()d payload marked
// scan_status "cancelled" TOGETHER with the context error, so callers that check
// err first (and exit non-zero) are unaffected while callers that want partial
// results can keep them. Any other stage error returns the zero payload and the
// error; a completed run leaves scan_status null. An asset whose port scan was
// cut off, or never started, carries port_scan and port_scan_reason in its
// classification evidence. The signature is locked.
//
// Scope guard (external review F4): before anything else Run calls CheckScope
// and returns the zero payload and a *ScopeError (errors.Is ErrScopeNotPrivate)
// for a non-private scope unless cfg.AllowPublicScope is set; a refused run
// emits no event and runs no stage. The scope is resolved once: an
// auto-detected scope is swept as the decision's resolved prefixes, never
// re-enumerated after the check. A completed or cancelled run carries the
// accepted decision in payload.ScanScope, which v8 output never contains.
func Run(ctx context.Context, cfg Config, sink ProgressSink) (payload.Payload, error) {
	// A private copy: a stage that kept the caller's slice must not be able to
	// change the scope after the check.
	cfg.CIDRs = append([]string(nil), cfg.CIDRs...)
	decision, err := CheckScope(cfg.CIDRs, cfg.AllowPublicScope)
	if err != nil {
		return payload.Payload{}, err
	}
	var l2Options l2.Options
	if cfg.L2 != nil {
		if l2Options, err = cfg.L2.options(); err != nil {
			return payload.Payload{}, err
		}
	}
	// Discovery sweeps exactly what the guard approved. An explicit scope is
	// passed through as given (the guard checked those very tokens); an
	// auto-detected scope is the decision's resolved prefixes, so discovery
	// never re-enumerates interfaces after the check (F4 TOCTOU).
	scope := cfg.CIDRs
	if decision.AutoDetected {
		scope = append([]string{}, decision.Authorised...)
	}
	caps := capabilities.Detect()
	st := scanstate.New(fullPayloadType, collectorVersion)
	sc := &ScanContext{st: st, Capabilities: caps, scope: scope, approvedText: append([]string{}, decision.Authorised...)}
	for _, p := range decision.Authorised {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return payload.Payload{}, fmt.Errorf("scanner: approved scope entry %q: %w", p, err)
		}
		sc.approved = append(sc.approved, prefix)
	}

	ports := cfg.Ports
	if len(ports) == 0 {
		ports = portscan.DefaultPortSet
	}

	stages := []namedStage{
		{"discovery", func(ctx context.Context) error {
			return discoveryRun(ctx, st, caps, scope)
		}},
		{portStageName, func(ctx context.Context) error {
			return portRun(ctx, st, caps, portscan.Options{Tier: portscan.ResolveTier(cfg.Timing), Ports: ports, InScope: sc.inScope})
		}},
		{"fingerprint", func(ctx context.Context) error {
			return fingerprintRun(ctx, st, caps, fingerprint.Options{ProbeFragile: cfg.ProbeFragile})
		}},
	}
	for i, repl := range []Stage{cfg.Replace.Discovery, cfg.Replace.Port, cfg.Replace.Fingerprint} {
		if repl != nil {
			stages[i].run = func(ctx context.Context) error { return repl(ctx, sc) }
		}
	}
	for i := range cfg.ExtraStages {
		extra := cfg.ExtraStages[i]
		stages = append(stages, namedStage{
			name: "extra" + strconv.Itoa(i),
			run: func(ctx context.Context) error {
				return extra(ctx, sc)
			},
		})
	}

	em := newEventEmitter(sink, cfg.DetailedEvents)
	var wire *l2Run // nil when L2 discovery is off
	if cfg.L2 != nil {
		wire = newL2Run(l2Options, st, sc.approved, em)
		stages = slices.Insert(stages, 1, namedStage{l2StageName, wire.listen})
	}
	if cfg.DetailedEvents {
		names := make([]string, len(stages))
		for i, ns := range stages {
			names[i] = ns.name
		}
		em.scanStart(cfg.CIDRs, names, caps)
		if decision.OverrideUsed {
			em.log("warn", fmt.Sprintf("scope override used: authorised scope %s; non-private entries %s",
				strings.Join(decision.Authorised, ", "), strings.Join(decision.Public, ", ")))
		}
		if decision.AutoDetectFallback {
			em.log("warn", fmt.Sprintf("interfaces could not be listed, or none has a usable IPv4 network: "+
				"scope fell back to [%s], other attached networks may be missing", strings.Join(decision.Authorised, ", ")))
		}
		for _, tok := range cfg.CIDRs {
			if _, ok := netutil.ParseScopeToken(tok); !ok {
				em.log("warn", fmt.Sprintf("scope entry %q ignored: not an IPv4 network", tok))
			}
		}
		obs := observerFor(em)
		if wire != nil {
			obs = wire.observer(obs)
		}
		st.SetObserver(obs)
	}

	em.lifecycle(progress.PhaseStart, nil, 0)
	var runErr error
	portStarted := false
	if wire != nil && ctx.Err() == nil {
		wire.start(ctx)
		defer wire.stop() // also after an error or a panic
	}
	for _, ns := range stages {
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
		portStarted = portStarted || ns.name == portStageName
		name := ns.name
		em.lifecycle(progress.AgentStart, &name, 0)
		if err := ns.run(ctx); err != nil {
			runErr = err
			if cfg.DetailedEvents && !isCancel(err) {
				em.log("error", fmt.Sprintf("stage %s failed: %v", name, err))
			}
			break
		}
		if cfg.DetailedEvents {
			count := len(st.Assets())
			if wire != nil {
				count = wire.assets()
			}
			em.lifecycle(progress.AgentDone, &name, count)
		}
	}
	var coverage []payload.L2Coverage
	if wire != nil && (runErr == nil || isCancel(runErr)) {
		coverage = wire.finish(portStarted)
		if runErr == nil {
			runErr = ctx.Err() // the listener can take seconds to stop
		}
	}
	if isCancel(runErr) && !portStarted {
		// The partial payload lists hosts nobody scanned; say so on each of them.
		portscan.MarkUnreached(st)
	}
	if wire != nil {
		wire.markUnscanned()
	}
	em.lifecycle(progress.PhaseDone, nil, 0)
	if cfg.DetailedEvents {
		status := "completed"
		var errText *string
		switch {
		case runErr == nil:
		case isCancel(runErr):
			status = "cancelled"
		default:
			status = "failed"
			txt := sanitiseLogText(runErr.Error())
			errText = &txt
		}
		em.scanEnd(status, errText, len(st.Assets()))
	}
	if runErr != nil {
		if isCancel(runErr) {
			st.SetScanStatus(payload.ScanStatusCancelled)
			pl := st.Payload()
			pl.Normalize()
			pl.ScanScope = scanScopeOf(decision, coverage)
			return pl, runErr
		}
		return payload.Payload{}, runErr
	}

	pl := st.Payload()
	pl.Normalize()
	pl.ScanScope = scanScopeOf(decision, coverage)
	return pl, nil
}

// scanScopeOf copies the accepted scope decision onto the payload's in-process
// record (never marshalled into v8 output).
func scanScopeOf(d ScopeDecision, coverage []payload.L2Coverage) *payload.ScanScope {
	return &payload.ScanScope{
		AuthorisedScope:    append([]string{}, d.Authorised...),
		ScopeOverrideUsed:  d.OverrideUsed,
		AutoDetectFallback: d.AutoDetectFallback,
		L2:                 coverage,
	}
}

// isCancel reports whether err is a context cancellation or deadline.
func isCancel(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
