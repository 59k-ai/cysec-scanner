// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net"
	"sort"
	"sync"

	"golang.org/x/time/rate"

	"github.com/59k-ai/cysec-scanner/internal/portscan"
)

// Banner is the text one service sent when it was read.
type Banner struct {
	// Port is the TCP port that was read.
	Port int
	// Text is the status line and headers, cleaned and cut as the port stage
	// cleans and cuts its own banners.
	Text string
}

// bannerTier is the timing tier ReadHTTPBanners keeps to: the polite one.
var bannerTier = portscan.ResolveTier("polite")

// httpDial opens the outbound connection for one read. Tests replace it so no
// read leaves the process.
var httpDial = func(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: bannerTier.ConnectTimeout}
	return d.DialContext(ctx, network, address)
}

// ReadHTTPBanners repeats, on recorded assets, the read the built-in port stage
// makes on a plain-HTTP port it finds open, for a stage that found the ports
// with another tool: one "HEAD / HTTP/1.0" request with the Host header the stage
// sends, then the status line and headers, at most 4 KiB, cleaned as the stage
// cleans them. Only TCP services recorded open on the asset whose port is in the
// stage's plain-HTTP set are read (80, 8080, 8008 and 9000); TLS ports are not
// read. The read goes only to the address PortTarget gives; an asset with a skip
// reason, an unknown id or an id given twice is not read again. It keeps to the
// polite timing tier: at most 16 connections at a time, at most 100 starts a
// second, a 1 s connect and a 2 s read limit.
//
// When ctx ends no new read starts, and reads in flight end within their limits,
// so the call returns within a few seconds. The result has the non-empty texts
// per id, sorted by port. ReadHTTPBanners records nothing: hand the texts to
// RecordOpenPorts as OpenPort.Banner, which classifies them as the built-in
// stage's own. Banner texts never reach the payload. It must not be called from
// inside an UpdateAsset function. Safe for concurrent stages.
func (sc *ScanContext) ReadHTTPBanners(ctx context.Context, externalIDs []string) map[string][]Banner {
	type job struct {
		id, host string
		port     int
	}
	seen := make(map[string]bool, len(externalIDs))
	var jobs []job
	for _, id := range externalIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		a, ok := sc.st.Asset(id)
		if !ok {
			continue
		}
		host, skip := portscan.Target(sc.st, a, sc.inScope)
		if skip != "" || host == "" {
			continue
		}
		ports := map[int]bool{}
		for _, s := range a.Services {
			if s.Protocol == "tcp" && portscan.IsHTTPProbePort(s.Port) && !ports[s.Port] {
				ports[s.Port] = true
				jobs = append(jobs, job{id: id, host: host, port: s.Port})
			}
		}
	}

	type result struct {
		id string
		b  Banner
	}
	results := make(chan result, len(jobs))
	tier, dial := bannerTier, httpDial
	limiter := rate.NewLimiter(rate.Limit(tier.PPS), tier.Burst)
	slots := make(chan struct{}, max(tier.Workers, 1))
	var wg sync.WaitGroup
start:
	for _, j := range jobs {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			break start
		}
		if ctx.Err() != nil || limiter.Wait(ctx) != nil {
			<-slots
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if text, ok := portscan.ReadHTTPBanner(ctx, dial, j.host, j.port, tier); ok && text != "" {
				results <- result{id: j.id, b: Banner{Port: j.port, Text: text}}
			}
		}()
	}
	wg.Wait()
	close(results)

	out := map[string][]Banner{}
	for r := range results {
		out[r.id] = append(out[r.id], r.b)
	}
	for _, bs := range out {
		sort.Slice(bs, func(i, k int) bool { return bs[i].Port < bs[k].Port })
	}
	return out
}
