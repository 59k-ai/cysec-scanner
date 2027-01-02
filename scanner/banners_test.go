// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/59k-ai/cysec-scanner/payload"
)

// pipeDial replaces httpDial with an in-memory server: answer gives the reply
// for an address ("" = close without a word). It records every address dialled.
func pipeDial(t *testing.T, answer func(address string) string) *[]string {
	t.Helper()
	var mu sync.Mutex
	dialled := &[]string{}
	orig := httpDial
	t.Cleanup(func() { httpDial = orig })
	httpDial = func(_ context.Context, _, address string) (net.Conn, error) {
		mu.Lock()
		*dialled = append(*dialled, address)
		mu.Unlock()
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			if reply := answer(address); reply != "" {
				_, _ = io.WriteString(server, reply)
			}
		}()
		return client, nil
	}
	return dialled
}

func TestReadHTTPBannersReadsRecordedHTTPPortsInScope(t *testing.T) {
	dialled := pipeDial(t, func(address string) string {
		if strings.HasSuffix(address, ":8080") {
			return ""
		}
		return "HTTP/1.0 200 OK\r\nServer: test " + address + "\r\n\r\n"
	})
	runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("web", "10.0.0.5"))
		if err := sc.RecordOpenPorts("web", openPorts(22, 80, 8080, 443, 8008)); err != nil {
			t.Fatal(err)
		}
		mustAdd(t, sc, host("l2", ""))
		mustAdd(t, sc, host("skipped", "10.0.0.6"))
		if err := sc.RecordOpenPorts("skipped", openPorts(80)); err != nil {
			t.Fatal(err)
		}
		sc.st.SetPortTarget("skipped", "", payload.PortScanReasonForeignRange)
		got := sc.ReadHTTPBanners(context.Background(), []string{"web", "l2", "skipped", "missing", "web"})
		want := map[string][]Banner{"web": {
			{Port: 80, Text: "HTTP/1.0 200 OK\r\nServer: test 10.0.0.5:80"},
			{Port: 8008, Text: "HTTP/1.0 200 OK\r\nServer: test 10.0.0.5:8008"},
		}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ReadHTTPBanners = %+v, want %+v", got, want)
		}
	})
	got := append([]string{}, *dialled...)
	if len(got) != 3 {
		t.Fatalf("dialled %v, want 10.0.0.5 on 80, 8008 and 8080", got)
	}
	for _, d := range got {
		if !strings.HasPrefix(d, "10.0.0.5:") || strings.HasSuffix(d, ":22") || strings.HasSuffix(d, ":443") {
			t.Errorf("dialled %s", d)
		}
	}
}

func TestReadHTTPBannersBoundsAndCancel(t *testing.T) {
	var inFlight, maxSeen, total atomic.Int32
	var stopped atomic.Bool
	var late atomic.Int32
	orig := httpDial
	t.Cleanup(func() { httpDial = orig })
	httpDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if stopped.Load() {
			late.Add(1)
		}
		total.Add(1)
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			m := maxSeen.Load()
			if n <= m || maxSeen.CompareAndSwap(m, n) {
				break
			}
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		ids := make([]string, 0, 40)
		for i := 1; i <= 40; i++ {
			id := fmt.Sprintf("h%d", i)
			mustAdd(t, sc, host(id, fmt.Sprintf("10.0.0.%d", i)))
			if err := sc.RecordOpenPorts(id, openPorts(80)); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		begin := time.Now()
		got := sc.ReadHTTPBanners(ctx, ids)
		stopped.Store(true)
		if d := time.Since(begin); d > 5*time.Second {
			t.Errorf("returned after %v", d)
		}
		if len(got) != 0 {
			t.Errorf("result = %v, want empty", got)
		}
	})
	time.Sleep(50 * time.Millisecond)
	if m := maxSeen.Load(); m > 16 || m < 1 {
		t.Errorf("dials in flight = %d, want 1..16", m)
	}
	if total.Load() >= 40 {
		t.Errorf("dials = %d, want the cancel to stop the rest", total.Load())
	}
	if late.Load() != 0 {
		t.Errorf("%d dials started after the call returned", late.Load())
	}
}

func TestAWebPortThatNamesARouterIsANetworkDevice(t *testing.T) {
	const marker = "marker-7f3a"
	pipeDial(t, func(string) string {
		return "HTTP/1.0 200 OK\r\nServer: RouterOS\r\nX-Note: " + marker + "\r\n\r\n"
	})
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("gw", "10.0.0.1"))
		if err := sc.RecordReplyTTL("gw", 64); err != nil {
			t.Fatal(err)
		}
		if err := sc.RecordOpenPorts("gw", openPorts(22, 80)); err != nil {
			t.Fatal(err)
		}
		if a := sc.Assets()[0]; a.AssetType != "server" || a.Classification.RuleName != "fp-server-unix-ssh" {
			t.Fatalf("before the read: %s by %s, want server by fp-server-unix-ssh", a.AssetType, a.Classification.RuleName)
		}
		got := sc.ReadHTTPBanners(context.Background(), []string{"gw"})
		var ports []OpenPort
		for _, b := range got["gw"] {
			ports = append(ports, OpenPort{Port: b.Port, Banner: b.Text})
		}
		if len(ports) != 1 {
			t.Fatalf("banners = %v, want one for port 80", got)
		}
		if err := sc.RecordOpenPorts("gw", ports); err != nil {
			t.Fatal(err)
		}
	})
	a := assetByID(t, pl, "gw")
	if a.AssetType != "network" || a.Classification.RuleName != "banner-http-router" {
		t.Errorf("after the read: %s by %s, want network by banner-http-router", a.AssetType, a.Classification.RuleName)
	}
	if !IsFragile(a) {
		t.Error("a router is not fragile")
	}
	raw, err := json.Marshal(pl)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), marker) {
		t.Error("the payload carries the banner text")
	}
}
