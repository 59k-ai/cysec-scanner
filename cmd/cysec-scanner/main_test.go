// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/59k-ai/cysec-scanner/payload"
	"github.com/59k-ai/cysec-scanner/progress"
	"github.com/59k-ai/cysec-scanner/scanner"
)

// legacyKeys is the locked key set of every legacy NDJSON line (the Python
// engine driver's contract).
var legacyKeys = []string{"agent", "assets", "errors", "kind", "phase", "seq", "ts", "warnings"}

// emptyStdin is a stdin that is already at EOF, like "</dev/null".
// Scan invocations below use TEST-NET-1 (RFC 5737): non-routable but not
// private, so they pass --allow-public-scope explicitly (external review F4).

func emptyStdin() io.Reader { return strings.NewReader("") }

func ndjsonLines(t *testing.T, out []byte) []map[string]json.RawMessage {
	t.Helper()
	var lines []map[string]json.RawMessage
	for _, raw := range bytes.Split(bytes.TrimRight(out, "\n"), []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("stdout line is not JSON: %q: %v", raw, err)
		}
		lines = append(lines, m)
	}
	return lines
}

func kindOf(t *testing.T, line map[string]json.RawMessage) string {
	t.Helper()
	var k string
	if err := json.Unmarshal(line["kind"], &k); err != nil {
		t.Fatalf("kind: %v", err)
	}
	return k
}

func scanEndStatus(t *testing.T, line map[string]json.RawMessage) string {
	t.Helper()
	var se struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(line["scan_end"], &se); err != nil {
		t.Fatalf("scan_end: %v", err)
	}
	return se.Status
}

// readStrictPayload decodes the payload file rejecting unknown fields, so it is
// a strict-valid v8 document in the Go model's shape.
func readStrictPayload(t *testing.T, path string) (payload.Payload, map[string]json.RawMessage) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read payload: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var pl payload.Payload
	if err := dec.Decode(&pl); err != nil {
		t.Fatalf("strict decode payload: %v", err)
	}
	if pl.SchemaVersion != payload.SchemaVersion {
		t.Fatalf("schema_version = %d, want %d", pl.SchemaVersion, payload.SchemaVersion)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return pl, top
}

// TestLegacyStdoutUnchanged proves the default stdout is the legacy 5-event
// stream with exactly the 8 legacy keys per line.
func TestLegacyStdoutUnchanged(t *testing.T) {
	out := filepath.Join(t.TempDir(), "p.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--payload-out", out, "--cidr", "192.0.2.1/32", "--allow-public-scope"}, emptyStdin(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	lines := ndjsonLines(t, stdout.Bytes())
	if len(lines) != 5 {
		t.Fatalf("got %d stdout lines, want 5:\n%s", len(lines), stdout.String())
	}
	for i, l := range lines {
		keys := make([]string, 0, len(l))
		for k := range l {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if !reflect.DeepEqual(keys, legacyKeys) {
			t.Fatalf("line %d keys = %v, want %v", i, keys, legacyKeys)
		}
	}
}

// TestDetailedEvents proves --events=detailed frames the stream with scan_start
// and scan_end(completed), and the payload is v8 with scan_status null.
func TestDetailedEvents(t *testing.T) {
	out := filepath.Join(t.TempDir(), "p.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--payload-out", out, "--cidr", "192.0.2.1/32", "--events=detailed", "--allow-public-scope"}, emptyStdin(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	lines := ndjsonLines(t, stdout.Bytes())
	if len(lines) < 2 {
		t.Fatalf("too few lines: %s", stdout.String())
	}
	if k := kindOf(t, lines[0]); k != "scan_start" {
		t.Fatalf("first kind = %q, want scan_start", k)
	}
	last := lines[len(lines)-1]
	if k := kindOf(t, last); k != "scan_end" {
		t.Fatalf("last kind = %q, want scan_end", k)
	}
	if s := scanEndStatus(t, last); s != "completed" {
		t.Fatalf("scan_end status = %q, want completed", s)
	}
	pl, top := readStrictPayload(t, out)
	if pl.ScanStatus != nil || string(top["scan_status"]) != "null" {
		t.Fatalf("scan_status = %s, want null", top["scan_status"])
	}
}

// TestBadEventsFlagExit2 proves an unknown --events value is a usage error and
// no payload is written.
func TestBadEventsFlagExit2(t *testing.T) {
	out := filepath.Join(t.TempDir(), "p.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--payload-out", out, "--events=verbose"}, emptyStdin(), &stdout, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("payload file exists after usage error (err=%v)", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout not empty: %q", stdout.String())
	}
}

// TestCancelOnStdinEOFWritesPartialPayload proves stdin EOF cancels with the
// flag set: exit 130, a strict-valid partial payload marked cancelled, and a
// scan_end(cancelled) last line. TEST-NET-1 scope: no LAN probes leave the host.
func TestCancelOnStdinEOFWritesPartialPayload(t *testing.T) {
	out := filepath.Join(t.TempDir(), "p.json")
	pr, pw := io.Pipe()
	_ = pw.Close()
	var stdout, stderr bytes.Buffer
	code := run([]string{"--payload-out", out, "--cancel-on-stdin-eof", "--events=detailed", "--cidr", "192.0.2.0/24", "--allow-public-scope"}, pr, &stdout, &stderr)
	if code != 130 {
		t.Fatalf("exit = %d, want 130; stderr=%s", code, stderr.String())
	}
	pl, _ := readStrictPayload(t, out)
	if pl.ScanStatus == nil || *pl.ScanStatus != payload.ScanStatusCancelled {
		t.Fatalf("scan_status = %v, want cancelled", pl.ScanStatus)
	}
	lines := ndjsonLines(t, stdout.Bytes())
	if len(lines) == 0 {
		t.Fatal("no stdout lines")
	}
	last := lines[len(lines)-1]
	if k := kindOf(t, last); k != "scan_end" {
		t.Fatalf("last kind = %q, want scan_end", k)
	}
	if s := scanEndStatus(t, last); s != "cancelled" {
		t.Fatalf("scan_end status = %q, want cancelled", s)
	}
}

// TestStdinEOFIgnoredWithoutFlag proves a closed stdin does not cancel a scan
// unless --cancel-on-stdin-eof is set (T-13-51).
func TestStdinEOFIgnoredWithoutFlag(t *testing.T) {
	out := filepath.Join(t.TempDir(), "p.json")
	pr, pw := io.Pipe()
	_ = pw.Close()
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--payload-out", out, "--cidr", "192.0.2.1/32", "--allow-public-scope"}, pr, &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr.String())
	}
	pl, _ := readStrictPayload(t, out)
	if pl.ScanStatus != nil {
		t.Fatalf("scan_status = %v, want nil", *pl.ScanStatus)
	}
}

// TestDescribe proves --describe prints exactly one JSON document with the
// locked keys and exits 0 without --payload-out.
func TestDescribe(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--describe"}, emptyStdin(), &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var doc map[string]json.RawMessage
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode describe: %v", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("more than one JSON document on stdout (err=%v)", err)
	}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"capabilities", "default_ports", "engine_version", "event_modes", "networks", "timing_tiers"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	var full struct {
		EngineVersion string          `json:"engine_version"`
		Capabilities  map[string]bool `json:"capabilities"`
		Networks      []struct {
			Interface *string `json:"interface"`
			CIDR      string  `json:"cidr"`
		} `json:"networks"`
		DefaultPorts []int    `json:"default_ports"`
		TimingTiers  []string `json:"timing_tiers"`
		EventModes   []string `json:"event_modes"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &full); err != nil {
		t.Fatalf("decode typed: %v", err)
	}
	if full.EngineVersion == "" {
		t.Fatal("empty engine_version")
	}
	capKeys := make([]string, 0, len(full.Capabilities))
	for k := range full.Capabilities {
		capKeys = append(capKeys, k)
	}
	sort.Strings(capKeys)
	if !reflect.DeepEqual(capKeys, []string{"arp_cache", "system_ping", "unprivileged_icmp"}) {
		t.Fatalf("capability keys = %v", capKeys)
	}
	if string(doc["networks"]) == "null" {
		t.Fatal("networks is null, want an array")
	}
	for _, n := range full.Networks {
		if n.Interface == nil || n.CIDR == "" {
			t.Fatalf("network entry missing interface/cidr: %+v", n)
		}
	}
	if len(full.DefaultPorts) != 37 || full.DefaultPorts[0] != 21 {
		t.Fatalf("default_ports len=%d first=%v", len(full.DefaultPorts), full.DefaultPorts)
	}
	if !reflect.DeepEqual(full.TimingTiers, []string{"polite"}) {
		t.Fatalf("timing_tiers = %v", full.TimingTiers)
	}
	if !reflect.DeepEqual(full.EventModes, []string{"legacy", "detailed"}) {
		t.Fatalf("event_modes = %v", full.EventModes)
	}
}

// TestVersion proves --version prints one non-empty line and honours the
// ldflags-stamped package var.
func TestVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, emptyStdin(), &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	s := stdout.String()
	if strings.Count(s, "\n") != 1 || strings.TrimSpace(s) == "" {
		t.Fatalf("version output = %q, want one non-empty line", s)
	}

	orig := version
	version = "v9.9.9"
	defer func() { version = orig }()
	stdout.Reset()
	if code := run([]string{"--version"}, emptyStdin(), &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := stdout.String(); got != "v9.9.9\n" {
		t.Fatalf("version = %q, want v9.9.9", got)
	}
}

// TestWritePayloadOwnerOnly: the payload holds network inventory and posture
// evidence, so it must land owner-only, and a pre-existing looser file must be
// tightened (os.WriteFile alone keeps the old mode of an existing file).
func TestWritePayloadOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows (NTFS ACLs inherit from the directory)")
	}
	dir := t.TempDir()
	pl := payload.NewEmpty("full_scan", "test")

	fresh := filepath.Join(dir, "fresh.json")
	if err := writePayload(fresh, pl); err != nil {
		t.Fatalf("writePayload fresh: %v", err)
	}
	if fi, err := os.Stat(fresh); err != nil {
		t.Fatal(err)
	} else if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("fresh payload mode = %o, want 600", got)
	}

	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("old content that is longer than nothing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePayload(existing, pl); err != nil {
		t.Fatalf("writePayload existing: %v", err)
	}
	fi, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("pre-existing payload mode = %o, want 600", got)
	}
	got, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.MarshalIndent(pl, "", "  ")
	want = append(want, '\n')
	if !bytes.Equal(got, want) {
		t.Fatalf("pre-existing payload content not replaced:\n%s", got)
	}
}

// fakeRunScan replaces the scan seam so scope tests send no probe; it counts
// calls so refusal tests can prove the engine was never reached.
func fakeRunScan(t *testing.T) *int {
	t.Helper()
	calls := 0
	prev := runScan
	runScan = func(_ context.Context, _ scanner.Config, _ scanner.ProgressSink) (payload.Payload, error) {
		calls++
		return payload.Payload{SchemaVersion: payload.SchemaVersion}, nil
	}
	t.Cleanup(func() { runScan = prev })
	return &calls
}

func TestRunRefusesPublicScope(t *testing.T) {
	calls := fakeRunScan(t)
	out := filepath.Join(t.TempDir(), "p.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--cidr", "8.8.8.0/24", "--payload-out", out}, emptyStdin(), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2; stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("payload file exists after refusal (stat err = %v)", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout not empty on refusal: %q", stdout.String())
	}
	for _, want := range []string{"scope refused", "8.8.8.0/24", "--allow-public-scope"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr missing %q: %s", want, stderr.String())
		}
	}
	if *calls != 0 {
		t.Errorf("scan engine called %d times on refusal", *calls)
	}
}

func TestRunRefusesMixedScope(t *testing.T) {
	calls := fakeRunScan(t)
	out := filepath.Join(t.TempDir(), "p.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--cidr", "10.0.0.0/24", "--cidr", "8.8.8.0/24", "--payload-out", out}, emptyStdin(), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "refused=[8.8.8.0/24]") {
		t.Errorf("stderr does not list only 8.8.8.0/24 as refused: %s", stderr.String())
	}
	if *calls != 0 {
		t.Errorf("scan engine called %d times on refusal", *calls)
	}
}

func TestRunPrivateScopeNotRefused(t *testing.T) {
	calls := fakeRunScan(t)
	out := filepath.Join(t.TempDir(), "p.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--cidr", "10.255.255.254/32", "--payload-out", out}, emptyStdin(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr.String())
	}
	for _, bad := range []string{"scope refused", "scope override used"} {
		if strings.Contains(stderr.String(), bad) {
			t.Errorf("stderr unexpectedly contains %q: %s", bad, stderr.String())
		}
	}
	if *calls != 1 {
		t.Errorf("scan engine called %d times, want 1", *calls)
	}
}

func TestRunAllowPublicScopeLogsOverride(t *testing.T) {
	out := filepath.Join(t.TempDir(), "p.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--allow-public-scope", "--cidr", "192.0.2.1/32", "--payload-out", out}, emptyStdin(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stderr=%s", code, stderr.String())
	}
	for _, want := range []string{
		`msg="scope override used"`, "authorised_scope=", "public_entries=",
		"override_flag=--allow-public-scope", "scope_override_used=true",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr missing %q: %s", want, stderr.String())
		}
	}
	var written string
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.Contains(line, `msg="payload written"`) {
			written = line
		}
	}
	if !strings.Contains(written, "scope_override_used=true") || !strings.Contains(written, "authorised_scope=") {
		t.Errorf("payload written line lacks the scope record: %q", written)
	}
}

func TestRunScopeGuardSkipsInfoModes(t *testing.T) {
	for _, mode := range []string{"--version", "--describe"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{mode, "--cidr", "8.8.8.0/24"}, emptyStdin(), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("%s exit = %d, want 0; stderr=%s", mode, code, stderr.String())
		}
		if strings.Contains(stderr.String(), "scope") {
			t.Errorf("%s logged a scope line: %s", mode, stderr.String())
		}
	}
}

// TestRunLogsAutoDetectFallback proves the default mode says on stderr that the
// auto-detected scope is only the fallback, exactly once, and that stdout keeps
// the legacy event stream. A real enumeration logs nothing.
func TestRunLogsAutoDetectFallback(t *testing.T) {
	prevCheck, prevRun := checkScope, runScan
	t.Cleanup(func() { checkScope, runScan = prevCheck, prevRun })
	runScan = func(_ context.Context, _ scanner.Config, sink scanner.ProgressSink) (payload.Payload, error) {
		sink(progress.Event{Kind: progress.PhaseStart, Phase: "collect"})
		return payload.NewEmpty("full", "engine/test"), nil
	}
	streams := map[bool]string{}
	for _, fellBack := range []bool{false, true} {
		checkScope = func([]string, bool) (scanner.ScopeDecision, error) {
			return scanner.ScopeDecision{Authorised: []string{"192.168.7.0/24"}, AutoDetected: true, AutoDetectFallback: fellBack}, nil
		}
		var stdout, stderr bytes.Buffer
		out := filepath.Join(t.TempDir(), "payload.json")
		if code := run([]string{"--payload-out", out}, emptyStdin(), &stdout, &stderr); code != 0 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		streams[fellBack] = stdout.String()
		var warnings []string
		for _, line := range strings.Split(stderr.String(), "\n") {
			if strings.Contains(line, "interfaces could not be listed") {
				warnings = append(warnings, line)
			}
		}
		if !fellBack {
			if len(warnings) != 0 {
				t.Errorf("warned without a fallback: %v", warnings)
			}
			continue
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "WARN") || !strings.Contains(warnings[0], "192.168.7.0/24") {
			t.Errorf("warnings = %v, want one WARN naming the authorised scope", warnings)
		}
	}
	if streams[true] != streams[false] || streams[true] == "" {
		t.Errorf("legacy stream changed by the fallback:\n%s\nvs\n%s", streams[true], streams[false])
	}
}
