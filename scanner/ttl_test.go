// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"errors"
	"testing"

	"github.com/59k-ai/cysec-scanner/internal/discovery"
	"github.com/59k-ai/cysec-scanner/payload"
)

func TestTTLFamilyIsTheDiscoveryMapping(t *testing.T) {
	for ttl, want := range map[int]string{
		-1: "", 0: "", 256: "",
		1: "unix-like", 63: "unix-like", 64: "unix-like",
		65: "windows", 128: "windows",
		129: "network-device", 255: "network-device",
	} {
		if got := TTLFamily(ttl); got != want {
			t.Errorf("TTLFamily(%d) = %q, want %q", ttl, got, want)
		}
	}
	for ttl := 0; ttl <= 300; ttl++ {
		if TTLFamily(ttl) != discovery.TTLFamily(ttl) {
			t.Errorf("TTLFamily(%d) differs from the discovery stage", ttl)
		}
	}
}

func assetByID(t *testing.T, pl payload.Payload, id string) payload.AssetItem {
	t.Helper()
	for _, a := range pl.Assets {
		if a.ExternalID == id {
			return a
		}
	}
	t.Fatalf("no asset %q", id)
	return payload.AssetItem{}
}

func TestRecordReplyTTLBeforePortsClassifiesAsDiscovery(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		mustAdd(t, sc, host("ssh", "10.0.0.5"))
		mustAdd(t, sc, host("win", "10.0.0.6"))
		mustAdd(t, sc, host("bare", "10.0.0.7"))
		for _, step := range []struct {
			id    string
			ttl   int
			ports []int
		}{{"ssh", 64, []int{22}}, {"win", 128, []int{445, 3389}}, {"bare", 0, []int{22}}} {
			if err := sc.RecordReplyTTL(step.id, step.ttl); err != nil {
				t.Errorf("RecordReplyTTL(%s): %v", step.id, err)
			}
			if err := sc.RecordOpenPorts(step.id, openPorts(step.ports...)); err != nil {
				t.Errorf("RecordOpenPorts(%s): %v", step.id, err)
			}
		}
	})
	ssh := assetByID(t, pl, "ssh")
	if ssh.AssetType != "server" || ssh.Classification.RuleName != "fp-server-unix-ssh" {
		t.Errorf("ssh = %s by %s, want server by fp-server-unix-ssh", ssh.AssetType, ssh.Classification.RuleName)
	}
	if ssh.Classification.Evidence["os_ttl_family"] != "unix-like" || ssh.OSFingerprintHint != "unix-like" {
		t.Errorf("ssh family, hint = %q, %q, want unix-like twice",
			ssh.Classification.Evidence["os_ttl_family"], ssh.OSFingerprintHint)
	}
	if win := assetByID(t, pl, "win"); win.AssetType != "workstation" {
		t.Errorf("win = %s, want workstation", win.AssetType)
	}
	if bare := assetByID(t, pl, "bare"); bare.AssetType != "unknown" {
		t.Errorf("ssh without a TTL = %s, want unknown", bare.AssetType)
	}
}

func TestRecordReplyTTLKeepsWhatIsThere(t *testing.T) {
	pl := runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		measured := host("measured", "10.0.0.5")
		measured.Classification = &payload.ClassificationEvidence{
			AssetType: "unknown", Evidence: map[string]string{"os_ttl_family": "windows"}, SecurityFlags: []string{},
		}
		mustAdd(t, sc, measured)
		withOS := host("os", "10.0.0.6")
		withOS.OperatingSystem = "Windows"
		mustAdd(t, sc, withOS)
		withHint := host("hint", "10.0.0.7")
		withHint.OSFingerprintHint = "embedded"
		mustAdd(t, sc, withHint)
		mustAdd(t, sc, host("odd", "10.0.0.8"))
		for _, id := range []string{"measured", "os", "hint"} {
			if err := sc.RecordReplyTTL(id, 64); err != nil {
				t.Errorf("RecordReplyTTL(%s): %v", id, err)
			}
		}
		for _, ttl := range []int{0, 300} {
			if err := sc.RecordReplyTTL("odd", ttl); err != nil {
				t.Errorf("RecordReplyTTL(odd, %d): %v", ttl, err)
			}
		}
		if err := sc.RecordReplyTTL("missing", 64); !errors.Is(err, ErrAssetNotFound) {
			t.Errorf("unknown id: err = %v, want ErrAssetNotFound", err)
		}
	})
	if got := assetByID(t, pl, "measured").Classification.Evidence["os_ttl_family"]; got != "windows" {
		t.Errorf("measured family = %q, want windows", got)
	}
	os := assetByID(t, pl, "os")
	if os.Classification == nil || os.Classification.Evidence["os_ttl_family"] != "unix-like" || os.OSFingerprintHint != "" {
		t.Errorf("asset with an operating system: classification %+v, hint %q", os.Classification, os.OSFingerprintHint)
	}
	if os.Classification != nil && (os.Classification.RuleName != "discovery-evidence-v1" || os.Classification.Confidence != 0.1) {
		t.Errorf("new classification = %+v, want the discovery stage's", os.Classification)
	}
	hint := assetByID(t, pl, "hint")
	if hint.OSFingerprintHint != "embedded" || hint.Classification.Evidence["os_ttl_family"] != "unix-like" {
		t.Errorf("asset with a hint: hint %q, family %q", hint.OSFingerprintHint, hint.Classification.Evidence["os_ttl_family"])
	}
	if odd := assetByID(t, pl, "odd"); odd.Classification != nil && odd.Classification.Evidence["os_ttl_family"] != "" {
		t.Errorf("TTL without a family recorded %q", odd.Classification.Evidence["os_ttl_family"])
	}
}

func TestRecordReplyTTLLeavesSnapshotsAlone(t *testing.T) {
	runStage(t, []string{"10.0.0.0/24"}, func(sc *ScanContext) {
		a := host("a", "10.0.0.5")
		a.Classification = &payload.ClassificationEvidence{AssetType: "unknown", Evidence: map[string]string{}, SecurityFlags: []string{}}
		mustAdd(t, sc, a)
		before := sc.Assets()
		if err := sc.RecordReplyTTL("a", 64); err != nil {
			t.Fatal(err)
		}
		if got := before[0].Classification.Evidence["os_ttl_family"]; got != "" {
			t.Errorf("snapshot changed: os_ttl_family = %q", got)
		}
		if before[0].OSFingerprintHint != "" {
			t.Errorf("snapshot hint changed to %q", before[0].OSFingerprintHint)
		}
		if got := sc.Assets()[0].Classification.Evidence["os_ttl_family"]; got != "unix-like" {
			t.Errorf("asset family = %q, want unix-like", got)
		}
	})
}
