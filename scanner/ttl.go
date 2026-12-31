// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"errors"
	"fmt"

	"github.com/59k-ai/cysec-scanner/internal/discovery"
	"github.com/59k-ai/cysec-scanner/payload"
)

// errUnchanged tells the accumulator that RecordReplyTTL wrote nothing, so no
// asset event is sent for it.
var errUnchanged = errors.New("scanner: unchanged")

// TTLFamily maps the TTL of a reply onto the coarse system family the discovery
// stage reads from a host's ping reply: "unix-like" for 1-64, "windows" for
// 65-128, "network-device" for 129-255 and "" for anything else. Routers on the
// way lower a TTL, but rarely out of its bucket. It is a low-confidence hint: a
// host can send any TTL it likes.
func TTLFamily(ttl int) string { return discovery.TTLFamily(ttl) }

// RecordReplyTTL records the TTL of a reply from a recorded asset's address the
// way the discovery stage records its ping reply, for a stage that learned the
// TTL with another tool: the asset gets the os_ttl_family evidence
// TTLFamily(ttl) and, when it has neither an operating_system nor an
// os_fingerprint_hint, that family as its hint. A family already in the evidence
// stays, and a TTL without a family changes nothing and returns nil. It returns
// ErrAssetNotFound for an unknown externalID.
//
// Call it before RecordOpenPorts for the asset: the classifier reads the family
// when it classifies the ports, as after the built-in discovery stage. Recorded
// later, it counts from the next RecordOpenPorts call. The classification is
// replaced, never written in place, so earlier Assets snapshots stay as they
// were. Safe for concurrent stages.
func (sc *ScanContext) RecordReplyTTL(externalID string, ttl int) error {
	found, err := sc.st.UpdateAssetBanners(externalID, func(a *payload.AssetItem, _ map[int]string) error {
		if !discovery.ApplyReplyTTL(a, ttl) {
			return errUnchanged
		}
		return nil
	})
	if !found {
		return fmt.Errorf("%w: %q", ErrAssetNotFound, externalID)
	}
	if err != nil && !errors.Is(err, errUnchanged) {
		return err
	}
	return nil
}
