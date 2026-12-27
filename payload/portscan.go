// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package payload

// Classification-evidence keys that say how far the port scan of one asset got.
// They ride the existing ClassificationEvidence.Evidence map, so they are not a
// schema change. An asset without EvidencePortScan was scanned: a stage writes
// the key only to report a gap, always together with EvidencePortScanReason.
const (
	EvidencePortScan       = "port_scan"
	EvidencePortScanReason = "port_scan_reason"
)

// Values of EvidencePortScan.
const (
	// PortScanNotScanned means no port of the asset was probed.
	PortScanNotScanned = "not_scanned"
	// PortScanPartial means the scan of the asset stopped before the end.
	PortScanPartial = "partial"
)

// Values of EvidencePortScanReason. A consumer that adds its own stages may use
// further values.
const (
	// PortScanReasonForeignRange: the address lies outside the approved scope.
	PortScanReasonForeignRange = "foreign_range"
	// PortScanReasonPublicAddress: a public address outside the approved scope.
	PortScanReasonPublicAddress = "public_address"
	// PortScanReasonNoAddress: the asset has no usable IP address.
	PortScanReasonNoAddress = "no_address"
	// PortScanReasonSeenLate: the asset was first seen after the port stage.
	PortScanReasonSeenLate = "seen_late"
	// PortScanReasonNotDue: the port scan was not due in this run.
	PortScanReasonNotDue = "not_due"
	// PortScanReasonFailed: the port scan failed or was interrupted.
	PortScanReasonFailed = "failed"
	// PortScanReasonHostTimeout: the per-host time limit ran out.
	PortScanReasonHostTimeout = "host_timeout"
)
