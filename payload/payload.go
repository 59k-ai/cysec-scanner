// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// Package payload is the Go-side hand-mirror of the authoritative wire model at
// schema v8.
//
// The authoritative strict reference schema is the single SOURCE OF TRUTH; these
// structs reproduce its field names, JSON tags and enum string values exactly
// so a marshalled Payload re-validates under that strict (unknown-fields-
// forbidden) schema. Agreement between the two is confirmed out-of-tree by a
// round-trip validation against the reference schema.
//
// Two serialization invariants are load-bearing (D-03 / PAY-04):
//   - Required slices are initialised to the empty literal ([]T{}, never a nil
//     slice) so they marshal to JSON "[]" and not "null"; the strict model
//     rejects null for a list field.
//   - The additive scalar fields are pointer types (*string / *float64) so an
//     unset value marshals to JSON null, letting a scanning stage tell "not
//     observed" (null) from a real empty value. A set pointer marshals to its
//     value. v6 extends this to the fingerprint-provenance fields: a service
//     identity's source + confidence and an asset's os_guess trio each marshal
//     to null together when the match is below the prefer-unknown confidence cut.
//     v7 adds the top-level scan_status marker (null = complete scan,
//     "cancelled" = partial results from a cooperatively cancelled scan).
//     v8 adds three per-asset fields: os_build, ubr and installed_kbs. Each one
//     marshals to null when unset, and null is the only "no evidence" form.
package payload

// SchemaVersion is the wire-schema version this mirror targets. It MUST equal
// the reference-schema version (8). A v7-shaped body is still a valid input,
// because every v8 field is nullable.
const SchemaVersion = 8

// ScanStatusCancelled is the only non-null scan_status value (v7). The scanner
// stamps it on the partial payload it returns after a cooperative cancel, so a
// consumer can tell a truncated scan from a complete one from the payload alone.
const ScanStatusCancelled = "cancelled"

// InstalledKbs.Status values (v8). Kbs may be non-empty only for
// InstalledKbsCollected. A collected object with no ids means the host has none,
// which is different from a null object, which means no evidence at all.
const (
	InstalledKbsCollected    = "collected"
	InstalledKbsUnavailable  = "unavailable"
	InstalledKbsNotAttempted = "not_attempted"
)

// Payload is the top-level Collector -> cloud envelope.
type Payload struct {
	SchemaVersion       int                      `json:"schema_version"`
	PayloadType         string                   `json:"payload_type"`
	CollectorVersion    string                   `json:"collector_version"`
	Assets              []AssetItem              `json:"assets"`
	Identities          []IdentityItem           `json:"identities"`
	ServiceExposures    []ServiceExposureItem    `json:"service_exposures"`
	Vulnerabilities     []VulnerabilityItem      `json:"vulnerabilities"`
	ConfigurationChecks []ConfigurationCheckItem `json:"configuration_checks"`
	PasswordPolicies    []PasswordPolicyItem     `json:"password_policies"`
	SoftwareInventory   []SoftwareInventoryItem  `json:"software_inventory"`
	MissingKbs          []MissingKbItem          `json:"missing_kbs"`
	TLSProbes           []TLSProbeItem           `json:"tls_probes"`
	// PayloadIDHash is nil until the Collector runner stamps the canonical-JSON
	// SHA-256; nil marshals to JSON null (reference schema: optional, default-null).
	PayloadIDHash *string `json:"payload_id_hash"`
	// ScanMetadata carries per-run fingerprint-database provenance (v6). It is a
	// nullable pointer: nil marshals to JSON null (reference schema: optional,
	// default-null) and the fingerprint stage sets it once per run.
	ScanMetadata *ScanMetadata `json:"scan_metadata"`
	// ScanStatus is the v7 completeness marker. nil marshals to JSON null
	// (reference schema: optional, default-null) = complete scan; the scanner
	// sets "cancelled" (ScanStatusCancelled) on cooperative cancel.
	ScanStatus *string `json:"scan_status"`
	// ScanScope is the scan scope guard decision of the run. It is NOT part of
	// the v8 wire mirror: the json:"-" tag keeps it out of every marshalled
	// payload, so v8 output is byte-identical with or without it, and a decoded
	// document never sets it. It records what the guard authorised, not what
	// discovery swept (IPv6 entries are authorised but never probed). See
	// ScanScope.
	ScanScope *ScanScope `json:"-"`
}

// ScanScope is the scope guard decision of an accepted run (external review
// F4), handed to the caller in-process. A consumer that emits payload schema v9
// writes it as scan_metadata.authorised_scope and scan_metadata.
// scope_override_used; v8 has no such keys, so this mirror never marshals it.
// It sits on Payload rather than on ScanMetadata because ScanMetadata stays nil
// (JSON null) until the fingerprint stage runs, and a run cancelled before that
// stage still has a scope decision to report. nil means no decision was taken
// (the zero payload of a refused or failed run, or a hand-built payload).
//
// The record means "authorised by the scope guard", not "swept coverage":
// discovery probes IPv4 only, so an IPv6 entry (fe80::/10, fc00::/7, ::1) can
// be authorised and recorded here without ever being probed.
type ScanScope struct {
	// AuthorisedScope is every prefix the run was allowed to probe, canonical
	// (masked; an IPv4-mapped IPv6 entry unmapped), de-duplicated, in input
	// order. Never nil: empty means nothing in the requested scope was scannable.
	AuthorisedScope []string `json:"authorised_scope"`
	// ScopeOverrideUsed is true only when the override for non-private address
	// space was given AND a non-private entry needed it.
	ScopeOverrideUsed bool `json:"scope_override_used"`
	// AutoDetectFallback is true when the scope was auto-detected and the local
	// interfaces could not be listed (or none was usable), so the scope is at most
	// one /24 around the primary address and attached networks may be missing. An
	// explicit scope never sets it. No schema version has a key for it, hence
	// json:"-".
	AutoDetectFallback bool `json:"-"`
	// L2 is what L2 discovery saw of each physical interface, by name. nil means
	// it was off; empty means it had no interface, or the run ended before it
	// started. json:"-" for the same reason.
	L2 []L2Coverage `json:"-"`
}

// L2Coverage says how much of the network segment behind one interface L2
// discovery saw. An empty Interface means the interfaces could not be listed.
type L2Coverage struct {
	Interface string
	Level     string // full, partial or unavailable
	// Reason is empty for full. Otherwise it is one of no_permission,
	// platform_limited, socket_error, no_carrier, stopped_early, frames_dropped,
	// table_full, no_ipv4_address, arp_budget, echo_excluded, tagged_ranges and
	// no_ipv6_echo.
	Reason string
	// RandomisedMACs is how many devices with a made-up MAC address were seen, as
	// phones have. Without an address in the scope they are not in the assets.
	RandomisedMACs int
}

// ScanMetadata records the pinned fingerprint-database versions used for a scan
// run (v6, FPRINT-04). Both fields are nullable: a run that performed no
// service/OS fingerprinting leaves them null. RecogDBVersion mirrors the pinned
// upstream snapshot of the vendored service-fingerprint database recorded in the
// governed data manifest; OSSignatureDBVersion pins the self-authored OS
// signature database (populated by a later stage).
type ScanMetadata struct {
	RecogDBVersion       *string `json:"recog_db_version"`
	OSSignatureDBVersion *string `json:"os_signature_db_version"`
}

// ServiceItem is a network service nested under AssetItem.services
// (reference schema: ServiceItem).
type ServiceItem struct {
	Port          int    `json:"port"`
	Protocol      string `json:"protocol"`
	ServiceName   string `json:"service_name"`
	ExposureLevel string `json:"exposure_level"`
	TLSVersion    string `json:"tls_version"`
	// v5 (PAY-03, D-02/D-03) — structured service identity, nullable.
	ServiceVersion *string `json:"service_version"`
	Product        *string `json:"product"`
	CPE            *string `json:"cpe"`
	// v6 (FPRINT-03) — service-identity provenance, nullable. A higher-fidelity
	// match sets the source label (e.g. the fingerprint-match source) and a
	// numeric confidence in [0,1]; below the prefer-unknown cut both stay null
	// together with the structured identity fields above.
	ServiceIdentitySource     *string  `json:"service_identity_source"`
	ServiceIdentityConfidence *float64 `json:"service_identity_confidence"`
}

// NetworkAliasItem is a secondary (hostname, address) pair for the same
// physical host (reference schema: NetworkAliasItem).
type NetworkAliasItem struct {
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
}

// ClassificationEvidence is the per-asset classification verdict
// (reference schema: ClassificationEvidence). Carried as a pointer on AssetItem so an
// unset verdict marshals to JSON null (Optional in the model).
type ClassificationEvidence struct {
	AssetType     string            `json:"asset_type"`
	Confidence    float64           `json:"confidence"`
	RuleName      string            `json:"rule_name"`
	Evidence      map[string]string `json:"evidence"`
	SecurityFlags []string          `json:"security_flags"`
}

// AssetItem is one discovered/inventoried host (reference schema: AssetItem).
type AssetItem struct {
	ExternalID        string                  `json:"external_id"`
	Hostname          string                  `json:"hostname"`
	FQDN              string                  `json:"fqdn"`
	IPAddress         *string                 `json:"ip_address"`
	OperatingSystem   string                  `json:"operating_system"`
	OSFingerprintHint string                  `json:"os_fingerprint_hint"`
	AssetType         string                  `json:"asset_type"`
	Managed           bool                    `json:"managed"`
	InternetFacing    bool                    `json:"internet_facing"`
	Services          []ServiceItem           `json:"services"`
	Classification    *ClassificationEvidence `json:"classification_evidence"`
	NetworkAliases    []NetworkAliasItem      `json:"network_aliases"`
	// v5 (PAY-02, D-03) — L2 discovery evidence, nullable.
	MACAddress *string `json:"mac_address"`
	MACVendor  *string `json:"mac_vendor"`
	// v6 (FPRINT-02/FPRINT-03) — OS guess from the self-authored signature
	// engine, nullable and separate from the coarse OperatingSystem /
	// OSFingerprintHint fields above so provenance stays separable. os_guess
	// carries the engine's label, os_guess_source the engine/source label, and
	// os_guess_confidence a numeric [0,1]; below the prefer-unknown cut all three
	// stay null together ("unknown").
	OSGuess           *string  `json:"os_guess"`
	OSGuessSource     *string  `json:"os_guess_source"`
	OSGuessConfidence *float64 `json:"os_guess_confidence"`
	// v8 — per-asset OS patch evidence, nullable with no omitempty, because an
	// absent key and a null are different things to a strict consumer. The open
	// engine never fills these; they exist so a consumer of this library can.
	// OSBuild is "major.minor.build"; UBR is the update build revision.
	OSBuild      *string       `json:"os_build"`
	UBR          *int64        `json:"ubr"`
	InstalledKbs *InstalledKbs `json:"installed_kbs"`
}

// InstalledKbs is the installed-update inventory of an asset with its
// provenance (v8). Kbs marshals to [] whenever the object exists, never null;
// Normalize enforces that.
type InstalledKbs struct {
	Status string   `json:"status"`
	Kbs    []string `json:"kbs"`
}

// IdentityItem is one identity record (reference schema: IdentityItem).
type IdentityItem struct {
	ExternalID   string  `json:"external_id"`
	Username     string  `json:"username"`
	DisplayName  string  `json:"display_name"`
	Email        string  `json:"email"`
	Department   string  `json:"department"`
	Source       string  `json:"source"`
	IsActive     bool    `json:"is_active"`
	IsPrivileged bool    `json:"is_privileged"`
	MFAEnabled   bool    `json:"mfa_enabled"`
	MFAMethod    string  `json:"mfa_method"`
	LastLoginAt  *string `json:"last_login_at"`
}

// ServiceExposureItem is a top-level flattened service exposure
// (reference schema: ServiceExposureItem). It carries the same three v5 structured
// service fields as ServiceItem (D-02 — both representations have full fidelity).
type ServiceExposureItem struct {
	AssetExternalID string `json:"asset_external_id"`
	AssetID         string `json:"asset_id"`
	Port            int    `json:"port"`
	Protocol        string `json:"protocol"`
	ServiceName     string `json:"service_name"`
	ExposureLevel   string `json:"exposure_level"`
	TLSVersion      string `json:"tls_version"`
	// v5 (PAY-03, D-02/D-03) — nullable.
	ServiceVersion *string `json:"service_version"`
	Product        *string `json:"product"`
	CPE            *string `json:"cpe"`
	// v6 (FPRINT-03) — service-identity provenance, nullable (parity with
	// ServiceItem so both representations carry full fidelity, D-02).
	ServiceIdentitySource     *string  `json:"service_identity_source"`
	ServiceIdentityConfidence *float64 `json:"service_identity_confidence"`
}

// VulnerabilityItem is one CVE finding (reference schema: VulnerabilityItem).
type VulnerabilityItem struct {
	AssetExternalID string   `json:"asset_external_id"`
	AssetID         string   `json:"asset_id"`
	CVEID           string   `json:"cve_id"`
	Title           string   `json:"title"`
	Severity        string   `json:"severity"`
	CVSSScore       *float64 `json:"cvss_score"`
	FixAvailable    bool     `json:"fix_available"`
	PatchDueAt      *string  `json:"patch_due_at"`
	ServicePort     *int     `json:"service_port"`
	ServiceProtocol string   `json:"service_protocol"`
}

// ConfigurationCheckItem is one configuration check result
// (reference schema: ConfigurationCheckItem).
type ConfigurationCheckItem struct {
	AssetExternalID string `json:"asset_external_id"`
	AssetID         string `json:"asset_id"`
	CheckCode       string `json:"check_code"`
	Title           string `json:"title"`
	Status          string `json:"status"`
	Description     string `json:"description"`
	Severity        string `json:"severity"`
	ExpectedValue   string `json:"expected_value"`
	ObservedValue   string `json:"observed_value"`
	ServicePort     *int   `json:"service_port"`
	ServiceProtocol string `json:"service_protocol"`
}

// PasswordPolicyItem is a default-domain or PSO password policy
// (reference schema: PasswordPolicyItem).
type PasswordPolicyItem struct {
	PolicyName         string   `json:"policy_name"`
	Scope              string   `json:"scope"`
	MinLength          *int     `json:"min_length"`
	HistoryLength      *int     `json:"history_length"`
	MaxAgeDays         *int     `json:"max_age_days"`
	MinAgeDays         *int     `json:"min_age_days"`
	LockoutThreshold   *int     `json:"lockout_threshold"`
	LockoutDurationMin *int     `json:"lockout_duration_minutes"`
	ComplexityRequired *bool    `json:"complexity_required"`
	AppliesTo          []string `json:"applies_to"`
	EvidenceDN         string   `json:"evidence_dn"`
}

// SoftwareInventoryItem is a per-host installed-software entry
// (reference schema: SoftwareInventoryItem).
type SoftwareInventoryItem struct {
	AssetExternalID string            `json:"asset_external_id"`
	DisplayName     string            `json:"display_name"`
	DisplayVersion  *string           `json:"display_version"`
	Publisher       *string           `json:"publisher"`
	InstallDate     *string           `json:"install_date"`
	InstallSource   string            `json:"install_source"`
	SourceEvidence  map[string]string `json:"source_evidence"`
}

// MissingKbItem is a missing-KB row (reference schema: MissingKbItem).
type MissingKbItem struct {
	AssetExternalID string  `json:"asset_external_id"`
	KBID            string  `json:"kb_id"`
	CVE             string  `json:"cve"`
	Title           string  `json:"title"`
	Severity        string  `json:"severity"`
	ReleasedDate    *string `json:"released_date"`
}

// TLSVersionResult is one row of the per-version TLS acceptance matrix
// (reference schema: TlsVersionResult).
type TLSVersionResult struct {
	Version          string `json:"version"`
	Accepted         bool   `json:"accepted"`
	NegotiatedCipher string `json:"negotiated_cipher"`
	WeakCipher       bool   `json:"weak_cipher"`
	Error            string `json:"error"`
}

// TLSProbeItem is an internal-host TLS posture probe result. ProbedAt is an
// RFC3339 timestamp string the reference schema's datetime field parses.
type TLSProbeItem struct {
	AssetExternalID string             `json:"asset_external_id"`
	Host            string             `json:"host"`
	Port            int                `json:"port"`
	Results         []TLSVersionResult `json:"results"`
	ProbedAt        string             `json:"probed_at"`
}

// NewEmpty returns an empty-ish but strict-valid v8 payload: schema_version
// SchemaVersion (8), the given payload_type, every required slice initialised to
// its empty literal (so each marshals to "[]" not "null"), a nil payload_id_hash
// (JSON null — the Collector runner stamps it) and a nil scan_status (JSON null —
// a complete scan). This is what the Phase-2 engine emits before
// any real scanning logic lands (D-04).
func NewEmpty(payloadType, collectorVersion string) Payload {
	return Payload{
		SchemaVersion:       SchemaVersion,
		PayloadType:         payloadType,
		CollectorVersion:    collectorVersion,
		Assets:              []AssetItem{},
		Identities:          []IdentityItem{},
		ServiceExposures:    []ServiceExposureItem{},
		Vulnerabilities:     []VulnerabilityItem{},
		ConfigurationChecks: []ConfigurationCheckItem{},
		PasswordPolicies:    []PasswordPolicyItem{},
		SoftwareInventory:   []SoftwareInventoryItem{},
		MissingKbs:          []MissingKbItem{},
		TLSProbes:           []TLSProbeItem{},
		PayloadIDHash:       nil,
		ScanStatus:          nil,
	}
}

// Normalize forces every REQUIRED container — top-level and nested — to a
// non-nil value so it marshals to the empty literal ("[]" / "{}") rather than
// JSON "null" (WR-02). NewEmpty handles the top-level lists, but a populated
// asset built from scratch in a later scanning stage (Phase 3+) can carry nil
// nested slices/maps: AssetItem.Services / AssetItem.NetworkAliases,
// ClassificationEvidence.Evidence / ClassificationEvidence.SecurityFlags,
// InstalledKbs.Kbs, PasswordPolicyItem.AppliesTo,
// SoftwareInventoryItem.SourceEvidence and TLSProbeItem.Results all mirror a required, default-empty field in the
// reference schema — the strict (unknown-fields-forbidden) schema 400-rejects a
// null for any of them, which would silently drop a populated asset's evidence.
// Call this immediately before marshalling the wire payload.
func (p *Payload) Normalize() {
	// Top-level required lists (belt-and-braces: a Phase-3 stage may replace
	// a whole slice with a nil one).
	if p.Assets == nil {
		p.Assets = []AssetItem{}
	}
	if p.Identities == nil {
		p.Identities = []IdentityItem{}
	}
	if p.ServiceExposures == nil {
		p.ServiceExposures = []ServiceExposureItem{}
	}
	if p.Vulnerabilities == nil {
		p.Vulnerabilities = []VulnerabilityItem{}
	}
	if p.ConfigurationChecks == nil {
		p.ConfigurationChecks = []ConfigurationCheckItem{}
	}
	if p.PasswordPolicies == nil {
		p.PasswordPolicies = []PasswordPolicyItem{}
	}
	if p.SoftwareInventory == nil {
		p.SoftwareInventory = []SoftwareInventoryItem{}
	}
	if p.MissingKbs == nil {
		p.MissingKbs = []MissingKbItem{}
	}
	if p.TLSProbes == nil {
		p.TLSProbes = []TLSProbeItem{}
	}

	// Nested required containers.
	for i := range p.Assets {
		a := &p.Assets[i]
		if a.Services == nil {
			a.Services = []ServiceItem{}
		}
		if a.NetworkAliases == nil {
			a.NetworkAliases = []NetworkAliasItem{}
		}
		if a.Classification != nil {
			if a.Classification.Evidence == nil {
				a.Classification.Evidence = map[string]string{}
			}
			if a.Classification.SecurityFlags == nil {
				a.Classification.SecurityFlags = []string{}
			}
		}
		if a.InstalledKbs != nil && a.InstalledKbs.Kbs == nil {
			a.InstalledKbs.Kbs = []string{}
		}
	}
	for i := range p.PasswordPolicies {
		if p.PasswordPolicies[i].AppliesTo == nil {
			p.PasswordPolicies[i].AppliesTo = []string{}
		}
	}
	for i := range p.SoftwareInventory {
		if p.SoftwareInventory[i].SourceEvidence == nil {
			p.SoftwareInventory[i].SourceEvidence = map[string]string{}
		}
	}
	for i := range p.TLSProbes {
		if p.TLSProbes[i].Results == nil {
			p.TLSProbes[i].Results = []TLSVersionResult{}
		}
	}
}
