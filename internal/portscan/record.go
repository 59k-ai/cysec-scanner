// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package portscan

import (
	"sort"
	"strconv"

	"github.com/59k-ai/cysec-scanner/internal/scanstate"
	"github.com/59k-ai/cysec-scanner/payload"
)

// Found is one open TCP port with what is known about its service and the text
// banner it sent. Service.Port is required; the rest may be empty.
type Found struct {
	Service payload.ServiceItem
	Banner  string
}

// Record merges ports that another tool found into an asset, exactly as Run
// merges its own. admit, when set, sees the asset under the accumulator lock and
// can refuse it with an error, before anything changes. known is false when no
// asset has externalID. Banners are untrusted, so they are cut and cleaned like
// the ones this stage reads itself.
func Record(st *scanstate.ScanState, externalID string, found []Found, admit func(*payload.AssetItem) error) (known bool, err error) {
	clean := make([]Found, 0, len(found))
	for _, f := range found {
		if len(f.Banner) > maxBannerBytes {
			f.Banner = f.Banner[:maxBannerBytes]
		}
		f.Banner = sanitizeBanner([]byte(f.Banner))
		f.Service = scanstate.CopyService(f.Service)
		clean = append(clean, f)
	}
	return st.UpdateAssetBanners(externalID, func(a *payload.AssetItem, banners map[int]string) error {
		if admit != nil {
			if err := admit(a); err != nil {
				return err
			}
		}
		if len(clean) > 0 {
			mergeOpenPorts(a, banners, clean)
		}
		return nil
	})
}

// mergeOpenPorts is the one place open ports become services and a verdict. It
// unites added with the ports already on the asset and classifies the union, so
// the result does not depend on how many calls the ports arrived in. banners is
// the asset's stored banner map; the fingerprint stage reads it later without a
// second dial, and raw banners never reach the wire.
//
// It runs under the accumulator lock. The services and the classification are
// replaced, never written in place, because snapshots taken with Assets share
// them.
func mergeOpenPorts(a *payload.AssetItem, banners map[int]string, added []Found) {
	resetOSHint(a, banners)

	added = append([]Found(nil), added...)
	sort.SliceStable(added, func(i, j int) bool { return added[i].Service.Port < added[j].Service.Port })
	services := append([]payload.ServiceItem{}, a.Services...)
	relabel := make([]payload.ServiceItem, 0, len(added))
	for _, f := range added {
		s := withDefaults(f)
		if banners[s.Port] == "" {
			banners[s.Port] = f.Banner
		}
		i := indexOfTCP(services, s.Port)
		if i < 0 {
			services = append(services, s)
			relabel = append(relabel, s)
		} else if fillService(&services[i], s) {
			relabel = append(relabel, services[i])
		}
	}
	sort.SliceStable(services, func(i, j int) bool { return services[i].Port < services[j].Port })
	a.Services = services

	a.Classification = scanstate.CopyClassification(a.Classification)
	mergeVerdict(a, classify(inputFor(a, banners)))
	// Service-identity provenance rides the classification evidence map, never a
	// new wire field (D-07/D-08/D-12). mergeVerdict already made Evidence non-nil,
	// so these keys land safely.
	for _, s := range relabel {
		port := strconv.Itoa(s.Port)
		delete(a.Classification.Evidence, "service_identity_source:"+port)
		delete(a.Classification.Evidence, "service_identity_confidence:"+port)
	}
	for k, v := range serviceIdentityProvenance(relabel) {
		a.Classification.Evidence[k] = v
	}
}

// inputFor assembles the classifier input from everything known about the asset.
func inputFor(a *payload.AssetItem, banners map[int]string) classifyInput {
	openPorts := make([]int, 0, len(a.Services))
	for _, s := range a.Services {
		if isTCP(s) {
			openPorts = append(openPorts, s.Port)
		}
	}
	// Single aggregated product/OS hint by ascending-port precedence (D-10): the
	// lowest-numbered open port supplying a non-empty hint wins.
	productHint, osCue := aggregateHints(openPorts, func(p int) (string, string) {
		return bannerHints(p, bannerResult{Text: banners[p]})
	})
	return classifyInput{
		OpenPorts:        openPorts,
		Banners:          banners,
		ProductHint:      productHint,
		OSCue:            osCue,
		OUIVendor:        vendorFor(a.MACAddress),
		ExistingEvidence: existingEvidence(a),
	}
}

// resetOSHint takes back an os_fingerprint_hint that an earlier verdict of this
// classifier wrote, so the next verdict can set it from the full port set.
// mergeVerdict never overwrites a specific hint, and without this the hint would
// depend on which ports were recorded first. A hint of any other origin stays.
func resetOSHint(a *payload.AssetItem, banners map[int]string) {
	in := inputFor(a, banners)
	if in.ExistingEvidence[evidenceKeyAssetTypeSource] != classifySource {
		return
	}
	if hint := classify(in).OSHint; hint != "" && hint == a.OSFingerprintHint {
		a.OSFingerprintHint = in.ExistingEvidence[discoveryOSTTLFamilyKey]
	}
}

// withDefaults completes one service: protocol, well-known name, exposure, and
// the light banner parse when the service names no identity.
func withDefaults(f Found) payload.ServiceItem {
	s := f.Service
	s.Protocol = "tcp"
	if s.ServiceName == "" {
		s.ServiceName = serviceNameByPort[s.Port]
	}
	if s.ExposureLevel == "" {
		s.ExposureLevel = "internal"
	}
	if !hasIdentity(s) {
		s.Product, s.ServiceVersion = parseServiceIdentity(s.Port, bannerResult{Text: f.Banner})
	}
	return s
}

// fillService merges a second record of the same port into dst: empty fields are
// filled, and the identity (product, version, CPE, source, confidence) moves as
// one block when dst has none, or when only the new one names its source. It
// reports whether the identity was taken over.
func fillService(dst *payload.ServiceItem, s payload.ServiceItem) bool {
	if dst.ServiceName == "" {
		dst.ServiceName = s.ServiceName
	}
	if dst.TLSVersion == "" {
		dst.TLSVersion = s.TLSVersion
	}
	if !hasIdentity(s) || (hasIdentity(*dst) && (namesSource(*dst) || !namesSource(s))) {
		return false
	}
	dst.Product, dst.ServiceVersion, dst.CPE = s.Product, s.ServiceVersion, s.CPE
	dst.ServiceIdentitySource, dst.ServiceIdentityConfidence = s.ServiceIdentitySource, s.ServiceIdentityConfidence
	return true
}

// namesSource reports whether the identity comes from something better than our
// own light banner parse. The fingerprint stage stamps a light parse it could not
// improve with classifySource, so that label counts as no source.
func namesSource(s payload.ServiceItem) bool {
	return s.ServiceIdentitySource != nil && *s.ServiceIdentitySource != classifySource
}

// hasIdentity reports whether a service carries any structured identity.
func hasIdentity(s payload.ServiceItem) bool {
	return s.Product != nil || s.ServiceVersion != nil || s.CPE != nil || s.ServiceIdentitySource != nil
}

// isTCP reports whether a recorded service is a TCP one.
func isTCP(s payload.ServiceItem) bool { return s.Protocol == "" || s.Protocol == "tcp" }

// indexOfTCP returns the index of the TCP service on port, or -1.
func indexOfTCP(services []payload.ServiceItem, port int) int {
	for i, s := range services {
		if s.Port == port && isTCP(s) {
			return i
		}
	}
	return -1
}
