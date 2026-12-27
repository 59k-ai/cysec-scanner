// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package l2

import "github.com/59k-ai/cysec-scanner/internal/netutil"

// openLink has no implementation here yet: every interface reports
// unavailable/platform_limited.
func openLink(netutil.Interface) (link, error) { return nil, errNoPlatform }

func readNeighbours() ([]neighbour, error) { return nil, nil }
