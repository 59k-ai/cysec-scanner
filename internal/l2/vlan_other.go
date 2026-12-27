// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package l2

// readVLANs returns nothing: the reduced version sees no frames, so no tags.
func readVLANs() (map[int]int, error) { return nil, nil }
