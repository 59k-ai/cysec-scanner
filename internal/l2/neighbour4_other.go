// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package l2

// The ways the engine has to read the IPv4 table on macOS, sysctl and arp -an, do
// not show the state of an entry.
func readIPv4Neighbours() ([]neighbour, error) { return nil, errNoPlatform }
