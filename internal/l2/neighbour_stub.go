// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

package l2

func readNeighbours() ([]neighbour, error) { return nil, errNoPlatform }
