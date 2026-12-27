// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"time"
)

const (
	ndpTimeout   = 5 * time.Second
	maxNDPOutput = 1 << 20
)

// readNeighbours reads the IPv6 neighbour table with ndp. It sends nothing. An
// output longer than maxNDPOutput counts as a failure.
func readNeighbours() ([]neighbour, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	index := map[string]int{}
	for _, i := range ifaces {
		index[i.Name] = i.Index
	}
	ctx, cancel := context.WithTimeout(context.Background(), ndpTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/ndp", "-an")
	cmd.WaitDelay = time.Second
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(pipe, maxNDPOutput+1))
	if len(out) > maxNDPOutput {
		cancel()
		err = errNeighbourTable
	}
	if werr := cmd.Wait(); err == nil {
		err = werr
	}
	if err != nil {
		return nil, fmt.Errorf("neighbour table: %w", err)
	}
	return parseNeighbourNDP(out, index)
}
