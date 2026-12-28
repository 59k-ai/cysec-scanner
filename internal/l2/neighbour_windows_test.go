// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"encoding/csv"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/59k-ai/cysec-scanner/internal/netutil"
)

// powershell runs a read-only query and returns its rows without the header.
func powershell(t *testing.T, query string) [][]string {
	t.Helper()
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		query+" | ConvertTo-Csv -NoTypeInformation").Output()
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(out))).ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	if len(rows) == 0 {
		return nil
	}
	return rows[1:]
}

type winNeighbour struct {
	key   string // interface index, address, MAC
	state string
}

func netNeighbours(t *testing.T) []winNeighbour {
	t.Helper()
	var out []winNeighbour
	for _, r := range powershell(t, "Get-NetNeighbor | Select-Object ifIndex,IPAddress,LinkLayerAddress,State") {
		index, _ := strconv.Atoi(r[0])
		a, err := netip.ParseAddr(r[1])
		mac, merr := net.ParseMAC(r[2])
		if err == nil && merr == nil {
			out = append(out, winNeighbour{fmt.Sprintf("%d %s %s", index, a.WithZone(""), mac), r[3]})
		}
	}
	return out
}

func TestWindowsNeighbourTable(t *testing.T) {
	before := netNeighbours(t)
	var first []neighbour
	for i := range 100 {
		list, err := readNeighbours()
		if err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
		if i == 0 {
			first = list
		}
	}
	all := append(before, netNeighbours(t)...)

	// Nothing below is skipped with t.Skip: CI accepts no skipped test.
	known, usable := map[string]bool{}, 0
	for _, n := range all {
		known[n.key] = true
		switch n.state {
		case "Reachable", "Stale", "Delay", "Probe":
			usable++
		}
	}
	got := map[string]bool{}
	for _, n := range first {
		key := fmt.Sprintf("%d %s %s", n.iface, n.addr, n.mac)
		got[key] = true
		if !known[key] {
			t.Errorf("entry not in Get-NetNeighbor: %s", key)
		}
	}
	v4, err := IPv4Neighbours()
	if err != nil {
		t.Errorf("IPv4 neighbours: %v", err)
	}
	for _, n := range v4 {
		if !n.Addr.Is4() {
			t.Errorf("%s among the IPv4 neighbours", n.Addr)
		}
	}
	routes := powershell(t, "Get-NetRoute | Where-Object DestinationPrefix -eq '0.0.0.0/0' | Select-Object ifIndex,NextHop")
	// The CI runner has a gateway, so there a check that did not run is a failure.
	missed := t.Logf
	if os.Getenv("GITHUB_ACTIONS") == "true" && len(routes) > 0 {
		missed = t.Errorf
	}
	switch {
	case usable == 0:
		missed("not checked: this machine has no neighbour that could be listed")
	case len(first) == 0:
		t.Errorf("no entry, though Get-NetNeighbor shows %d", usable)
	}

	checked := false
	for _, r := range routes {
		prefix := r[0] + " " + r[1] + " "
		for _, n := range before {
			if strings.HasPrefix(n.key, prefix) && (n.state == "Reachable" || n.state == "Stale") {
				checked = true
				if !got[n.key] {
					t.Errorf("default gateway missing or with another MAC: want %s", n.key)
				}
			}
		}
	}
	if !checked {
		missed("not checked: no default gateway with a learnt neighbour entry")
	}
}

func TestWindowsEchoSocket(t *testing.T) {
	l, err := openLink(netutil.Interface{Name: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	if err := l.(echoLink).openError(); err != nil {
		t.Errorf("ICMPv6 socket: %v", err)
	}
}
