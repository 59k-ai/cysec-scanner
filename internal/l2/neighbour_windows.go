// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi       = windows.NewLazySystemDLL("iphlpapi.dll")
	getIPNetTable2 = iphlpapi.NewProc("GetIpNetTable2")
	freeMibTable   = iphlpapi.NewProc("FreeMibTable")
)

func readIPv4Neighbours() ([]neighbour, error) { return readNeighbours() }

// readNeighbours reads the neighbour table of both IP versions. It sends nothing.
func readNeighbours() ([]neighbour, error) {
	for _, p := range []*windows.LazyProc{getIPNetTable2, freeMibTable} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("neighbour table: %w", err)
		}
	}
	var table unsafe.Pointer
	r, _, _ := getIPNetTable2.Call(windows.AF_UNSPEC, uintptr(unsafe.Pointer(&table)))
	if table != nil {
		defer func() { _, _, _ = freeMibTable.Call(uintptr(table)) }()
	}
	switch status := windows.Errno(r); {
	case status == windows.ERROR_NOT_FOUND: // no entries
		return nil, nil
	case status != 0:
		return nil, fmt.Errorf("neighbour table: %w", status)
	case table == nil:
		return nil, errNeighbourTable
	}
	n := *(*uint32)(table)
	if n > maxIPNetRows {
		return nil, errNeighbourTable
	}
	// parseIPNetTable copies what it keeps, before the table is freed.
	return parseIPNetTable(unsafe.Slice((*byte)(table), ipNetHeaderSize+int(n)*ipNetRowSize))
}
