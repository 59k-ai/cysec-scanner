// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package l2

import "syscall"

// A datagram ICMPv6 socket, which needs no rights.
const echoNetwork = "udp6"

// errOversize: the datagram was larger than the buffer.
const errOversize = syscall.EMSGSIZE
