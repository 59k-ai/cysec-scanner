// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import "golang.org/x/sys/windows"

// Windows has no datagram ICMP socket: a raw one, which needs administrator
// rights.
const echoNetwork = "ip6:ipv6-icmp"

// errOversize: the datagram was larger than the buffer.
const errOversize = windows.WSAEMSGSIZE
