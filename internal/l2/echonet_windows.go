// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

package l2

import "golang.org/x/sys/windows"

// Windows has no datagram ICMP socket, so this is a raw one. Whether that needs
// administrator rights depends on the system: Windows Server 2025 also gives it
// to an unprivileged account. A refusal shows in the coverage as socket_error.
const echoNetwork = "ip6:ipv6-icmp"

// errOversize: the datagram was larger than the buffer.
const errOversize = windows.WSAEMSGSIZE
