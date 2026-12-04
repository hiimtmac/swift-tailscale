// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime|depends on.*scoped|cannot be inferred
import DERP

func invalid(_ packet: consuming ReceivedPacket) -> Span<UInt8> {
	packet.payload
}
