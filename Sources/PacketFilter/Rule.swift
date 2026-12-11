// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A network access grant. Source, protocol, and destination must all match.
/// Empty defaults preserve the core Rust rule; JSON protocol defaults belong
/// to the control-plane decoder. Evaluation is grant-only.
///
/// These copyable configuration values use Array's copy-on-write storage so a
/// copied ruleset can be edited independently without eagerly copying buffers.
package struct Rule: Sendable, Equatable {
	package var src: SrcMatch
	package var protos: [IpProto]
	package var dst: [DstMatch]

	package init(
		src: SrcMatch = SrcMatch(),
		protos: [IpProto] = [],
		dst: [DstMatch] = []
	) {
		self.src = src
		self.protos = protos
		self.dst = dst
	}

	package func matches(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> Bool {
		protos.contains(packet.ipProto) && src.matches(packet, caps: caps)
			&& dst.contains { $0.matches(packet) }
	}
}

/// A collection of grants stored under one filter name.
package typealias Ruleset = [Rule]
