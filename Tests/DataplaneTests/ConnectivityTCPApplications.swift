// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Real-peer acceptance of the pinned tcp_connect_tun_async stream contract.
import AsyncAlgorithms
import BART
import Netstack
import Testing
import Tunnel

struct ConnectivityTCPApplications: Sendable {
	private let requests4 = AsyncChannel<UInt8>()
	private let requests6 = AsyncChannel<UInt8>()
	private let replies = AsyncChannel<Bool>()

	func exchange(
		_ sequence: UInt8,
		ipv6: Bool
	) async {
		await (ipv6 ? requests6 : requests4).send(sequence)
		var reply = replies.makeAsyncIterator()
		#expect(await reply.next() == true)
	}

	func finish() async {
		requests4.finish()
		requests6.finish()
		var reply = replies.makeAsyncIterator()
		#expect(await reply.next() == true)
		#expect(await reply.next() == true)
	}

	func run(
		stack: UserspaceStack,
		ipv6: Bool
	) async throws(NetstackError) {
		let local: IPAddress =
			ipv6
			? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : .v4([100, 0, 0, 1])
		let remote: IPAddress =
			ipv6
			? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]) : .v4([100, 0, 0, 2])
		try await stack.withTCPConnection(
			from: .init(address: local, port: 80),
			to: .init(address: remote, port: 80)
		) { stream throws(NetstackError) in
			for await sequence in ipv6 ? requests6 : requests4 {
				// Larger than the default 16 KiB rings; validate framing independently
				// of segment boundaries and partial application reads/writes.
				let expected = (0..<32_768).map { UInt8(truncatingIfNeeded: $0 &* 17 &+ Int(sequence)) }
				var pending = Packet(expected.span)
				while pending.count > 0 {
					let sent = try await stream.send(pending)
					pending.removeFirst(sent)
				}
				var received: [UInt8] = []
				while received.count < expected.count {
					guard
						let packet = try await stream.receive(maximumLength: expected.count - received.count)
					else { throw .connectionReset }
					received.append(contentsOf: packet.packetContents())
				}
				#expect(received == expected)
				await replies.send(true)
			}
			try await stream.finishSending()
			var final: [UInt8] = []
			while let packet = try await stream.receive() {
				final.append(contentsOf: packet.packetContents())
			}
			#expect(final == Array("done\n".utf8))
			await replies.send(true)
		}
	}

	static func hasPayload(
		_ bytes: [UInt8],
		ipv6: Bool
	) -> Bool {
		guard bytes.count >= 40, bytes[0] >> 4 == (ipv6 ? 6 : 4) else { return false }
		let offset = ipv6 ? 40 : Int(bytes[0] & 15) * 4
		guard bytes[ipv6 ? 6 : 9] == 6, bytes.count >= offset + 20 else { return false }
		return bytes.count > offset + Int(bytes[offset + 12] >> 4) * 4
	}
}
