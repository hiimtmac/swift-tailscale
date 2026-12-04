// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
@testable import DataplaneNative
import Disco
import Keys
import Testing
import Transport
import Tunnel

@testable import Control
@testable import Dataplane

@Suite("NaCl acceptance does not bypass Disco peer admission")
struct NaClAdmissionTests {
	@Test("unconfigured low-order senders and configured zero sentinel remain unknown peers")
	func peerBoundary() async throws {
		let local = try DiscoKeyPair(bytes: .init(repeating: 2))
		let sender = try DiscoKeyPair(bytes: .init(repeating: 1))
		let udp = UnderlayTransportID(1)
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local.clone())
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = sender.publicKey
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		let body: [UInt8] = [3, 0]
		for lowByte: UInt8 in [0, 1] {
			let low = DiscoPublicKey(bytes: InlineArray { $0 == 0 ? lowByte : 0 })
			let original = try CryptoBox.seal(
				body.span,
				to: low,
				using: sender,
				nonce: .init(repeating: 8)
			)
			var forged = original.indices.map { original[$0] }
			for i in 0..<32 { forged[6 + i] = low.bytes[i] }
			#expect(try CryptoBox.open(forged.span, using: local.privateKey) == body)
			if lowByte == 0 {
				// A zero key advertised by Control still represents no Disco key.
				peer.discoKey = low
				try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
			}
			await #expect(throws: DiscoExchangeError.unknownPeer) {
				_ = try await runtime.receiveDisco(
					Tunnel.Packet(forged.span),
					from: .init(
						transport: udp,
						endpoint: .udp(.init(address: .v4([127, 0, 0, 1]), port: 1234))
					),
					udpTransport: udp
				)
			}
		}
	}
}
