// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Keys
import NIOCore
import NIOSSL
import Noise

enum ControlConnection {
	struct Connected: Sendable {
		let channel: any Channel
		let multiplexer: ControlHTTP2.Multiplexer
	}

	/// The caller owns cancellation and closes the returned connection on every exit.
	static func open<C: Clock<Duration>>(
		endpoint: ControlEndpoint,
		address: SocketAddress?,
		keyAddress: SocketAddress?,
		machineKey: borrowing MachinePrivateKey,
		trustRoots: NIOSSLTrustRoots,
		proxies: ProxyConfiguration? = nil,
		clock: C,
		deadline: C.Instant,
		attempt: ControlConnectionAttempt,
		dialTimeout: Duration? = nil,
		keyCache: ControlKeyCache? = nil
	) async throws(RegistrationError) -> Connected {
		do {
			let serverKey: MachinePublicKey
			if let cached = keyCache?.value {
				serverKey = cached
			} else {
				serverKey = try await ControlDeadline.run(
					clock: clock,
					deadline: deadline,
					attempt: attempt
				) {
					try await ControlKeyFetch.fetch(
						endpoint: endpoint,
						address: keyAddress,
						trustRoots: trustRoots,
						proxies: proxies,
						attempt: attempt,
						clock: clock
					)
				}
			}
			let handshake = try ControlNoiseHandshake(
				machineKey: machineKey,
				controlKey: serverKey,
				version: UInt16(CapabilityVersion.current.rawValue)
			)
			let initiation = ControlHandshakeHeader.encode(handshake.initiation)
			let connected = try await ControlDeadline.run(
				clock: clock,
				deadline: deadline,
				attempt: attempt
			) {
				let upgrade = try await ControlSocket.connect(
					endpoint: endpoint,
					address: address,
					trustRoots: trustRoots,
					proxies: proxies,
					attempt: attempt,
					clock: clock,
					dialTimeout: dialTimeout
				) { channel, target in
					try ControlHTTPUpgrade.install(
						on: channel,
						authority: endpoint.authority,
						target: target,
						initiation: initiation
					)
				}
				let connection = try await upgrade.get()
				let responseFuture = try await connection.channel.eventLoop.submit {
					connection.gate.value.response.futureResult
				}.get()
				return try await (connection, responseFuture.get())
			}
			let connection = connected.0
			let session = try handshake.finish(
				response: connected.1.readableBytesUInt8Span,
				machineKey: machineKey
			)
			let mux = try await ControlHTTP2.install(session: session, on: connection)
			keyCache?.store(serverKey)
			return Connected(channel: connection.channel, multiplexer: mux)
		} catch {
			attempt.cancel()
			let failure = RegistrationError.wrapping(error)
			keyCache?.invalidate(after: failure)
			throw failure
		}
	}
}
