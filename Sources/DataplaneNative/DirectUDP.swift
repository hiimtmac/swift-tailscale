// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import AsyncAlgorithms
import Compatibility
package import Control
package import Dataplane
import Disco
package import NIOCore
package import Transport
package import TransportNative
import Tunnel
package import TunnelIO

/// The socket owner recovers transient failures without restarting STUN or
/// discovery. All three runners remain joined children of this scope.
/// See <doc:STUNProbing#The-shared-socket>.
package enum DirectUDP {
	package static func run<C: Clock<Duration>>(
		socket: UDPDriver.Socket,
		transport: UnderlayTransportID,
		runtime: PeerRuntime<C, DiscoAddress>,
		stun: STUNRuntime<C>,
		outgoing: AsyncChannel<UDPDriver.Datagram>,
		unixTime: @Sendable @escaping () -> Duration,
		onInbound: @Sendable @escaping (consuming InboundResult<DiscoAddress>) async -> Void,
		onMeasurement: @Sendable @escaping (SocketAddress) async -> Void = { _ in },
		onControlError: @Sendable @escaping (MapPollingError) async -> Void = { _ in }
	) async throws(STUNError) {
		defer { outgoing.finish() }
		let recovery = RecoveringUDPSocket(socket: socket, clock: runtime.clock)
		do {
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					try await stun.run(
						send: { server, bytes throws(STUNError) in
							do {
								var buffer = ByteBuffer()
								buffer.writeBytes(bytes.span.bytes)
								try await recovery.send(
									.init(
										remoteAddress: server,
										data: buffer
									)
								)
							} catch {
								throw .io
							}
						},
						onMeasurement: onMeasurement,
						onEndpoints: { await runtime.updateDiscoveryEndpoints($0) },
						onControlError: onControlError
					)
				}
				group.addTask {
					for await datagram in outgoing {
						do throws(UDPRecoveryError) {
							try await recovery.send(datagram)
						} catch {
							// Rust drops failed sends and keeps its receive loop alive.
							if error == .unavailable || error.rebinds { continue }
							throw error
						}
					}
				}
				group.addTask {
					try await recovery.run { datagram throws(UDPRecoveryError) in
						do {
							let endpoint: Disco.Endpoint
							do {
								endpoint = try Disco.Endpoint(socket: datagram.remoteAddress)
							} catch {
								// A source without a representable IP endpoint cannot be routed.
								return
							}
							let source = UnderlayDestination(
								transport: transport,
								endpoint: DiscoAddress.udp(endpoint)
							)
							var packets = UniqueArray<Tunnel::Packet>()
							packets.append(Tunnel::Packet(datagram.data.readableBytesUInt8Span))
							var result = try await runtime.processInbound(
								packets,
								from: source,
								unixTime: unixTime()
							)
							await stun.receive(Swift::exchange(&result.stun, with: ProtocolBatch(source: source)))
							// The caller handles normal WireGuard output and Disco batches;
							// this task owns only classification and STUN delivery.
							await onInbound(result)
						} catch {
							throw .io(String(describing: error))
						}
					}
				}
				_ = try await group.next()
			}
		} catch {
			if Task.isCancelled { throw .cancelled }
			if let error = error as? STUNError { throw error }
			throw .io
		}
	}
}
