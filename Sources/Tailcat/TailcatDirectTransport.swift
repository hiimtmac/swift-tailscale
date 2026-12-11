// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Shares one STUN and discovery state across the IPv4 and optional IPv6 sockets.
// Reports failures to the Tailcat runtime.

import BART
import Compatibility
import Control
import Dataplane
import DataplaneNative
import Disco
import NIOCore
import Tailscale
import Transport
import TransportNative
import Tunnel
import TunnelIO

/// Direct UDP for a Tailcat endpoint: an IPv4 socket and, when the host allows
/// it, an IPv6 socket, as Go's magicsock binds both. Both deliver into the peer
/// runtime under one underlay transport, so discovery treats them as one path set.
struct TailcatDirectTransport: Sendable {
	private let ipv4: RecoveringUDPSocket<ContinuousClock>
	private let ipv6: RecoveringUDPSocket<ContinuousClock>?
	private let port4: UInt16?
	private let port6: UInt16?
	private let peers: PeerRuntime<ContinuousClock, DiscoAddress>
	private let stun: STUNRuntime<ContinuousClock>
	private let gate: DirectPathGate?
	private let unixTime: @Sendable () -> Duration

	init(
		socket4: UDPDriver.Socket,
		socket6: UDPDriver.Socket?,
		clock: ContinuousClock,
		peers: PeerRuntime<ContinuousClock, DiscoAddress>,
		stun: STUNRuntime<ContinuousClock>,
		gate: DirectPathGate?,
		unixTime: @escaping @Sendable () -> Duration
	) {
		ipv4 = RecoveringUDPSocket(socket: socket4, clock: clock)
		ipv6 = socket6.map { RecoveringUDPSocket(socket: $0, clock: clock) }
		port4 = (socket4.channel.localAddress?.port).flatMap(UInt16.init(exactly:))
		port6 = (socket6?.channel.localAddress?.port).flatMap(UInt16.init(exactly:))
		self.peers = peers
		self.stun = stun
		self.gate = gate
		self.unixTime = unixTime
	}

	/// Runs the sockets and STUN until cancellation or the first failure.
	/// `receive` handles each classified inbound batch; per-packet failures are
	/// packet loss, as on the node. `onEndpoints` sees every local and STUN
	/// endpoint publication after the peer runtime does.
	func run(
		receive: @escaping @Sendable (consuming InboundResult<DiscoAddress>) async -> Void,
		onEndpoints: @escaping @Sendable ([Control::Endpoint]) async -> Void
	) async -> NodeError? {
		await withTaskGroup(of: NodeError?.self) { group in
			defer { group.cancelAll() }
			for socket in [ipv4, ipv6].compactMap(\.self) {
				group.addTask {
					do throws(UDPRecoveryError) {
						try await socket.runBatches { batch throws(UDPRecoveryError) in
							await incoming(batch, receive: receive)
						}
						return Task.isCancelled ? nil : .serviceEnded(.direct)
					} catch {
						return Task.isCancelled ? nil : .udp(error)
					}
				}
			}
			group.addTask {
				do throws(STUNError) {
					try await stun.run(
						send: { server, bytes throws(STUNError) in
							do throws(UDPRecoveryError) {
								var buffer = ByteBuffer()
								buffer.writeBytes(bytes.span.bytes)
								try await send(.init(remoteAddress: server, data: buffer))
							} catch {
								throw error == .cancelled ? .cancelled : .io
							}
						},
						onEndpoints: { endpoints in
							await peers.updateDiscoveryEndpoints(endpoints)
							await onEndpoints(endpoints)
						}
					)
					return Task.isCancelled ? nil : .serviceEnded(.direct)
				} catch {
					return Task.isCancelled ? nil : .service(error, in: .direct)
				}
			}
			while let result = await group.next() {
				if let result { return result }
				if Task.isCancelled { return nil }
			}
			return nil
		}
	}

	/// Sends on the socket of the datagram's family. Without an IPv6 socket,
	/// IPv6 datagrams are dropped, as the node does.
	func send(_ datagram: UDPDriver.Datagram) async throws(UDPRecoveryError) {
		if let gate, !gate.isOpen { return }
		if case .v4 = datagram.remoteAddress {
			try await ipv4.send(datagram)
		} else if let ipv6 {
			try await ipv6.send(datagram)
		}
	}

	/// Sends one destination's ordered batch on the socket of its family.
	func send(contentsOf datagrams: [UDPDriver.Datagram]) async throws(UDPRecoveryError) {
		guard let first = datagrams.first else { return }
		if let gate, !gate.isOpen { return }
		if case .v4 = first.remoteAddress {
			try await ipv4.send(contentsOf: datagrams)
		} else if let ipv6 {
			try await ipv6.send(contentsOf: datagrams)
		}
	}

	/// Publishes local interface endpoints of both families with their bound ports.
	func networkChanged(_ state: NetworkState) async {
		let endpoints = state.endpointCandidates.compactMap { candidate -> Control::Endpoint? in
			let address = candidate.address
			guard let port = address.isIPv4 ? port4 : port6 else { return nil }
			let number = (0..<address.byteCount).reduce(UInt128(0)) { ($0 << 8) | UInt128(address[$1]) }
			return Control::Endpoint(
				address: SocketAddressText(ip: IPAddressText(number: number, isIPv4: address.isIPv4), port: port),
				type: .local
			)
		}.sorted { $0.address.text < $1.address.text }
		await stun.updateLocalEndpoints(endpoints)
	}

	/// Groups consecutive datagrams from one source so each group crosses the
	/// peer runtime once.
	private func incoming(
		_ batch: [UDPDriver.Datagram],
		receive: @Sendable (consuming InboundResult<DiscoAddress>) async -> Void
	) async {
		if let gate, !gate.isOpen { return }
		var start = 0
		while start < batch.count {
			let address = batch[start].remoteAddress
			var end = start + 1
			while end < batch.count, batch[end].remoteAddress == address { end += 1 }
			defer { start = end }
			let endpoint: Disco::Endpoint
			do {
				endpoint = try Disco::Endpoint(socket: address)
			} catch {
				// A source without a representable IP endpoint cannot be routed.
				continue
			}
			let source = UnderlayDestination(transport: UnderlayTransportID(1), endpoint: DiscoAddress.udp(endpoint))
			var packets = UniqueArray<Tunnel::Packet>(capacity: end - start)
			for index in start..<end {
				let data = batch[index].data
				packets.append(Tunnel::Packet(data.readableBytesUInt8Span))
			}
			do {
				var result = try await peers.processInbound(packets, from: source, unixTime: unixTime())
				if !result.stun.packets.isEmpty {
					await stun.receive(exchange(&result.stun, with: ProtocolBatch(source: source)))
				}
				await receive(result)
			} catch {
				// The peer runtime stopping ends the owning service separately.
			}
		}
	}
}
