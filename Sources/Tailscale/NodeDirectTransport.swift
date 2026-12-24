// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Control
import ControlNative
import Dataplane
package import DataplaneNative
import Disco
import NIOCore
import PlatformFoundation
import Transport
import TransportNative
import Tunnel
import TunnelIO

/// Family-specific socket recovery shares one STUN/discovery state, just as the
/// Rust direct transport owns separate IPv4 and optional IPv6 sockets.
struct NodeDirectTransport<C: Clock<Duration>>: Sendable {
	private let ipv4: RecoveringUDPSocket<C>
	private let ipv6: RecoveringUDPSocket<C>?
	private let port4: UInt16?
	private let port6: UInt16?
	private let peers: PeerRuntime<C, DiscoAddress>
	private let stun: STUNRuntime<C>
	private let control: ControlLifecycle
	/// Nil without a UDP port to map, and where mapping is off (see ``NodeConfiguration/mapsPorts``).
	private let mapper: PortMapper<NativePortMappingTransport<C>, C>?
	private let unixTime: @Sendable () -> Duration
	/// Control's UDP offload switches for this node (U6).
	let offload: UDPOffloadControl

	init(
		socket4: UDPDriver.Socket,
		socket6: UDPDriver.Socket?,
		clock: C,
		peers: PeerRuntime<C, DiscoAddress>,
		stun: STUNRuntime<C>,
		control: ControlLifecycle,
		mapsPorts: Bool,
		offload: UDPOffloadControl = UDPOffloadControl(),
		unixTime: @escaping @Sendable () -> Duration
	) {
		ipv4 = RecoveringUDPSocket(socket: socket4, clock: clock, control: offload)
		ipv6 = socket6.map { RecoveringUDPSocket(socket: $0, clock: clock, control: offload) }
		self.offload = offload
		port4 = (socket4.channel.localAddress?.port).flatMap(UInt16.init(exactly:))
		port6 = (socket6?.channel.localAddress?.port).flatMap(UInt16.init(exactly:))
		self.peers = peers
		self.stun = stun
		self.control = control
		mapper =
			mapsPorts && !Self.disablesPortMapper(environment: ProcessInfo.processInfo.environment)
			? port4.map {
				PortMapper(internalPort: $0, transport: NativePortMappingTransport(clock: clock), clock: clock)
			}
			: nil
		self.unixTime = unixTime
	}

	/// Whether Go's `TS_DISABLE_PORTMAPPER` is true, by the rules of its strconv.ParseBool.
	static func disablesPortMapper(environment: [String: String]) -> Bool {
		["1", "t", "T", "true", "TRUE", "True"].contains(environment["TS_DISABLE_PORTMAPPER"])
	}

	func run(
		node: TailscaleNode,
		receive: @escaping @Sendable (consuming InboundResult<DiscoAddress>) async throws(NodeError) -> Void
	) async throws(NodeError) {
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				await node.runService(.direct) {
					try await ipv4.runBatches(onRecovery: { await node.recordNetworkIssue(.udp($0)) }) {
						batch throws(UDPRecoveryError) in
						try await incoming(batch, node: node, receive: receive)
					}
				}
			}
			if let ipv6 {
				group.addTask {
					await node.runService(.direct) {
						try await ipv6.runBatches(onRecovery: { await node.recordNetworkIssue(.udp($0)) }) {
							batch throws(UDPRecoveryError) in
							try await incoming(batch, node: node, receive: receive)
						}
					}
				}
			}
			group.addTask {
				await node.runService(.direct) {
					try await stun.run(
						send: { server, bytes throws(STUNError) in
							do throws(UDPRecoveryError) {
								var buffer = ByteBuffer()
								buffer.writeBytes(bytes.span.bytes)
								try await send(.init(remoteAddress: server, data: buffer))
							} catch {
								await node.packetFailed(.udp(error))
								throw error == .cancelled ? .cancelled : .io
							}
						},
						onEndpoints: { await peers.updateDiscoveryEndpoints($0) },
						onControlError: { error in
							// Control retains endpoints and replays them on reconnect.
							await node.recordNetworkIssue(.service(error, in: .control))
						}
					)
				}
			}
			if let mapper {
				group.addTask {
					await node.runService(.direct) {
						try await mapper.run { report, revision in
							await stun.updatePortMapping(report.external, gatewayRevision: revision)
							do {
								try await control.updatePortMapping(
									active: report.external != nil,
									upnp: report.upnp,
									pmp: report.pmp,
									pcp: report.pcp
								)
							} catch MapPollingError.cancelled {
								// The node is stopping.
							} catch {
								// Control retains the report and replays it on reconnect.
								await node.recordNetworkIssue(.service(error, in: .control))
							}
						}
					}
				}
			}
			// Every child reports its own failure before completion. Joining the
			// nonthrowing group cannot discard a secondary child error.
			_ = await group.next()
		}
	}

	func send(_ datagram: UDPDriver.Datagram) async throws(UDPRecoveryError) {
		if case .v4 = datagram.remoteAddress {
			try await ipv4.send(datagram)
		} else if let ipv6 {
			try await ipv6.send(datagram)
		}
		// Without an IPv6 socket, drop IPv6 datagrams as Rust's DirectActor does.
		// Startup already recorded the bind failure; reporting each path-discovery
		// ping again would republish an unchanged state for every probe.
	}

	/// The caller groups each batch by destination, so its address family is uniform.
	func send(contentsOf datagrams: [UDPDriver.Datagram]) async throws(UDPRecoveryError) {
		guard let first = datagrams.first else { return }
		if case .v4 = first.remoteAddress {
			try await ipv4.send(contentsOf: datagrams)
		} else if let ipv6 {
			try await ipv6.send(contentsOf: datagrams)
		}
		// IPv6 batches without a socket are dropped, as single datagrams above.
	}

	/// Applies a changed receive switch to the open sockets; sends read the
	/// other switches per batch.
	func applyReceiveAggregation() async {
		await ipv4.applyReceiveAggregation()
		await ipv6?.applyReceiveAggregation()
	}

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
		let gatewayRevision = await mapper?.networkChanged(state.homeGateway)
		await stun.updateLocalEndpoints(endpoints, gatewayRevision: gatewayRevision)
	}

	/// Applies control's `debug-disable-upnp` node attribute.
	func allowUPnP(_ allowed: Bool) async {
		await mapper?.allowUPnP(allowed)
	}

	/// Groups consecutive datagrams from one source so each group crosses the
	/// peer runtime once, matching tailscale-rs's per-sender receive batches.
	private func incoming(
		_ batch: [UDPDriver.Datagram],
		node: TailscaleNode,
		receive: @Sendable (consuming InboundResult<DiscoAddress>) async throws(NodeError) -> Void
	) async throws(UDPRecoveryError) {
		var start = 0
		while start < batch.count {
			let address = batch[start].remoteAddress
			var end = start + 1
			while end < batch.count, batch[end].remoteAddress == address { end += 1 }
			let endpoint: Disco::Endpoint
			do {
				endpoint = try Disco::Endpoint(socket: address)
			} catch {
				await node.fail(.invalidAddress)
				throw .cancelled
			}
			let source = UnderlayDestination(transport: UnderlayTransportID(1), endpoint: DiscoAddress.udp(endpoint))
			var packets = UniqueArray<Tunnel::Packet>(capacity: end - start)
			for index in start..<end {
				let data = batch[index].data
				packets.append(Tunnel::Packet(data.readableBytesUInt8Span))
			}
			start = end
			do {
				var result = try await peers.processInbound(packets, from: source, unixTime: unixTime())
				// STUN ignores empty batches; skip its actor round trip on data packets.
				if !result.stun.packets.isEmpty {
					await stun.receive(exchange(&result.stun, with: ProtocolBatch(source: source)))
				}
				try await receive(result)
			} catch {
				let failure = NodeError.service(error, in: .forwarding)
				await node.packetFailed(error, in: .forwarding)
				if !failure.isRecoverablePacketFailure {
					// Preserve the original failure on the owner before stopping this
					// callback, whose transport-specific throws cannot represent it.
					throw .cancelled
				}
			}
		}
	}
}
