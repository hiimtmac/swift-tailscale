// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Acceptance coverage for ts_runtime::{direct,path_discoverer,route_updater,dataplane}
// at b44db0da2dc2, which have no original end-to-end topology tests to port.
// scripts/interop/live.py run connectivity owns the isolated Linux topology and Go peer.
import AsyncAlgorithms
import BART
import Compatibility
@testable import ControlNative
@testable import DataplaneNative
import DERP
@testable import DERPNative
import Disco
import Keys
import Netstack
import NIOCore
import NIOSSL
import PacketFilter
import PlatformFoundation
import Testing
import Transport
@testable import TransportNative
import Tunnel
import TunnelIO

import struct Disco.Endpoint

@testable import Control
@testable import Dataplane

private let connectivityUDP = UnderlayTransportID(1)
private let connectivityDERP = UnderlayTransportID(2)
private typealias ConnectivityRuntime = PeerRuntime<ContinuousClock, DiscoAddress>

@Suite("ts_runtime connectivity parity with pinned Go", .timeLimit(.minutes(2)))
struct ConnectivityLiveTests {
	@Test(.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_CONNECTIVITY_DIR"] != nil))
	func topology() async throws {
		let directory = try #require(ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_CONNECTIVITY_DIR"])
		let scenario = try #require(ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_CONNECTIVITY_SCENARIO"])
		let clock = ContinuousClock()
		let (failures, report) = AsyncStream<any Error>.makeStream(bufferingPolicy: .bufferingOldest(1))
		defer { report.finish() }
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(directory: directory, scenario: scenario, clock: clock, failures: report) }
			group.addTask {
				var iterator = failures.makeAsyncIterator()
				if let error = await iterator.next() { throw error }
			}
			group.addTask {
				try await clock.sleep(for: .seconds(90))
				throw ConnectivityFailure.timeout
			}
			_ = try await group.next()
		}
	}

	private func run(
		directory: String,
		scenario: String,
		clock: ContinuousClock,
		failures: AsyncStream<any Error>.Continuation
	) async throws {
		let ipv6 = scenario == "ipv6"
		let remoteIP = ipv6 ? "fd78::2" : "10.78.0.2"
		// The address-change scenario retains a separate relay/control address so
		// replacing the direct-data address does not invalidate this TCP connection.
		let relayIP = scenario == "ipv4" ? "10.78.0.9" : remoteIP
		let remote = try SocketAddressText(ip: IPAddressText(remoteIP), port: 51820)
		let remoteText = remote.text
		let discoText = try String(contentsOf: URL(filePath: directory + "/ready"), encoding: .utf8)
		let own = try NodeKeyPair(bytes: .init(repeating: 4))
		let ownPublic = own.publicKey
		let runtime = ConnectivityRuntime(
			key: own.privateKey.clone(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { .relay($0) }
		)
		try await runtime.configureDisco(key: DiscoKeyPair())
		var local = try Control::Node.peerNode(1)
		local.key = own.publicKey
		local.addresses = try [IPPrefixText("100.0.0.1/32"), IPPrefixText("fd00::1/128")]
		local.allowedIps = nil
		var peer = try Control::Node.peerNode(2)
		peer.key = try NodeKeyPair(bytes: .init(repeating: 3)).publicKey
		peer.discoKey = try DiscoPublicKey(text: "discokey:" + discoText)
		peer.addresses = try [IPPrefixText("100.0.0.2/32"), IPPrefixText("fd00::2/128")]
		peer.allowedIps = nil
		peer.endpoints = [remote]
		peer.homeDerp = 1
		var snapshot = try NetmapSnapshot.runtimeSnapshot([peer], local: local)
		snapshot.packetFilter.insert(
			"connectivity",
			rules: [
				Rule(
					src: SrcMatch(pfxs: peer.addresses.map(\.prefix)),
					protos: [.udp, .tcp],
					dst: [DstMatch(ports: PortRange(first: 80, last: 80), ips: local.addresses.map(\.prefix))]
				)
			]
		)
		await runtime.apply(snapshot)
		await runtime.updateDERPTransports([1: connectivityDERP])
		let peerID = try #require(await runtime.peerID(.controlID(2)))
		let socket = try await UDPDriver.bind(host: ipv6 ? "::" : "0.0.0.0", port: 51821)
		let control = ControlLifecycle(request: MapRequest())
		let stun = STUNRuntime(clock: clock, control: control, transport: connectivityUDP)
		var map = DerpMap.stunMap()
		map.regions[1]!.nodes[0].ipv4 = try .fixed(IPAddressText("10.78.0.2"))
		map.regions[1]!.nodes[0].stunPort = .port(3478)
		// IPv6 is exercised directly; the IPv4 STUN scenario proves actual NAT.
		if !ipv6 { await stun.update(map: map) }
		let outgoing = AsyncChannel<UDPDriver.Datagram>()
		let observations = ConnectivityObservations(directory: directory)
		let application = ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_CONNECTIVITY_APPLICATION"]
		let applicationStack = application == nil ? nil : UserspaceStack()
		let tcp = application == "tcp" ? ConnectivityTCPApplications() : nil
		let peerKey = peer.key
		try await HTTPTransport.withConnection(
			to: SocketAddress(ipAddress: relayIP, port: 8443),
			serverName: "localhost",
			trustRoots: .file(directory + "/ca.crt"),
			clock: clock
		) { input, output throws(ConnectionError) in
			do {
				var client = try await Client.connect(
					inbound: input,
					outbound: output,
					keyPair: NodeKeyPair(bytes: .init(repeating: 4))
				)
				let sender = client.sender
				try await sender.send(to: local.key, packet: ByteBuffer(bytes: [0x72]))
				#expect(try await client.receive().source == local.key)
				let io = ConnectivityIO(
					runtime: runtime,
					sender: sender,
					outgoing: outgoing,
					observations: observations,
					applicationStack: applicationStack,
					tcp: tcp
				)
				try await withThrowingTaskGroup(of: Void.self) { group in
					defer { group.cancelAll() }
					if let applicationStack {
						group.addReportingTask(to: failures) {
							do { try await applicationStack.run(clock: clock) } catch NetstackError.cancelled {
							} catch NetstackError.closed {}
						}
						try await applicationStack.setAddresses(local.addresses.map(\.prefix.address))
						if let tcp {
							for ipv6 in [false, true] {
								group.addReportingTask(to: failures) {
									try await tcp.run(stack: applicationStack, ipv6: ipv6)
								}
							}
						}
						group.addReportingTask(to: failures) {
							do {
								while let packets = try await applicationStack.receive() {
									let result = try await runtime.processOutbound(
										packets,
										unixTime: .seconds(1_700_000_000)
									)
									try await io.send(result.toPeers)
								}
							} catch {
								if !Task.isCancelled { throw error }
							}
						}
					}
					group.addReportingTask(to: failures) {
						do {
							try await DirectUDP.run(
								socket: socket,
								transport: connectivityUDP,
								runtime: runtime,
								stun: stun,
								outgoing: outgoing,
								unixTime: { .seconds(1_700_000_000) },
								onInbound: { result in
									do { try await io.receive(result) } catch {
										if !Task.isCancelled { failures.yield(error) }
									}
								},
								onMeasurement: { await observations.mapped($0) }
							)
						} catch {
							if !Task.isCancelled { throw error }
						}
					}
					group.addReportingTask(to: failures) {
						do {
							try await HostNetworkMonitor.run(clock: clock) { state in
								let endpoints = state.endpointCandidates.compactMap {
									candidate -> Control::Endpoint? in
									guard candidate.address.isIPv4 != ipv6 else { return nil }
									return Control::Endpoint(
										address: SocketAddressText(
											ip: (candidate.address).connectivityIP(),
											port: 51821
										),
										type: .local
									)
								}
								await stun.updateLocalEndpoints(endpoints)
								await observations.local(endpoints.map(\.address.text))
							}
						} catch {
							if !Task.isCancelled { throw error }
						}
					}
					group.addReportingTask(to: failures) {
						do {
							try await runtime.runPathDiscovery(
								transport: connectivityUDP,
								send: { packet in
									do { try await io.send(packet) } catch {
										if !Task.isCancelled { failures.yield(error) }
									}
								}
							)
						} catch {
							if !Task.isCancelled { throw error }
						}
					}
					group.addReportingTask(to: failures) {
						do {
							try await runtime.run(
								unixTime: { .seconds(1_700_000_000) },
								send: { batches in
									do { try await io.send(batches) } catch {
										if !Task.isCancelled { failures.yield(error) }
									}
								}
							)
						} catch {
							if !Task.isCancelled { throw error }
						}
					}
					group.addReportingTask(to: failures) {
						try await wait(clock: clock) { await observations.hasLocal }
						if scenario == "nat" {
							try await wait(clock: clock) { await observations.mapping == "10.78.0.1:40000" }
							#expect(
								await control.request.endpoints.contains { $0.address.text == "10.78.0.1:40000" }
							)
						}
						try await exchange(
							1,
							path: connectivityDERP,
							accepting: scenario == "relay" ? [connectivityDERP] : [connectivityDERP, connectivityUDP],
							peer: peerID,
							io: io,
							clock: clock
						)
						if scenario == "relay" {
							// More than two normal generations, with kernel UDP drops recorded.
							try await clock.sleep(for: .seconds(11))
							#expect(await runtime.underlayRoute(peerID)?.transport == connectivityDERP)
							try await exchange(2, path: connectivityDERP, peer: peerID, io: io, clock: clock)
						} else {
							try await wait(clock: clock) {
								await runtime.underlayRoute(peerID)?.transport == connectivityUDP
							}
							let expectedRemote = try SocketAddressText(remoteText)
							#expect(
								await runtime.underlayRoute(peerID)?.endpoint
									== .udp(Endpoint(address: expectedRemote.ip.address, port: expectedRemote.port))
							)
							try await exchange(2, path: connectivityUDP, peer: peerID, io: io, clock: clock)
							if scenario == "nat" {
								#expect(await observations.pongSources.contains("10.78.0.1:40000"))
							}
							if scenario == "ipv4" || scenario == "nat" {
								try await command("drop", directory: directory, clock: clock)
								if tcp != nil {
									// Put bytes in flight while the old direct route still wins.
									// TCP must retransmit them after discovery withdraws that path.
									try await exchange(3, path: connectivityDERP, peer: peerID, io: io, clock: clock)
								}
								try await wait(clock: clock) {
									await runtime.underlayRoute(peerID)?.transport == connectivityDERP
								}
								if tcp == nil {
									try await exchange(3, path: connectivityDERP, peer: peerID, io: io, clock: clock)
								}
								try await command("restore", directory: directory, clock: clock)
								try await wait(clock: clock) {
									await runtime.underlayRoute(peerID)?.transport == connectivityUDP
								}
								try await exchange(4, path: connectivityUDP, peer: peerID, io: io, clock: clock)
							}
							if scenario == "ipv4" {
								try await command("change", directory: directory, clock: clock)
								try await wait(clock: clock) {
									let endpoints = await observations.locals
									return endpoints.contains("10.77.0.3:51821")
										&& !endpoints.contains("10.77.0.2:51821")
								}
								try await wait(clock: clock) {
									let endpoints = await control.request.endpoints.filter { $0.type == .local }
									return endpoints.contains { $0.address.text == "10.77.0.3:51821" }
										&& !endpoints.contains { $0.address.text == "10.77.0.2:51821" }
								}
								// Require a successful probe sourced from the new address before delivery.
								try await wait(clock: clock) {
									await observations.pongSources.contains("10.77.0.3:51821")
								}
								try await wait(clock: clock) {
									await runtime.underlayRoute(peerID)?.transport == connectivityUDP
								}
								// Also observe the next ordinary STUN refresh; local removal is
								// immediate, while mapped endpoints retain the twenty-second cadence.
								try await wait(clock: clock) {
									await observations.mapping == "10.77.0.3:51821"
								}
								#expect(
									await control.request.endpoints.allSatisfy {
										$0.address.text != "10.77.0.2:51821"
									}
								)
								try await exchange(5, path: connectivityUDP, peer: peerID, io: io, clock: clock)
							}
						}
						if let tcp { await tcp.finish() }
						try await sender.send(to: peerKey, packet: ByteBuffer(bytes: Array("done".utf8)))
						try await observations.finish(scenario: scenario)
						try await sender.send(to: ownPublic, packet: ByteBuffer(bytes: Array("complete".utf8)))
					}
					// Keep the noncopyable, non-Sendable receiver with its original task.
					// The scenario's authenticated self-message ends this receive loop.
					while !Task.isCancelled {
						let packet = try await client.receive()
						if packet.source == ownPublic {
							#expect(packet.payloadBuffer == ByteBuffer(string: "complete"))
							break
						}
						#expect(packet.source == peerKey)
						let source = UnderlayDestination(
							transport: connectivityDERP,
							endpoint: DiscoAddress.relay(packet.source)
						)
						var bytes = UniqueArray<Tunnel.Packet>()
						bytes.append(Tunnel.Packet(packet.payload))
						let result = try await runtime.processInbound(
							bytes,
							from: source,
							unixTime: .seconds(1_700_000_000)
						)
						try await io.receive(result)
					}
					group.cancelAll()
					try await group.waitForAll()
				}
				#expect(await runtime.pendingDiscoProbeCount == 0)
				#expect(await stun.pendingCount == 0)
				#expect(!socket.channel.isActive)
			} catch {
				throw .io(String(describing: error))
			}
		}
	}

	private func exchange(
		_ sequence: UInt8,
		path: UnderlayTransportID,
		accepting accepted: Set<UnderlayTransportID>? = nil,
		peer: Transport::PeerID,
		io: ConnectivityIO,
		clock: ContinuousClock
	) async throws {
		// The exchange starts on `path`. Discovery may finish during the initial
		// exchange (D12 prompt first path), so its replies can use any accepted path.
		let accepted = accepted ?? [path]
		if io.tcp == nil { #expect(await io.runtime.underlayRoute(peer)?.transport == path) }
		// Both overlay families traverse each path. TCP retains the same two open
		// streams across all transitions; UDP/raw retain their original controls.
		for ipv6 in [false, true] {
			if let tcp = io.tcp {
				let start = await io.observations.received.count
				await tcp.exchange(sequence, ipv6: ipv6)
				#expect(await io.runtime.underlayRoute(peer).map { accepted.contains($0.transport) } == true)
				let packets = await io.observations.received.dropFirst(start)
				let data = packets.filter { ConnectivityTCPApplications.hasPayload($0, ipv6: ipv6) }
				#expect(!data.isEmpty)
				for packet in data {
					#expect(await io.observations.receivedPaths[packet].map(accepted.contains) == true)
				}
				await io.observations.delivery(sequence: sequence, ipv6: ipv6, path: path)
				continue
			}
			if let stack = io.applicationStack {
				let local: IPAddress = ipv6 ? try IPAddressText("fd00::1").address : .v4([100, 0, 0, 1])
				let remote: IPAddress = ipv6 ? try IPAddressText("fd00::2").address : .v4([100, 0, 0, 2])
				let destination = UDPEndpoint(address: remote, port: 80)
				try await stack.withUDPSocket(at: .init(address: local, port: 80)) {
					socket throws(NetstackError) in
					try await socket.send(Tunnel.Packet([sequence].span), to: destination)
					let response = try await socket.receive()
					#expect(response.remote == destination)
					#expect(response.payload.packetContents() == [sequence])
					#expect(response.truncatedLength == nil)
				}
				let paths = await io.observations.receivedPaths
				let received = paths.filter { bytes, _ in
					bytes.count == (ipv6 ? 49 : 29) && bytes[0] >> 4 == (ipv6 ? 6 : 4)
						&& bytes.last == sequence
				}
				#expect(received.count == 1)
				#expect(received.values.first.map(accepted.contains) == true)
				await io.observations.delivery(sequence: sequence, ipv6: ipv6, path: path)
				continue
			}
			let original = connectivityPacket(sequence: sequence, ipv6: ipv6)
			let output = try await io.runtime.processOutbound(
				packets([original]),
				unixTime: .seconds(1_700_000_000)
			)
			try await io.send(output.toPeers)
			let expected = connectivityPacket(sequence: sequence, ipv6: ipv6, reply: true)
			try await wait(clock: clock) { await io.observations.received.contains(expected) }
			#expect(await io.observations.receivedPaths[expected].map(accepted.contains) == true)
			await io.observations.delivery(sequence: sequence, ipv6: ipv6, path: path)
		}
	}

	private func command(
		_ name: String,
		directory: String,
		clock: ContinuousClock
	) async throws {
		try Data(name.utf8).write(to: URL(filePath: directory + "/request-" + name), options: .atomic)
		try await wait(clock: clock) {
			(try? Data(contentsOf: URL(filePath: directory + "/ack-" + name))) != nil
		}
	}

	private func wait(
		clock: ContinuousClock,
		condition: @Sendable () async -> Bool
	) async throws {
		let deadline = clock.now.advanced(by: .seconds(25))
		while await !condition() {
			guard clock.now < deadline else { throw ConnectivityFailure.timeout }
			try await clock.sleep(for: .milliseconds(20))
		}
	}
}

enum ConnectivityFailure: Error { case timeout }

func connectivityPacket(
	sequence: UInt8,
	ipv6: Bool,
	reply: Bool = false
) -> [UInt8] {
	var bytes = udpPacket(ipv6: ipv6)
	let offset = ipv6 ? 40 : 20
	bytes[offset] = 0
	bytes[offset + 1] = 80
	bytes[offset + 8] = sequence
	bytes[ipv6 ? 7 : 8] = 64
	if reply {
		bytes[ipv6 ? 23 : 15] = 2
		bytes[ipv6 ? 39 : 19] = 1
	}
	if !ipv6 {
		let sum = ConnectivityLiveTests.connectivityChecksum(Array(bytes[..<20]))
		bytes[10] = UInt8(sum >> 8)
		bytes[11] = UInt8(truncatingIfNeeded: sum)
	}
	var pseudo = ipv6 ? Array(bytes[8..<40]) : Array(bytes[12..<20])
	pseudo += ipv6 ? [0, 0, 0, 9, 0, 0, 0, 17] : [0, 17, 0, 9]
	pseudo += bytes[offset...]
	let checksum = ConnectivityLiveTests.connectivityChecksum(pseudo)
	let encoded = checksum == 0 ? UInt16.max : checksum
	bytes[offset + 6] = UInt8(encoded >> 8)
	bytes[offset + 7] = UInt8(truncatingIfNeeded: encoded)
	return bytes
}

extension ConnectivityLiveTests {
	fileprivate static func connectivityChecksum(_ bytes: [UInt8]) -> UInt16 {
		var sum: UInt32 = 0
		for index in stride(from: 0, to: bytes.count, by: 2) {
			sum += UInt32(bytes[index]) << 8
			if index + 1 < bytes.count { sum += UInt32(bytes[index + 1]) }
		}
		while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
		return ~UInt16(sum)
	}
}

extension IPAddress {
	func connectivityIP() -> IPAddressText {
		let number = (0..<byteCount).reduce(UInt128(0)) { ($0 << 8) | UInt128(self[$1]) }
		return IPAddressText(number: number, isIPv4: isIPv4)
	}
}
