// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Hosted acceptance. The runner owns a separate Go userspace daemon.
import Compatibility
import Control
@testable import ControlNative
@testable import DataplaneNative
import Disco
import Keys
import NIOCore
import PlatformFoundation
import Testing
import Transport
import Tunnel

@testable import Dataplane

extension Tag {
	@Tag static var hostedIntegration: Self
}

// Missing or deleted CI/manual credentials skip before the live body runs.
private var hostedPingAuthKeyAvailable: Bool {
	let environment = ProcessInfo.processInfo.environment
	guard let path = environment["SWIFT_TAILSCALE_HOSTED_PING_AUTH_KEY_FILE"] else { return false }
	return FileManager.default.isReadableFile(atPath: path)
}

@Suite("Hosted Go-to-Swift DERP ping", .timeLimit(.minutes(2)))
struct HostedPingLiveTests {
	@Test(
		.tags(.hostedIntegration),
		.enabled(if: hostedPingAuthKeyAvailable, "Requires a readable manual/CI auth-key file")
	)
	func ping() async throws {
		let environment = ProcessInfo.processInfo.environment
		let directory = try #require(environment["SWIFT_TAILSCALE_HOSTED_PING_DIR"])
		let identity = try #require(environment["SWIFT_TAILSCALE_HOSTED_PING_IDENTITY"])
		let peer = try NodePublicKey(text: #require(environment["SWIFT_TAILSCALE_HOSTED_PING_PEER"]))
		let clock = ContinuousClock()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await run(directory: directory, identity: identity, peer: peer, clock: clock)
			}
			group.addTask {
				try await clock.sleep(for: .seconds(90))
				throw HostedPingFailure.timeout
			}
			try await group.next()
		}
	}

	private func run(
		directory: String,
		identity: String,
		peer: NodePublicKey,
		clock: ContinuousClock
	) async throws {
		var loaded = try await NodeConfiguration(keyFile: identity)
		loaded.registration.hostname = "swift-interop-acceptance"
		loaded.registration.clientName = "hosted-ping"
		let configuration = consume loaded
		let state = NodeState(persisted: configuration.keyState)
		let control = ControlLifecycle(
			request: ControlMapPolling.request(
				configuration: configuration.registration,
				nodeKey: state.nodeKeys.publicKey,
				discoKey: state.discoKeys.publicKey
			)
		)
		let runtime = PeerRuntime(
			key: state.nodeKeys.privateKey.clone(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: state.discoKeys.clone())
		let home = DERPHomeSelection()
		let relay = MultiDERP(clock: clock, firstTransportID: 2)
		let connector = NativeDERPConnector(key: state.nodeKeys.clone())
		let network = NetworkCheckRuntime(clock: clock, control: control, relay: home)
		let observations = HostedPingObservations(
			directory: directory,
			peer: peer,
			key: state.discoKeys.clone()
		)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				do { try await network.run() } catch {
					if !Task.isCancelled { throw error }
				}
			}
			group.addTask {
				do {
					try await relay.run(
						home: home,
						connect: { work throws(MultiDERPError) in try await connector.connect(work) },
						onTransports: { await runtime.updateDERPTransports($0) },
						onPacket: { transport, datagrams in
							for datagram in datagrams {
								await observations.receive(
									datagram,
									transport: transport,
									runtime: runtime,
									relay: relay
								)
							}
						}
					)
				} catch {
					if !Task.isCancelled { throw error }
				}
			}
			group.addTask {
				while !Task.isCancelled {
					let region = await home.homeRegion
					let connected = if let region { await relay.phase(region) == .connected } else { false }
					try await observations.ready(region: region, connected: connected)
					if FileManager.default.fileExists(atPath: directory + "/finish") {
						try await observations.finish()
						return
					}
					try await clock.sleep(for: .milliseconds(100))
				}
			}
			// The group joins the control child before its borrowed identity is destroyed.
			group.addTask {
				do {
					try await control.run(
						configuration: configuration.registration,
						machineKey: state.machineKeys.privateKey,
						networkLockKey: state.networkLockKeys.publicKey,
						clock: clock,
						onUpdate: { update in
							await runtime.apply(update)
							await relay.apply(update)
							await network.apply(update)
							await observations.map(update.snapshot)
							return true
						}
					)
				} catch {
					if !Task.isCancelled { throw HostedPingFailure.control }
				}
			}
			try await group.next()
		}
	}
}

private enum HostedPingFailure: Error { case timeout, control }

private actor HostedPingObservations {
	let directory: String
	let peer: NodePublicKey
	let key: DiscoKeyPair
	var pings = 0
	var node: Control::Node?
	var peerPresent = false
	var published = false
	var received = 0
	var responses = 0
	var rejected = 0

	init(
		directory: String,
		peer: NodePublicKey,
		key: consuming DiscoKeyPair
	) {
		self.directory = directory
		self.peer = peer
		self.key = key
	}

	func map(_ snapshot: NetmapSnapshot) {
		node = snapshot.node
		peerPresent = snapshot.peers.values.contains { $0.key == peer }
	}

	func ready(
		region: Int?,
		connected: Bool
	) throws {
		let progress =
			"node=\(node != nil) peer=\(peerPresent) home=\(region ?? 0) connected=\(connected) selfHome=\(node?.homeDerp ?? 0)"
		try Data(progress.utf8).write(to: URL(filePath: directory + "/progress.txt"), options: .atomic)
		// Hosted self maps may omit HomeDERP. The Go runner independently waits
		// until its peer map advertises our relay; the local connection must be ready.
		guard !published, peerPresent, let node, let region, connected else { return }
		let summary = HostedPingReady(
			nodeKey: node.key.description,
			discoKey: key.publicKey.description,
			addresses: node.addresses.map(\.text),
			region: region
		)
		try JSONEncoder().encode(summary).write(
			to: URL(filePath: directory + "/ready.json"),
			options: .atomic
		)
		published = true
	}

	func receive(
		_ datagram: DERPDatagram,
		transport: UnderlayTransportID,
		runtime: PeerRuntime<ContinuousClock, DiscoAddress>,
		relay: MultiDERP<ContinuousClock>
	) async {
		guard datagram.peer == peer else { return }
		do {
			let source = UnderlayDestination(transport: transport, endpoint: DiscoAddress.relay(peer))
			let result = try await runtime.receiveDisco(
				Tunnel.Packet(datagram.payload.readableBytesUInt8Span),
				from: source,
				udpTransport: UnderlayTransportID(1)
			)
			received += 1
			// Independently identify authenticated messages for diagnostic evidence.
			let plaintext = try CryptoBox.open(
				datagram.payload.readableBytesUInt8Span,
				using: key.privateKey
			)
			if try Plaintext(plaintext.span).type == .ping { pings += 1 }
			for i in result.toPeers.batches.indices {
				// No UDP socket exists: this acceptance probe can only send through DERP.
				guard case .relay(let destination) = result.toPeers.batches[i].destination.endpoint else {
					continue
				}
				for j in result.toPeers.batches[i].packets.indices {
					let payload = HostedPingLiveTests.hostedRelayPayload(result.toPeers.batches[i].packets[j])
					try await relay.send(
						DERPDatagram(peer: destination, payload: payload),
						via: result.toPeers.batches[i].destination.transport
					)
					responses += 1
				}
			}
		} catch {
			rejected += 1
		}
	}

	func finish() throws {
		let summary = HostedPingCounts(
			authenticated: received,
			pings: pings,
			responses: responses,
			rejected: rejected
		)
		try JSONEncoder().encode(summary).write(
			to: URL(filePath: directory + "/swift-result.json"),
			options: .atomic
		)
		#expect(published)
		#expect(pings >= 4)
		#expect(responses == pings)
		#expect(rejected == 0)
	}
}

private struct HostedPingReady: Encodable {
	let nodeKey: String
	let discoKey: String
	let addresses: [String]
	let region: Int
}

private struct HostedPingCounts: Encodable {
	let authenticated: Int
	let pings: Int
	let responses: Int
	let rejected: Int
}

extension HostedPingLiveTests {
	fileprivate static func hostedRelayPayload(_ packet: borrowing Tunnel.Packet) -> ByteBuffer {
		var payload = ByteBuffer()
		payload.writeBytes(packet.bytes.bytes)
		return payload
	}
}
