// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Dataplane
import DERP
import JSONSupport
import Keys
import Serialization
import SerializationJSON
import NIOCore
import Noise
import Transport

// Control uses direct Fetch/WSS to the configured server's origin.
struct BrowserControlEndpoint {
	let server: BrowserControlServer

	var keyURL: String { server.keyURL }
	var authority: String { server.authority }

	@MainActor
	func open(handshake: String) async throws(BrowserHostFailure) -> Int {
		try await BrowserCoreHost.transport.openControl(url: server.socketURL, handshake: handshake)
	}
}

/// One reader owns the map decoder and coherent snapshot. Request setup is
/// complete before ownership reaches this class, so async mutating access to
/// the noncopyable connection is never retained on an actor-isolated property.
@MainActor
final class BrowserControlSession {
	private let socket: Int
	private let connection: BrowserControlConnection<BrowserClock>
	private let nodeKey: NodePublicKey
	private let authority: String
	/// The non-streaming OmitPeers request that published Hostinfo and the home
	/// relay at enrollment; ``announce(home:)`` resends it with another home.
	private var announcement: MapRequest
	private var decoder = MapFrameDecoder()
	private var state = NetmapState()
	private var pending = ByteBuffer()
	private var ended = false
	private var receivedSnapshot = false
	private var stopped = false
	/// The map outgrew the browser's buffer limit. Reconnecting downloads the
	/// same map again, so the node's scope ends instead.
	private(set) var exceededMapLimit = false

	private init(
		socket: Int,
		connection: consuming BrowserControlConnection<BrowserClock>,
		nodeKey: NodePublicKey,
		authority: String,
		announcement: MapRequest
	) {
		self.socket = socket
		self.connection = consume connection
		self.nodeKey = nodeKey
		self.authority = authority
		self.announcement = announcement
	}

	static func enroll(
		identity: borrowing NodeState,
		endpoint: BrowserControlEndpoint,
		authKey: String,
		registration: RegistrationConfiguration,
		homeRegion: Int
	) async throws(BrowserClientError) -> BrowserControlSession {
		// Transport and handshake failures mean the server is unreachable; only
		// registration answers distinguish login and rejected credentials.
		var failure = BrowserClientError.controlUnreachable
		do {
			let json = try await BrowserCoreHost.transport.fetchText(endpoint.keyURL)
			try GoJSONSyntax.validatePunctuation(json.utf8Span.span)
			let response = try JSONDeserializer().deserialize(BrowserControlKey.self, from: json.utf8Span)
			let handshake = try ControlNoiseHandshake(
				machineKey: identity.machineKeys.privateKey,
				controlKey: MachinePublicKey(text: response.publicKey),
				version: UInt16(CapabilityVersion.current.rawValue)
			)
			let socket = try await endpoint.open(handshake: ControlHandshakeHeader.encode(handshake.initiation))
			var transferred = false
			defer { if !transferred { BrowserCoreHost.transport.release(socket) } }
			// Go controlbase responseMessage: 3-byte header, 32-byte ephemeral key, 16-byte tag.
			let answer = try await browserReadExactly(socket, count: 51)
			let noise = try handshake.finish(response: answer.span, machineKey: identity.machineKeys.privateKey)
			let handler = noise.withDirectionalKeys { tx, rx, _ in
				ControlNoiseHandler(tx: .init(cipher: tx), rx: .init(cipher: rx))
			}
			let connection = try BrowserControlConnection(socket: socket, noise: handler, clock: BrowserClock())
			let nodeKey = identity.nodeKeys.publicKey
			var announcement = MapRequest()
			do {
				var request = ControlRegistration.request(
					configuration: registration,
					nodeKey: nodeKey,
					networkLockKey: identity.networkLockKeys.publicKey,
					authKey: authKey.isEmpty ? nil : authKey
				)
				try await connection.request(
					authority: endpoint.authority,
					path: "/machine/register",
					nodeKey: nodeKey.description,
					body: ControlJSON.encode(request)
				)
				request.auth = nil
				let (status, body) = try await connection.collect()
				if status == 401 || status == 403 { failure = .authenticationRejected }
				try requireBrowser(status == 200, "Registration HTTP status")
				failure = .connectionFailed
				let response = try ControlJSON.decode(RegisterResponse.self, from: body.readableBytesUInt8Span)
				// Awaiting administrator approval continues to the map, as in Go.
				do { _ = try ControlRegistration.validate(response: response) } catch {
					switch error {
					case .machineNotAuthorized(authURL: .some(let url)): failure = endpoint.server.loginError(url)
					case .machineNotAuthorized(authURL: nil), .nodeKeyExpired: failure = .authenticationRejected
					default: break
					}
					throw error
				}
				failure = .controlUnreachable
				var map = MapRequest()
				map.nodeKey = nodeKey
				map.discoKey = identity.discoKeys.publicKey
				map.stream = false
				map.keepAlive = false
				map.omitPeers = true
				map.hostInfo = request.hostinfo
				map.setDERP(preferred: homeRegion, latencies: nil)
				// Go v1.104.5 tailcfg.MapRequest: Stream is read-only at
				// capability >= 68. Publish Hostinfo/PreferredDERP separately,
				// as native ControlLifecycle.sendUpdate already does.
				try await connection.request(
					authority: endpoint.authority,
					path: "/machine/map",
					nodeKey: nodeKey.description,
					body: ControlJSON.encode(map)
				)
				let (announcementStatus, _) = try await connection.collect()
				try requireBrowser(announcementStatus == 200, "Relay announcement HTTP status")
				announcement = map
				map.stream = true
				map.keepAlive = true
				map.omitPeers = false
				try await connection.request(
					authority: endpoint.authority,
					path: "/machine/map",
					nodeKey: nodeKey.description,
					body: ControlJSON.encode(map)
				)
			} catch { connection.stop(); throw error }
			transferred = true
			return BrowserControlSession(
				socket: socket,
				connection: connection,
				nodeKey: nodeKey,
				authority: endpoint.authority,
				announcement: announcement
			)
		} catch { throw Task.isCancelled ? .cancelled : failure }
	}

	/// P6: publishes another home relay with a non-streaming OmitPeers request
	/// on a second stream, keeping the map stream and the map already received,
	/// instead of enrolling again. Call before map reading begins: the
	/// connection then has a single reader.
	func announce(home: Int) async throws(BrowserHostFailure) {
		announcement.setDERP(preferred: home, latencies: nil)
		let body: [UInt8]
		do {
			body = try ControlJSON.encode(announcement)
		} catch {
			throw BrowserHostFailure(message: "Relay announcement encoding")
		}
		let status = try await connection.exchangeAuxiliary(
			authority: authority,
			path: "/machine/map",
			nodeKey: nodeKey.description,
			body: body
		)
		try requireBrowser(status == 200, "Relay announcement HTTP status")
	}

	func stop() {
		guard !stopped else { return }
		stopped = true
		BrowserCoreHost.transport.release(socket)
		connection.stop()
	}

	func drive() async throws(BrowserLoopDriverError) { try await connection.loop.drive() }

	func nextSnapshot() async throws(BrowserHostFailure) -> NetmapSnapshot {
		do {
			while !stopped, !Task.isCancelled {
				let response = try connection.takeResponse()
				if let status = response.status { try requireBrowser(status == 200, "Map HTTP status") }
				pending.writeImmutableBuffer(response.body)
				ended = response.ended
				// Additional browser scope limit, independent of the native map
				// decoder's 256 MiB frame cap. Grow only with received data.
				if decoder.bufferedBytes + pending.readableBytes > 1_048_576 {
					exceededMapLimit = true
					throw BrowserHostFailure(message: "Browser map buffer limit")
				}
				while let update = try decoder.next(from: &pending) {
					try state.apply(update, now: .now)
					if update.keepAlive { continue }
					guard let local = state.snapshot.node else { continue }
					try requireBrowser(
						local.key == nodeKey && !local.addresses.isEmpty,
						"Map identity or address mismatch"
					)
					receivedSnapshot = true
					return state.snapshot
				}
				pending.discardReadBytes()
				if ended { try decoder.finish(); throw BrowserChannelError.closed }
				try await connection.read(idle: receivedSnapshot)
			}
			throw BrowserChannelError.closed
		} catch { throw BrowserHostFailure(message: "Browser control map stream ended or failed") }
	}
}
