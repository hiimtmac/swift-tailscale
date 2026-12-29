// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Control
import Dataplane
import DERP
import JSONSupport
import Keys
import Serialization
import SerializationJSON
import NIOCore
import Noise
import PlatformFoundation
import TailnetLock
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
	private let lock: BrowserTailnetLock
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
		lock: BrowserTailnetLock,
		announcement: MapRequest
	) {
		self.socket = socket
		self.connection = consume connection
		self.nodeKey = nodeKey
		self.authority = authority
		self.lock = lock
		self.announcement = announcement
	}

	static func enroll(
		identity: borrowing NodeState,
		endpoint: BrowserControlEndpoint,
		authKey: String,
		registration: RegistrationConfiguration,
		homeRegion: Int,
		lock: BrowserTailnetLock
	) async throws(BrowserClientError) -> BrowserControlSession {
		// Transport and handshake failures mean the server is unreachable; only
		// registration answers distinguish login and rejected credentials.
		var failure = BrowserClientError.controlUnreachable
		do {
			let json = try await BrowserCoreHost.transport.fetchText(endpoint.keyURL)
			let utf8 = ContiguousUTF8(json)
			try GoJSONSyntax.validatePunctuation(utf8.utf8Span.span)
			let response = try JSONDeserializer().deserialize(BrowserControlKey.self, from: utf8.utf8Span)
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
				let signed: LockRegistration
				do {
					signed = try LockRegistration(
						authKey: authKey.isEmpty ? nil : authKey,
						nodeKey: nodeKey,
						networkLockKey: identity.networkLockKeys.privateKey
					)
				} catch {
					// The auth key carries a signature that is not a credential.
					failure = .authenticationRejected
					throw error
				}
				var request = ControlRegistration.request(
					configuration: registration,
					nodeKey: nodeKey,
					networkLockKey: identity.networkLockKeys.publicKey,
					authKey: signed.authKey,
					nodeKeySignature: signed.nodeKeySignature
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
				map.tkaHead = lock.head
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
				lock: lock,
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
		try await sendAnnouncement()
	}

	private func sendAnnouncement() async throws(BrowserHostFailure) {
		let body: [UInt8]
		do {
			body = try ControlJSON.encode(announcement)
		} catch {
			throw BrowserHostFailure(message: "Relay announcement encoding")
		}
		let (status, _) = try await connection.exchangeAuxiliary(
			authority: authority,
			path: "/machine/map",
			nodeKey: nodeKey.description,
			body: body
		)
		try requireBrowser(status == 200, "Relay announcement HTTP status")
	}

	/// Applies the tailnet's lock to a new map. Its requests use the connection's
	/// auxiliary stream, so only the map reader may call this.
	private func applyLock(to snapshot: NetmapSnapshot) async -> NetmapSnapshot {
		let client = LockControlClient(nodeKey: nodeKey) { path, body throws(LockSyncError) in
			try await self.requestTailnetLock(path: path, body: body)
		}
		let applied = await lock.apply(to: snapshot, control: client, now: Int64(Date.now.timeIntervalSince1970))
		if announcement.tkaHead != lock.head {
			announcement.tkaHead = lock.head
			// The next connection reports the head again, so a failure loses nothing.
			do { try await sendAnnouncement() } catch {
				BrowserCoreHost.provider.diagnose("Tailnet Lock head was not reported")
			}
		}
		return applied
	}

	private func requestTailnetLock(
		path: String,
		body: [UInt8]
	) async throws(LockSyncError) -> [UInt8] {
		do {
			let (status, response) = try await connection.exchangeAuxiliary(
				authority: authority,
				path: path,
				nodeKey: nodeKey.description,
				body: body,
				method: "GET"
			)
			try requireBrowser(status == 200, "Tailnet Lock HTTP status")
			return Array(response.readableBytesView)
		} catch {
			throw Task.isCancelled ? .cancelled : .unavailable
		}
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
					return await applyLock(to: state.snapshot)
				}
				pending.discardReadBytes()
				if ended { try decoder.finish(); throw BrowserChannelError.closed }
				try await connection.read(idle: receivedSnapshot)
			}
			throw BrowserChannelError.closed
		} catch { throw BrowserHostFailure(message: "Browser control map stream ended or failed") }
	}
}
