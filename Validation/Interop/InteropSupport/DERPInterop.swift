// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Local DERP probes. Deterministic private keys here are public test material only.
import DERP
import DERPNative
import Keys
import NIOCore
import NIOSSL

enum ProbeError: Error {
	case timeout
	case failed(String)
}

struct DERPInterop {
	static let lengths = [0, 1, 64, 1420, 65536] + Array(repeating: 257, count: 16)

	static func run(
		port: Int,
		roots: String,
		peer: String
	) async throws(ProbeError) {
		do {
			let clock = ContinuousClock()
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					if peer == "swift" {
						let (firstReady, firstSignal) = AsyncStream<Void>.makeStream()
						let (secondReady, secondSignal) = AsyncStream<Void>.makeStream()
						try await withThrowingTaskGroup(of: Void.self) { peers in
							peers.addTask {
								try await runPeer(
									port: port,
									roots: roots,
									own: 1,
									peer: 2,
									sendSalt: 11,
									receiveSalt: 29,
									ready: firstSignal,
									otherReady: secondReady,
									clock: clock
								)
							}
							peers.addTask {
								try await runPeer(
									port: port,
									roots: roots,
									own: 2,
									peer: 1,
									sendSalt: 29,
									receiveSalt: 11,
									ready: secondSignal,
									otherReady: firstReady,
									clock: clock
								)
							}
							try await peers.waitForAll()
						}
					} else {
						try await runPeer(
							port: port,
							roots: roots,
							own: 4,
							peer: 3,
							sendSalt: 11,
							receiveSalt: 29,
							clock: clock
						)
					}
				}
				group.addTask {
					try await clock.sleep(for: .seconds(30))
					throw ProbeError.timeout
				}
				_ = try await group.next()
			}
			print(
				"PASS: Swift/\(peer) exchanged \(lengths.count) exact packets each way (0...65536 bytes), verified source keys, TLS and authenticated server info"
			)
		} catch {
			throw .failed(String(describing: error))
		}
	}

	static func runPeer<C: Clock<Duration>>(
		port: Int,
		roots: String,
		own: UInt8,
		peer: UInt8,
		sendSalt: Int,
		receiveSalt: Int,
		ready: AsyncStream<Void>.Continuation? = nil,
		otherReady: AsyncStream<Void>? = nil,
		clock: C
	) async throws(ProbeError) {
		do {
			let address = try SocketAddress(ipAddress: "127.0.0.1", port: port)
			try await HTTPTransport.withConnection(
				to: address,
				serverName: "localhost",
				trustRoots: .file(roots),
				clock: clock
			) { inbound, outbound throws(ConnectionError) in
				do {
					let ownKey = try NodeKeyPair(bytes: InlineArray(repeating: own))
					let ownPublic = ownKey.publicKey
					let peerPublic = try NodeKeyPair(bytes: InlineArray(repeating: peer)).publicKey
					var client = try await Client.connect(
						inbound: inbound,
						outbound: outbound,
						keyPair: ownKey
					)
					// A self-addressed packet proves server registration before releasing the peer.
					try await client.sender.send(to: ownPublic, packet: ByteBuffer(bytes: [0x72]))
					let registration = try await client.receive()
					guard registration.source == ownPublic,
						matches(registration.payload, ByteBuffer(bytes: [0x72])),
						client.serverInfo != nil
					else { throw ProbeError.failed("registration/authentication") }
					ready?.yield(())
					ready?.finish()
					if let otherReady {
						var events = otherReady.makeAsyncIterator()
						guard await events.next() != nil else {
							throw ProbeError.failed("peer readiness cancelled")
						}
					}
					let sender = client.sender
					try await withThrowingTaskGroup(of: Void.self) { group in
						group.addTask {
							for (index, length) in lengths.enumerated() {
								try await sender.send(
									to: peerPublic,
									packet: payload(length: length, index: index, salt: sendSalt)
								)
							}
						}
						for (index, length) in lengths.enumerated() {
							let packet = try await client.receive()
							guard packet.source == peerPublic,
								matches(packet.payload, payload(length: length, index: index, salt: receiveSalt))
							else { throw ProbeError.failed("source or payload mismatch at packet \(index)") }
						}
						try await group.waitForAll()
					}
					if own == 4 {
						// The Go peer waits for this acknowledgement before closing its connection.
						try await sender.send(to: peerPublic, packet: ByteBuffer(bytes: [0x61, 0x63, 0x6b]))
					}
				} catch {
					throw .io(String(describing: error))
				}
			}
		} catch {
			throw .failed(String(describing: error))
		}
	}

	static func matches(
		_ bytes: Span<UInt8>,
		_ expected: ByteBuffer
	) -> Bool {
		let wanted = expected.readableBytesUInt8Span
		guard bytes.count == wanted.count else { return false }
		for i in bytes.indices where bytes[i] != wanted[i] { return false }
		return true
	}

	static func payload(
		length: Int,
		index: Int,
		salt: Int
	) -> ByteBuffer {
		ByteBuffer(bytes: (0..<length).map { UInt8(truncatingIfNeeded: $0 * 31 + salt + index) })
	}
}
