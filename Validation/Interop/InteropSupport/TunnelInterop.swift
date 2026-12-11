// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Deliberately public, fixed test keys. Never use this executable on a real network.
import AsyncAlgorithms
import Compatibility
import Keys
import NIOCore
import PlatformFoundation
import Tunnel
import TunnelIO
import Wire

enum InteropError: Error {
	case timeout, invalidReply, unexpectedStop
	case failure(String)
}

struct TunnelInterop {
	static func run(responder: Bool) async throws(InteropError) {
		do {
			let clock = ContinuousClock()
			let socket = try await UDPDriver.bind(host: "127.0.0.1", port: 51821)
			let address = try SocketAddress(ipAddress: "127.0.0.1", port: 51820)
			let commands = AsyncChannel<UDPCommand>()
			let delivered = AsyncChannel<LocalPacket>()
			try await withThrowingTaskGroup(of: Bool.self) { group in
				group.addTask {
					let key = try NodePrivateKey(bytes: .init(repeating: 1))
					let peer = try NodePrivateKey(bytes: .init(repeating: 2))
					var endpoint = Endpoint(key: key, clock: clock)
					endpoint.upsertPeer(
						PeerConfig(id: PeerID(1), key: peer.publicKey, psk: .init(repeating: 3))
					)
					try await UDPDriver.run(
						endpoint: endpoint,
						socket: socket,
						addresses: [PeerID(1): address],
						commands: commands,
						delivered: delivered,
						clock: clock,
						unixTime: { .seconds(Date().timeIntervalSince1970) }
					)
					return true
				}
				group.addTask {
					try await clock.sleep(for: .seconds(20))
					throw InteropError.timeout
				}
				group.addTask {
					if responder {
						var iterator = delivered.makeAsyncIterator()
						guard let packet = await iterator.next() else { throw InteropError.unexpectedStop }
						let reply = try echoReply(packet.bytes)
						// Kernel handshakes may release several queued pings together. Keep
						// receiving while command submission is backpressured.
						await withTaskGroup(of: Void.self) { drain in
							drain.addTask { for await _ in delivered {} }
							await commands.send(.send(PeerID(1), reply))
							await commands.send(.stop)
							// A submitted command is not an acknowledgement from the driver.
							// Keep draining until driver shutdown finishes the delivery channel.
							await drain.waitForAll()
						}
						return true
					} else {
						var iterator = delivered.makeAsyncIterator()
						for sequence in 1...3 {
							let count = [32, 228, 1392][sequence - 1]
							let request = try echoRequest(sequence: UInt16(sequence), count: count)
							await commands.send(.send(PeerID(1), request))
							guard let packet = await iterator.next() else { throw InteropError.unexpectedStop }
							try checkReply(packet.bytes, sequence: UInt16(sequence), count: count)
						}
					}
					await commands.send(.stop)
					return true
				}
				// Both the application and driver must finish normally before cancelling
				// the timeout. Cancelling on command submission can discard pending output.
				_ = try await group.next()
				_ = try await group.next()
				group.cancelAll()
			}
			print(
				responder
					? "PASS: stock wg initiated; Swift replied to ICMP echo"
					: "PASS: Swift initiated; stock wg replied to 60/256/1420-byte ICMP packets"
			)
		} catch let error as InteropError {
			throw error
		} catch {
			throw .failure(String(describing: error))
		}
	}

	static func build(
		_ builder: PacketBuilder,
		payload: Span<UInt8>
	) throws(PacketBuildError) -> ByteBuffer {
		var bytes = UniqueArray<UInt8>()
		try bytes.reserveCapacity(builder.size(payloadLength: payload.count))
		try bytes.edit { (output: inout OutputSpan<UInt8>) throws(PacketBuildError) in
			try builder.write(payload: payload, to: &output)
		}
		var output = ByteBuffer()
		output.writeBytes(bytes.span.bytes)
		return output
	}

	static func echoRequest(
		sequence: UInt16,
		count: Int
	) throws(PacketBuildError) -> ByteBuffer {
		var payload = UniqueArray<UInt8>()
		for index in 0..<count { payload.append(UInt8(truncatingIfNeeded: index)) }
		return try build(
			PacketBuilder(
				ip: .ipv4(IPv4Header(source: [192, 0, 2, 1], destination: [192, 0, 2, 2])),
				transport: .icmpv4(.echoRequest(ICMPEchoHeader(id: 42, sequence: sequence)))
			),
			payload: payload.span
		)
	}

	static func echoReply(_ packet: ByteBuffer) throws(InteropError) -> ByteBuffer {
		let bytes = packet.readableBytesUInt8Span
		guard bytes.count >= 28, bytes[0] == 0x45, bytes[9] == 1, bytes[20] == 8 else {
			throw .invalidReply
		}
		let length = Int(bytes[2]) * 256 + Int(bytes[3])
		guard length >= 28, length <= bytes.count else { throw .invalidReply }
		let id = UInt16(bytes[24]) * 256 + UInt16(bytes[25])
		let sequence = UInt16(bytes[26]) * 256 + UInt16(bytes[27])
		do {
			return try build(
				PacketBuilder(
					ip: .ipv4(IPv4Header(source: [192, 0, 2, 1], destination: [192, 0, 2, 2])),
					transport: .icmpv4(.echoReply(ICMPEchoHeader(id: id, sequence: sequence)))
				),
				payload: bytes.extracting(28..<length)
			)
		} catch {
			throw .invalidReply
		}
	}

	static func checkReply(
		_ packet: ByteBuffer,
		sequence: UInt16,
		count: Int
	) throws(InteropError) {
		let bytes = packet.readableBytesUInt8Span
		guard bytes.count >= 28 + count, bytes[0] == 0x45, bytes[9] == 1, bytes[20] == 0,
			Int(bytes[2]) * 256 + Int(bytes[3]) == 28 + count,
			UInt16(bytes[24]) * 256 + UInt16(bytes[25]) == 42,
			UInt16(bytes[26]) * 256 + UInt16(bytes[27]) == sequence
		else { throw .invalidReply }
		for index in 0..<count {
			guard bytes[28 + index] == UInt8(truncatingIfNeeded: index) else { throw .invalidReply }
		}
	}
}
