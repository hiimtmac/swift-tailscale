// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import NIOCore
import NIOPosix
import Noise

enum ControlNoiseInterop {
	static func run(
		port: Int,
		serverKey: String
	) async throws {
		let server = try MachinePublicKey(text: serverKey)
		let socket = try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.connect(host: "127.0.0.1", port: port) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		try await socket.executeThenClose { input, output in
			let machineKey = MachinePrivateKey()
			let handshake = try ControlNoiseHandshake(
				machineKey: machineKey,
				controlKey: server,
				version: 130
			)
			var initiation = ByteBuffer()
			initiation.writeBytes(handshake.initiation.span.bytes)
			try await output.write(initiation)
			var connection = try await handshake.complete(
				inbound: input,
				outbound: output,
				machineKey: machineKey
			)
			var total = 0
			for sequence in 0..<260 {
				let count = [1, 5, 4077, 4078, 16384][sequence % 5]
				let payload = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 17 + sequence) }
				let expected = ByteBuffer(bytes: payload)
				try await connection.writer.write(expected)
				var received = ByteBuffer()
				while received.readableBytes < count {
					guard
						let part = try await connection.reader.read(
							maximumBytes: count - received.readableBytes
						)
					else {
						throw ControlNoiseError.incompleteFrame
					}
					received.writeImmutableBuffer(part)
				}
				precondition(received == expected)
				total += count
			}
			let end = try await connection.reader.read()
			precondition(end == nil)
			print("Swift TS2021: 260 verified exchanges, \(total) bytes each direction")
		}
	}
}
