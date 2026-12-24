// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import NIOCore
import NIOEmbedded
import PlatformFoundation
import Testing

// ts_control's upgrade has no original tests; these cover pinned Go controlhttp policy.
@testable import Control

// Continuation-runtime exception: Swift #93179, Linux 6.4/6.4.1.
// The TSan runner supplies the generic build condition. Keep these definitions
// compiled and instrumented; Swift Testing reports why their execution is skipped.
// A later compiler re-enables them for the fixed-runtime check. See
// docs/KNOWN-ISSUES.md; this is unrelated to the BasicContainers omission.
private var continuationRuntimeNeedsTSanFix: Bool {
	#if SWIFT_TAILSCALE_TSAN && os(Linux) && compiler(>=6.4) && compiler(<6.4.2)
		true
	#else
		false
	#endif
}

@Suite(
	"Control HTTP upgrade and handshake buffering",
	.disabled(
		if: continuationRuntimeNeedsTSanFix,
		"Swift #93179: continuation-runtime TSan report on Linux Swift 6.4/6.4.1"
	)
)
struct ControlHTTPUpgradeTests {
	static let response =
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n"
	static let handshake = ByteBuffer(bytes: [2, 0, 48] + Array(repeating: UInt8(42), count: 48))

	static func start() async throws -> (
		NIOAsyncTestingChannel, EventLoopFuture<ControlHTTPUpgrade.Connection>
	) {
		let channel = NIOAsyncTestingChannel()
		let upgrade = try await channel.testingEventLoop.executeInContext {
			try ControlHTTPUpgrade.install(
				on: channel,
				authority: "localhost:8443",
				initiation: "test-initiation"
			)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 8443))
		return (channel, upgrade)
	}

	@Test("POST upgrade preserves authority and the Base64 initiation")
	func request() async throws {
		let (channel, upgrade) = try await Self.start()
		var request = ByteBuffer()
		while let part = try await channel.readOutbound(as: ByteBuffer.self) {
			request.writeImmutableBuffer(part)
		}
		let text = String(decoding: request.readableBytesView, as: UTF8.self)
		#expect(text.hasPrefix("POST /ts2021 HTTP/1.1\r\n"))
		#expect(text.contains("Host: localhost:8443\r\n"))
		#expect(text.contains("X-Tailscale-Handshake: test-initiation\r\n"))
		try await channel.close()
		await #expect(throws: RegistrationError.transport) { try await upgrade.get() }
	}

	@Test(
		"Every HTTP split preserves the response and coalesced Noise records",
		arguments: 0...Self.response.utf8.count
	)
	func split(offset: Int) async throws {
		let (channel, upgrade) = try await Self.start()
		let http = Array(Self.response.utf8)
		try await channel.writeInbound(ByteBuffer(bytes: http.prefix(offset)))
		var rest = ByteBuffer(bytes: http.dropFirst(offset))
		rest.writeImmutableBuffer(Self.handshake)
		let suffix = ByteBuffer(bytes: [4, 0, 16] + Array(repeating: UInt8(7), count: 16))
		rest.writeImmutableBuffer(suffix)
		try await channel.writeInbound(rest)
		let connection = try await upgrade.get()
		let response = try await channel.testingEventLoop.executeInContext {
			connection.gate.value.response.futureResult
		}
		#expect(try await response.get() == Self.handshake)
		try await channel.testingEventLoop.executeInContext {
			let gate = connection.gate.value
			let context = try channel.pipeline.syncOperations.context(handler: gate)
			try gate.replay(context: context)
			channel.pipeline.syncOperations.removeHandler(gate, promise: nil)
		}
		#expect(try await channel.readInbound(as: ByteBuffer.self) == suffix)
		try await channel.close()
	}

	@Test("Every Noise handshake split waits for exactly 51 bytes", arguments: 0...51)
	func handshakeSplit(offset: Int) async throws {
		let (channel, upgrade) = try await Self.start()
		try await channel.writeInbound(ByteBuffer(string: Self.response))
		let connection = try await upgrade.get()
		let bytes = Array(Self.handshake.readableBytesView)
		try await channel.writeInbound(ByteBuffer(bytes: bytes.prefix(offset)))
		try await channel.writeInbound(ByteBuffer(bytes: bytes.dropFirst(offset)))
		let response = try await channel.testingEventLoop.executeInContext {
			connection.gate.value.response.futureResult
		}
		#expect(try await response.get() == Self.handshake)
		try await channel.close()
	}

	@Test("Go rejects missing or incorrect Upgrade headers", arguments: ["", "Upgrade: DERP\r\n"])
	func wrongProtocol(header: String) async throws {
		let (channel, upgrade) = try await Self.start()
		try await channel.writeInbound(
			ByteBuffer(string: "HTTP/1.1 101 Switching Protocols\r\n\(header)\r\n")
		)
		await #expect(throws: RegistrationError.invalidResponse) { try await upgrade.get() }
		#expect(!channel.isActive)
	}

	@Test("Bad status, malformed headers and incomplete handshakes terminate", arguments: 0..<4)
	func failures(kind: Int) async throws {
		let (channel, upgrade) = try await Self.start()
		if kind == 0 {
			try await channel.writeInbound(
				ByteBuffer(string: "HTTP/1.1 403 Forbidden\r\nContent-Length: 9999999\r\n\r\n")
			)
			await #expect(throws: RegistrationError.httpStatus(403)) { try await upgrade.get() }
		} else if kind == 1 {
			try await channel.writeInbound(ByteBuffer(string: "bad http\r\n\r\n"))
			await #expect(throws: RegistrationError.invalidResponse) { try await upgrade.get() }
		} else {
			try await channel.writeInbound(ByteBuffer(string: Self.response))
			let connection = try await upgrade.get()
			let response = try await channel.testingEventLoop.executeInContext {
				connection.gate.value.response.futureResult
			}
			try await channel.writeInbound(ByteBuffer(bytes: kind == 2 ? [2, 0, 47] : [2, 0, 48, 0]))
			if kind == 3 { try await channel.close() }
			await #expect(throws: kind == 2 ? RegistrationError.noise : .transport) {
				try await response.get()
			}
		}
		#expect(!channel.isActive)
	}

	@Test(
		"Fixed header encoding agrees with the standard Base64 encoder",
		arguments: [0, 1, 127, 255]
	)
	func base64(seed: Int) {
		let bytes = InlineArray<101, UInt8> { UInt8(truncatingIfNeeded: $0 * 17 + seed) }
		let expected = Data(bytes.indices.map { bytes[$0] }).base64EncodedString()
		#expect(ControlHandshakeHeader.encode(bytes) == expected)
	}

	@Test("Installing on a closed or closing channel fails and settles the upgrade promise", arguments: [false, true])
	func installAfterClose(closing: Bool) async throws {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 8443))
		if !closing {
			try await channel.close()
			await channel.testingEventLoop.run()
		}
		await #expect(throws: RegistrationError.self) {
			// While closing, the channel is inactive but keeps its handlers for one turn.
			let upgrade = try await channel.testingEventLoop.executeInContext {
				if closing { channel.close(promise: nil) }
				return try ControlHTTPUpgrade.install(on: channel, authority: "localhost", initiation: "test")
			}
			await channel.testingEventLoop.run()
			_ = try await upgrade.get()
		}
		_ = try? await channel.finish(acceptAlreadyClosed: true)
	}
}
