// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import InMemoryLogging
import Logging
import Serialization
import SerializationJSON
import NIOCore
import NIOEmbedded
import NIOHTTP1
import Testing

@testable import Control

@Suite("Content-free control decode failures")
struct ControlDecodeFailureTests {
	static let sentinel = "SENTINEL-c0ffee"

	private func failure(_ text: String) -> ControlDecodeFailure? {
		var captured: ControlDecodeFailure?
		let bytes = Array(text.utf8)
		#expect(throws: ControlJSONError.invalidJSON) {
			_ = try ControlJSON.decode(MapResponse.self, from: bytes.span) { captured = $0 }
		}
		return captured
	}

	private func expectContentFree(_ failure: ControlDecodeFailure) {
		#expect(!failure.description.contains(Self.sentinel))
		#expect(!failure.path.contains(Self.sentinel))
		#expect(!failure.kind.contains(Self.sentinel))
	}

	// The Rust reference's serde_json rejects a 128th nested container, even
	// inside an ignored field. Deeper unknown values used to recurse past the
	// 512 KiB stack of an Apple secondary thread before the parser's own limit.
	// GoJSONPolicyTests pins the exact boundary; decoding here stays well inside
	// a debug build's test-thread stack.
	@Test("Deeply nested unknown fields decode; past 127 containers they fail at the punctuation stage")
	func nesting() throws {
		for (open, middle, close) in [("[", "", "]"), (#"{"a":"#, "1", "}")] {
			func map(_ depth: Int) -> [UInt8] {
				let value = String(repeating: open, count: depth) + middle + String(repeating: close, count: depth)
				return Array(#"{"Seq":1,"Unknown":\#(value)}"#.utf8)
			}
			// The map object itself is the first level.
			#expect(try ControlJSON.decode(MapResponse.self, from: map(63).span).seq == 1)
			var captured: ControlDecodeFailure?
			#expect(throws: ControlJSONError.invalidJSON) {
				_ = try ControlJSON.decode(MapResponse.self, from: map(127).span) { captured = $0 }
			}
			#expect(captured?.stage == .punctuation)
		}
	}

	@Test("A bad value reports the model stage and array positions, but not the value")
	func value() throws {
		let failure = try #require(failure(#"{"Peers":[{"ID":1},{"ID":"\#(Self.sentinel)"}]}"#))
		#expect(failure.stage == .model)
		#expect(failure.path.contains("[1]"))
		expectContentFree(failure)
	}

	@Test("A failure under a dictionary key never reports the key")
	func dictionaryKey() throws {
		let failure = try #require(failure(#"{"Node":{"ID":1,"CapMap":{"\#(Self.sentinel)":5}}}"#))
		#expect(failure.stage == .model)
		expectContentFree(failure)
	}

	@Test("Go punctuation failures report their own stage")
	func punctuation() throws {
		let failure = try #require(failure(#"{"Node":{"ID":1},}"#))
		#expect(failure.stage == .punctuation)
		expectContentFree(failure)
	}

	@Test("Decoder lexical failures report the byte offset the decoder records")
	func lexicalOffset() throws {
		let failure = try #require(failure(#"{"Node":tru}"#))
		#expect(failure.stage == .model)
		#expect(failure.byteOffset == 8)
		#expect(failure.path == ".")
		expectContentFree(failure)
	}

	@Test("Paths keep indices, hide keys and stop after 16 components")
	func pathShape() {
		var components: [StructurePath.Component] = [.stringKey(Self.sentinel), .integerKey(7)]
		for index in 0..<20 { components.append(.index(index)) }
		let error = DeserializationError(
			.typeMismatch(expected: Self.sentinel, found: Self.sentinel),
			at: StructurePath(components),
			sourceLocation: .init(byteOffset: 12)
		)
		let failure = ControlDecodeFailure(stage: .model, error: error)
		#expect(failure.kind == "typeMismatch")
		#expect(failure.byteOffset == 12)
		#expect(failure.path == "..[0][1][2][3][4][5][6][7][8][9][10][11][12][13]…")
		#expect(failure.description == "stage=model kind=typeMismatch offset=12 path=\(failure.path)")
		expectContentFree(failure)
	}

	@Test("Frame lengths fail at the frame stage")
	func frame() {
		var decoder = MapFrameDecoder()
		var input = ByteBuffer()
		input.writeInteger(UInt32(0), endianness: .little)
		var captured: ControlDecodeFailure?
		#expect(throws: MapPollingError.invalidResponse) {
			_ = try decoder.next(from: &input) { captured = $0 }
		}
		#expect(captured == ControlDecodeFailure(stage: .frame, kind: "emptyFrame"))
	}

	@Test("Each failed map stream logs one bounded, content-free warning", arguments: [1, 3])
	func mapStreamLogs(streams: Int) async throws {
		let logs = InMemoryLogHandler()
		let logger = Logger(label: "test", factory: { _ in logs })
		for _ in 0..<streams {
			let channel = NIOAsyncTestingChannel()
			let socket = try await channel.testingEventLoop.executeInContext {
				try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
					wrappingChannelSynchronously: channel
				)
			}
			try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
			let text = #"{"Node":{"ID":"\#(Self.sentinel)"}}"#
			var bytes = ByteBuffer()
			bytes.writeInteger(UInt32(text.utf8.count), endianness: .little)
			bytes.writeString(text)
			try await channel.writeInbound(HTTPClientResponsePart.head(HTTPResponseHead(version: .http2, status: .ok)))
			try await channel.writeInbound(HTTPClientResponsePart.body(bytes))
			try await channel.writeInbound(HTTPClientResponsePart.end(nil))
			try await withLogger(logger) { _ in
				try await socket.executeThenClose { inbound, _ in
					await #expect(throws: MapPollingError.invalidResponse) {
						try await ControlMapStream.read(inbound) { _, _ in true }
					}
				}
			}
		}
		let entries = logs.entries
		#expect(entries.count == streams)
		for entry in entries {
			#expect(entry.level == .warning)
			#expect(entry.message == "Control response decoding failed")
			#expect(entry.metadata["response"] == "map")
			#expect(entry.metadata["stage"] == "model")
			let text = "\(entry.message) \(entry.metadata)"
			#expect(!text.contains(Self.sentinel))
			#expect(text.utf8.count < 256)
		}
	}
}
