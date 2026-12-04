// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOHPACK
import NIOHTTP2
import Synchronization

/// One bounded primary response, the map stream once it opens, and at most one
/// auxiliary request answered while it stays open (P6). Map framing is decoded
/// separately from HTTP2 DATA framing, exactly as it is in the native control
/// client.
final class BrowserEnrollmentResponse: ChannelInboundHandler {
	typealias InboundIn = HTTP2Frame
	struct State {
		var streamID: HTTP2StreamID = 1
		var status: Int?
		var body = ByteBuffer()
		var credit = 0
		var ended = false
		var invalid = false

		mutating func apply(_ payload: HTTP2Frame.FramePayload) {
			if ended { invalid = true }
			switch payload {
			case .headers(let payload):
				if let text = payload.headers.first(name: ":status") {
					guard status == nil, text.utf8.count == 3,
						let value = Int(text), (200...599).contains(value)
					else { invalid = true; return }
					status = value
				}
				ended = payload.endStream
			case .data(let payload):
				guard status != nil,
					case .byteBuffer(let bytes) = payload.data,
					bytes.readableBytes <= 1_048_576 - body.readableBytes
				else { invalid = true; return }
				// Flow control also counts padding and its 1-byte Pad Length field (RFC 9113 §6.1).
				let consumed = bytes.readableBytes + (payload.paddingBytes.map { $0 + 1 } ?? 0)
				guard consumed <= 1_048_576 - credit else { invalid = true; return }
				credit += consumed
				body.writeImmutableBuffer(bytes)
				ended = payload.endStream
			case .rstStream:
				invalid = true
			default: break
			}
		}
	}

	struct Streams {
		var primary = State()
		var auxiliary: State?
		/// Client-initiated stream IDs are odd and increase (RFC 9113 §5.1.1).
		var nextStreamID = 1
	}
	let state = Mutex(Streams())

	/// Starts the primary response on a new stream and returns its ID.
	func beginPrimary() -> HTTP2StreamID {
		state.withLock { streams in
			let id = HTTP2StreamID(streams.nextStreamID)
			streams.nextStreamID += 2
			streams.primary = State(streamID: id)
			return id
		}
	}

	/// Starts an auxiliary response on a new stream, leaving the primary open.
	func beginAuxiliary() -> HTTP2StreamID {
		state.withLock { streams in
			let id = HTTP2StreamID(streams.nextStreamID)
			streams.nextStreamID += 2
			streams.auxiliary = State(streamID: id)
			return id
		}
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		let frame = unwrapInboundIn(data)
		state.withLock { streams in
			if case .goAway = frame.payload {
				streams.primary.invalid = true
				streams.auxiliary?.invalid = true
				return
			}
			if frame.streamID == streams.primary.streamID {
				streams.primary.apply(frame.payload)
			} else if frame.streamID == streams.auxiliary?.streamID {
				streams.auxiliary?.apply(frame.payload)
			}
		}
	}

	// The raw HTTP2 handler has no stream multiplexer to return receive credit.
	// Return only bytes the application has taken, including DATA padding (RFC
	// 9113 section 6.1). The buffer cap applies to unread bytes, not session age.
	func take<C: Clock<Duration>>(channel: BrowserByteChannel<C>) -> State {
		let result = state.withLock { streams in
			let result = streams.primary
			streams.primary.body = ByteBuffer()
			streams.primary.credit = 0
			return result
		}
		returnCredit(for: result, channel: channel)
		return result
	}

	/// Takes the auxiliary response's bytes so far; an ended one is forgotten.
	func takeAuxiliary<C: Clock<Duration>>(channel: BrowserByteChannel<C>) -> State? {
		let result = state.withLock { streams -> State? in
			guard let result = streams.auxiliary else { return nil }
			streams.auxiliary?.body = ByteBuffer()
			streams.auxiliary?.credit = 0
			if result.ended || result.invalid { streams.auxiliary = nil }
			return result
		}
		if let result { returnCredit(for: result, channel: channel) }
		return result
	}

	private func returnCredit<C: Clock<Duration>>(for result: State, channel: BrowserByteChannel<C>) {
		guard !result.invalid, result.credit > 0 else { return }
		channel.write(
			HTTP2Frame(streamID: .rootStream, payload: .windowUpdate(windowSizeIncrement: result.credit)),
			promise: nil
		)
		if !result.ended {
			channel.write(
				HTTP2Frame(
					streamID: result.streamID,
					payload: .windowUpdate(windowSizeIncrement: result.credit)
				),
				promise: nil
			)
		}
		channel.flush()
	}
}
