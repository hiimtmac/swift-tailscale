// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOHTTP1

/// NIO parses HTTP. Once accepted, trailing bytes are the Noise response, even
/// when decoder removal is deferred until the current decode invocation exits.
final class ControlUpgradeDecoder: WriteObservingByteToMessageDecoder {
	typealias InboundOut = HTTPClientResponsePart
	typealias OutboundIn = HTTPClientRequestPart
	var upgraded = false
	private let http = HTTPResponseDecoder(informationalResponseStrategy: .forward)

	func decoderAdded(context: ChannelHandlerContext) {
		http.decoderAdded(context: context)
	}

	func decoderRemoved(context: ChannelHandlerContext) {
		http.decoderRemoved(context: context)
	}

	func write(data: HTTPClientRequestPart) {
		http.write(data: data)
	}

	func decode(
		context: ChannelHandlerContext,
		buffer: inout ByteBuffer
	) throws(RegistrationError) -> DecodingState {
		do { return try http.decode(context: context, buffer: &buffer) } catch {
			throw .invalidResponse
		}
	}

	func decodeLast(
		context: ChannelHandlerContext,
		buffer: inout ByteBuffer,
		seenEOF: Bool
	) throws(RegistrationError) -> DecodingState {
		if !upgraded {
			do { return try http.decodeLast(context: context, buffer: &buffer, seenEOF: seenEOF) } catch {
				throw .invalidResponse
			}
		}
		if let bytes = buffer.readSlice(length: buffer.readableBytes), bytes.readableBytes > 0 {
			context.fireChannelRead(NIOAny(bytes))
		}
		return .needMoreData
	}
}
