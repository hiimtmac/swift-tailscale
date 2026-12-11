// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import NIOCore
import NIOHTTP1

/// NIO owns HTTP parsing and its size limits. This adapter changes only removal:
/// after our handler accepts status 101, all remaining bytes belong to DERP.
/// NIO's default removal reparses them as HTTP when Upgrade headers are absent,
/// whereas Go derphttp accepts a bare 101 response too.
final class UpgradeResponseDecoder: WriteObservingByteToMessageDecoder {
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
	) throws(ConnectionError) -> DecodingState {
		do { return try http.decode(context: context, buffer: &buffer) } catch {
			throw .io(String(describing: error))
		}
	}

	func decodeLast(
		context: ChannelHandlerContext,
		buffer: inout ByteBuffer,
		seenEOF: Bool
	) throws(ConnectionError) -> DecodingState {
		if !upgraded {
			do { return try http.decodeLast(context: context, buffer: &buffer, seenEOF: seenEOF) } catch {
				throw .io(String(describing: error))
			}
		}
		// Preserve final DERP bytes even when EOF races deferred decoder removal.
		if let bytes = buffer.readSlice(length: buffer.readableBytes), bytes.readableBytes > 0 {
			context.fireChannelRead(NIOAny(bytes))
		}
		return .needMoreData
	}
}
