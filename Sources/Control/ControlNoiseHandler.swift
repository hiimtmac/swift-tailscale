// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore
package import Noise

/// Event-loop-confined record owners. NIO's HTTP/2 implementation sees ordinary
/// plaintext bytes and supplies stream flow control; TLS stays outside Noise.
package final class ControlNoiseHandler: ChannelDuplexHandler {
	package typealias InboundIn = ByteBuffer
	package typealias InboundOut = ByteBuffer
	package typealias OutboundIn = ByteBuffer
	package typealias OutboundOut = ByteBuffer
	private var tx: ControlRecordCodec<ControlTx>
	private var rx: ControlRecordCodec<ControlRx>
	private var encrypted = ByteBuffer()
	private var early = ByteBuffer()
	private var readingEarlyPayload = true
	private var failed = false

	package init(
		tx: consuming ControlRecordCodec<ControlTx>,
		rx: consuming ControlRecordCodec<ControlRx>
	) {
		self.tx = tx
		self.rx = rx
	}

	package func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		guard !failed else { return }
		encrypted.writeImmutableBuffer(unwrapInboundIn(data))
		do {
			while let bytes = try rx.decode(from: &encrypted) {
				if readingEarlyPayload {
					early.writeImmutableBuffer(bytes)
					guard let skip = try ControlEarlyPayload.bytesToSkip(in: early.readableBytesUInt8Span)
					else { continue }
					if skip > 0 {
						try ControlEarlyPayload.validateChallenge(early.readableBytesUInt8Span.extracting(9..<skip))
						early.moveReaderIndex(forwardBy: skip)
					}
					readingEarlyPayload = false
					if early.readableBytes > 0 { context.fireChannelRead(wrapInboundOut(early)) }
					early = ByteBuffer()
				} else if bytes.readableBytes > 0 {
					context.fireChannelRead(wrapInboundOut(bytes))
				}
			}
			encrypted.discardReadBytes()
		} catch {
			fail(error as? RegistrationError ?? .noise, context: context)
		}
	}

	package func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		guard !failed else {
			promise?.fail(RegistrationError.noise)
			return
		}
		do {
			let bytes = unwrapOutboundIn(data)
			var wire = ByteBuffer()
			try tx.encode(bytes.readableBytesUInt8Span, into: &wire)
			context.write(wrapOutboundOut(wire), promise: promise)
		} catch {
			promise?.fail(RegistrationError.noise)
			fail(.noise, context: context)
		}
	}

	package func channelInactive(context: ChannelHandlerContext) {
		if !failed {
			do {
				_ = try rx.decode(from: &encrypted, atEOF: true)
				if readingEarlyPayload { throw RegistrationError.invalidChallenge }
			} catch {
				context.fireErrorCaught(RegistrationError.invalidResponse)
			}
		}
		tx.close()
		rx.close()
		context.fireChannelInactive()
	}

	package func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		fail(.wrapping(error), context: context)
	}

	private func fail(
		_ error: RegistrationError,
		context: ChannelHandlerContext
	) {
		guard !failed else { return }
		failed = true
		tx.close()
		rx.close()
		encrypted.clear()
		early.clear()
		context.fireErrorCaught(error)
		context.close(promise: nil)
	}
}
