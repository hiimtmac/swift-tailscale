// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
package import NIOCore

/// Deferred TS2021 initiation. The HTTP layer sends initiation as its handshake
/// header, then passes the upgraded byte stream to complete. Socket setup,
/// handshake deadlines and HTTP/2 belong to that enclosing connection scope.
package struct ControlNoiseHandshake: ~Copyable, Sendable {
	private var state: SentHandshake<Machine>
	package let initiation: InlineArray<101, UInt8>

	package init(
		machineKey: borrowing MachinePrivateKey,
		controlKey: MachinePublicKey,
		version: UInt16
	) throws(ControlNoiseError) {
		try self.init(
			machineKey: machineKey,
			controlKey: controlKey,
			version: version,
			ephemeralKey: MachinePrivateKey()
		)
	}

	init(
		machineKey: borrowing MachinePrivateKey,
		controlKey: MachinePublicKey,
		version: UInt16,
		ephemeralKey: consuming MachinePrivateKey
	) throws(ControlNoiseError) {
		var message = InlineArray<101, UInt8>(repeating: 0)
		// Go controlbase initiation header: big-endian version, msgTypeInitiation (1),
		// then the big-endian 96-byte payload length.
		message[0] = UInt8(truncatingIfNeeded: version >> 8)
		message[1] = UInt8(truncatingIfNeeded: version)
		message[2] = 1
		message[4] = 96
		let prologue = Array("Tailscale Control Protocol v\(version)".utf8)
		do {
			var storage = message.mutableSpan
			var payload = storage._mutatingExtracting(5...)
			state = try SentHandshake(
				pattern: .ik,
				staticKey: machineKey,
				ephemeralKey: ephemeralKey,
				peerStaticKey: controlKey,
				prologue: prologue.span,
				output: &payload
			)
		} catch {
			throw .handshakeFailed
		}
		initiation = message
	}

	/// Consuming the continuation prevents reuse on success or failure.
	package consuming func finish(
		response: Span<UInt8>,
		machineKey: borrowing MachinePrivateKey
	) throws(ControlNoiseError) -> Session {
		try Self.validateResponseFraming(response)
		do { return try state.finish(packet: response.extracting(3...), staticKey: machineKey) } catch {
			throw .handshakeFailed
		}
	}

	package consuming func complete(
		inbound: NIOAsyncChannelInboundStream<ByteBuffer>,
		outbound: NIOAsyncChannelOutboundWriter<ByteBuffer>,
		machineKey: borrowing MachinePrivateKey
	) async throws(ControlNoiseError) -> ControlNoiseConnection {
		var input = inbound.makeAsyncIterator()
		var buffered = ByteBuffer()
		do {
			while buffered.readableBytes < 51 {  // 3-byte header + 48-byte response.
				try Task.checkCancellation()
				if buffered.readableBytes >= 3 {
					try Self.validateHeader(buffered.readableBytesUInt8Span)
				}
				guard let bytes = try await input.next(isolation: #isolation) else {
					throw ControlNoiseError.incompleteFrame
				}
				buffered.writeImmutableBuffer(bytes)
			}
			try Task.checkCancellation()
			let response = buffered.readSlice(length: 51)!
			let session = try finish(response: response.readableBytesUInt8Span, machineKey: machineKey)
			return session.withDirectionalKeys { tx, rx, _ in
				ControlNoiseConnection(
					reader: ControlNoiseReader(
						codec: ControlRecordCodec(cipher: rx),
						input: input,
						buffered: buffered
					),
					writer: ControlNoiseWriter(codec: ControlRecordCodec(cipher: tx), outbound: outbound)
				)
			}
		} catch {
			throw .wrapping(error)
		}
	}

	/// Stateless framing checks precede expensive cryptography, including in fuzzing.
	package static func validateResponseFraming(_ response: Span<UInt8>) throws(ControlNoiseError) {
		guard response.count >= 3 else { throw .incompleteFrame }
		try validateHeader(response)
		guard response.count == 51 else { throw .incompleteFrame }
	}

	private static func validateHeader(_ bytes: Span<UInt8>) throws(ControlNoiseError) {
		// Go controlbase response header: msgTypeResponse (2), big-endian length 48.
		guard bytes[0] == 2 else { throw .invalidHeader }
		guard bytes[1] == 0, bytes[2] == 48 else { throw .invalidLength }
	}
}
