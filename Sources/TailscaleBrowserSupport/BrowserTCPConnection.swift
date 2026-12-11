// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack

/// Unique connection borrowed for one node-managed operation. Sending and
/// receiving can run in joined child tasks using the copyable capabilities.
@MainActor
public struct BrowserTCPConnection: ~Copyable, Sendable {
	let scope: BrowserStreamScope
	public var sender: BrowserTCPWriter { BrowserTCPWriter(scope: scope) }
	public var receiver: BrowserTCPReader { BrowserTCPReader(scope: scope) }
}

/// A write capability invalidated when its owning connection scope closes.
@MainActor
public struct BrowserTCPWriter: Sendable {
	let scope: BrowserStreamScope

	/// Send one owned chunk of at most 64 KiB, suspending for TCP capacity.
	public func send(_ bytes: [UInt8]) async throws(BrowserClientError) {
		try await scope.send(bytes)
	}

	public func finishSending() async throws(BrowserClientError) {
		try await scope.finishSending()
	}
}

/// A read capability; nil is orderly EOF, while reset/cancellation throws.
@MainActor
public struct BrowserTCPReader: Sendable {
	let scope: BrowserStreamScope

	public func receive(maximumBytes: Int = 16_384) async throws(BrowserClientError) -> [UInt8]? {
		try await scope.receive(maximumBytes: maximumBytes)
	}
}

/// Owns the unique netstack stream and serializes each direction separately.
/// The actor state also permits map revocation to close a suspended operation.
@MainActor
final class BrowserStreamScope {
	let destination: BrowserDestination
	let sender: TCPStreamSender
	let receiver: TCPStreamReceiver
	private var stream: TCPStream?
	private var reading = false
	private var writing = false
	private var writeFinished = false
	private(set) var closed = false

	init(
		stream: consuming TCPStream,
		destination: BrowserDestination
	) {
		self.destination = destination
		sender = stream.sender
		receiver = stream.receiver
		self.stream = consume stream
	}

	func close() async {
		closed = true
		if let stream = stream.take() { await stream.close() }
	}

	func send(_ bytes: [UInt8]) async throws(BrowserClientError) {
		guard !closed, !writeFinished else { throw .closed }
		guard !writing, bytes.count <= 65_536 else { throw .invalidRequest }
		writing = true
		defer { writing = false }
		do {
			var offset = 0
			while offset < bytes.count {
				try Task.checkCancellation()
				let count = try await sender.send(bytes, from: offset)
				guard count > 0 else { throw BrowserClientError.closed }
				offset += count
			}
		} catch { throw Task.isCancelled ? .cancelled : .closed }
	}

	func finishSending() async throws(BrowserClientError) {
		guard !closed else { throw .closed }
		guard !writing else { throw .invalidRequest }
		if writeFinished { return }
		writing = true
		defer { writing = false }
		do { try await sender.finishSending(); writeFinished = true } catch {
			throw Task.isCancelled ? .cancelled : .closed
		}
	}

	func receive(maximumBytes: Int) async throws(BrowserClientError) -> [UInt8]? {
		guard !closed else { throw .closed }
		guard !reading, (1...65_536).contains(maximumBytes) else { throw .invalidRequest }
		reading = true
		defer { reading = false }
		do { return try await receiver.receiveBytes(maximumLength: maximumBytes) } catch {
			throw Task.isCancelled ? .cancelled : .closed
		}
	}
}
