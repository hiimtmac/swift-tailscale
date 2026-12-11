// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Tunnel

/// Send capability for joined child tasks. Generation validation prevents use
/// after the owning stream scope has ended, even if the slot is reused.
package struct TCPStreamSender: Sendable {
	let stack: UserspaceStack
	let handle: TCPHandle

	package func send(_ bytes: borrowing Packet) async throws(NetstackError) -> Int {
		try await stack.sendTCP(handle, bytes: bytes)
	}

	/// Retain the caller's array while waiting for ring capacity, without a Packet copy.
	package func send(
		_ bytes: [UInt8],
		from offset: Int = 0
	) async throws(NetstackError) -> Int {
		precondition(offset >= 0 && offset <= bytes.count)
		guard offset < bytes.count else { return 0 }
		return try await stack.sendTCP(handle, bytes: bytes, from: offset)
	}

	package func finishSending() async throws(NetstackError) {
		try await stack.finishSendingTCP(handle)
	}

	package func finishSendingAndDrain(timeout: Duration) async throws(NetstackError) {
		try await finishSending()
		let clock = ContinuousClock()
		let deadline = clock.now + timeout
		let result = await withTaskGroup(of: Result<Void, NetstackError>.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.waitForTCPSendDrained(handle)
					return .success(())
				} catch {
					return .failure(error)
				}
			}
			group.addTask {
				do {
					try await clock.sleep(until: deadline)
					return .failure(.timedOut)
				} catch {
					return .failure(.cancelled)
				}
			}
			defer { group.cancelAll() }
			return await group.next() ?? .failure(.cancelled)
		}
		guard !Task.isCancelled else { throw .cancelled }
		try result.get()
	}

	package func send<Buffer: SocketSendBuffer>(
		buffer: Buffer,
		from offset: Int
	) async throws(NetstackError) -> Int {
		try await stack.sendTCP(handle, buffer: buffer, from: offset)
	}

	/// Copies what fits in the transmit ring now; zero when it is full.
	package func sendAvailable<Buffer: SocketSendBuffer>(
		buffer: Buffer,
		from offset: Int
	) async throws(NetstackError) -> Int {
		try await stack.sendTCPAvailable(handle, buffer: buffer, from: offset)
	}
}
