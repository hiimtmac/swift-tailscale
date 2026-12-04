// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Owns the descriptor at the unsafe Swift/libc boundary; see
/// TransportNative.docc/HostNetworkMonitoring.md. A socket has one owner and closes on every exit.
struct NativeNetworkSocket: ~Copyable {
	let descriptor: Int32

	init() throws(NetworkMonitorError) {
		let fd = NativeNetworkSystem.open()
		guard fd >= 0 else { throw .systemCall(operation: .open, code: -fd) }
		descriptor = fd
	}

	init(owning descriptor: Int32) {
		self.descriptor = descriptor
	}

	deinit {
		NativeNetworkSystem.closeDescriptor(descriptor)
	}

	/// Transfers the descriptor to its next single owner without closing it.
	consuming func releaseDescriptor() -> Int32 {
		let released = descriptor
		discard self
		return released
	}

	func request(
		kind: Int32,
		sequence: UInt32
	) throws(NetworkMonitorError) {
		let status = NativeNetworkSystem.request(descriptor, kind, sequence)
		guard status >= 0 else { throw .systemCall(operation: .send, code: -status) }
	}

	func receive(capacity: Int = 262_144) throws(NetworkMonitorError) -> UniqueArray<UInt8> {
		var groups: UInt32 = 0
		return try receive(groups: &groups, capacity: capacity)
	}

	func receive(
		groups: inout UInt32,
		capacity: Int = 262_144
	) throws(NetworkMonitorError) -> UniqueArray<UInt8> {
		groups = 0
		let ready = NativeNetworkSystem.ready(descriptor)
		guard ready >= 0 else { throw .systemCall(operation: .receive, code: -ready) }
		guard ready != 0 else { return UniqueArray() }
		guard capacity > 0, capacity <= 16 * 1024 * 1024 else { throw .snapshotOverflow }
		var bytes = UniqueArray<UInt8>(capacity: capacity)
		let count = bytes.edit { output in
			// SAFETY: The OS writes at most buffer.count bytes and retains no pointer.
			// The groups output slot also lives only for this call. Only a successful,
			// capacity-checked write initializes the OutputSpan.
			unsafe output.withUnsafeMutableBufferPointer { buffer, initialized in
				let count = unsafe NativeNetworkSystem.receive(descriptor, buffer.baseAddress, buffer.count, &groups)
				if count >= 0, count <= buffer.count { initialized = count }
				return count
			}
		}
		guard count >= 0 else { throw .systemCall(operation: .receive, code: Int32(-count)) }
		guard count <= capacity else { throw .malformedMessage }
		return bytes
	}

	static func dump(kind: Int32) throws(NetworkMonitorError) -> UniqueArray<UInt8> {
		for _ in 0..<3 {
			// SAFETY: a null buffer asks sysctl for size only; the OS retains no pointer.
			let count = unsafe NativeNetworkSystem.dump(kind, nil, 0)
			guard count >= 0 else { throw .systemCall(operation: .dump, code: Int32(-count)) }
			guard count <= 16 * 1024 * 1024 else { throw .snapshotOverflow }
			guard count != 0 else { return UniqueArray() }
			var bytes = UniqueArray<UInt8>(capacity: count)
			let written = bytes.edit { output in
				// SAFETY: capacity comes from the live allocation, initialized count
				// changes only after a successful bounded write. No pointer escapes.
				unsafe output.withUnsafeMutableBufferPointer { buffer, initialized in
					let written = unsafe NativeNetworkSystem.dump(kind, buffer.baseAddress, buffer.count)
					if written >= 0, written <= buffer.count { initialized = written }
					return written
				}
			}
			if written == -12 { continue }  // ENOMEM: table grew between size/read.
			guard written >= 0 else { throw .systemCall(operation: .dump, code: Int32(-written)) }
			guard written <= count else { throw .malformedMessage }
			return bytes
		}
		throw .interruptedDump
	}

	func sendTestMessage(_ bytes: Span<UInt8>) throws(NetworkMonitorError) {
		// SAFETY: the borrowed input remains live for the synchronous send; The OS
		// neither changes nor retains it. Used by the upstream socket-pair tests,
		// which always send bytes, so the buffer has a base address.
		precondition(!bytes.isEmpty, "socket-pair test messages are non-empty")
		let status = bytes.withUnsafeBufferPointer { buffer in
			unsafe NativeNetworkSystem.sendTestMessage(descriptor, buffer.baseAddress!, buffer.count)
		}
		guard status >= 0 else { throw .systemCall(operation: .send, code: -status) }
	}
}
