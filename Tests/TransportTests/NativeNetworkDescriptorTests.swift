// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
@testable import TransportNative

@testable import Transport

import PlatformLibc

@Suite("Native network descriptor ownership")
struct NativeNetworkDescriptorTests {
	@Test("Monitor and socket-pair descriptors are nonblocking and close-on-exec")
	func flags() throws {
		let monitor = try NativeNetworkSocket()
		let pair = try NativeNetworkSocketPair()
		for descriptor in [monitor.descriptor, pair.first.descriptor, pair.second.descriptor] {
			let status = fcntl(descriptor, F_GETFL)
			let flags = fcntl(descriptor, F_GETFD)
			#expect(status >= 0 && status & O_NONBLOCK != 0)
			#expect(flags >= 0 && flags & FD_CLOEXEC != 0)
		}
	}

	@Test("Leaving the owner scope closes both socket-pair descriptors")
	func closeOnExit() throws {
		let descriptors = try descriptorNumbers()
		// Check immediately, before assertions can run other code that acquires descriptors.
		let first = fcntl(descriptors.0, F_GETFD)
		let firstError = errno
		let second = fcntl(descriptors.1, F_GETFD)
		let secondError = errno
		#expect(first == -1 && firstError == EBADF)
		#expect(second == -1 && secondError == EBADF)
	}

	private func descriptorNumbers() throws(NetworkMonitorError) -> (Int32, Int32) {
		let pair = try NativeNetworkSocketPair()
		return (pair.first.descriptor, pair.second.descriptor)
	}
}
