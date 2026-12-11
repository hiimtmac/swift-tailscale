// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformLibc

/// Synchronous OS boundary; negative results preserve errno for the typed-error
/// socket owner. Approved OS interoperability, not a performance exception:
/// TransportNative.docc/HostNetworkMonitoring.md. No pointer may outlive its syscall.
enum NativeNetworkSystem {
	#if os(Linux) && !canImport(Musl)
		static let rawSocket = Int32(SOCK_RAW.rawValue)
		static let datagramSocket = Int32(SOCK_DGRAM.rawValue)
		static let streamSocket = Int32(SOCK_STREAM.rawValue)
	#else
		static let rawSocket = SOCK_RAW
		static let datagramSocket = SOCK_DGRAM
		static let streamSocket = SOCK_STREAM
	#endif

	static func configure(_ descriptor: Int32) -> Int32 {
		guard descriptor >= 0 else { return -errno }
		if fcntl(descriptor, F_SETFD, FD_CLOEXEC) < 0
			|| fcntl(descriptor, F_SETFL, O_NONBLOCK) < 0
		{
			let error = errno
			closeDescriptor(descriptor)
			return -error
		}
		return descriptor
	}

	static func open() -> Int32 {
		#if os(Linux) || os(Android)
			// Linux UAPI: NETLINK_ROUTE = 0. Subscribe before requesting dumps.
			let descriptor = configure(socket(AF_NETLINK, rawSocket, 0))
			guard descriptor >= 0 else { return descriptor }
			let address = NativeNetlinkAddress(groups: 0x551)  // LINK, v4/v6 IFADDR and ROUTE.
			let status = address.words.span.withUnsafeBufferPointer { buffer in
				// SAFETY: four initialized words provide sockaddr's 16-byte extent
				// and alignment. Bind reads only the 12-byte netlink UAPI prefix;
				// the temporary binding and pointer cannot outlive this call.
				unsafe buffer.baseAddress!.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
					unsafe bind(descriptor, socketAddress, 12)
				}
			}
			guard status >= 0 else {
				let error = errno
				closeDescriptor(descriptor)
				return -error
			}
			return descriptor
		#elseif canImport(Darwin)
			return configure(socket(PF_ROUTE, rawSocket, 0))
		#else
			return -ENOTSUP
		#endif
	}

	static func ready(_ descriptor: Int32) -> Int32 {
		var item = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
		var result: Int32
		repeat {
			// SAFETY: poll has exactly one live stack element, retained only for this call.
			result = unsafe poll(&item, 1, 0)
		} while result < 0 && errno == EINTR
		return result < 0 ? -errno : result
	}

	static func request(
		_ descriptor: Int32,
		_ kind: Int32,
		_ sequence: UInt32
	) -> Int32 {
		#if os(Linux) || os(Android)
			let length: UInt32
			let type: UInt16
			switch kind {
			case 0: (length, type) = (32, 18)  // RTM_GETLINK, ifinfomsg
			case 1: (length, type) = (24, 22)  // RTM_GETADDR, ifaddrmsg
			case 2: (length, type) = (28, 26)  // RTM_GETROUTE, rtmsg
			default: return -EINVAL
			}
			// nlmsghdr followed by a zeroed body (AF_UNSPEC). All words are native endian.
			var request = InlineArray<8, UInt32>(repeating: 0)
			request[0] = length
			#if _endian(little)
				request[1] = UInt32(type) | (0x301 << 16)  // NLM_F_REQUEST | NLM_F_DUMP
			#else
				request[1] = (UInt32(type) << 16) | 0x301
			#endif
			request[2] = sequence
			let kernel = NativeNetlinkAddress(groups: 0)
			return request.span.withUnsafeBufferPointer { bytes in
				kernel.words.span.withUnsafeBufferPointer { address in
					// SAFETY: address has sockaddr's extent/alignment. Both buffers
					// stay initialized and live; sendto reads at most 32/12 bytes.
					// Rebinding is scoped and neither pointer is retained by libc.
					unsafe address.baseAddress!.withMemoryRebound(to: sockaddr.self, capacity: 1) {
						socketAddress in
						var sent: Int
						repeat {
							sent = unsafe sendto(descriptor, bytes.baseAddress!, Int(length), 0, socketAddress, 12)
						} while sent < 0 && errno == EINTR
						return sent < 0 ? -errno : sent == Int(length) ? 0 : -EIO
					}
				}
			}
		#else
			return -ENOTSUP
		#endif
	}

	static func receive(
		_ descriptor: Int32,
		_ bytes: UnsafeMutableRawPointer?,
		_ capacity: Int,
		_ groups: inout UInt32
	) -> Int {
		groups = 0
		#if os(Android)
			// Bionic's sockaddr_storage is an unsafe type; glibc's and Darwin's are not.
			var peer = unsafe sockaddr_storage()
		#else
			var peer = sockaddr_storage()
		#endif
		// Bionic declares iov_len as __kernel_size_t (UInt); glibc and Darwin as Int.
		var vector = unsafe iovec(iov_base: bytes, iov_len: .init(capacity))
		// SAFETY: peer, vector and message stay live through the synchronous call.
		// recvmsg writes at most capacity bytes; the owner commits initialization
		// only after this function validates length, truncation and sender identity.
		return withUnsafeMutablePointer(to: &peer) { peerPointer in
			withUnsafeMutablePointer(to: &vector) { vectorPointer in
				var message = unsafe msghdr()
				unsafe message.msg_name = UnsafeMutableRawPointer(peerPointer)
				unsafe message.msg_namelen = socklen_t(MemoryLayout<sockaddr_storage>.size)
				unsafe message.msg_iov = vectorPointer
				unsafe message.msg_iovlen = 1
				var count: Int
				repeat {
					count = unsafe recvmsg(descriptor, &message, 0)
				} while count < 0 && errno == EINTR
				guard count >= 0 else {
					return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -Int(errno)
				}
				guard unsafe message.msg_flags & Int32(MSG_TRUNC) == 0, count <= capacity else { return -Int(EMSGSIZE) }
				#if os(Linux) || os(Android)
					if unsafe peerPointer.pointee.ss_family == sa_family_t(AF_NETLINK) {
						guard unsafe message.msg_namelen >= 12 else { return -Int(EINVAL) }
						// SAFETY: sockaddr_storage is initialized and at least 12 bytes;
						// this borrow is scoped inside its exclusive pointer access.
						let sender = unsafe RawSpan(_unsafeStart: peerPointer, byteCount: 12)
						guard sender.load(fromByteOffset: 4, as: UInt32.self) == 0 else { return -Int(EPERM) }
						groups = sender.load(fromByteOffset: 8, as: UInt32.self)
					}
				#endif
				return count
			}
		}
	}

	static func dump(
		_ kind: Int32,
		_ bytes: UnsafeMutableRawPointer?,
		_ capacity: Int
	) -> Int {
		#if canImport(Darwin)
			var mib: InlineArray<6, Int32> = [CTL_NET, PF_ROUTE, 0, 0, kind, 0]
			var count = capacity
			var mibSpan = mib.mutableSpan
			let status = mibSpan.withUnsafeMutableBufferPointer { path in
				// SAFETY: sysctl reads six MIB entries and writes within capacity;
				// nil requests only the size. The owner validates initialization.
				unsafe sysctl(path.baseAddress, 6, bytes, &count, nil, 0)
			}
			guard status >= 0 else { return -Int(errno) }
			guard unsafe bytes == nil || count <= capacity else { return -Int(EMSGSIZE) }
			return count
		#else
			return -Int(ENOTSUP)
		#endif
	}

	static func closeDescriptor(_ descriptor: Int32) {
		// The owner calls close once. Never retry EINTR: the descriptor may already
		// have been released and reused by another thread.
		_ = close(descriptor)
	}

	/// A connected socket pair for tests: datagrams by default, or a stream whose
	/// peer's close reads as end of file.
	static func pair(
		_ first: inout Int32,
		_ second: inout Int32,
		stream: Bool = false
	) -> Int32 {
		var descriptors = InlineArray<2, Int32>(repeating: -1)
		var descriptorSpan = descriptors.mutableSpan
		let status = descriptorSpan.withUnsafeMutableBufferPointer { buffer in
			// SAFETY: socketpair writes exactly two descriptors; no pointer escapes.
			// The two-element buffer always has a base address (Bionic requires one).
			unsafe socketpair(AF_UNIX, stream ? streamSocket : datagramSocket, 0, buffer.baseAddress!)
		}
		guard status >= 0 else { return -errno }
		let one = configure(descriptors[0])
		guard one >= 0 else {
			closeDescriptor(descriptors[1])
			return one
		}
		let two = configure(descriptors[1])
		guard two >= 0 else {
			closeDescriptor(one)
			return two
		}
		first = one
		second = two
		return 0
	}

	static func sendTestMessage(
		_ descriptor: Int32,
		_ bytes: UnsafeRawPointer,
		_ count: Int
	) -> Int32 {
		var sent: Int
		repeat {
			// SAFETY: caller provides count initialized bytes for this synchronous send.
			sent = unsafe send(descriptor, bytes, count, 0)
		} while sent < 0 && errno == EINTR
		return sent < 0 ? -errno : sent == count ? 0 : -EIO
	}
}
