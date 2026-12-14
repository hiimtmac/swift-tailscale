// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A suspended operation needs a wakeup only when it can progress or report an
/// error. Rust retries blocked commands synchronously in its runner; Swift
/// checks readiness here before scheduling the suspended operation again.
enum SocketWaitCondition {
	case changed
	case connect(TCPHandle)
	case accept(TCPHandle)
	case send(TCPHandle)
	case sendDrained(TCPHandle)
	case receive(TCPHandle, maximumLength: Int?)
	/// The peer's FIN or a reset, without consuming buffered bytes.
	case receiveClosed(TCPHandle)
	/// A UDP socket has a datagram to read.
	case udpReceive(UDPSocketHandle)
}

struct SocketWaiter: ~Copyable {
	let id: UInt64
	let condition: SocketWaitCondition
	let continuation: AsyncStream<Void>.Continuation
}
