// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum ClientError: Error, Equatable, Sendable {
	case packetTooLarge(Int)
	case handshake(HandshakeError)
	case framing(FrameError)
	case unexpectedEOF
	case cancelled
	case io(String)

	package static func wrapping(_ error: any Error) -> Self {
		if Task.isCancelled { return .cancelled }
		if let error = error as? Self { return error }
		if let error = error as? HandshakeError { return .handshake(error) }
		if let error = error as? FrameError { return .framing(error) }
		return .io(String(describing: error))
	}
}
