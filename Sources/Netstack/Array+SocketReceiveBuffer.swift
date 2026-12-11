// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension [UInt8]: SocketReceiveBuffer {
	package init(copying bytes: Span<UInt8>) {
		// Initialize through OutputSpan. Indexed copying lets Swift 6.4.1
		// eliminate iterator bookkeeping; Array.append/map were measurably slower
		// in matched copy trials.
		self.init(capacity: bytes.count) { output in
			for index in bytes.indices { output.append(bytes[index]) }
		}
	}
}
