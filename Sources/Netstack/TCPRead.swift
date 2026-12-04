// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum TCPRead<Buffer: SocketReceiveBuffer & ~Copyable>: ~Copyable {
	case waiting
	case finished
	case data(Buffer)
}
