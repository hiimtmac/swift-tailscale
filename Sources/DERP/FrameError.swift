// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum FrameError: Error, Equatable {
	case frameTooLarge(length: UInt64, maximum: UInt32)
	case incompleteFrame
}
