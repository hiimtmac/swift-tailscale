// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

enum FetchError: Error {
	case invalidBody
	case httpStatus(Int)
}
