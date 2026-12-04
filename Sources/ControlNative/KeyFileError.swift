// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// Payload-free errors never retain paths, credentials, file contents or decoder diagnostics.
package enum KeyFileError: Error, Equatable {
	case read
	/// The file is not a regular file owned by this user with owner-only
	/// permissions; it is left untouched.
	case insecure
	case write
	case cancelled
}
