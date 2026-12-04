// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Keep dependency error types and diagnostics behind the key boundary.
package enum KeyImportError: Error { case invalidKeyMaterial }
