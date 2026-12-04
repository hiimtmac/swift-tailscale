// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The one place that chooses a Foundation module. Linux and other SDKs that ship
// swift-foundation's standalone `FoundationEssentials` get only that; Apple SDKs
// do not expose it and use `Foundation`. Import this module instead of either.
#if canImport(FoundationEssentials)
	@_exported public import FoundationEssentials
#else
	@_exported public import Foundation
#endif
