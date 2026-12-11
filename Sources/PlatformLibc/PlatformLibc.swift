// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The one place that chooses the platform's C library module, so every importer
// covers Darwin, Glibc, Musl (static Linux), Android (Bionic) and WASI alike.
// Import this module instead of any of them.
#if canImport(Darwin)
	@_exported public import Darwin
#elseif canImport(Glibc)
	@_exported public import Glibc
#elseif canImport(Musl)
	@_exported public import Musl
#elseif canImport(Android)
	@_exported public import Android
#elseif canImport(WASILibc)
	@_exported public import WASILibc
#endif
