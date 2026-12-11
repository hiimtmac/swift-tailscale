// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOSSL
import PlatformFoundation

struct CertificateSnapshot: Sendable {
	let http: NIOSSLContext
	let grpc: NIOSSLContext
	/// No ALPN, for protocols other than HTTP.
	let plain: NIOSSLContext
	let chain: [NIOSSLCertificateSource]
	let privateKey: NIOSSLPrivateKey
	let expires: Date
	var renewAt: Date
	let identifier: String?
}
