// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailscale.com/tempfork/acme/jws_test.go at v1.104.2 (e26db7a5).
// Public synthetic test key, never a production identity. BSD-3-Clause;
// the license text is in THIRD-PARTY-NOTICES.md (Go ACME).
enum GoACMEVectors {
	static let key = """
		-----BEGIN EC PRIVATE KEY-----
		MHcCAQEEIK07hGLr0RwyUdYJ8wbIiBS55CjnkMD23DWr+ccnypWLoAoGCCqGSM49
		AwEHoUQDQgAE5lhEug5xK4xBDZ2nAbaxLtaLiv85bxJ7ePd1dkO23HThqIrvawF5
		QAaS/RNouybCiRhRjI3EaxLkQwgrCw0gqQ==
		-----END EC PRIVATE KEY-----
		"""
	static let x = "5lhEug5xK4xBDZ2nAbaxLtaLiv85bxJ7ePd1dkO23HQ"
	static let y = "4aiK72sBeUAGkv0TaLsmwokYUYyNxGsS5EMIKwsNIKk"
	static let thumbprint = "zedj-Bd1Zshp8KLePv2MB-lJ_Hagp7wAwdkA0NUTniU"
}
