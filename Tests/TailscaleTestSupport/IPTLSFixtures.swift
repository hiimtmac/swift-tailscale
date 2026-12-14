// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Generated with OpenSSL, 2026-12-13; valid for ten years. The leaf names
// map.example, 192.0.2.10 and 2001:db8::10: non-loopback identities, so a
// fetch through a proxy is not bypassed. Public test private key; the CA
// signing key is intentionally not retained.
public enum IPTLSFixtures {
	public static let ca = """
		-----BEGIN CERTIFICATE-----
		MIIBuTCCAV+gAwIBAgIUeMzHXmC1nHaV0O0gaBw698DoZiwwCgYIKoZIzj0EAwIw
		KjEoMCYGA1UEAwwfc3dpZnQtdGFpbHNjYWxlLXRhaWxjYXQtdGVzdC1jYTAeFw0y
		NjEyMTMxNjM0MDRaFw0zNjEyMTAxNjM0MDRaMCoxKDAmBgNVBAMMH3N3aWZ0LXRh
		aWxzY2FsZS10YWlsY2F0LXRlc3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
		AARas73NTAoLenIfbk22LjabHVml1dxNGWxpvE6Ro37sRuL4fBq1go/IQpBVLl2S
		7YaeB2LqNx4lOK0jwYOJW0UHo2MwYTAdBgNVHQ4EFgQUz1J/uS4zrl6YLfvxAdxC
		LC84ZWowHwYDVR0jBBgwFoAUz1J/uS4zrl6YLfvxAdxCLC84ZWowDwYDVR0TAQH/
		BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgD8FWba4E
		fPR387QnjWhClhfwabFrxkXqlhYCgJuHofICIQD3xh94DdhxCTSR6qX6kREH8YQs
		E/jGDzcVPKmFDm9kUQ==
		-----END CERTIFICATE-----
		"""
	public static let certificate = """
		-----BEGIN CERTIFICATE-----
		MIIB6DCCAY+gAwIBAgIUO4ue0SjhkM5KYzal1GLuRRTs6DkwCgYIKoZIzj0EAwIw
		KjEoMCYGA1UEAwwfc3dpZnQtdGFpbHNjYWxlLXRhaWxjYXQtdGVzdC1jYTAeFw0y
		NjEyMTMxNjM0MDRaFw0zNjEyMTAxNjM0MDRaMBYxFDASBgNVBAMMC21hcC5leGFt
		cGxlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1j/ycexfSrbAo3WOzMB5di+5
		8+xzrQqyt86IbblQekqlp+65VMqtU/0KsrX4O6cJkSrwYHgloUPXeodK7+1OiqOB
		pjCBozAuBgNVHREEJzAlggttYXAuZXhhbXBsZYcEwAACCocQIAENuAAAAAAAAAAA
		AAAAEDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggr
		BgEFBQcDATAdBgNVHQ4EFgQUsD7oyjheTISCQa6qs3dXU16QsDowHwYDVR0jBBgw
		FoAUz1J/uS4zrl6YLfvxAdxCLC84ZWowCgYIKoZIzj0EAwIDRwAwRAIgcfxBG+ri
		3otIfCOUr1ohh1y8Fs9ayDtCnvSHFHPE6DoCICHD2QPAeA/VI38wTx1IWN/1KEat
		xGDIvjLEZ+3DF4/Z
		-----END CERTIFICATE-----
		"""
	public static let privateKey = """
		-----BEGIN PRIVATE KEY-----
		MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgG++vHUlWGPPZOBYF
		XtCid0iWar8pUaDMubMEANEneWahRANCAATWP/Jx7F9KtsCjdY7MwHl2L7nz7HOt
		CrK3zohtuVB6SqWn7rlUyq1T/Qqytfg7pwmRKvBgeCWhQ9d6h0rv7U6K
		-----END PRIVATE KEY-----
		"""
}
