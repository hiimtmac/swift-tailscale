// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Certificate management never includes private key material in its errors.
public enum ManagedHTTPSError: Error, Sendable, Equatable {
	case cancelled, alreadyStarted, notReady, stopped, invalidConfiguration, unsupportedPlatform
	case magicDNSDisabled, httpsDisabled, ineligibleName, controlUnavailable
	case invalidResponse, invalidCertificate, storage, insecureStorage, timedOut
	case transport
	case acme(status: Int, problem: String, retryAfter: Duration?)
}
