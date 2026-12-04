// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
import TailscaleProxy
import TailscaleURLSession

extension URLSession {
	/// An ordinary ephemeral session routed through one managed proxy. Certificate
	/// trust uses the platform default: no authentication delegate is installed.
	static func probe(
		through endpoint: ProxyEndpoint,
		matchingDomains: [String] = [],
		requestTimeout: TimeInterval = 15
	) throws(any Error) -> URLSession {
		let configuration = URLSessionConfiguration.ephemeral
		configuration.timeoutIntervalForRequest = requestTimeout
		configuration.timeoutIntervalForResource = 60
		try configuration.useTailscaleProxy(endpoint, matchingDomains: matchingDomains)
		return URLSession(configuration: configuration)
	}

	func response(_ url: String) async throws(any Error) -> (data: Data, response: HTTPURLResponse) {
		let (data, response) = try await data(from: URL(string: url)!)
		guard let response = response as? HTTPURLResponse else { throw ProbeFailure.unexpectedStatus(0) }
		guard response.statusCode == 200 else { throw ProbeFailure.unexpectedStatus(response.statusCode) }
		return (data, response)
	}

	func text(_ url: String) async throws(any Error) -> String {
		try await String(decoding: response(url).data, as: UTF8.self)
	}

	/// Opens a streamed response and reads its first `count` bytes.
	func openStream(
		_ url: String,
		readingFirst count: Int
	) async throws(any Error) -> URLSession.AsyncBytes.AsyncIterator {
		let (bytes, _) = try await bytes(from: URL(string: url)!)
		var iterator = bytes.makeAsyncIterator()
		for _ in 0..<count {
			guard try await iterator.next() != nil else { break }
		}
		return iterator
	}
}

extension Data {
	/// The Go fixture's `/bytes` body: 64 blocks of 16 KiB, block `i` filled with `i`.
	var isFixturePayload: Bool {
		count == 1_048_576 && enumerated().allSatisfy { index, byte in Int(byte) == index / 16_384 }
	}
}

extension Error {
	var urlErrorCode: URLError.Code? { (self as? URLError)?.code }

	/// Certificate trust or hostname-validation failures reported by URLSession.
	var isCertificateRejection: Bool {
		guard let code = urlErrorCode else { return false }
		return [
			.serverCertificateUntrusted, .serverCertificateHasUnknownRoot, .serverCertificateHasBadDate,
			.serverCertificateNotYetValid, .secureConnectionFailed,
		].contains(code)
	}

	var isCancellation: Bool { self is CancellationError || urlErrorCode == .cancelled }
}
