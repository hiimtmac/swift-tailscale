// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A connected byte stream a DNS exchange runs over, such as a tailnet TCP
/// connection. The owner opens and closes it.
package protocol DNSByteStream: Sendable {
	associatedtype Failure: Error
	/// Sends every byte.
	func write(_ bytes: [UInt8]) async throws(Failure)
	/// The next received bytes, or nil once the peer has finished sending.
	func read() async throws(Failure) -> [UInt8]?
}

/// Why an exchange over a ``DNSByteStream`` failed.
package enum DNSExchangeError<StreamFailure: Error>: Error {
	/// The stream itself failed.
	case stream(StreamFailure)
	/// The resolver's reply was refused: an HTTP error, a wrong content type,
	/// a malformed or oversized message, or an early close.
	case resolver
}
