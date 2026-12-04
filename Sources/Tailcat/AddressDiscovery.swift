// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension Client {
	/// Discovers a peer using the first `tailcat=` TXT record for `hostname`.
	/// Supply complete TXT records, with any strings within each record joined.
	/// The lookup controls its own deadline. Lookup errors propagate to the caller.
	public static func discoverAddress(
		for hostname: String,
		lookupTXT: @Sendable (String) async throws -> [String]
	) async throws -> String {
		try Task.checkCancellation()
		let records = try await lookupTXT(hostname)
		try Task.checkCancellation()
		let prefix = "tailcat="
		guard let record = records.first(where: { $0.hasPrefix(prefix) }) else {
			throw TailcatError.discoveryRecordMissing
		}
		let value = record.dropFirst(prefix.count)
		let start = value.firstIndex { !$0.isWhitespace } ?? value.endIndex
		let trimmed = value[start...]
		let end = trimmed.lastIndex { !$0.isWhitespace }.map { trimmed.index(after: $0) } ?? trimmed.endIndex
		let address = String(trimmed[..<end])
		guard isValidAddress(address) else { throw TailcatError.invalidAddress }
		return address
	}
}
