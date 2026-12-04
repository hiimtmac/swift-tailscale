// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An owned Darwin route message. Decoding is platform-independent so the
/// captured macOS fixtures can exercise the parser on every development host.
struct BSDMessage: Sendable {
	let header: BSDMessageHeader
	let addresses: [BSDAddress?]

	static func chunkLength(_ bytes: Span<UInt8>) throws(NetworkMonitorError) -> Int {
		guard bytes.count >= 2 else { throw .malformedMessage }
		let length = Int(bytes.bytes.load(fromByteOffset: 0, as: UInt16.self))
		guard length >= 2, length <= bytes.count else { throw .malformedMessage }
		return length
	}

	static func parseDump(_ bytes: Span<UInt8>) throws(NetworkMonitorError) -> [Self] {
		var result: [Self] = []
		var offset = 0
		while offset < bytes.count {
			let length = try chunkLength(bytes.extracting(offset...))
			let chunk = bytes.extracting(offset..<(offset + length))
			let header = try BSDMessageHeader(chunk)
			let addresses = try BSDAddress.parseAll(chunk.extracting(header.length...))
			result.append(Self(header: header, addresses: addresses))
			offset += length
		}
		return result
	}

	/// Address flags give the meaning of consecutive sockaddr entries. XNU can
	/// omit trailing empty entries, notably IPv6's nonexistent broadcast address.
	func address(for flag: UInt32) -> BSDAddress? {
		precondition(flag.nonzeroBitCount == 1)
		guard header.addressFlags & flag != 0 else { return nil }
		let index = (header.addressFlags & (flag - 1)).nonzeroBitCount
		guard index < addresses.count else { return .unspecified }
		return addresses[index] ?? .unspecified
	}
}
