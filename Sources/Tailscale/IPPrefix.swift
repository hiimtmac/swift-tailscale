// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control

/// An IP address and its number of significant network bits.
public struct IPPrefix: Sendable, Equatable, CustomStringConvertible {
	public let address: IPAddress
	public let length: UInt8

	public init(_ text: String) throws(NodeError) {
		do {
			let parsed = try IPPrefixText(text)
			self.init(parsed.prefix)
		} catch {
			throw .invalidAddress
		}
	}

	init(_ raw: BART::IPPrefix) {
		address = IPAddress(raw.address)
		length = raw.length
	}

	public var description: String { "\(address)/\(length)" }

	public func contains(_ address: IPAddress) -> Bool {
		BART::IPPrefix(self.address.raw, length: length).contains(address.raw)
	}
}
