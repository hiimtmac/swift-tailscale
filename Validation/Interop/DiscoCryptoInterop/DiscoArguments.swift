// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

struct DiscoArguments: ParsableCommand {
	static let configuration = CommandConfiguration(commandName: "DiscoCryptoInterop")

	enum Operation: String, ExpressibleByArgument { case seal, open }

	@Argument(help: "Crypto operation: seal or open.") var operation: Operation
	@Argument(help: "32-byte hexadecimal private test key.") var secret: String
	@Argument(help: "Hexadecimal peer key for seal, or packet for open.") var peerOrPacket: String
	@Argument(help: "Hexadecimal plaintext for seal; '-' means empty.") var message: String?
	@Argument(help: "Optional 24-byte hexadecimal test nonce for seal.") var nonce: String?

	mutating func validate() throws(ValidationError) {
		guard Self.isHex(secret, count: 32) else { throw ValidationError("Invalid private test key.") }
		switch operation {
		case .seal:
			guard Self.isHex(peerOrPacket, count: 32), let message, Self.isHex(message),
				nonce.map({ Self.isHex($0, count: 24) }) ?? true
			else {
				throw ValidationError("Seal requires a peer key, message and optional 24-byte nonce.")
			}
		case .open:
			guard message == nil, nonce == nil, Self.isHex(peerOrPacket) else {
				throw ValidationError("Open requires only a private test key and packet.")
			}
		}
	}

	private static func isHex(
		_ text: String,
		count: Int? = nil
	) -> Bool {
		if text == "-" { return count == nil }
		let bytes = text.utf8
		return bytes.count.isMultiple(of: 2) && (count == nil || bytes.count == count! * 2)
			&& bytes.allSatisfy {
				(48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
			}
	}
}
