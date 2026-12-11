// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Serialization
import SerializationJSON

// Intentionally bypasses the production checked-integer integration. One input
// per process lets scripts/checks/check-serialization-overflow.py bound the upstream parser hang.
@JSONSerializable @JSONDeserializable
struct UpstreamServerInfo {
	let version: Int32
	let tokenBucketBytesPerSecond: Int32?
	let tokenBucketBytesBurst: Int32?
}

@JSONSerializable @JSONDeserializable
struct UpstreamNativeVersion {
	let version: Int
}

@main
struct OverflowProbe {
	static func main() {
		precondition((2...3).contains(CommandLine.arguments.count))
		let input = Array(CommandLine.arguments[1].utf8)
		do {
			if CommandLine.arguments.count == 3 {
				precondition(CommandLine.arguments[2] == "native-int")
				let value = try JSONDeserializer().deserialize(UpstreamNativeVersion.self, from: input.span.bytes)
				print("accepted version=\(value.version)")
			} else {
				let value = try JSONDeserializer().deserialize(UpstreamServerInfo.self, from: input.span.bytes)
				print("accepted version=\(value.version)")
			}
		} catch {
			print("rejected")
		}
	}
}
