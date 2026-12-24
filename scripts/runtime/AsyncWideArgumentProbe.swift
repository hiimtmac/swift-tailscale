// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Standalone Swift 6.4/Linux arm64 reproducer, recorded in docs/KNOWN-ISSUES.md.
// At -Onone, an async method that takes or returns a direct UInt128 exchanges
// it, and every argument after it, in the wrong registers: this prints
// "corrupted", or crashes when a reference follows. At -O, or without `async`,
// it prints "ok".
//   swiftc -parse-as-library -Onone AsyncWideArgumentProbe.swift && ./AsyncWideArgumentProbe
struct Callee: Sendable {
	let field = 1

	@inline(never)
	func takes(_ value: UInt128) async -> Bool { value == 77 }

	@inline(never)
	func returns(_ value: Int) async -> UInt128 { UInt128(value) }
}

@main enum Probe {
	static func main() async {
		let taken = await Callee().takes(77)
		let returned = await Callee().returns(77) == 77
		print("argument:", taken ? "ok" : "corrupted")
		print("result:", returned ? "ok" : "corrupted")
	}
}
