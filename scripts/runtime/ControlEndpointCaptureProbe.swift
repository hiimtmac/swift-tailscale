// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Standalone Swift 6.4/Linux arm64 reproducer. Direct capture fails a field check;
// --array checks the owned-array capture used by the lifecycle test.
// See Sources/ControlNative/ControlNative.docc/ReconnectLifecycle.md#toolchain-constraints. This intentionally failing probe is not a test exclusion.
struct Address: Sendable {
	let number: UInt128
	let v4: Bool
}
struct Socket: Sendable {
	let ip: Address
	let port: UInt16
}
struct Endpoint: Sendable {
	let address: Socket
	let kind: Int64
}
actor Counter {
	var count = 0

	func next() -> Int {
		count += 1
		return count
	}
}

func invoke(_ operation: @escaping @Sendable () async -> Void) async {
	await operation()
}

@main enum Probe {
	static func main() async {
		let counter = Counter()
		let endpoint = Endpoint(
			address: Socket(ip: Address(number: 2_130_706_433, v4: true), port: 4242),
			kind: 0
		)
		if CommandLine.arguments.contains("--array") {
			let endpoints = [endpoint]
			await invoke {
				_ = await counter.next()
				let value = endpoints[0]
				precondition(value.address.ip.number == 2_130_706_433)
				precondition(value.address.ip.v4 && value.address.port == 4242 && value.kind == 0)
			}
			return
		}
		await invoke {
			_ = await counter.next()
			print(
				endpoint.address.ip.number,
				endpoint.address.ip.v4,
				endpoint.address.port,
				endpoint.kind
			)
			precondition(endpoint.address.ip.number == 2_130_706_433)
			precondition(endpoint.address.ip.v4 && endpoint.address.port == 4242 && endpoint.kind == 0)
		}
	}
}
