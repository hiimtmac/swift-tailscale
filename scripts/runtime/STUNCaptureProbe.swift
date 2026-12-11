// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Swift 6.4.1/Linux arm64 capture-layout reproducer; --array uses owned storage.
struct ProbeAddress: Sendable {
	let number: UInt128
	let v4: Bool
}
struct ProbeSocket: Sendable {
	let ip: ProbeAddress
	let port: UInt16
}
enum ProbeError: Error { case failed }
actor STUNCapture<C: Clock<Duration>> {
	let clock: C

	init(clock: C) {
		self.clock = clock
	}

	private enum Event: Sendable { case sent }

	func run(
		array: Bool,
		send: @escaping @Sendable (ProbeSocket, InlineArray<40, UInt8>) async throws(ProbeError) -> Void
	) async {
		let address = ProbeSocket(ip: ProbeAddress(number: 0x7f00_0001, v4: true), port: 3478)
		let request = InlineArray<40, UInt8>(repeating: 7)
		await withTaskGroup(of: Event.self) { group in
			if array {
				let addresses = [address]
				group.addTask {
					try! await send(addresses[0], request)
					return .sent
				}
			} else {
				group.addTask {
					try! await send(address, request)
					return .sent
				}
			}
			_ = await group.next()
		}
	}
}
@main enum STUNCaptureProbe {
	static func main() async {
		await STUNCapture(clock: ContinuousClock()).run(
			array: CommandLine.arguments.contains("--array")
		) { address, bytes in
			precondition(address.ip.number == 0x7f00_0001 && address.ip.v4 && address.port == 3478)
			for byte in bytes { precondition(byte == 7) }
		}
	}
}
