// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Standalone TSan diagnostic for an inout zero-sized generator.
struct StoredGenerator: RandomNumberGenerator {
	var state: UInt64 = 0
	mutating func next() -> UInt64 {
		state &+= 1
		return state
	}
}

extension RandomNumberGenerator {
	@inline(never)
	mutating func sample() -> UInt8 {
		UInt8(truncatingIfNeeded: next())
	}
}

@inline(never)
func reduced(_ generator: inout some RandomNumberGenerator) -> UInt8 {
	generator.sample()
}

@inline(never)
func run(_ mode: String) -> Int {
	var sum = 0
	for _ in 0..<2000 {
		switch mode {
		case "stored":
			var generator = StoredGenerator()
			sum += Int(reduced(&generator))
		default:
			var generator = SystemRandomNumberGenerator()
			sum += Int(reduced(&generator))
		}
	}
	return sum
}

@main
struct Probe {
	static func main() async {
		let mode = CommandLine.arguments[1]
		let sum: Int
		if CommandLine.arguments.contains("worker") {
			sum = await Task.detached { run(mode) }.value
		} else {
			sum = run(mode)
		}
		print(mode, sum)
	}
}
