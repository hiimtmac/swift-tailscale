// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if hasFeature(Embedded)
	#error("This entry point validates ordinary Wasm with Embedded disabled")
#endif

@main
struct PacketFilterWasmSmoke {
	static func main() {
		var checks = 0
		for octet: UInt8 in [0, 1, 127, 255] {
			for protocolValue: Int64 in [1, 6, 17, 58] {
				precondition(exercisePacketFilterEvaluation(octet, protocolValue: protocolValue) == 1)
				checks += 1
			}
			let slotChecks = exercisePacketFilterSlotReuse(octet)
			precondition(slotChecks == 488)
			checks += slotChecks
		}
		print("PASS: \(checks) ordinary Wasm filter lifecycle checks (Embedded disabled).")
	}
}
