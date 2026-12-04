// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/benches/messages.rs; setup is outside timing.
import Benchmark
import Compatibility
import Tunnel
private let messageInputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 160)
	for i in 0..<1024 {
		for j in 0..<160 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 160] = UInt8(i % 4 + 1)
	}
	return bytes
}()

@inline(never)
private func messageBatch(
	_ inputs: Span<UInt8>,
	mode: Int
) -> Int {
	let sizes: InlineArray<4, Int> = [148, 92, 64, 144]
	var total = 0
	for i in 0..<1024 {
		let kind = i % 4
		if mode < 4, kind != mode { continue }
		let size = mode == 4 ? i % 16 : sizes[kind]
		let bytes = inputs.extracting((i * 160)..<(i * 160 + size))
		do throws(MessageError) {
			let message = try Message(bytes)
			if mode == 5 {
				withTemporaryAllocation(of: UInt8.self, capacity: 148) { output in
					do throws(MessageError) { try message.write(to: &output) } catch {
						preconditionFailure("All headers fit")
					}
					blackHole(output.count)
					for j in output.span.indices { total += Int(output.span[j]) }
				}
			} else {
				total += Int(message.receiverID?.rawValue ?? 0)
				switch message {
				case .handshakeInitiation(let value):
					total += Int(value.senderID.rawValue)
					total +=
						Int(value.noise[0]) + Int(value.noise[107]) + Int(value.mac1[0]) + Int(value.mac2[15])
				case .handshakeResponse(let value):
					total += Int(value.senderID.rawValue)
					total +=
						Int(value.noise[0]) + Int(value.noise[47]) + Int(value.mac1[0]) + Int(value.mac2[15])
				case .cookieReply(let value):
					total += Int(value.nonce[0]) + Int(value.nonce[23])
					total += Int(value.cookieSealed[0]) + Int(value.cookieSealed[31])
				case .transportDataHeader(let value): total += Int(value.nonce & 0xffff_ffff)
				case .hybridHandshakeInitiation, .hybridHandshakeResponse:
					preconditionFailure("Inputs are at most 160 bytes; hybrid messages are 1,196 or more")
				}
			}
		} catch {
			total += 1
		}
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerMessageBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let names = ["initiation", "response", "cookie", "transport", "reject", "roundTrip"]
		let expected = [
			547_616_946_176, 1_103_856_860_160, 556_173_197_824, 1_086_610_014_720, 1024, 10_316_800,
		]
		for mode in names.indices {
			precondition(messageBatch(messageInputs.span, mode: mode) == expected[mode])
			Benchmark("tunnel.\(names[mode])", configuration: configuration) { _ in
				blackHole(messageBatch(messageInputs.span, mode: mode))
			}
		}
	}
}
