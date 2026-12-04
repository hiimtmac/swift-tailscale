// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("TCP option frozen etherparse comparisons")
struct TCPOptionDifferentialTests {
	@Test func referenceCases() throws {
		var count = 0
		for line in tcpOptionReferenceCases.split(separator: "\n") {
			let fields = line.split(separator: "|", omittingEmptySubsequences: false)
			let hex = Array(fields[0].utf8)
			let bytes = stride(from: 0, to: hex.count, by: 2).map { index in
				UInt8(String(decoding: hex[index..<(index + 2)], as: UTF8.self), radix: 16)!
			}
			for alignment in [0, 1] {
				let storage = Array(repeating: UInt8(99), count: alignment) + bytes
				var iterator = TCPOptionsIterator(storage.span.extracting(alignment...))
				var records: [String] = []
				for _ in 0...(bytes.count + 1) {
					do {
						guard let option = try iterator.next() else {
							records.append("end@\(iterator.rest.count)")
							break
						}
						records.append("\(option.tcpOptionRecord())@\(iterator.rest.count)")
					} catch {
						let record: String
						switch error {
						case .unexpectedEnd(let id, let expected, let actual):
							record = "short,\(id),\(expected),\(actual)"
						case .unexpectedSize(let id, let size): record = "size,\(id),\(size)"
						case .unknownID(let id): record = "unknown,\(id)"
						}
						records.append("\(record)@\(iterator.rest.count)")
					}
				}
				#expect(records.joined(separator: ";") == fields[1], "input \(fields[0])")
				#expect(try iterator.next() == nil)
				#expect(iterator.rest.count == 0)
			}
			count += 1
		}
		#expect(count == 7272)
	}
}
