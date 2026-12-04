// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Netstack

@Suite("TCP byte buffers and bounded stream assembly")
struct TCPBufferTests {
	@Test("Uncommitted writes preserve every ring head and gap", arguments: [0, 1, 7, 16])
	func uncommittedWrap(capacity: Int) {
		for head in 0..<max(1, capacity) {
			for retained in Set([0, capacity / 2, capacity]) {
				for offset in 0...(capacity - retained) {
					for length in 0...(capacity - retained - offset) {
						var buffer = TCPByteBuffer(capacity: capacity)
						_ = buffer.append([UInt8](repeating: 0, count: head).span)
						buffer.removeFirst(head)
						_ = buffer.append([UInt8](repeating: 0, count: retained).span)
						let bytes = (0..<length).map { UInt8($0 + 1) }
						buffer.writeUnallocated(bytes.span, at: offset)
						let unchangedCount = buffer.count == retained
						#expect(unchangedCount)
						buffer.commit(offset + length)
						let expected = [UInt8](repeating: 0, count: retained + offset) + bytes
						var actual: [UInt8] = []
						while buffer.count > 0 {
							let run = buffer.withReadable { tcpBytes($0) }
							actual += run
							buffer.removeFirst(run.count)
						}
						#expect(actual == expected)
					}
				}
			}
		}
	}

	@Test func ringWrapAndPartialAcceptance() {
		var buffer = TCPByteBuffer(capacity: 8)
		let first: [UInt8] = [0, 1, 2, 3, 4, 5]
		let condition1 = buffer.append(first.span) == 6
		#expect(condition1)
		buffer.removeFirst(4)
		let second: [UInt8] = [6, 7, 8, 9, 10, 11, 12]
		let condition2 = buffer.append(second.span) == 6
		#expect(condition2)
		let condition3 = buffer.withReadable { tcpBytes($0) } == [4, 5, 6, 7]
		#expect(condition3)
		buffer.removeFirst(4)
		let condition4 = buffer.withReadable { tcpBytes($0) } == [8, 9, 10, 11]
		#expect(condition4)
	}

	@Test("A growable ring keeps wrapped bytes in order and stops at its limit")
	func growableRing() {
		var buffer = TCPByteBuffer(capacity: 4, limit: 16)
		let first: [UInt8] = [0, 1, 2]
		let acceptedFirst = buffer.append(first.span) == 3
		#expect(acceptedFirst)
		buffer.removeFirst(2)
		let wrapped: [UInt8] = [3, 4, 5]
		let acceptedWrapped = buffer.append(wrapped.span) == 3
		let unchanged = buffer.capacity == 4
		#expect(acceptedWrapped && unchanged)
		let growing: [UInt8] = [6, 7, 8, 9, 10]
		let acceptedGrowing = buffer.append(growing.span) == 5
		let grown = buffer.capacity == 9
		#expect(acceptedGrowing && grown)
		let limited = (11...20).map(UInt8.init)
		let acceptedLimited = buffer.append(limited.span) == 7
		let full = buffer.capacity == 16 && buffer.available == 0
		let rejected = buffer.append(limited.span) == 0
		#expect(acceptedLimited && full && rejected)
		var actual: [UInt8] = []
		while buffer.count > 0 {
			let run = buffer.withReadable { tcpBytes($0) }
			actual += run
			buffer.removeFirst(run.count)
		}
		#expect(actual == (2...17).map(UInt8.init))
	}

	@Test("Contiguous and reordered receives preserve unread bytes across ring wrap", arguments: [1, 4, 32])
	func reassemblyTransitions(maximumRuns: Int) {
		for head in 0..<8 {
			var buffer = TCPReceiveBuffer(capacity: 8, maximumRuns: maximumRuns)
			_ = buffer.buffer.append([UInt8](repeating: 0, count: head).span)
			buffer.buffer.removeFirst(head)
			let first: [UInt8] = [1, 2]
			let acceptedFirst = buffer.insert(first.span, at: 0)
			#expect(acceptedFirst)
			buffer.buffer.removeFirst(1)
			let later: [UInt8] = [5, 6]
			let acceptedLater = buffer.insert(later.span, at: 2)
			#expect(acceptedLater)
			let missing: [UInt8] = [3, 4]
			let acceptedMissing = buffer.insert(missing.span, at: 0)
			#expect(acceptedMissing)
			let next: [UInt8] = [7, 8, 9]
			let acceptedNext = buffer.insert(next.span, at: 0)
			#expect(acceptedNext)
			let remainingRanges = buffer.rangeCount
			#expect(remainingRanges == 0)
			var actual: [UInt8] = []
			while buffer.buffer.count > 0 {
				let run = buffer.buffer.withReadable { tcpBytes($0) }
				actual += run
				buffer.buffer.removeFirst(run.count)
			}
			#expect(actual == [2, 3, 4, 5, 6, 7, 8, 9])
		}
	}

	@Test func reassemblyOverlapAndHoleLimit() {
		var buffer = TCPReceiveBuffer(capacity: 32)
		let bytes: [UInt8] = [1, 2]
		for offset in [2, 6, 10, 14] {
			let condition5 = buffer.insert(bytes.span, at: offset)
			#expect(condition5)
		}
		let condition6 = !buffer.insert(bytes.span, at: 18)
		#expect(condition6)
		let condition7 = buffer.insert(bytes.span, at: 0)
		#expect(condition7)
		let condition8 = buffer.buffer.count == 4
		#expect(condition8)
		let condition9 = buffer.insert(bytes.span, at: 14)
		#expect(condition9)
		let condition10 = buffer.buffer.withReadable { tcpBytes($0) } == [1, 2, 1, 2]
		#expect(condition10)
	}
}
