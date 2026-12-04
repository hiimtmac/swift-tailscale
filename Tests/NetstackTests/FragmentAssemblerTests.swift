// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from smoltcp 0.14.0 src/iface/fragmentation.rs.
// Behavior: Sources/Netstack/Netstack.docc/IPInterface.md, section Fragments.
import Testing

@testable import Netstack

@Suite("smoltcp::iface::fragmentation::tests")
struct FragmentAssemblerTests {
	@Test("packet_assembler_overlap")
	func overlap() throws {
		var assembler = FragmentAssembler()
		try assembler.setTotalSize(5)
		assembler.add(Array("Rust".utf8).span, at: 0)
		assembler.add(Array("Rust".utf8).span, at: 1)
		#expect(assembler.completedBytes() == Array("RRust".utf8))
	}

	@Test("packet_assembler_assemble")
	func assemble() throws {
		var assembler = FragmentAssembler()
		try assembler.setTotalSize(12)
		assembler.add(Array("Hello ".utf8).span, at: 0)
		#expect(assembler.completedBytes() == nil)
		assembler.add(Array("World!".utf8).span, at: 6)
		#expect(assembler.completedBytes() == Array("Hello World!".utf8))
	}

	@Test("packet_assembler_out_of_order_assemble")
	func outOfOrder() throws {
		var assembler = FragmentAssembler()
		try assembler.setTotalSize(12)
		assembler.add(Array("World!".utf8).span, at: 6)
		#expect(assembler.completedBytes() == nil)
		assembler.add(Array("Hello ".utf8).span, at: 0)
		#expect(assembler.completedBytes() == Array("Hello World!".utf8))
	}

	@Test("Conflicting final sizes preserve the first declaration")
	func conflictingSize() throws {
		var assembler = FragmentAssembler()
		try assembler.setTotalSize(2)
		#expect(throws: FragmentError.conflictingSize) { try assembler.setTotalSize(3) }
		assembler.add([0, 1].span, at: 0)
		#expect(assembler.completedBytes() == [0, 1])
	}

	@Test("Four coverage ranges; a rejected fifth still writes bytes")
	func rangeLimit() throws {
		var assembler = FragmentAssembler()
		try assembler.setTotalSize(10)
		for offset in [0, 2, 4, 6] { assembler.add([UInt8(offset)].span, at: offset) }
		assembler.add([8].span, at: 8)
		assembler.add([1, 2, 3, 4, 5, 6, 7].span, at: 1)
		assembler.add([9].span, at: 9)
		#expect(assembler.completedBytes() == nil)
		assembler.add([88].span, at: 8)
		#expect(assembler.completedBytes() == [0, 1, 2, 3, 4, 5, 6, 7, 88, 9])
	}

	@Test("packet_assembler_set_assembling_many/empty payload releases coverage")
	func emptyReused() throws {
		var assembler = FragmentAssembler()
		for _ in 0..<4 {
			#expect(assembler.completedBytes() == nil)
			try assembler.setTotalSize(0)
			#expect(assembler.completedBytes() == [])
		}
	}
}

extension FragmentAssembler {
	mutating func completedBytes() -> [UInt8]? {
		withAssembled { bytes in bytes.indices.map { bytes[$0] } }
	}
}
