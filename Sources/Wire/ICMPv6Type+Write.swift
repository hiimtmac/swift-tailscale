// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension ICMPv6Type {
	func write(to output: inout OutputSpan<UInt8>) {
		switch self {
		case .unknown(let type, let code, let word):
			output.appendICMP(type: type, code: code)
			output.appendBytes(word.span)
		case .destinationUnreachable(let code):
			output.appendICMP(type: 1, code: code.rawValue)
			output.appendNetwork(UInt32(0))
		case .packetTooBig(let mtu):
			output.appendICMP(type: 2)
			output.appendNetwork(mtu)
		case .timeExceeded(let code):
			output.appendICMP(type: 3, code: code.rawValue)
			output.appendNetwork(UInt32(0))
		case .parameterProblem(let code, let pointer):
			output.appendICMP(type: 4, code: code.rawValue)
			output.appendNetwork(pointer)
		case .echoRequest(let echo), .echoReply(let echo):
			let type: UInt8
			if case .echoRequest = self { type = 128 } else { type = 129 }
			output.appendICMP(type: type)
			output.appendNetwork(echo.id)
			output.appendNetwork(echo.sequence)
		case .neighborSolicitation:
			output.appendICMP(type: 135)
			output.appendNetwork(UInt32(0))
		case .neighborAdvertisement(let router, let solicited, let override):
			output.appendICMP(type: 136)
			// RFC 4861 §4.4: R, S and O are the top three bits of the reserved word.
			let flags: UInt32 =
				(router ? 0x8000_0000 : 0) | (solicited ? 0x4000_0000 : 0) | (override ? 0x2000_0000 : 0)
			output.appendNetwork(flags)
		}
	}
}
