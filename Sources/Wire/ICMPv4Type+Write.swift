// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension ICMPv4Type {
	func write(to output: inout OutputSpan<UInt8>) {
		switch self {
		case .unknown(let type, let code, let word):
			output.appendICMP(type: type, code: code)
			output.appendBytes(word.span)
		case .echoRequest(let echo), .echoReply(let echo):
			let type: UInt8
			if case .echoRequest = self { type = 8 } else { type = 0 }
			output.appendICMP(type: type)
			output.appendNetwork(echo.id)
			output.appendNetwork(echo.sequence)
		case .destinationUnreachable(let reason):
			let code: UInt8
			var mtu: UInt16 = 0
			switch reason {
			case .network: code = 0
			case .host: code = 1
			case .protocolUnreachable: code = 2
			case .port: code = 3
			case .fragmentationNeeded(let value):
				code = 4
				mtu = value
			case .sourceRouteFailed: code = 5
			case .networkUnknown: code = 6
			case .hostUnknown: code = 7
			case .isolated: code = 8
			case .networkProhibited: code = 9
			case .hostProhibited: code = 10
			case .tosNetwork: code = 11
			case .tosHost: code = 12
			case .filterProhibited: code = 13
			case .hostPrecedenceViolation: code = 14
			case .precedenceCutoff: code = 15
			}
			output.appendICMP(type: 3, code: code)
			output.appendNetwork(UInt16(0))
			output.appendNetwork(mtu)
		case .redirect(let code, let gateway):
			output.appendICMP(type: 5, code: code.rawValue)
			output.appendBytes(gateway.span)
		case .timeExceeded(let code):
			output.appendICMP(type: 11, code: code.rawValue)
			output.appendNetwork(UInt32(0))
		case .parameterProblem(let problem):
			let code: UInt8
			var pointer: UInt8 = 0
			switch problem {
			case .pointerIndicatesError(let value):
				code = 0
				pointer = value
			case .missingRequiredOption: code = 1
			case .badLength: code = 2
			}
			output.appendICMP(type: 12, code: code)
			output.appendNetwork(UInt32(pointer) << 24)
		case .timestampRequest(let timestamp), .timestampReply(let timestamp):
			let type: UInt8
			if case .timestampRequest = self { type = 13 } else { type = 14 }
			output.appendICMP(type: type)
			output.appendNetwork(timestamp.id)
			output.appendNetwork(timestamp.sequence)
			output.appendNetwork(timestamp.originate)
			output.appendNetwork(timestamp.receive)
			output.appendNetwork(timestamp.transmit)
		}
	}
}

extension OutputSpan where Element == UInt8 {
	mutating func appendICMP(
		type: UInt8,
		code: UInt8 = 0
	) {
		append(type)
		append(code)
		appendNetwork(UInt16(0))
	}
}
