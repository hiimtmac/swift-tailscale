// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Decoded ICMPv4 meaning. Unknown types/codes retain their raw header data.
/// These small owned values may outlive the borrowed packet.
@usableFromInline
package enum ICMPv4Type: Sendable {
	case unknown(type: UInt8, code: UInt8, bytes5to8: InlineArray<4, UInt8>)
	case echoReply(ICMPEchoHeader)
	case destinationUnreachable(DestinationUnreachable)
	case redirect(code: RedirectCode, gateway: InlineArray<4, UInt8>)
	case echoRequest(ICMPEchoHeader)
	case timeExceeded(TimeExceededCode)
	case parameterProblem(ParameterProblem)
	case timestampRequest(ICMPv4Timestamp)
	case timestampReply(ICMPv4Timestamp)

	@usableFromInline
	package enum DestinationUnreachable: Equatable, Sendable {
		case network
		case host
		case protocolUnreachable
		case port
		case fragmentationNeeded(nextHopMTU: UInt16)
		case sourceRouteFailed
		case networkUnknown
		case hostUnknown
		case isolated
		case networkProhibited
		case hostProhibited
		case tosNetwork
		case tosHost
		case filterProhibited
		case hostPrecedenceViolation
		case precedenceCutoff
	}

	@usableFromInline
	package enum RedirectCode: UInt8, Sendable {
		case network = 0
		case host
		case typeOfServiceAndNetwork
		case typeOfServiceAndHost
	}

	@usableFromInline
	package enum TimeExceededCode: UInt8, Sendable {
		case ttlExceededInTransit = 0
		case fragmentReassemblyTimeExceeded
	}

	@usableFromInline
	package enum ParameterProblem: Equatable, Sendable {
		case pointerIndicatesError(UInt8)
		case missingRequiredOption
		case badLength
	}
}
