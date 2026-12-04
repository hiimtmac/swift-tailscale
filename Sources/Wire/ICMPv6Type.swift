// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Decoded ICMPv6 meaning, preserving the reference's recognized code ranges.
/// Neighbor targets and options remain in the view's raw payload.
@usableFromInline
package enum ICMPv6Type: Sendable {
	case unknown(type: UInt8, code: UInt8, bytes5to8: InlineArray<4, UInt8>)
	case destinationUnreachable(DestinationUnreachableCode)
	case packetTooBig(mtu: UInt32)
	case timeExceeded(TimeExceededCode)
	case parameterProblem(code: ParameterProblemCode, pointer: UInt32)
	case echoRequest(ICMPEchoHeader)
	case echoReply(ICMPEchoHeader)
	case neighborSolicitation
	case neighborAdvertisement(router: Bool, solicited: Bool, override: Bool)

	@usableFromInline
	package enum DestinationUnreachableCode: UInt8, Sendable {
		case noRoute = 0
		case prohibited
		case beyondScope
		case address
		case port
		case sourceAddressFailedPolicy
		case rejectRoute
	}

	@usableFromInline
	package enum TimeExceededCode: UInt8, Sendable {
		case hopLimitExceeded = 0
		case fragmentReassemblyTimeExceeded
	}

	@usableFromInline
	package enum ParameterProblemCode: UInt8, Sendable {
		case erroneousHeaderField = 0
		case unrecognizedNextHeader
		case unrecognizedIPv6Option
		case ipv6FirstFragmentIncompleteHeaderChain
		case srUpperLayerHeaderError
		case unrecognizedNextHeaderByIntermediateNode
		case extensionHeaderTooBig
		case extensionHeaderChainTooLong
		case tooManyExtensionHeaders
		case tooManyOptionsInExtensionHeader
		case optionTooBig
	}
}
