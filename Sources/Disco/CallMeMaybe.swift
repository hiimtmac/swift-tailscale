// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A borrowed list of advertised endpoints. Relay-origin enforcement belongs to the
/// encrypted Disco exchange in the dataplane.
package struct CallMeMaybe: ~Escapable {
	private let bytes: Span<UInt8>

	@_lifetime(copy body)
	init(
		body: Span<UInt8>,
		version: UInt8
	) {
		// Go treats an unsupported version or a partial endpoint as an empty list,
		// never as a usable prefix of the advertised endpoints.
		bytes = version == 0 && body.count % Endpoint.byteCount == 0 ? body : body.extracting(..<0)
	}

	package var count: Int { bytes.count / Endpoint.byteCount }

	package subscript(index: Int) -> Endpoint {
		precondition(index >= 0 && index < count)
		let start = index * Endpoint.byteCount
		return Endpoint(validated: bytes.extracting(start..<(start + Endpoint.byteCount)))
	}

	package static func encodedSize(endpointCount: Int) throws(WireError) -> Int {
		guard endpointCount >= 0, endpointCount <= (Int.max - 2) / Endpoint.byteCount else {
			throw .sizeOverflow
		}
		return 2 + Endpoint.byteCount * endpointCount
	}

	package static func write(
		endpoints: Span<Endpoint>,
		to output: inout OutputSpan<UInt8>
	) throws(WireError) {
		try output.requireCapacity(encodedSize(endpointCount: endpoints.count))
		output.append(MessageType.callMeMaybe.rawValue)
		output.append(0)
		#if APPLE_26_SUBSTITUTES
			for endpointIndex in endpoints.indices {
				let endpoint = endpoints[endpointIndex]
				endpoint.append(to: &output)
			}
		#else
			for endpoint in endpoints { endpoint.append(to: &output) }
		#endif
	}
}
