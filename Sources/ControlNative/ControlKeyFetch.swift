// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
import JSONSupport
import Keys
import Serialization
import SerializationJSON
import NIOCore
import NIOHTTP1
import NIOSSL

enum ControlKeyFetch {
	private struct PublicKeys: ControlValue {
		let publicKey: MachinePublicKey

		static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
			from decoder: consuming D,
			context: inout ControlDecodingContext
		) throws(DeserializationError) -> Self {
			var key: MachinePublicKey?
			try decoder.deserializeStruct { object throws(DeserializationError) in
				var isPublicKey = false
				try object.deserializeEachField { field throws(DeserializationError) in
					// Go's case-folded field match; a later duplicate wins, as in Go.
					isPublicKey = field.matches(GoJSONField("publickey"))
				} andValue: { (value: consuming _) throws(DeserializationError) in
					if isPublicKey {
						key = try MachinePublicKey.decode(from: value, context: &context)
					} else {
						_ = try value.deserialize(JSONIgnoredValue.self)
					}
				}
			}
			// Go refuses an empty or zero key ("control server is too old; no noise
			// key"); Noise with an all-zero static key cannot authenticate anyone.
			guard let key, key != MachinePublicKey(bytes: InlineArray(repeating: 0)) else {
				throw .dataCorrupted()
			}
			return Self(publicKey: key)
		}

		func encode(
			to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
			context: inout ControlEncodingContext
		) throws(SerializationError) {
			try encoder.serializeDictionary { object throws(SerializationError) in
				var ordinal = 0
				try object.field("publicKey", publicKey, ordinal: &ordinal, context: &context)
			}
		}
	}

	static func fetch<C: Clock<Duration>>(
		endpoint: ControlEndpoint,
		address: SocketAddress?,
		trustRoots: NIOSSLTrustRoots,
		proxies: ProxyConfiguration? = nil,
		attempt: ControlConnectionAttempt,
		clock: C
	) async throws(RegistrationError) -> MachinePublicKey {
		do {
			let (socket, target) = try await ControlSocket.connect(
				endpoint: endpoint,
				address: address,
				trustRoots: trustRoots,
				proxies: proxies,
				attempt: attempt,
				clock: clock
			) { channel, target in
				try channel.pipeline.syncOperations.addHTTPClientHandlers()
				return try (
					NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
						wrappingChannelSynchronously: channel
					),
					target
				)
			}
			return try await socket.executeThenClose { inbound, outbound in
				let head = HTTPRequestHead(
					version: .http1_1,
					method: .GET,
					uri: target.uri("\(endpoint.keyPath)?v=\(CapabilityVersion.current.rawValue)"),
					headers: HTTPHeaders(
						[("Host", endpoint.authority), ("Connection", "close")] + target.proxyHeaders
					)
				)
				try await outbound.write(.head(head))
				try await outbound.write(.end(nil))
				let body = try await ControlHTTPResponse.collect(
					inbound,
					maximumBytes: 64 * 1024,
					// Go applies rate limiting to /machine/ requests only.
					recognizesRateLimits: false
				)
				do {
					return try ControlJSON.decode(
						PublicKeys.self,
						from: body.readableBytesUInt8Span,
						onFailure: { $0.log(response: "key") }
					)
					.publicKey
				} catch {
					throw RegistrationError.invalidResponse
				}
			}

		} catch {
			throw .wrapping(error)
		}
	}
}
