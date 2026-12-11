// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Keys
import Serialization
import SerializationJSON
import NIOCore
import NIOHTTP1
import NIOHTTP2

extension ControlNativeSession {
	func setCertificateDNS(
		name: String,
		value: String
	) async throws(CertificateControlError) {
		do {
			let encoded: GrowableSerializationBytes = try JSONSerializer().serialize(
				CertificateDNSRequest(nodeKey: registration.nodeKey, name: name, value: value)
			)
			let span = encoded.span
			let body = ByteBuffer(
				bytes: Array(capacity: span.count) { output in
					for index in span.indices { output.append(span[index]) }
				}
			)
			try await ControlDeadline.run(
				clock: clock,
				deadline: clock.now.advanced(by: CertificateDNSRequest.timeout),
				attempt: attempt,
				closesOnCancellation: false
			) {
				let socket = try await connection.multiplexer.openStream { channel in
					channel.eventLoop.makeCompletedFuture {
						try channel.pipeline.syncOperations.addHandler(
							HTTP2FramePayloadToHTTP1ClientCodec(httpProtocol: endpoint.usesTLS ? .https : .http)
						)
						return try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
							wrappingChannelSynchronously: channel
						)
					}
				}
				try await socket.executeThenClose { inbound, outbound in
					let head = HTTPRequestHead(
						version: .http2,
						method: .POST,
						uri: "/machine/set-dns",
						headers: HTTPHeaders([
							("Host", endpoint.authority), ("Ts-Lb", registration.nodeKey.description),
							("Content-Type", "application/json"), ("Content-Length", String(body.readableBytes)),
						])
					)
					try await outbound.write(.head(head))
					try await outbound.write(.body(.byteBuffer(body)))
					try await outbound.write(.end(nil))
					let response = try await ControlHTTPResponse.collect(
						inbound,
						maximumBytes: 4096,
						requiredStatus: 200
					)
					// Go accepts unknown fields and JSON null for the empty response struct.
					_ = try ControlJSON.decode(
						CertificateDNSResponse.self,
						from: response.readableBytesUInt8Span,
						onFailure: { $0.log(response: "certificateDNS") }
					)
				}
			}
		} catch {
			if Task.isCancelled { throw .cancelled }
			throw .request(.wrapping(error))
		}
	}
}
