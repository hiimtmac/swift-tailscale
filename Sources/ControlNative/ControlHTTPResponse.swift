// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOHTTP1
import PlatformFoundation

/// Registration/key responses are bounded independently of streaming netmaps.
enum ControlHTTPResponse {
	static func collect(
		_ inbound: NIOAsyncChannelInboundStream<HTTPClientResponsePart>,
		maximumBytes: Int,
		requiredStatus: Int? = nil,
		recognizesRateLimits: Bool = true
	) async throws(RegistrationError) -> ByteBuffer {
		var body = ByteBuffer()
		var status: Int?
		var informational = false
		do {
			for try await part in inbound {
				try Task.checkCancellation()
				switch part {
				case .head(let head):
					guard status == nil else { throw RegistrationError.invalidResponse }
					if head.status.code < 200, head.status.code != 101 {
						informational = true
						continue
					}
					informational = false
					status = Int(head.status.code)
					guard requiredStatus.map({ $0 == Int(head.status.code) }) ?? (200..<300).contains(head.status.code)
					else {
						let retryAfter = head.headers.first(name: "retry-after")
						if recognizesRateLimits,
							ControlRetryAfter.isRateLimited(status: Int(head.status.code), retryAfter: retryAfter)
						{
							throw RegistrationError.rateLimited(
								retryAfter: ControlRetryAfter.delay(
									retryAfter: retryAfter,
									now: Date(),
									jitter: .random(in: 0..<1)
								)
							)
						}
						throw RegistrationError.httpStatus(Int(head.status.code))
					}
				case .body(let bytes):
					guard status != nil else { throw RegistrationError.invalidResponse }
					guard bytes.readableBytes <= maximumBytes - body.readableBytes else {
						throw RegistrationError.responseTooLarge
					}
					body.writeImmutableBuffer(bytes)
				case .end:
					if informational {
						informational = false
						continue
					}
					guard status != nil else { throw RegistrationError.invalidResponse }
					return body
				}
			}
			throw RegistrationError.invalidResponse
		} catch {
			throw .wrapping(error)
		}
	}
}
