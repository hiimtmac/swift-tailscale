// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOHTTP1
import PlatformFoundation

enum ControlMapStream {
	static func read(
		_ inbound: NIOAsyncChannelInboundStream<HTTPClientResponsePart>,
		now: @Sendable () -> ControlTimestamp = { .now },
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		var decoder = MapFrameDecoder()
		var state = NetmapState()
		var status: Int?
		var informational = false
		do {
			for try await part in inbound {
				try Task.checkCancellation()
				switch part {
				case .head(let head):
					guard status == nil else { throw MapPollingError.invalidResponse }
					if head.status.code < 200, head.status.code != 101 {
						informational = true
						continue
					}
					informational = false
					status = Int(head.status.code)
					guard (200..<300).contains(head.status.code) else {
						let retryAfter = head.headers.first(name: "retry-after")
						if ControlRetryAfter.isRateLimited(status: Int(head.status.code), retryAfter: retryAfter) {
							throw MapPollingError.rateLimited(
								retryAfter: ControlRetryAfter.delay(
									retryAfter: retryAfter,
									now: Date(),
									jitter: .random(in: 0..<1)
								)
							)
						}
						throw MapPollingError.httpStatus(Int(head.status.code))
					}
					guard head.headers["content-encoding"].allSatisfy({ $0 == "identity" }) else {
						throw MapPollingError.invalidResponse
					}
				case .body(var bytes):
					guard status != nil else { throw MapPollingError.invalidResponse }
					while let response = try decoder.next(from: &bytes, onFailure: { $0.log(response: "map") }) {
						try state.apply(response, now: now())
						guard await onUpdate(response, state.snapshot) else { return }
						try Task.checkCancellation()
					}
				case .end:
					if informational {
						informational = false
						continue
					}
					guard status != nil else { throw MapPollingError.invalidResponse }
					try decoder.finish()
					guard state.snapshot.node != nil else { throw MapPollingError.missingInitialNode }
					return
				}
			}
			throw MapPollingError.truncatedResponse
		} catch {
			throw .wrapping(error)
		}
	}
}
