// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 control/controlclient/direct.go
// (`isUniquePingRequest`, `answerPing`) and feature/c2n/c2n.go (`answerC2NPing`).
import Control
import Logging

extension ControlLifecycle {
	/// Go's reply deadline for posting a c2n response.
	static var c2nReplyTimeout: Duration { .seconds(60) }

	/// Notes a map response's ping request. As Go's `isUniquePingRequest`,
	/// a request without a URL or with the previous request's URL is ignored,
	/// across sessions. Only c2n requests are answered; other ping types
	/// (Go's HEAD, TSMP, disco, ICMP and PeerAPI pings) go unanswered.
	func receive(_ ping: PingRequest) {
		guard !ping.url.isEmpty, ping.url != lastPingURL else { return }
		lastPingURL = ping.url
		guard ping.types == [.c2n] else {
			logger.debug("Unanswered control ping request", metadata: ["types": "\(ping.types.map(\.rawValue))"])
			return
		}
		c2nPings?.yield(ping)
	}

	/// Answers each c2n request concurrently, as Go answers each in its own
	/// goroutine, until the lifecycle ends.
	nonisolated func answerC2N<C: Clock<Duration>>(
		_ pings: AsyncStream<PingRequest>,
		router: C2NRouter,
		clock: C
	) async {
		await withDiscardingTaskGroup { answers in
			for await ping in pings {
				answers.addTask { await self.answer(ping, router: router, clock: clock) }
			}
		}
	}

	/// Runs the request's handler and posts its response to the request's URL
	/// over the active control session. A malformed request, or one arriving
	/// with no active session, is dropped with a log line, as Go drops a
	/// request it cannot read.
	private nonisolated func answer<C: Clock<Duration>>(
		_ ping: PingRequest,
		router: C2NRouter,
		clock: C
	) async {
		let request: C2NRequest
		do {
			request = try C2NRequest(parsing: ping.payload ?? [])
		} catch {
			logger.debug("Dropped malformed c2n request", metadata: ["failure": "\(error)"])
			return
		}
		if ping.log {
			logger.debug("c2n request", metadata: ["method": "\(request.method)", "path": "\(request.path)"])
		}
		let response = await Self.serve(request, router: router, clock: clock)
		guard let session = await active else {
			logger.debug("Dropped c2n response without a control session")
			return
		}
		do {
			try await session.postC2NResponse(response.serialized, to: ping.url)
			if ping.log { logger.debug("c2n response posted", metadata: ["status": "\(response.status)"]) }
		} catch {
			logger.debug("c2n response failed", metadata: ["failure": "\(error)"])
		}
	}

	/// The handler's response. At the request's handler deadline the handler
	/// is cancelled, as Go cancels its context, and its response still awaited.
	static func serve<C: Clock<Duration>>(
		_ request: C2NRequest,
		router: C2NRouter,
		clock: C
	) async -> C2NResponse {
		let timeout = request.handlerTimeout
		return await withTaskGroup(of: C2NResponse?.self) { group in
			group.addTask { await router.handle(request) }
			group.addTask {
				if timeout > .zero {
					// Cancellation means the handler finished first.
					try? await clock.sleep(for: timeout)
				}
				return nil
			}
			while let result = await group.next() {
				group.cancelAll()
				if let result { return result }
			}
			preconditionFailure("the handler task always returns a response")
		}
	}
}
