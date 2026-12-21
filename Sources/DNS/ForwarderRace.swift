// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.106.3 net/dns/resolver/forwarder.go
// (forwardWithDestChan, rcodeHoldDelay, rcodeResponseError).
package import Control

/// One resolver's reply, classified as Go's forwarder `send` reports it.
package enum ResolverReply: Sendable, Equatable {
	/// A reply that ends the race, whatever its RCODE: every UDP or TCP reply
	/// except SERVFAIL and REFUSED, and every DNS-over-HTTPS reply.
	case answer(DNSResponse)
	/// Go's `rcodeResponseError`: a UDP or TCP SERVFAIL or REFUSED, held in
	/// case a healthier resolver answers.
	case rcode(DNSResponse)

	/// A UDP or TCP reply: SERVFAIL (2) and REFUSED (5) are soft.
	package init(classifying response: DNSResponse) {
		switch response.code {
		case .failure(2), .failure(5): self = .rcode(response)
		default: self = .answer(response)
		}
	}

	package var response: DNSResponse {
		switch self {
		case .answer(let response), .rcode(let response): response
		}
	}
}

/// How a race over a route's resolvers ended.
package enum ForwarderOutcome<Failure: Error>: Sendable where Failure: Sendable {
	/// The first reply that ends the race.
	case answer(DNSResponse)
	/// No resolver answered: the held upstream SERVFAIL or REFUSED, which Go
	/// gives the client as it came.
	case held(DNSResponse)
	/// No resolver answered and the error Go holds is not an upstream reply,
	/// so Go synthesizes a SERVFAIL. Nil when the schedule is empty.
	case failed(Failure?)
}

/// Go's `forwardWithDestChan`: races a route's resolvers, each from its
/// scheduled delay. The first reply that is not a soft SERVFAIL or REFUSED
/// wins. A soft reply is held until every resolver has failed, or until
/// ``rcodeHoldGrace`` after the last resolver's start, whichever comes first.
/// The caller bounds the whole race (Go's ten-second `dnsQueryTimeout`).
package enum ForwarderRace {
	/// Go's `rcodeHoldGrace`, equal to `udpRaceTimeout`: a resolver cannot be
	/// treated as hung before its UDP query has had the chance to escalate.
	package static let rcodeHoldGrace = Duration.seconds(2)

	/// Go's `rcodeHoldDelay`: how much longer to hold a soft reply, ending
	/// ``rcodeHoldGrace`` after the largest start delay; `elapsed` is the time
	/// since the race started.
	package static func rcodeHoldDelay(_ schedule: [ScheduledResolver], elapsed: Duration) -> Duration {
		let lastStart = schedule.map(\.delay).max() ?? .zero
		return max(lastStart + rcodeHoldGrace - elapsed, .zero)
	}

	private enum Event<Failure: Error & Sendable>: Sendable {
		case reply(ResolverReply)
		case failure(Failure)
		case holdExpired
		/// A child ended by cancellation; it reports nothing, as in Go.
		case cancelled
	}

	/// Runs the race. `send` asks one resolver; `now` and `sleep` are the
	/// injected clock.
	package static func run<Failure: Error & Sendable>(
		_ schedule: [ScheduledResolver],
		now: @escaping @Sendable () -> Duration,
		sleep: @escaping @Sendable (Duration) async throws(CancellationError) -> Void,
		send: @escaping @Sendable (DNSResolver) async throws(Failure) -> ResolverReply
	) async -> ForwarderOutcome<Failure> {
		guard !schedule.isEmpty else { return .failed(nil) }
		let start = now()
		return await withTaskGroup(of: Event<Failure>.self) { group in
			for entry in schedule {
				group.addTask {
					if entry.delay > .zero {
						do { try await sleep(entry.delay) } catch { return .cancelled }
					}
					do throws(Failure) {
						return try await .reply(send(entry.resolver))
					} catch {
						return Task.isCancelled ? .cancelled : .failure(error)
					}
				}
			}
			// Go's heldErr: a REFUSED never displaces another error and any
			// other error displaces a REFUSED, so it is a REFUSED only when
			// every resolver refused.
			var held: Result<DNSResponse, Failure>?
			var errors = 0
			var holding = false
			func note(_ error: Result<DNSResponse, Failure>) {
				errors += 1
				if held == nil || (held.map(Self.isRefused) == true && !Self.isRefused(error)) { held = error }
			}
			func deliverHeld() -> ForwarderOutcome<Failure> {
				group.cancelAll()
				switch held {
				case .success(let response): return .held(response)
				case .failure(let error): return .failed(error)
				case nil: return .failed(nil)
				}
			}
			while let event = await group.next() {
				switch event {
				case .reply(.answer(let response)):
					group.cancelAll()
					return .answer(response)
				case .reply(.rcode(let response)):
					note(.success(response))
					if errors == schedule.count { return deliverHeld() }
					// Hold this upstream's reply in case nothing better arrives.
					if !holding {
						holding = true
						let delay = rcodeHoldDelay(schedule, elapsed: now() - start)
						group.addTask {
							do { try await sleep(delay) } catch { return .cancelled }
							return .holdExpired
						}
					}
				case .failure(let error):
					note(.failure(error))
					if errors == schedule.count { return deliverHeld() }
				case .holdExpired:
					return deliverHeld()
				case .cancelled:
					continue
				}
			}
			// Only the caller's cancellation ends every child without a report.
			return deliverHeld()
		}
	}

	private static func isRefused<Failure>(_ result: Result<DNSResponse, Failure>) -> Bool {
		if case .success(let response) = result, response.code == .failure(5) { return true }
		return false
	}
}
