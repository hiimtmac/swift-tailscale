// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.106.3 net/dns/resolver/forwarder_test.go:
// TestRcodeHoldDelay, TestForwarderRcodeHoldWithOutstandingResolver,
// TestForwarderRcodeHoldWaitsForDelayedResolver,
// TestForwarderRcodeHoldWaitsForSlowResolver and
// TestForwarderHeldServfailPrefersUpstreamBytes, with scripted resolvers on a
// manual clock instead of loopback servers and Go's shortened hold. The
// heldErr precedence cases follow forwardWithDestChan's noteErr.
import DNS
import Testing

@testable import Control

@Suite("forwarder rcode hold", .timeLimit(.minutes(1)))
struct ForwarderRaceTests {
	enum Failure: Error, Equatable {
		case transport
		case cancelled
	}

	/// What a scripted resolver does once asked.
	enum Step: Sendable {
		case reply(after: Duration, ResolverReply)
		case fail(after: Duration)
		/// Never answers until the race ends.
		case hang
	}

	static let refused = DNSResponse(id: 5, code: .failure(5), answers: [])
	static let servfail = DNSResponse(id: 2, code: .failure(2), answers: [])
	static let answer = DNSResponse(id: 1, code: .noError, answers: [])
	static let nxdomain = DNSResponse(id: 3, code: .nameError, answers: [])

	@Test(
		"TestRcodeHoldDelay",
		arguments: [
			("no delays", [Duration.zero, .zero], Duration.zero, ForwarderRace.rcodeHoldGrace),
			(
				"no delays, late rcode", [.zero, .zero], .milliseconds(50),
				ForwarderRace.rcodeHoldGrace - .milliseconds(50)
			),
			(
				"waits out the largest delay", [.zero, ResolverSchedule.dohHeadStart], .zero,
				ResolverSchedule.dohHeadStart + ForwarderRace.rcodeHoldGrace
			),
			(
				"delay already elapsed", [.zero, ResolverSchedule.dohHeadStart], ResolverSchedule.dohHeadStart,
				ForwarderRace.rcodeHoldGrace
			),
			(
				"grace already elapsed", [.zero, ResolverSchedule.dohHeadStart],
				ResolverSchedule.dohHeadStart + ForwarderRace.rcodeHoldGrace + .seconds(1), .zero
			),
		] as [(String, [Duration], Duration, Duration)]
	)
	func holdDelay(name: String, delays: [Duration], elapsed: Duration, expected: Duration) {
		let schedule = delays.map { ScheduledResolver(resolver: DNSResolver(addr: .other("8.8.8.8:53")), delay: $0) }
		#expect(ForwarderRace.rcodeHoldDelay(schedule, elapsed: elapsed) == expected, "\(name)")
	}

	@Test("TestForwarderRcodeHoldWithOutstandingResolver: a REFUSED is delivered while another resolver hangs")
	func outstandingResolver() async {
		let (outcome, at) = await Self.race([(.zero, .reply(after: .zero, .rcode(Self.refused))), (.zero, .hang)]) {
			clock in
			await clock.waitForSleepers(2)
			await clock.advance(by: ForwarderRace.rcodeHoldGrace - .milliseconds(1))
			await clock.advance(by: .milliseconds(1))
		}
		#expect(outcome == .held(Self.refused))
		#expect(at == ForwarderRace.rcodeHoldGrace)
	}

	@Test("TestForwarderRcodeHoldWaitsForDelayedResolver: a fast REFUSED waits for a resolver's start delay")
	func delayedResolver() async {
		let delay = ResolverSchedule.dohHeadStart
		let (outcome, at) = await Self.race([
			(.zero, .reply(after: .zero, .rcode(Self.refused))), (delay, .reply(after: .zero, .answer(Self.answer))),
		]) { clock in
			await clock.waitForSleepers(2)
			await clock.advance(by: delay)
		}
		#expect(outcome == .answer(Self.answer))
		#expect(at == delay)
	}

	@Test("TestForwarderRcodeHoldWaitsForSlowResolver: a fast SERVFAIL does not beat a slower answer")
	func slowResolver() async {
		let (outcome, at) = await Self.race([
			(.zero, .reply(after: .zero, .rcode(Self.servfail))),
			(.zero, .reply(after: .milliseconds(350), .answer(Self.answer))),
		]) { clock in
			await clock.waitForSleepers(2)
			await clock.advance(by: .milliseconds(350))
		}
		#expect(outcome == .answer(Self.answer))
		#expect(at == .milliseconds(350))
	}

	@Test("TestForwarderHeldServfailPrefersUpstreamBytes: a SERVFAIL after a REFUSED is held as it came")
	func servfailAfterRefused() async {
		let (outcome, at) = await Self.race([
			(.zero, .reply(after: .zero, .rcode(Self.refused))),
			(.zero, .reply(after: .milliseconds(100), .rcode(Self.servfail))),
		]) { clock in
			await clock.waitForSleepers(2)
			await clock.advance(by: .milliseconds(100))
		}
		// Every resolver failed, so the hold ends at once.
		#expect(outcome == .held(Self.servfail))
		#expect(at == .milliseconds(100))
	}

	@Test("Only REFUSED from every resolver is held as REFUSED; any other error displaces it")
	func heldErrorPrecedence() async {
		var (outcome, _) = await Self.race([
			(.zero, .reply(after: .zero, .rcode(Self.refused))),
			(.zero, .reply(after: .milliseconds(10), .rcode(Self.refused))),
		]) { clock in
			await clock.waitForSleepers(2)
			await clock.advance(by: .milliseconds(10))
		}
		#expect(outcome == .held(Self.refused))
		// A transport error displaces a REFUSED, and a REFUSED never displaces it.
		(outcome, _) = await Self.race([
			(.zero, .reply(after: .zero, .rcode(Self.refused))), (.zero, .fail(after: .milliseconds(10))),
		]) { clock in
			await clock.waitForSleepers(2)
			await clock.advance(by: .milliseconds(10))
		}
		#expect(outcome == .failed(.transport))
		(outcome, _) = await Self.race([
			(.zero, .fail(after: .zero)), (.zero, .reply(after: .milliseconds(10), .rcode(Self.refused))),
		]) { clock in
			await clock.waitForSleepers(1)
			await clock.advance(by: .milliseconds(10))
		}
		#expect(outcome == .failed(.transport))
		// A SERVFAIL does not displace an earlier transport error either.
		(outcome, _) = await Self.race([
			(.zero, .fail(after: .zero)), (.zero, .reply(after: .milliseconds(10), .rcode(Self.servfail))),
		]) { clock in
			await clock.waitForSleepers(1)
			await clock.advance(by: .milliseconds(10))
		}
		#expect(outcome == .failed(.transport))
	}

	@Test("NXDOMAIN ends the race while a SERVFAIL is held")
	func nameErrorWins() async {
		let (outcome, at) = await Self.race([
			(.zero, .reply(after: .zero, .rcode(Self.servfail))),
			(.zero, .reply(after: .milliseconds(10), .answer(Self.nxdomain))),
		]) { clock in
			await clock.waitForSleepers(2)
			await clock.advance(by: .milliseconds(10))
		}
		#expect(outcome == .answer(Self.nxdomain))
		#expect(at == .milliseconds(10))
	}

	@Test("Without resolvers the race fails at once")
	func emptySchedule() async {
		let outcome = await ForwarderRace.run([], now: { .zero }, sleep: { _ in }) {
			_ async throws(Failure) -> ResolverReply in .answer(Self.answer)
		}
		#expect(outcome == .failed(nil))
	}

	@Test(
		"Only a UDP or TCP SERVFAIL or REFUSED is soft",
		arguments: [
			(DNSResponse.Code.failure(2), true), (.failure(5), true), (.failure(1), false), (.failure(4), false),
			(.nameError, false), (.noError, false),
		]
	)
	func classification(code: DNSResponse.Code, soft: Bool) {
		let reply = ResolverReply(classifying: DNSResponse(id: 0, code: code, answers: []))
		#expect((reply == .rcode(reply.response)) == soft)
	}

	/// Runs a race over scripted resolvers, `(start delay, step)` each, while
	/// `drive` moves the clock. Returns the outcome and the clock time when the
	/// race ended.
	static func race(
		_ script: [(Duration, Step)],
		drive: @Sendable (DNSManualClock) async -> Void
	) async -> (ForwarderOutcome<Failure>, Duration) {
		let clock = DNSManualClock()
		let schedule = script.indices.map {
			ScheduledResolver(resolver: DNSResolver(addr: .other("resolver-\($0)")), delay: script[$0].0)
		}
		let steps = script.map(\.1)
		let start = clock.now
		let now: @Sendable () -> Duration = { start.duration(to: clock.now) }
		let sleep: @Sendable (Duration) async throws(CancellationError) -> Void = {
			duration throws(CancellationError) in
			try await clock.sleep(until: clock.now.advanced(by: duration))
		}
		async let result: (ForwarderOutcome<Failure>, Duration) = {
			let outcome = await ForwarderRace.run(schedule, now: now, sleep: sleep) {
				resolver async throws(Failure) -> ResolverReply in
				guard case .other(let name) = resolver.addr, let index = Int(name.dropFirst("resolver-".count)) else {
					throw .transport
				}
				switch steps[index] {
				case .reply(let after, let reply):
					if after > .zero {
						do { try await sleep(after) } catch { throw .cancelled }
					}
					return reply
				case .fail(let after):
					if after > .zero {
						do { try await sleep(after) } catch { throw .cancelled }
					}
					throw .transport
				case .hang:
					do { try await sleep(.seconds(3600)) } catch { throw .cancelled }
					throw .transport
				}
			}
			return (outcome, now())
		}()
		await drive(clock)
		return await result
	}
}

extension ForwarderOutcome: Equatable where Failure: Equatable {
	static func == (lhs: Self, rhs: Self) -> Bool {
		switch (lhs, rhs) {
		case (.answer(let a), .answer(let b)), (.held(let a), .held(let b)): a == b
		case (.failed(let a), .failed(let b)): a == b
		default: false
		}
	}
}
