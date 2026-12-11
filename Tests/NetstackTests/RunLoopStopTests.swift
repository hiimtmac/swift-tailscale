// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Netstack

@Suite("Run-loop stop classification after a wake")
struct RunLoopStopTests {
	@Test func cancellationBetweenReadsIsNotClockFailure() {
		// Cancellation sets the task's flag, then cancels the timer group. Model it
		// landing after the first read: both flags read as set from then on.
		var reads = 0
		let read = {
			reads += 1
			return reads > 1
		}
		#expect(UserspaceStack.stopAfterWake(groupCancelled: read, taskCancelled: read) == .cancelled)
	}

	@Test func timerFailureIsClockFailure() {
		#expect(UserspaceStack.stopAfterWake(groupCancelled: { true }, taskCancelled: { false }) == .clockFailure)
	}

	@Test func cancellationWins() {
		#expect(UserspaceStack.stopAfterWake(groupCancelled: { true }, taskCancelled: { true }) == .cancelled)
		#expect(UserspaceStack.stopAfterWake(groupCancelled: { false }, taskCancelled: { true }) == .cancelled)
	}

	@Test func ordinaryWakeContinues() {
		#expect(UserspaceStack.stopAfterWake(groupCancelled: { false }, taskCancelled: { false }) == nil)
	}
}
