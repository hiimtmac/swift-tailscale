// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tunnel
import Wire

extension TCPConnection {
	mutating func process(
		_ segment: TCPSegment,
		payload: Span<UInt8>,
		now: Duration,
		initialSequence: UInt32
	) -> Packet? {
		guard accepts(segment) else { return nil }
		let sentSYN = state.sendsSYN
		let sentFIN = state.sendsFIN
		let acknowledgment = segment.acknowledgment
		// N17, RFC 5961 §4 (as Linux and gVisor): a SYN on an established connection,
		// in or out of the window and with or without ACK, gets a challenge ACK and
		// is otherwise ignored. smoltcp dropped it silently.
		if segment.syn && !segment.rst && state.challengesSYN {
			return ackReply(at: now, challenge: true)
		}
		if state == .synSent {
			if segment.rst {
				guard acknowledgment == sendUnacknowledged &+ 1 else { return nil }
			} else if segment.syn {
				if let acknowledgment, acknowledgment != sendUnacknowledged &+ 1 {
					return segment.resetReply(payloadLength: payload.count)
				}
			} else {
				if let acknowledgment, !segment.fin, segment.flags & 8 == 0,
					acknowledgment != sendUnacknowledged &+ 1
				{
					return segment.resetReply(payloadLength: payload.count)
				}
				return nil
			}
		} else if !segment.rst && state != .listen {
			guard let acknowledgment else { return nil }
			if state == .synReceived {
				guard acknowledgment == sendUnacknowledged &+ 1 else {
					return segment.resetReply(payloadLength: payload.count)
				}
			} else {
				if tcpBefore(acknowledgment, sendUnacknowledged) {
					// N17, RFC 5961 §5.2 (Linux tcp_ack): an ACK older than SND.UNA minus
					// the largest window ever advertised cannot come from this peer's
					// stream; drop the segment and send a challenge ACK.
					if tcpBefore(acknowledgment, sendUnacknowledged &- UInt32(clamping: maximumRemoteWindow)) {
						return ackReply(at: now, challenge: true)
					}
					// RFC 9293 §3.10.7.4 ignores an ACK older than SND.UNA but keeps the
					// segment's data; smoltcp dropped both, so a reordered data segment
					// on a bidirectional stream had to be retransmitted.
					// Reprocess it as acknowledging nothing new, with the window and
					// SACK state already held, so only its payload takes effect.
					guard !payload.isEmpty else { return nil }
					var current = segment
					current.acknowledgment = sendUnacknowledged
					current.sackBlocks = nil
					keepsRemoteWindow = true
					defer { keepsRemoteWindow = false }
					return process(current, payload: payload, now: now, initialSequence: initialSequence)
				}
				let end = sendUnacknowledged &+ UInt32(transmitted.count) &+ (sentFIN ? 1 : 0)
				if tcpAfter(acknowledgment, end) { return ackReply(at: now, challenge: true) }
			}
		}

		let windowStart = receiveNext
		var windowEnd = lastACK.map { $0 &+ (UInt32(lastWindow) << receiveWindowShift) } ?? windowStart
		// SYN and SYN-ACK windows are unscaled (RFC 7323 §2.2), yet `lastWindow` is
		// read as scaled above, so the edge can exceed the ring. Never accept bytes
		// beyond the buffer: a peer could otherwise trap the receive insertion.
		// A FIN accepted at the advertised edge leaves that edge one behind
		// `receiveNext` until the next ACK; treat the window as closed meanwhile.
		let windowSpan = Int(Int32(bitPattern: windowEnd &- windowStart))
		if windowSpan < 0 {
			windowEnd = windowStart
		} else if windowSpan > received.buffer.available {
			windowEnd = windowStart &+ UInt32(received.buffer.available)
		}
		let segmentStart = segment.sequence
		let segmentEnd = segmentStart &+ UInt32(payload.count)
		var payloadStart = 0
		var payloadLength = 0
		var payloadOffset = 0
		if state != .listen && state != .synSent {
			let inWindow: Bool
			if payload.isEmpty {
				if segmentEnd == windowStart &- 1 {
					inWindow = false
				} else if windowStart == windowEnd {
					inWindow = segmentStart == windowStart
				} else {
					// N12: like gVisor's header.Acceptable and Linux's tcp_sequence, a pure
					// ACK may sit at the right edge itself, where a sender whose full window
					// was lost keeps SND.NXT. smoltcp's strict test drops those ACKs and the
					// stream stalls. RST, SYN and FIN keep the strict test.
					// See Netstack.docc/TCPProtocol.md.
					let pureACK = acknowledgment != nil && segment.flags & 7 == 0
					inWindow =
						!tcpBefore(segmentStart, windowStart)
						&& (tcpBefore(segmentStart, windowEnd) || pureACK && segmentStart == windowEnd)
				}
			} else if windowStart == windowEnd {
				inWindow = false
			} else {
				inWindow =
					(!tcpBefore(segmentStart, windowStart) && tcpBefore(segmentStart, windowEnd))
					|| (tcpAfter(segmentEnd, windowStart) && !tcpAfter(segmentEnd, windowEnd))
			}
			guard inWindow else {
				if segment.rst { return nil }
				if state == .timeWait { closeAt = now + timeWait }
				return ackReply(at: now, challenge: payload.isEmpty || segment.syn)
			}
			// N17, RFC 5961 §3.2 and RFC 9293 §3.10.7.4: only an RST at exactly RCV.NXT
			// resets; another in-window RST gets a challenge ACK, which a genuine peer
			// answers with an exact RST. smoltcp accepted any in-window RST.
			if segment.rst, segmentStart != windowStart {
				return ackReply(at: now, challenge: true)
			}
			let start = tcpAfter(windowStart, segmentStart) ? windowStart : segmentStart
			let end = tcpBefore(windowEnd, segmentEnd) ? windowEnd : segmentEnd
			payloadStart = Int(start &- segmentStart)
			payloadLength = Int(end &- start)
			payloadOffset = Int(start &- windowStart)
			lastReceiveSequence = segment.sequence
		}

		var ackLength = 0
		var ackOfFIN = false
		var ackAll = false
		if !segment.rst, let acknowledgment {
			let start = sendUnacknowledged &+ (sentSYN ? 1 : 0)
			if !tcpBefore(acknowledgment, start) {
				ackLength = Int(acknowledgment &- start)
				if sentFIN, ackLength == transmitted.count + 1 {
					ackLength -= 1
					ackOfFIN = true
				}
				ackAll = !tcpAfter(sendNext, acknowledgment)
			}
		}
		// FIN cannot jump an unfilled stream hole. The sender must retransmit it.
		let fin = segment.fin && !tcpBefore(windowStart, segmentStart)
		if segment.rst {
			remote = nil
			state = state == .synReceived && passive ? .listen : .closed
			retransmitAt = nil
			probeAt = nil
			delayedACK = nil
			return nil
		}
		// N14: any accepted segment shows the peer is alive.
		if let keepalive {
			keepaliveUnanswered = 0
			keepaliveAt = now + .seconds(keepalive.idleSeconds)
		}
		if acknowledgment != nil, probeAt != nil { retransmissionRetries = retransmissionLimit }
		let newWindow = Int(segment.window) << (segment.syn ? 0 : Int(remoteScale ?? 0))
		switch state {
		case .listen:
			guard segment.syn else { return nil }
			if let deferred = deferredCapacity {
				received = TCPReceiveBuffer(
					capacity: deferred.receive,
					limit: deferred.receiveLimit,
					maximumRuns: received.maximumRuns
				)
				transmitted = TCPByteBuffer(capacity: deferred.transmit, limit: deferred.transmitLimit)
				deferredCapacity = nil
			}
			remote = segment.source
			sendUnacknowledged = initialSequence
			sendNext = initialSequence
			receiveBase = segment.sequence &+ 1
			negotiate(segment)
			state = .synReceived
		case .synSent:
			receiveBase = segment.sequence &+ 1
			sendNext = sendUnacknowledged &+ 1
			lastACK = segment.sequence
			negotiate(segment)
			state = acknowledgment == nil ? .synReceived : .established
			if state == .established { retransmissionRetries = retransmissionLimit }
		case .synReceived, .established:
			guard !segment.syn else { return nil }
			if state == .synReceived { retransmissionRetries = retransmissionLimit }
			state = fin ? .closeWait : .established
			if fin {
				receiveBase &+= 1
				receivedFIN = true
			}
		case .finWait1:
			guard !segment.syn else { return nil }
			if fin {
				receiveBase &+= 1
				receivedFIN = true
				if ackOfFIN { enterTimeWait(at: now) } else { state = .closing }
			} else if ackOfFIN {
				state = .finWait2
			}
		case .finWait2:
			guard !segment.syn else { return nil }
			if fin {
				receiveBase &+= 1
				receivedFIN = true
				enterTimeWait(at: now)
			}
		case .closing:
			guard !segment.syn, !fin else { return nil }
			if ackOfFIN { enterTimeWait(at: now) }
		case .closeWait:
			guard !segment.syn, !fin else { return nil }
		case .lastAck:
			guard !segment.syn, !fin else { return nil }
			// close() can enter LAST_ACK with a queued tail behind a zero window.
			// Let a changed window release those bytes even without a newer ACK;
			// smoltcp's early duplicate-ACK return otherwise waits for a probe.
			// Bounded reference difference N4.
			if ackOfFIN {
				state = .closed
				remote = nil
			} else if ackLength == 0, transmitted.count == 0 || newWindow == remoteWindow {
				return ackReply(at: now, challenge: true)
			}
		default: return nil
		}

		// A stale ACK's window is older than the one held.
		let windowChanged = !keepsRemoteWindow && remoteWindow != newWindow
		if !keepsRemoteWindow {
			remoteWindow = newWindow
			maximumRemoteWindow = max(maximumRemoteWindow, newWindow)
			cubic.remoteWindow = max(cubic.remoteWindow, newWindow)
		}
		if ackLength > 0 { transmitted.removeFirst(ackLength) }
		if ackOfFIN { acknowledgedLocalFIN = true }
		if ackLength > 0 || ackOfFIN {
			// N14 and N6 count consecutive timeouts: forward progress restores both.
			retransmissionRetries = retransmissionLimit
			orphanRetries = orphanLimit
		}
		if let acknowledgment {
			// smoltcp requires an unchanged window. Receivers such as gVisor shrink
			// it while buffering out-of-order data, exactly when loss occurs, so a
			// SACK-bearing duplicate also counts (RFC 6675).
			if payload.isEmpty, lastReceiveACK == acknowledgment,
				tcpBefore(acknowledgment, sendNext), !windowChanged || segment.carriesSACK
			{
				duplicateACKs = duplicateACKs == .max ? .max : duplicateACKs + 1
				if duplicateACKs == 3 {
					if recoveryPoint != nil || timeoutRecover != nil {
						recoveryRetransmit = true
					} else {
						fastRetransmit = true
						recoveryPoint = sendNext
					}
				}
				cubic.duplicateACK()
			} else {
				duplicateACKs = 0
				lastReceiveACK = acknowledgment
				rtt.acknowledged(at: now, sequence: acknowledgment)
				cubic.acknowledged(
					ackLength,
					inFlight: max(0, flightSize - ackLength),
					at: now,
					rtt: rtt.measured ? rtt.smoothed : 0
				)
			}
			sendUnacknowledged = acknowledgment
			if tcpBefore(sendNext, acknowledgment) { sendNext = acknowledgment }
			if let recover = timeoutRecover, !tcpBefore(acknowledgment, recover) { timeoutRecover = nil }
			if let edge = pathChangeEdge, !tcpBefore(acknowledgment, edge) { pathChangeEdge = nil }
			if tailLossProbe {
				if probeOutstanding, ackLength == 0, segment.carriesSACK, tcpBefore(acknowledgment, sendNext),
					recoveryPoint == nil, timeoutRecover == nil
				{
					// The probe was delivered past a hole: the head is lost (RFC 8985 §7.4).
					fastRetransmit = true
					recoveryPoint = sendNext
					probeOutstanding = false
				} else if ackLength > 0 {
					probeOutstanding = false
					if flightSize > 0, recoveryPoint == nil { armTailLossProbe(at: now) } else { probeTimeout = nil }
				}
			}
			if let point = recoveryPoint {
				if !tcpBefore(acknowledgment, point) {
					recoveryPoint = nil
					recoveryRetransmit = false
					retransmittedHole = nil
				} else if ackLength > 0 {
					recoveryRetransmit = true
				}
			}
			// RFC 6675 IsLost: three segments' worth SACKed above the cumulative ACK
			// marks its hole lost. Receivers such as gVisor coalesce duplicate ACKs,
			// so counting three of them often waits for a timeout instead.
			if let blocks = segment.sackBlocks, tcpBefore(acknowledgment, sendNext),
				retransmittedHole != acknowledgment
			{
				var sacked = 0
				for index in 0..<blocks.count {
					let block = blocks[index]
					let left = tcpAfter(block.leftEdge, acknowledgment) ? block.leftEdge : acknowledgment
					if tcpAfter(block.rightEdge, left), !tcpAfter(block.rightEdge, sendNext) {
						sacked += Int(block.rightEdge &- left)
					}
				}
				if sacked >= 3 * remoteMSS {
					if recoveryPoint != nil || timeoutRecover != nil {
						recoveryRetransmit = true
					} else {
						fastRetransmit = true
						recoveryPoint = sendNext
					}
				}
			}
		}
		if retransmitAt != nil || fastRetransmit {
			if ackAll {
				retransmitAt = nil
				fastRetransmit = false
				forcedResend = false
			} else if ackLength > 0 {
				retransmitAt = now + rtt.timeout
				forcedResend = false
			}
		}
		if remoteWindow == 0 && transmitted.count > 0 && (retransmitAt == nil || ackLength > 0)
			&& probeAt == nil
		{
			probeDelay = rtt.timeout
			probeAt = now + probeDelay
			retransmitAt = nil
		}
		// Nothing left to probe with: a persist deadline kept after the peer acknowledged
		// everything (FIN_WAIT_2 with a zero window) made every poll emit another ACK.
		if remoteWindow != 0 || transmitted.count == 0 {
			// Persist cleared the retransmission timer. When the window reopens with
			// data still unacknowledged, nothing else would resend it unless the
			// application wrote more or a tail probe succeeded.
			if probeAt != nil, flightSize > 0, retransmitAt == nil { retransmitAt = now + rtt.timeout }
			probeAt = nil
		}
		guard payloadLength > 0 else { return nil }
		let hadHoles = received.rangeCount > 0
		guard
			received.insert(
				payload.extracting(payloadStart..<(payloadStart + payloadLength)),
				at: payloadOffset
			)
		else { return nil }
		if let lastACK, tcpBefore(lastACK, receiveNext) {
			if delayedACK == nil {
				// smoltcp's ACK_DELAY_DEFAULT.
				delayedACK = now + .milliseconds(10)
			} else if tcpBefore(lastACK &+ UInt32(remoteMSS), receiveNext) {
				delayedACK = now
			}
		}
		if hadHoles || received.rangeCount > 0 { return ackReply(at: now) }
		return nil
	}

	private mutating func negotiate(_ segment: TCPSegment) {
		if let mss = segment.maximumSegmentSize, mss != 0 {
			// smoltcp's MIN_REMOTE_MSS.
			remoteMSS = max(48, Int(mss))
			cubic.setMSS(remoteMSS)
		}
		remoteSACK = segment.sackPermitted
		remoteScale = segment.windowScale.map { min($0, 14) }
		if remoteScale == nil { receiveWindowShift = 0 }
	}
}
