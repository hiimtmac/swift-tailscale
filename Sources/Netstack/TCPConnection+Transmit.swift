// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Tunnel

extension TCPConnection {
	var nextDeadline: Duration? {
		if remote == nil { return nil }
		if fastRetransmit || recoveryRetransmit { return .zero }
		// Plain bindings: a closure capturing this noncopyable connection copied it.
		var ackDeadline: Duration?
		if let lastACK, tcpBefore(lastACK, receiveNext) { ackDeadline = delayedACK }
		let tailProbe = flightSize > 0 ? probeTimeout : nil
		var result = retransmitAt
		if keepaliveDue != nil { result = Self.earlier(result, keepaliveAt) }
		result = Self.earlier(result, probeAt)
		result = Self.earlier(result, closeAt)
		result = Self.earlier(result, ackDeadline)
		return Self.earlier(result, tailProbe)
	}

	/// The earliest moment `poll` can act on a timer: every deadline it
	/// compares with `now`, including the probe timeout and delayed ACK that
	/// ``nextDeadline`` omits when they cannot send. Once `poll` has returned
	/// nil, it returns nil again before this moment unless the connection
	/// changes; nil means never.
	var pollWake: Duration? {
		if remote == nil { return nil }
		if fastRetransmit || recoveryRetransmit { return .zero }
		var result = retransmitAt
		result = Self.earlier(result, keepaliveAt)
		result = Self.earlier(result, probeTimeout)
		result = Self.earlier(result, probeAt)
		result = Self.earlier(result, closeAt)
		return Self.earlier(result, delayedACK)
	}

	/// The earlier of two optional deadlines; `nil` means no deadline.
	private static func earlier(
		_ current: Duration?,
		_ candidate: Duration?
	) -> Duration? {
		guard let candidate else { return current }
		guard let current else { return candidate }
		return candidate < current ? candidate : current
	}

	mutating func poll(
		now: Duration,
		mtu: Int
	) -> Packet? {
		guard let remote else { return nil }
		if let keepalive = keepaliveDue, let keepaliveAt, now >= keepaliveAt {
			// N14: RFC 1122 §4.2.3.6 keepalive, a dataless ACK at SND.NXT − 1.
			guard keepaliveUnanswered < keepalive.count else {
				timedOut = true
				abandon()
				return nil
			}
			keepaliveUnanswered += 1
			self.keepaliveAt = now + .seconds(keepalive.intervalSeconds)
			var segment = TCPSegment(source: local, destination: remote)
			segment.sequence = sendNext &- 1
			segment.acknowledgment = receiveNext
			segment.window = scaledWindow
			return segment.encode(Span())
		}
		if state == .finWait2, closeAt == nil, let orphanFinWait2Timeout {
			// The peer acknowledged our FIN but may never send its own.
			closeAt = now + orphanFinWait2Timeout
		}
		var retransmitting = false
		if fastRetransmit {
			fastRetransmit = false
			cubic.lost(inFlight: flightSize, at: now)
			retransmitting = transmitted.count > 0
			rtt.retransmitted(timedOut: false)
			// With only a FIN outstanding nothing is resent here, so keep the
			// timeout that will retransmit it.
			if retransmitting { retransmitAt = nil }
			recoveryRetransmit = false
		} else if recoveryRetransmit {
			recoveryRetransmit = false
			retransmitting = transmitted.count > 0
			rtt.retransmitted(timedOut: false)
		} else if let probeTimeout, now >= probeTimeout, flightSize > 0, recoveryPoint == nil,
			!probeOutstanding, !state.sendsSYN
		{
			self.probeTimeout = nil
			probeOutstanding = true
			// Prefer new data as the probe; otherwise resend the last in-flight segment.
			probeTail = true
		} else if let retransmitAt, now >= retransmitAt {
			if passive, state == .synReceived, let retries = synACKRetries {
				// gVisor's default permits six retries. Retain smoltcp's existing
				// 60 s RTO cap: abandon at 123 s, versus Go's 127 s with its 120 s
				// cap. Check only an expired timer, never ordinary data dispatch.
				guard retries > 0 else {
					abandon()
					return nil
				}
				synACKRetries = retries - 1
			}
			// N13's resend after a path change is not a timeout (N14).
			let forced = forcedResend
			forcedResend = false
			if !forced, let retries = orphanRetries {
				// A released connection has no owner to notice a vanished peer:
				// bound its FIN retransmissions as Linux does for orphans.
				guard retries > 0 else {
					abandon()
					return nil
				}
				orphanRetries = retries - 1
			}
			if !forced, let retries = retransmissionRetries {
				// N14: an owned connection fails rather than retransmitting forever.
				guard retries > 0 else {
					timedOut = true
					abandon()
					return nil
				}
				retransmissionRetries = retries - 1
			}
			probeOutstanding = false
			probeTimeout = nil
			cubic.timedOut(inFlight: flightSize)
			// A repeated timeout during the resend keeps the higher original bound.
			if pathChangeEdge == nil {
				timeoutRecover = timeoutRecover.map { tcpAfter($0, sendNext) ? $0 : sendNext } ?? sendNext
			}
			sendNext = sendUnacknowledged
			recoveryPoint = nil
			retransmittedHole = nil
			rtt.retransmitted(timedOut: true)
			self.retransmitAt = nil
		} else if let probeTimeout, now >= probeTimeout, recoveryPoint != nil {
			// RACK-style lost retransmission (RFC 8985 §6.2): the retransmitted hole is
			// still unacknowledged a probe timeout later, so resend it rather than wait
			// for the retransmission timeout. Consuming the deadline also stops a stale
			// probe from keeping the stack's next deadline in the past during recovery.
			self.probeTimeout = nil
			if retransmittedHole == sendUnacknowledged, transmitted.count > 0 {
				retransmitting = true
				rtt.retransmitted(timedOut: false)
			}
		} else if let probeTimeout, now >= probeTimeout {
			// No branch above acts on this probe (one is already outstanding outside
			// recovery). Consume it: a past deadline made the stack runner spin until
			// the retransmission timeout.
			self.probeTimeout = nil
		}
		if remoteWindow == 0 && transmitted.count > 0 && retransmitAt == nil && probeAt == nil {
			probeDelay = rtt.timeout
			probeAt = now + probeDelay
		}
		// MTU less the IP header (20 or 40 bytes) and the 20-byte TCP header.
		let mss = max(0, min(mtu - (local.address.isIPv4 ? 40 : 60), remoteMSS))
		let inFlight = flightSize
		let remainingWindow = max(0, remoteWindow - inFlight)
		let congestion = max(0, cubic.window - inFlight)
		let available = min(max(0, transmitted.count - inFlight), remainingWindow, congestion)
		// A zero MSS (an MTU below the IP and TCP headers) could never advance.
		let canData = mss > 0 && available > 0 && (noDelay || inFlight == 0 || available >= mss || state.sendsFIN)
		if canData { probeTail = false }
		let canFIN = state.sendsFIN && sendNext == sendUnacknowledged &+ UInt32(transmitted.count)
		let canSYN = state.sendsSYN && sendNext == sendUnacknowledged
		var needsACK = false
		if let lastACK { needsACK = tcpBefore(lastACK, receiveNext) }
		let ackDue = needsACK && (delayedACK.map { now >= $0 } ?? true)
		let windowUpdate: Bool
		if state.sendsSYN || state.mayReceive, let lastACK {
			let edge = lastACK &+ (UInt32(lastWindow) << receiveWindowShift)
			let remaining = max(0, Int(Int32(bitPattern: edge &- receiveNext)))
			let last = UInt16(clamping: remaining >> receiveWindowShift)
			windowUpdate = scaledWindow > 0 && scaledWindow / 2 >= last
		} else {
			windowUpdate = false
		}
		let probe = transmitted.count > 0 && (probeAt.map { now >= $0 } ?? false)
		guard
			canSYN || canData || canFIN || ackDue || windowUpdate || probe || retransmitting || probeTail
				|| state == .closed
		else {
			if let closeAt, now >= closeAt {
				state = .closed
				self.remote = nil
				self.closeAt = nil
			}
			return nil
		}
		var segment = TCPSegment(source: local, destination: remote)
		segment.sequence = sendNext
		segment.acknowledgment = receiveNext
		segment.window = scaledWindow
		var offset = inFlight
		var length = 0
		var isProbe = false
		// One segment consumes a pending tail probe, whichever branch builds it.
		let tailProbe = probeTail
		probeTail = false
		if state == .closed {
			segment.flags = 4
		} else if state.sendsSYN {
			segment.flags = 2
			segment.sequence = sendUnacknowledged
			segment.window = UInt16(clamping: receiveWindow)
			segment.maximumSegmentSize = UInt16(clamping: max(0, mtu - (local.address.isIPv4 ? 40 : 60)))
			if state == .synSent {
				segment.acknowledgment = nil
				segment.windowScale = UInt8(receiveWindowShift)
				segment.sackPermitted = true
			} else {
				segment.windowScale = remoteScale.map { _ in UInt8(receiveWindowShift) }
				segment.sackPermitted = remoteSACK
			}
		} else if state.maySend || state.sendsFIN {
			if retransmitting {
				offset = 0
				length = min(mss, transmitted.count)
				segment.sequence = sendUnacknowledged
				retransmittedHole = sendUnacknowledged
			} else if tailProbe {
				length = min(mss, inFlight)
				offset = inFlight - length
				segment.sequence = sendUnacknowledged &+ UInt32(offset)
			} else if probe, remainingWindow == 0 {
				length = min(1, mss)
				isProbe = true
			} else {
				length = min(mss, remainingWindow, congestion)
			}
			length = transmitted.withReadable(offset: offset, maximumLength: length) { $0.count }
			if offset + length == transmitted.count {
				if state.sendsFIN { segment.flags = 1 } else if length > 0 { segment.flags = 8 }
			}
		}
		let packet = transmitted.withReadable(offset: offset, maximumLength: length) {
			segment.encode($0)
		}
		delayedACK = nil
		if isProbe {
			// N14: unanswered zero-window probes spend the same budgets as
			// timeouts; any acknowledgment restores the owned budget, only
			// forward progress the orphan one, so a peer cannot hold a released
			// connection open by acknowledging probes with a zero window.
			if let retries = retransmissionRetries {
				guard retries > 0 else {
					timedOut = true
					abandon()
					return nil
				}
				retransmissionRetries = retries - 1
			}
			if let retries = orphanRetries {
				guard retries > 0 else {
					abandon()
					return nil
				}
				orphanRetries = retries - 1
			}
			probeDelay = min(.seconds(60), probeDelay * 2)
			probeAt = now + probeDelay
			return packet
		}
		let segmentLength = length + (segment.syn || segment.fin ? 1 : 0)
		let end = segment.sequence &+ UInt32(segmentLength)
		if tcpAfter(end, sendNext) { sendNext = end }
		lastACK = segment.acknowledgment
		lastWindow = segment.window
		lastWindowUnscaled = segment.syn
		if segmentLength > 0 {
			rtt.sent(at: now, end: end)
			cubic.absorbIdle(at: now)
			if retransmitAt == nil, closeAt == nil {
				retransmitAt = now + rtt.timeout
				probeAt = nil
			}
			// Tail-loss probes apply to synchronized connections only (RFC 8985 §7.2). A
			// probe in SYN-SENT built another SYN without clearing `probeTail`, so every
			// later poll emitted a SYN without bound.
			if tailLossProbe, !state.sendsSYN {
				if !probeOutstanding, recoveryPoint == nil {
					armTailLossProbe(at: now)
				} else if retransmitting {
					armTailLossProbe(at: now)
				}
			}
		}
		if state == .closed { self.remote = nil }
		return packet
	}
}

extension TCPConnection {
	/// PTO = max(2 × SRTT, 25 ms), never later than the retransmission timeout. A
	/// 10 ms floor fired spuriously under eight-stream queueing (lossless send −6%).
	mutating func armTailLossProbe(at now: Duration) {
		let smoothed = rtt.measured ? Duration.milliseconds(Int(rtt.smoothed)) : rtt.timeout / 2
		var deadline = now + max(smoothed * 2, .milliseconds(25))
		if let retransmitAt, retransmitAt < deadline { deadline = retransmitAt }
		probeTimeout = deadline
	}

	/// N14: keepalive timing when it applies: a synchronized connection with
	/// nothing queued or in flight, as gVisor arms it only when SND.UNA = SND.NXT.
	var keepaliveDue: TCPKeepalive? {
		guard let keepalive, state == .established || state == .closeWait, transmitted.count == 0,
			sendNext == sendUnacknowledged
		else { return nil }
		return keepalive
	}

	/// Drops the connection silently, as an exhausted retry budget does.
	private mutating func abandon() {
		state = .closed
		remote = nil
		retransmitAt = nil
		probeAt = nil
		probeTimeout = nil
		delayedACK = nil
	}
}
