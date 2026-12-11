// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tunnel

/// Synchronous TCP state owned by StackInterface. No timer owns a task: the
/// enclosing runner polls using its injected Clock and the earliest deadline.
struct TCPConnection: ~Copyable {
	let local: TCPEndpoint
	var remote: TCPEndpoint?
	var state: TCPState
	let passive: Bool
	var synACKRetries: UInt8?
	/// Retransmission timeouts a released connection survives; nil is unlimited.
	var orphanRetries: UInt8?
	/// The released budget that forward acknowledgments restore (N6 counts
	/// consecutive timeouts, as Linux `tcp_orphan_retries`).
	var orphanLimit: UInt8?
	/// N14: retransmission timeouts or unanswered zero-window probes left;
	/// nil is unlimited. Progress restores `retransmissionLimit`.
	var retransmissionRetries: UInt8?
	var retransmissionLimit: UInt8?
	/// N14: a liveness budget ran out, so operations report `timedOut`.
	var timedOut = false
	/// N14 keepalive timing; nil sends none.
	var keepalive: TCPKeepalive?
	var keepaliveAt: Duration?
	var keepaliveUnanswered: UInt8 = 0
	/// N13's resend after a path change is not a timeout and spends no retry.
	var forcedResend = false
	/// Set while a segment with a stale ACK is reprocessed for its data only.
	var keepsRemoteWindow = false
	/// How long a released connection waits in FIN_WAIT_2; nil waits forever.
	var orphanFinWait2Timeout: Duration?
	/// How long TIME_WAIT lasts, restarted by each out-of-window segment.
	var timeWait: Duration = .seconds(10)
	var received: TCPReceiveBuffer
	var transmitted: TCPByteBuffer
	var sendUnacknowledged: UInt32 = 0
	var sendNext: UInt32 = 0
	var receiveBase: UInt32 = 0
	/// Always inlined: an outlined getter receives the noncopyable
	/// connection as a borrowed value, which `poll` materialized with a
	/// whole-connection copy per call once its N14 additions changed inlining.
	var receiveNext: UInt32 {
		@inline(always) get { receiveBase &+ UInt32(received.buffer.count) }
	}
	var receivedFIN = false
	var acknowledgedLocalFIN = false
	var lastACK: UInt32?
	var lastWindow: UInt16 = 0
	/// SYN and SYN-ACK windows are unscaled (RFC 7323 §2.2), so `lastWindow`
	/// does not describe a scaled right edge until the next segment.
	var lastWindowUnscaled = false
	var receiveWindowShift: Int
	/// The most receive window to advertise; the node lowers it for relayed
	/// peers. `Int.max` advertises the ring's free space, as smoltcp does.
	var receiveWindowLimit = Int.max
	var remoteWindow = 0
	/// N17: the largest window the peer has advertised (RFC 5961 MAX.SND.WND,
	/// Linux `max_window`), bounding how old an ACK may be (§5.2).
	var maximumRemoteWindow = 0
	var remoteScale: UInt8?
	/// smoltcp set_nagle_enabled(false), selected only by application adapters.
	/// Ordinary streams retain the reference tinygram coalescing default.
	var noDelay = false
	var remoteMSS = 536
	var remoteSACK = false
	var lastReceiveSequence: UInt32?
	var lastReceiveACK: UInt32?
	var duplicateACKs: UInt8 = 0
	var retransmitAt: Duration?
	var probeAt: Duration?
	var probeDelay: Duration = .seconds(1)
	var closeAt: Duration?
	var delayedACK: Duration?
	var challengeAt: Duration = .zero
	var fastRetransmit = false
	/// NewReno (RFC 6582) recovery point: the send edge when fast retransmit began.
	/// smoltcp retransmits once per three duplicate ACKs, so a burst loss stalls
	/// until timeout.
	var recoveryPoint: UInt32?
	/// RFC 6582 `recover` after a retransmission timeout (RFC 6675 §5.1): the
	/// highest sequence sent when the timer fired. Until the cumulative ACK reaches
	/// it, that flight's SACK and duplicate-ACK evidence resends the hole without
	/// starting fast recovery, which would recompute ssthresh from the rewound
	/// flight (2 MSS, cwnd 5 MSS). gVisor keeps the bound as `FastRecovery.Last` but
	/// waits for the next timeout. See <doc:TCPCongestionControl#Recovery-after-a-timeout>.
	var timeoutRecover: UInt32?
	/// The send edge when the underlay path last changed. Until the cumulative ACK
	/// reaches it, losses describe the new path, which the timeout never answered:
	/// they start ordinary recovery, and a timeout does not arm `timeoutRecover`.
	var pathChangeEdge: UInt32?
	/// Retransmit the next hole after a partial ACK, without another window cut.
	var recoveryRetransmit = false
	/// The hole most recently retransmitted, so repeated SACK evidence for it does
	/// not resend it on every ACK.
	var retransmittedHole: UInt32?
	/// SACK blocks per ACK: smoltcp's one by default, four for the node.
	var sackBlocks = 1
	/// Tail-loss probe (RFC 8985 TLP, node only): resend the last segment after
	/// about two RTTs without an ACK, so a tail loss starts SACK recovery instead
	/// of waiting for the retransmission timeout.
	var tailLossProbe = false
	var probeTimeout: Duration?
	var probeOutstanding = false
	var probeTail = false
	var rtt = TCPRTTEstimator()
	var cubic = TCPCubic()
	/// Node listeners allocate their rings when a SYN arrives: a listening
	/// placeholder otherwise held 128 KiB of zeroed storage it never used.
	var deferredCapacity: (receive: Int, receiveLimit: Int?, transmit: Int, transmitLimit: Int?)?

	init(
		local: TCPEndpoint,
		capacity: Int,
		receiveLimit: Int? = nil,
		transmitCapacity: Int? = nil,
		transmitLimit: Int? = nil,
		minimumRetransmissionTimeout: Duration? = nil,
		outOfOrderRuns: Int? = nil,
		synACKRetries: UInt8? = nil,
		listening: Bool = false
	) {
		self.local = local
		state = listening ? .listen : .closed
		passive = listening
		self.synACKRetries = synACKRetries
		let deferred = listening && outOfOrderRuns != nil
		received =
			deferred
			? TCPReceiveBuffer(capacity: 0, maximumRuns: outOfOrderRuns ?? 4)
			: TCPReceiveBuffer(capacity: capacity, limit: receiveLimit, maximumRuns: outOfOrderRuns ?? 4)
		sackBlocks = outOfOrderRuns == nil ? 1 : 4
		tailLossProbe = outOfOrderRuns != nil
		cubic.byteCounting = outOfOrderRuns != nil
		transmitted =
			deferred
			? TCPByteBuffer(capacity: 0)
			: TCPByteBuffer(capacity: transmitCapacity ?? capacity, limit: transmitLimit)
		if deferred { deferredCapacity = (capacity, receiveLimit, transmitCapacity ?? capacity, transmitLimit) }
		// Scale for the largest window the ring may advertise after growth.
		let window = max(capacity, receiveLimit ?? capacity)
		// RFC 7323 §2.3 caps the shift at 14; a 1 GiB ring would otherwise need 15.
		receiveWindowShift = min(14, max(0, Int.bitWidth - window.leadingZeroBitCount - 16))
		if let minimumRetransmissionTimeout {
			rtt.minimumMilliseconds = UInt64(minimumRetransmissionTimeout.nonnegativeWholeMilliseconds)
		}
	}

	mutating func connect(
		to remote: TCPEndpoint,
		sequence: UInt32
	) {
		self.remote = remote
		state = .synSent
		sendUnacknowledged = sequence
		sendNext = sequence
	}

	func accepts(_ segment: TCPSegment) -> Bool {
		guard state != .closed, local == segment.destination else { return false }
		if let remote { return remote == segment.source }
		return state == .listen && segment.acknowledgment == nil && !segment.rst
	}

	mutating func send(_ bytes: Span<UInt8>) throws(NetstackError) -> Int {
		guard state.maySend else { throw timedOut ? .timedOut : .invalidSocketState }
		return transmitted.append(bytes)
	}

	mutating func receive<Buffer: SocketReceiveBuffer & ~Copyable>(
		maximumLength: Int?,
		as bufferType: Buffer.Type = Packet.self
	) throws(NetstackError) -> TCPRead<Buffer> {
		if let maximumLength, maximumLength < 0 { throw .zeroBuffer }
		if received.buffer.count > 0 {
			if maximumLength == 0 { return .waiting }
			let packet = received.buffer.withReadable(maximumLength: maximumLength ?? Int.max) {
				Buffer(copying: $0)
			}
			let length = packet.count
			received.buffer.removeFirst(length)
			receiveBase &+= UInt32(length)
			return .data(packet)
		}
		if receivedFIN { return .finished }
		guard state.mayReceive else { throw timedOut ? .timedOut : .invalidSocketState }
		return .waiting
	}

	mutating func close() {
		switch state {
		case .listen, .synSent: state = .closed
		case .synReceived, .established: state = .finWait1
		case .closeWait: state = .lastAck
		default: break
		}
	}

	/// Forgets congestion and RTT state learned on another underlay path. A
	/// connection that starts over DERP and moves to a direct path otherwise keeps
	/// DERP's loss-reduced window.
	/// `flightLost` (N13) marks data in flight as sent on a path that is gone, as
	/// when a peer falls back from direct UDP to DERP: the next poll resends it
	/// from SND.UNA instead of waiting for the backed-off retransmission timeout.
	mutating func resetPathState(flightLost: Bool = false) {
		if flightLost, flightSize > 0, retransmitAt != nil {
			retransmitAt = .zero
			forcedResend = true
		}
		timeoutRecover = nil
		pathChangeEdge = sendNext
		var fresh = TCPCubic()
		fresh.byteCounting = cubic.byteCounting
		fresh.setMSS(remoteMSS)
		fresh.remoteWindow = cubic.remoteWindow
		cubic = fresh
		let minimum = rtt.minimumMilliseconds
		rtt = TCPRTTEstimator()
		rtt.minimumMilliseconds = minimum
	}

	mutating func abort() {
		state = .closed
	}

	// Swift 6.4.1 otherwise materializes the 1,137-byte connection three times
	// in poll. Inlining this scalar getter removes those copies and improves
	// Echo64 about 15%.
	var scaledWindow: UInt16 {
		@inline(always) get { UInt16(clamping: receiveWindow >> receiveWindowShift) }
	}

	/// The ring's free space, capped by `receiveWindowLimit`. Lowering the limit
	/// never retracts a right edge already advertised (RFC 9293 §3.8.6.2.2).
	var receiveWindow: Int {
		@inline(always) get {
			let free = received.buffer.available
			let open = min(free, receiveWindowLimit - received.buffer.count)
			guard open < free, !lastWindowUnscaled, let lastACK else { return max(0, open) }
			let edge = Int(Int32(bitPattern: lastACK &+ (UInt32(lastWindow) << receiveWindowShift) &- receiveNext))
			return min(free, max(0, open, edge))
		}
	}
	var flightSize: Int { max(0, Int(Int32(bitPattern: sendNext &- sendUnacknowledged))) }

	mutating func ackReply(
		at now: Duration,
		challenge: Bool = false
	) -> Packet? {
		if challenge {
			guard now >= challengeAt else { return nil }
			challengeAt = now + .seconds(1)
		}
		guard let remote else { return nil }
		var segment = TCPSegment(source: local, destination: remote)
		segment.sequence = sendNext
		segment.acknowledgment = receiveNext
		segment.window = scaledWindow
		if remoteSACK, received.rangeCount > 0 {
			var range = received.ranges[0]
			if let lastReceiveSequence {
				let offset = Int(Int32(bitPattern: lastReceiveSequence &- receiveNext))
				for index in 0..<received.rangeCount {
					let candidate = received.ranges[index]
					if candidate.lowerBound <= offset, candidate.upperBound >= offset {
						range = candidate
						break
					}
				}
			}
			segment.sackRange = (
				receiveNext &+ UInt32(range.lowerBound), receiveNext &+ UInt32(range.upperBound)
			)
			// The first block holds the newest data (RFC 2018); report other runs after it.
			for index in 0..<received.rangeCount where segment.additionalSACKCount < sackBlocks - 1 {
				let other = received.ranges[index]
				guard other != range else { continue }
				segment.additionalSACKRanges[segment.additionalSACKCount] = (
					receiveNext &+ UInt32(other.lowerBound), receiveNext &+ UInt32(other.upperBound)
				)
				segment.additionalSACKCount += 1
			}
		}
		lastACK = receiveNext
		lastWindow = segment.window
		lastWindowUnscaled = false
		return segment.encode(Span<UInt8>())
	}

	mutating func enterTimeWait(at now: Duration) {
		state = .timeWait
		closeAt = now + timeWait
		retransmitAt = nil
		probeAt = nil
	}
}
