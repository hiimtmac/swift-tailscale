// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DequeModule
import NIOCore

struct StreamChannelState {
	struct Write: Sendable {
		let bytes: ByteBuffer
		let promise: EventLoopPromise<Void>?
	}

	/// Work for the write pump. No work leaves the pump parked; stopping the
	/// handoff resumes it with nil instead.
	enum WriteAction: Sendable {
		case write(Write)
		case finish
	}

	var registered = false
	var active = false
	var closed = false
	/// Closed without handing flushed writes to TCP: a transport or limit failure.
	var aborted = false
	var inputClosed = false
	var outputClosing = false
	var outputClosed = false
	var autoRead = true
	var allowRemoteHalfClosure = true
	var readPending = false
	/// Set once the peer has closed: read to EOF without waiting for demand.
	var readingToEOF = false
	/// Set by the pipeline's first read. Reading through to EOF after a peer
	/// close only resumes reads the pipeline has paused; before its first read
	/// (handlers not yet installed, auto-read off) bytes would reach no consumer.
	var readDemanded = false
	/// Set when an abort begins, before its callbacks run, so a reentrant
	/// full close discards queued writes too.
	var aborting = false
	var readInFlight = false
	var writes: Deque<Write> = []
	var flushed = 0
	var inFlight: Write?
	var writerBusy = false
	var pendingBytes = 0
	var pendingCount = 0
	var outputClosePromise: EventLoopPromise<Void>?
	/// One read permit and one write action can be outstanding. The write action
	/// shares the in-flight buffer already charged to the hard limits.
	var readHandoff = LoopHandoff<Void>()
	var writeHandoff = LoopHandoff<WriteAction>()
	var watermarks = ChannelOptions.Types.WriteBufferWaterMark(low: 32_768, high: 65_536)
}
