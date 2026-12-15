// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

extension TCPChannelBridge {
	/// The default bound on how long a full close waits for held-back bytes.
	@_spi(AdapterSupport) public static let defaultCloseDrainTimeout = TimeAmount.seconds(10)

	/// Gives a bridged channel a socket's write semantics for protocol handlers
	/// that write a whole buffered body at once and close in the same turn, as
	/// HTTP servers do. Call on the channel's event loop during setup, before
	/// adding protocol handlers.
	///
	/// Writes larger than the bridge's remaining byte budget are passed on in
	/// slices of `min(16.5 KiB, limit / 3)` while the channel is writable, sharing
	/// the caller's storage. The high watermark is set one slice below the byte
	/// limit, so a slice always fits while the channel is writable, and streamed
	/// bodies keep their backpressure. A full close waits, at most
	/// `closeDrainTimeout`, until held-back bytes have entered TCP.
	@_spi(AdapterSupport) public func addWriteSlicing(
		to channel: any Channel,
		closeDrainTimeout: TimeAmount = defaultCloseDrainTimeout
	) throws(any Error) {
		// A slice always fits below the bridge's byte limit while the channel is
		// writable: the channel is writable only below the high watermark, which
		// leaves at least one slice of room (`high - 1 + slice <= limit`), even
		// for the smallest limits, where the high watermark is one byte.
		let limit = limits.pendingWriteBytes
		// A slice holds one full TLS record (16 KiB of plaintext plus at most a
		// few hundred bytes of header, padding and tag), so TLS output passes
		// straight through instead of being queued and split; that measured 30%
		// faster on HTTPS application-path streams than 16 KiB slices. A third
		// of the limit lets the default 64 KiB bridge use that slice.
		let sliceBytes = max(1, min(16_896, limit / 3))
		let watermark = Limits.writeBufferWaterMark(high: limit - sliceBytes)
		try channel.syncOptions?.setOption(ChannelOptions.writeBufferWaterMark, value: watermark)
		try channel.pipeline.syncOperations.addHandler(WriteSlicer(sliceBytes: sliceBytes))
		try channel.pipeline.syncOperations.addHandler(CloseDrain(timeout: closeDrainTimeout))
	}
}
