// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package struct NetstackConfiguration: Sendable {
	package var commandCapacity: Int? = 32
	/// Packets queued for the runner; later packets are dropped and counted
	/// (N10). wireguard-go's 1,024-packet inbound queue; nil is unbounded, as in
	/// the Rust wrapper's pipe.
	package var inputPacketLimit: Int? = 1024
	/// Undelivered output at which the runner waits for `receive()` before
	/// queueing its next batch (N10). Go's netstack link queues hold 512
	/// packets; nil is unbounded, as in the Rust wrapper's pipe.
	package var outputPacketHighWater: Int? = 512
	package var mtu: Int = 1280
	package var loopback = false
	/// Runtime default. The Rust test/example feature selects four instead.
	package var addressCapacity = 2
	package var udpBufferSize = 4096
	package var udpMessageCount = 32
	package var tcpBufferSize = 16384
	/// Transmit ring size when it differs from the receive ring; nil uses `tcpBufferSize`.
	package var tcpTransmitBufferSize: Int?
	/// Largest size the transmit ring may grow to on demand; nil keeps it fixed.
	package var tcpTransmitBufferLimit: Int?
	/// Largest size the receive ring may grow to for a peer on a direct path;
	/// nil keeps it fixed. Relayed peers are still offered `tcpBufferSize`.
	package var tcpDirectReceiveBufferLimit: Int?
	/// Retransmission timeout floor; nil keeps smoltcp's 1 s.
	package var tcpMinimumRetransmissionTimeout: Duration?
	/// Out-of-order runs a TCP receiver keeps (with four SACK blocks per ACK);
	/// nil keeps smoltcp's four runs and one block.
	package var tcpOutOfOrderRuns: Int?
	/// Unaccepted connections a listener holds (N11). Each holds both rings once
	/// its SYN arrives, so an unbounded SYN stream grew memory without limit;
	/// 128 is the node value and Linux's historical SOMAXCONN. nil is unbounded,
	/// as in smoltcp and the Rust wrapper.
	package var tcpListenBacklog: Int? = 128
	/// Passive handshake retransmissions before releasing its backlog slot
	/// (N11): gVisor's DefaultSynRetries. nil retains smoltcp's unlimited retries.
	package var tcpSynACKRetries: UInt8? = 6
	/// Retransmission timeouts a released connection survives before it is
	/// dropped; nil retains smoltcp's unlimited retries. A peer that vanished
	/// otherwise kept a FIN_WAIT_1/LAST_ACK socket and both rings forever.
	package var tcpOrphanRetries: UInt8?
	/// Consecutive retransmission timeouts an application-owned connection
	/// survives, restored by each forward acknowledgment, and unanswered
	/// zero-window probes, restored by any acknowledgment (N14). Then send and
	/// receive fail with `timedOut`. nil retains smoltcp's unlimited retries.
	package var tcpRetransmissionRetries: UInt8?
	/// SYN retransmissions an active open survives before failing with
	/// `timedOut` (N14); nil retains smoltcp's unlimited retries.
	package var tcpConnectRetries: UInt8?
	/// Keepalive for accepted connections (N14); nil sends none, as smoltcp.
	package var tcpAcceptedKeepalive: TCPKeepalive?
	/// N15: RFC 6528 initial sequence numbers, a keyed hash of the 4-tuple plus
	/// a 4 µs clock. false keeps the wrapper's zero-seeded sPCG32 stream, which
	/// makes transcripts reproducible but is the same on every installation.
	package var randomizesTCPSequences = false
	/// FIN_WAIT_2 lifetime of a released connection in whole seconds; nil waits
	/// indefinitely for the peer's FIN, as smoltcp does. Whole seconds rather
	/// than `Duration?`: adding a `Duration?` field here reproducibly crashed the
	/// Hummingbird bridge tests under Linux arm64 Swift 6.4.1 TSan only (SEGV in
	/// swift_release); debug, release and ASan passed.
	package var tcpOrphanFinWait2Seconds: UInt16?
	/// TIME_WAIT lifetime in whole seconds; nil keeps smoltcp's 10 s. Tailcat
	/// selects 5 s, as Go Tailcat does for its gVisor stack (1c61fc2), so a peer
	/// reusing the port of a connection this side closed first is not stalled.
	package var tcpTimeWaitSeconds: UInt16?
	/// Accept packets addressed to destinations other than the stack's own
	/// addresses, for a Tailcat exit-node server. They reach only a
	/// catch-all TCP listener or a UDP flow acceptor; with neither, TCP gets a
	/// reset and other packets are dropped without ICMP errors. Off for tailnet
	/// nodes: the address check then rejects them before any of this runs.
	package var forwarding = false
	package var rawBufferSize = 4096
	package var rawMessageCount = 32

	package init() {}

	/// The node's netstack uses tailscale-rs v0.7.1 ts_runtime's 64 KiB rings
	/// (`crates/ts_runtime/src/lib.rs`); the crate default above stays 16 KiB.
	/// Eight concurrent 64 KiB relay receivers overflow the DERP server's
	/// 32-packet client queue, as they do for the references; a 16 KiB receive
	/// ring avoids that at a single-stream cost.
	package static var nodeRuntime: Self {
		var configuration = Self()
		configuration.tcpBufferSize = 64 * 1024
		configuration.tcpTransmitBufferSize = 64 * 1024
		// A 64 KiB send ring bounds in-flight data to one ring per round trip,
		// which capped direct single-stream sends near 165 MiB/s. Grow on demand
		// to Go tsnet's 1 MiB default send buffer (wgengine/netstack
		// netstack_tcpbuf_default.go); idle sockets keep the 64 KiB allocation.
		configuration.tcpTransmitBufferLimit = 1024 * 1024
		// A 64 KiB receive window likewise capped one direct stream near 160
		// MiB/s; 512 KiB measured 343. Larger windows expose the pinned gVisor
		// sender's timeout-recovery stall under loss more often (1 MiB: 4 stalls
		// in 60 lossy samples; 512 KiB: 1, as with 64 KiB's 4). Relayed peers keep
		// 64 KiB: larger bursts overflow DERP's 32-packet client queue
		// (eight-stream relay receive fell 24% at 256 KiB). The ring grows on
		// demand.
		configuration.tcpDirectReceiveBufferLimit = 512 * 1024
		// gVisor's MinRTO, as in the Go netstack: a lost tail or burst waits 200 ms
		// rather than smoltcp's 1 s.
		configuration.tcpMinimumRetransmissionTimeout = .milliseconds(200)
		// DERP's queue drops bursts; let a SACK sender learn every hole and keep
		// out-of-order data instead of discarding segments past four runs.
		configuration.tcpOutOfOrderRuns = TCPReceiveBuffer.runCapacity
		// Listener bounds come from the default (N11).
		// Linux orphan defaults: tcp_orphan_retries 0 (meaning 8) and tcp_fin_timeout
		// 60 s. Approved difference N6; see Netstack.docc/TCPStreams.md.
		configuration.tcpOrphanRetries = 8
		configuration.tcpOrphanFinWait2Seconds = 60
		configuration.applyLivenessBounds()
		configuration.randomizesTCPSequences = true
		return configuration
	}

	/// N14: bound how long an application-owned connection waits on a peer
	/// that vanished. Linux `tcp_retries2` (15) for data, gVisor's `MaxRetries`
	/// (15) for unanswered zero-window probes and `DefaultSynRetries` (6) for
	/// connection attempts, and Go netstack's keepalive on accepted connections.
	/// See Netstack.docc/TCPStreams.md#N14-liveness-bounds.
	package mutating func applyLivenessBounds() {
		tcpRetransmissionRetries = 15
		tcpConnectRetries = 6
		tcpAcceptedKeepalive = .goNetstack
	}
}
