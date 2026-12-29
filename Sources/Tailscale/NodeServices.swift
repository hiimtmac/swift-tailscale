// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ControlNative
import DataplaneNative
import Keys
import NIOCore
import TransportNative

/// Why a node runtime ended so its owner can start a replacement.
enum NodeRestart: Sendable {
	/// Control reported the node key expired; register a new key naming the old one.
	/// On a locked tailnet, `signature` is the old key's, to be re-signed.
	case nodeKeyExpired(signature: [UInt8]?)
	/// The application logged out; register a fresh identity interactively.
	case loggedOut
}

/// The node key that a runtime's registration replaces.
struct ExpiredNodeKey: Sendable {
	let publicKey: NodePublicKey
	let signature: [UInt8]?
}

/// What the running runtime measured, for a `NetworkReport`.
struct NodeNetworkMeasurement: Sendable {
	let regions: [RegionLatency]
	let homeRegion: Int?
	let publicAddress: SocketAddress?
	let ipv6: Bool
}

/// The operations of the current runtime that `TailscaleNode` exposes. A
/// restart replaces the runtime, so the node holds this only while it runs.
protocol NodeServices: Actor {
	nonisolated var control: ControlLifecycle { get }
	func ping(controlID: Int64, timeout: Duration) async throws(NodeError) -> DiscoPingReply?
	func currentPath(controlID: Int64) async throws(NodeError) -> DiscoPingPath?
	/// Applies changed preferences that the runtime owns (routes, today).
	/// Control-facing settings go through ``control``.
	func apply(_ preferences: NodePreferences) async
	func networkMeasurement() async throws(NodeError) -> NodeNetworkMeasurement
	func restart(_ reason: NodeRestart)
	/// Inbound packets the runtime's network stack dropped at its ingress limit.
	func droppedInboundPackets() async -> UInt64
	/// Queues the hosted Services' hash for control; the runtime sends the
	/// newest one, so a cancelled caller cannot leave a withdrawal unsent.
	nonisolated func advertiseServices(hash: String)
	/// Has the runtime send the node's current preferences to control, for a
	/// caller that was cancelled before its change was sent.
	nonisolated func publishPreferences()
}

/// A runtime the node can run and replace.
protocol RunnableNodeServices: NodeServices {
	func run(node: TailscaleNode) async throws(NodeError)
	/// Why this runtime ended early; nil when it was stopped.
	var restartReason: NodeRestart? { get }
}
