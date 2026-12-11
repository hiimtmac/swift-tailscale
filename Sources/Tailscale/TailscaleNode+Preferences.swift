// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative

extension TailscaleNode {
	/// The node's current preferences: its configuration's, as changed since by
	/// ``updatePreferences(_:)``.
	public var preferences: NodePreferences { configuration.preferences }

	/// Changes this node's preferences in one step, as `tailscale set` edits Go's
	/// `ipn.Prefs`, and returns them as changed. `edit` runs on the node, so
	/// concurrent updates never overwrite each other's fields.
	///
	/// Before `run()`, this only changes the preferences registration will use.
	/// While running, a hostname change reaches control in the next map
	/// request, and control renames the node in a later network map. A route
	/// change applies at once to new packets; connections through a peer's
	/// subnet route that is no longer accepted stop receiving packets. A new exit
	/// node replaces the previous one's routes at once: internet connections
	/// through the old one stop receiving packets, and control learns the
	/// selection in the next map request. Restarts
	/// and reconnects keep the preferences. The change lasts for this node
	/// instance: store it and pass it in ``NodeConfiguration/preferences`` to a
	/// later node. Throws `stopped` once the node is stopping.
	@discardableResult
	public func updatePreferences(
		_ edit: (inout NodePreferences) -> Void
	) async throws(NodeError) -> NodePreferences {
		guard !Task.isCancelled else { throw .cancelled }
		guard phase == .created || phase == .running else { throw .stopped }
		let previous = configuration.preferences
		var updated = previous
		edit(&updated)
		guard updated != previous else { return updated }
		configuration.preferences = updated
		// A new selection is pending until this runtime installs its routes.
		exitNodeChanged()
		guard let services else { return updated }
		if updated.routePolicy != previous.routePolicy { await applyRuntimePreferences(services) }
		if updated.selectedExitNodeID != previous.selectedExitNodeID {
			try await publishToControl(services, \.selectedExitNodeID) { id throws(MapPollingError) in
				try await services.control.updateExitNode(id ?? "")
			}
		}
		if updated.hostname != previous.hostname {
			try await publishToControl(services, \.hostname) { hostname throws(MapPollingError) in
				try await services.control.updateHostname(hostname ?? "")
			}
		}
		return updated
	}

	/// Changes the hostname this node registers, as `tailscale set --hostname`
	/// does: ``updatePreferences(_:)`` for ``NodePreferences/hostname`` alone.
	/// Control renames the node (and its MagicDNS name) in the next network
	/// map; open connections are unaffected.
	public func setHostname(_ hostname: String?) async throws(NodeError) {
		try await updatePreferences { $0.hostname = hostname }
	}

	/// Actor calls can finish out of order, so apply again until the runtime
	/// holds the latest preferences. A replaced runtime starts with them.
	private func applyRuntimePreferences(_ services: any NodeServices) async {
		while true {
			let applied = configuration.preferences
			await services.apply(applied)
			guard self.services === services, configuration.preferences.routePolicy != applied.routePolicy else {
				return
			}
		}
	}

	/// Sends a control-facing preference until control holds the latest value:
	/// a concurrent update's request could otherwise arrive last with an older one.
	private func publishToControl<Value: Equatable & Sendable>(
		_ services: any NodeServices,
		_ preference: KeyPath<NodePreferences, Value>,
		send: (Value) async throws(MapPollingError) -> Void
	) async throws(NodeError) {
		while true {
			let value = configuration.preferences[keyPath: preference]
			do {
				try await send(value)
			} catch .cancelled {
				throw .cancelled
			} catch {
				// The session closed; reconnecting registers with the new value.
				recordNetworkIssue(.service(error, in: .control))
				return
			}
			guard self.services === services, configuration.preferences[keyPath: preference] != value else { return }
		}
	}
}
