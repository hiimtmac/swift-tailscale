// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package protocol NodeScopedSocket: ~Copyable, Sendable {
	/// Release completes even if the caller is cancelled. Current conformers
	/// perform synchronous actor-isolated release without cancellation checks.
	consuming func close() async throws(NodeError)
}

extension NodeScopedSocket where Self: ~Copyable {
	/// Application work retains normal child-task and async-let cancellation.
	/// close() already joins release despite cancellation; a cancellation shield
	/// would add no protection to these operations. Reassess if cleanup changes.
	package consuming func withScope<R: Sendable, E: Error>(
		body: @Sendable (borrowing Self) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let value: R
		do throws(E) {
			value = try await body(self)
		} catch {
			let original = error
			do throws(NodeError) {
				try await self.close()
			} catch {
				throw .bodyAndCleanup(body: original, cleanup: error)
			}
			throw .body(original)
		}
		do throws(NodeError) {
			try await self.close()
		} catch {
			throw .operation(error)
		}
		return value
	}
}
