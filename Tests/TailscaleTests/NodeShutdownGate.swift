// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Models asynchronous cleanup that must join even after its caller is cancelled.
actor NodeShutdownGate {
	private var isOpen = false
	private var waiters: [CheckedContinuation<Void, Never>] = []
	private(set) var completions = 0
	var waitingCount: Int { waiters.count }

	func wait() async {
		guard !isOpen else { return }
		await withCheckedContinuation { waiters.append($0) }
	}

	func open() {
		isOpen = true
		for waiter in waiters { waiter.resume() }
		waiters.removeAll()
	}

	func completed() {
		completions += 1
	}
}
