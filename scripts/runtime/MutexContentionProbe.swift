// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Standalone toolchain diagnostic; see Sources/RuntimeSupport/RuntimeSupport.docc/ClocksAndScheduling.md, "Mutex contention diagnostic".
import Synchronization

@main enum Probe {
	static func main() async {
		let value = Mutex(0)
		await withTaskGroup(of: Void.self) { group in
			for _ in 0..<4 {
				group.addTask {
					for _ in 0..<10_000 { value.withLock { $0 += 1 } }
				}
			}
		}
		precondition(value.withLock { $0 } == 40_000)
	}
}
