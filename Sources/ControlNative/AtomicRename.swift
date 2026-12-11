// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOFileSystem

import PlatformLibc

/// Replaces a file in one step, as Go's `atomicfile` does with `os.Rename`.
/// POSIX `rename(2)` atomically replaces the directory entry without an unlink
/// gap. Callers synchronize the source file and parent directory for durability.
/// NIOFileSystem's `replaceItem` unlinks the
/// destination before moving the source in, and neither NIO nor swift-system
/// exposes `rename`.
package enum AtomicRename {
	package struct Failure: Error, Equatable {
		package let code: Int32
	}

	/// Moves `source` over `destination` on the same file system. A symbolic link
	/// at `destination` is replaced, not followed; resolve it first to keep it.
	package static func replace(_ destination: FilePath, with source: FilePath) throws(Failure) {
		// The only unsafe code (the documented exception in docs/CODING.md):
		// each NUL-terminated path is borrowed for its closure, and rename(2)
		// retains neither pointer.
		let result = unsafe source.withPlatformString { from in
			unsafe destination.withPlatformString { to in unsafe rename(from, to) }
		}
		guard result == 0 else { throw Failure(code: errno) }
	}
}
