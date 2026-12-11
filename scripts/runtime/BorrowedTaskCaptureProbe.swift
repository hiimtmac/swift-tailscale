// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Standalone Swift 6.4 reproducer: compiling this invalid capture crashes SIL ownership
// verification ("Found ownership error?!") instead of reporting a diagnostic, on 6.4.0,
// 6.4.1 and 6.4.2 (Linux arm64). Run: swiftc -swift-version 6 -parse-as-library -emit-sil
// -o /dev/null scripts/runtime/BorrowedTaskCaptureProbe.swift. See docs/KNOWN-ISSUES.md.
struct Resource: ~Copyable, Sendable {
	var value: Int
}

func withResource<R: Sendable>(_ body: @Sendable (borrowing Resource) async throws -> R) async throws -> R {
	let resource = Resource(value: 1)
	return try await body(resource)
}

func run() async throws {
	try await withResource { resource in
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				// Invalid: an escaping child task captures a borrowed noncopyable value.
				print(resource.value)
			}
			try await group.waitForAll()
		}
	}
}
