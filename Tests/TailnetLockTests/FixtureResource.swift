// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Loads generated reference fixtures stored as text resources.
// See scripts/swift_fixture_resource.py; the data stays out of the compiler.
import Foundation

enum FixtureResource {
	/// The exact value of `Resources/<path>.txt`, without the file's final newline.
	static func text(_ path: String) -> String {
		let separator = path.lastIndex(of: "/")!
		let directory = "Resources/" + path[..<separator]
		let name = String(path[path.index(after: separator)...])
		guard let url = Bundle.module.url(forResource: name, withExtension: "txt", subdirectory: directory),
			let contents = try? String(contentsOf: url, encoding: .utf8),
			contents.hasSuffix("\n")
		else { fatalError("Missing or malformed fixture resource Resources/\(path).txt") }
		return String(contents.dropLast())
	}
}
