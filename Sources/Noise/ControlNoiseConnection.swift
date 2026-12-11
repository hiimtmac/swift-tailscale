// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The enclosing NIO executeThenClose scope owns socket lifetime. Split the
/// directions to send in a child task while reading in the iterator's task.
package struct ControlNoiseConnection: ~Copyable {
	package var reader: ControlNoiseReader
	package var writer: ControlNoiseWriter

	init(
		reader: consuming ControlNoiseReader,
		writer: consuming ControlNoiseWriter
	) {
		self.reader = reader
		self.writer = writer
	}

	/// Transfers both directions without exposing a frozen cross-module layout.
	package consuming func withStreams<Value: ~Copyable, Failure: Error>(
		_ body: (consuming ControlNoiseReader, consuming ControlNoiseWriter) async throws(Failure) ->
			Value
	) async throws(Failure) -> Value {
		try await body(reader, writer)
	}
}
