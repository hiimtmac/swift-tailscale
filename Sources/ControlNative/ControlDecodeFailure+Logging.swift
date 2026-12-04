// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Logging

extension ControlDecodeFailure {
	/// Logs where a control response failed to decode. The record holds only the
	/// response name and the content-free fields of this failure.
	func log(response: String, to logger: Logger = .current) {
		var metadata: Logger.Metadata = [
			"response": "\(response)", "stage": "\(stage.rawValue)", "kind": "\(kind)",
		]
		if let byteOffset { metadata["offset"] = "\(byteOffset)" }
		if !path.isEmpty { metadata["path"] = "\(path)" }
		logger.warning("Control response decoding failed", metadata: metadata)
	}
}
