// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

enum ProbeFailure: Error, CustomStringConvertible, Sendable {
	case interactiveAuthorization
	case unexpectedStatus(Int)
	case transitionTimeout(String)
	case unreachable(String)

	var description: String {
		switch self {
		case .interactiveAuthorization: "The fixture control server requested interactive authorization."
		case .unexpectedStatus(let status): "Unexpected HTTP status \(status)."
		case .transitionTimeout(let transition): "Timed out waiting for the \(transition) transition."
		case .unreachable(let url): "\(url) did not become reachable."
		}
	}
}
