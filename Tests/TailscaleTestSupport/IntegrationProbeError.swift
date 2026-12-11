// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public enum IntegrationProbeError: Error, Equatable {
	case external(String)
}
