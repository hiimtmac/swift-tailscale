// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Fuzzing
import WireFuzzSupport

// Called by swift-fuzz's generated libFuzzer initialization hook. The external
// C buffer is borrowed only for this synchronous call; no packet view escapes.
let fuzzTargets: @Sendable () -> Void = {
	FuzzTarget("WireViews") { bytes in
		FuzzingSupport.exercise(bytes)
	}
}
