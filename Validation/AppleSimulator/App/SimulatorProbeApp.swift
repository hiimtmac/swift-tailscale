// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import SimulatorProbe
import SwiftUI

@main
struct SimulatorProbeApp: App {
	@State private var model = ProbeModel()

	var body: some Scene {
		WindowGroup {
			ProbeView(model: model)
		}
	}
}
