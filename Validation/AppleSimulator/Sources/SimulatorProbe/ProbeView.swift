// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import SwiftUI

/// Shows progress and forwards scene-phase changes to the probe.
public struct ProbeView: View {
	@Environment(\.scenePhase) private var scenePhase
	private let model: ProbeModel

	public init(model: ProbeModel) {
		self.model = model
	}

	public var body: some View {
		Text(model.status)
			.padding()
			.task { await model.run() }
			.onChange(of: scenePhase) { _, phase in
				switch phase {
				case .active: model.sceneBecameActive(true)
				case .background: model.sceneBecameActive(false)
				default: break
				}
			}
	}
}
