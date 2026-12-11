// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
public import Observation

/// Application lifecycle states the runner drives with `simctl`.
enum ProbeTransition: Sendable {
	case background
	case active
}

/// Owns the report and lifecycle notifications for one app launch.
@MainActor
@Observable
public final class ProbeModel {
	public private(set) var status = "Starting"
	private var report = ProbeReport()
	private let directory: URL
	@ObservationIgnored private let transitions: AsyncStream<ProbeTransition>
	@ObservationIgnored private let continuation: AsyncStream<ProbeTransition>.Continuation

	public init() {
		directory = URL.documentsDirectory
		(transitions, continuation) = AsyncStream.makeStream()
	}

	/// Runs the probe for the app's lifetime; the view's task supplies cancellation.
	public func run() async {
		do {
			if let tailcat = try TailcatProbeConfiguration.load(from: directory) {
				try await TailcatScenarios(model: self, configuration: tailcat, directory: directory).run()
			} else {
				let configuration = try ProbeConfiguration.load(from: directory)
				try await ProbeScenarios(model: self, configuration: configuration).run()
			}
			report.phase = "complete"
		} catch {
			report.failure = "\(error)"
		}
		status = report.passed ? "Passed" : "Failed: \(report.failure ?? "see report")"
		save()
	}

	public func sceneBecameActive(_ active: Bool) {
		continuation.yield(active ? .active : .background)
	}

	func record(_ check: ProbeCheck) {
		report.checks.append(check)
		status = "\(check.passed ? "PASS" : "FAIL") \(check.name)"
		FileHandle.standardError.write(Data("PROBE \(status): \(check.detail)\n".utf8))
		save()
	}

	func advance(to phase: String) {
		report.phase = phase
		status = phase
		FileHandle.standardError.write(Data("PROBE phase \(phase)\n".utf8))
		save()
	}

	/// Waits for one transition; earlier notifications of other kinds are discarded.
	/// The host runner bounds each transition and terminates a stalled app.
	func waitFor(_ expected: ProbeTransition) async throws(any Error) {
		for await transition in transitions where transition == expected { return }
		throw ProbeFailure.transitionTimeout("\(expected)")
	}

	private func save() {
		do {
			try report.write(to: directory)
		} catch {
			// The console line above still carries the result; the runner reports a missing file.
			print("PROBE report write failed: \(error)")
		}
	}
}
