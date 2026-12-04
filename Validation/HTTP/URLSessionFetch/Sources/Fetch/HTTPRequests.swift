// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
#if canImport(FoundationNetworking)
	import FoundationNetworking
#endif

struct HTTPRequests {
	let options: FetchOptions
	let session: URLSession

	func run() async throws(any Error) {
		let clock = ContinuousClock()
		if options.requests > 1 {
			_ = try await batch(
				session: session,
				count: options.concurrency,
				printBody: false,
				clock: clock
			)
		}
		let start = clock.now
		let latencies = try await batch(
			session: session,
			count: options.requests,
			printBody: options.requests == 1 && options.expectedBytes == nil,
			clock: clock
		)
		if options.requests > 1 || options.expectedBytes != nil {
			options.report(elapsed: start.duration(to: clock.now), latencies: latencies)
		}
	}

	static func configuration() -> URLSessionConfiguration {
		let configuration = URLSessionConfiguration.ephemeral
		configuration.timeoutIntervalForRequest = 30
		configuration.timeoutIntervalForResource = 30
		return configuration
	}

	private func batch(
		session: URLSession,
		count: Int,
		printBody: Bool,
		clock: some Clock<Duration>
	) async throws(any Error) -> [Double] {
		try await withThrowingTaskGroup(of: [Double].self) { workers in
			defer { workers.cancelAll() }
			for worker in 0..<options.concurrency {
				workers.addTask {
					var latencies: [Double] = []
					for _ in stride(from: worker, to: count, by: options.concurrency) {
						let start = clock.now
						// A separate ephemeral session owns each fresh connection.
						let selected =
							options.freshConnections ? URLSession(configuration: session.configuration) : session
						defer { if options.freshConnections { selected.invalidateAndCancel() } }
						let (data, response) = try await selected.data(from: options.url)
						guard let response = response as? HTTPURLResponse, response.statusCode == 200 else {
							throw FetchError.httpStatus((response as? HTTPURLResponse)?.statusCode ?? 0)
						}
						guard data.count <= 1_048_576 else { throw FetchError.invalidBody }
						if let expected = options.expectedBytes,
							data.count != expected || !data.allSatisfy({ $0 == 42 })
						{
							throw FetchError.invalidBody
						}
						latencies.append(options.seconds(start.duration(to: clock.now)))
						if printBody { print(String(decoding: data, as: UTF8.self)) }
					}
					return latencies
				}
			}
			var latencies: [Double] = []
			for try await result in workers { latencies.append(contentsOf: result) }
			return latencies
		}
	}
}
