// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if canImport(FoundationEssentials)
	import Foundation
	@_exported import FoundationEssentials

	// Upstream's Foundation adapters normally compile inside FoundationEssentials.
	// Supply their names without editing those sources, using the available module.
	public typealias Data = FoundationEssentials::Data
	public typealias Date = FoundationEssentials::Date
	public typealias DateComponents = FoundationEssentials::DateComponents
	public typealias TimeInterval = FoundationEssentials::TimeInterval
	public typealias ParseStrategy = FoundationEssentials::ParseStrategy
#else
	@_exported import Foundation

	public typealias Data = Foundation::Data
	public typealias Date = Foundation::Date
	public typealias DateComponents = Foundation::DateComponents
	public typealias TimeInterval = Foundation::TimeInterval
	public typealias ParseStrategy = Foundation::ParseStrategy
#endif

// Upstream's resource helper assumes its original package/bundle name. Keep the
// test cases unchanged and supply only our package's resource-location boundary.
func testData(
	forResource resource: String,
	withExtension ext: String,
	subdirectory: String? = nil
) -> Data? {
	guard
		let url = Bundle.module.url(
			forResource: resource,
			withExtension: ext,
			subdirectory: subdirectory
		)
	else { return nil }
	return try? Data(contentsOf: url)
}
