// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior coverage for Go Tailcat e00cdde's DERP map fetching and region
// resolution (tailcat.go fetchDERPMap, ConnInfo.Expand, Addr.Resolve), including
// TestFetchDERPMapMemoryCache.

import Keys
import NIOHTTP1
import NIOSSL
import Testing

@testable import Tailcat

private let mapJSON = """
	{"Regions":{"1":{"RegionID":1,"RegionCode":"nyc","RegionName":"New York City","Latitude":40.7,"Nodes":[\
	{"Name":"1a","RegionID":1,"HostName":"derp1a.example","IPv4":"192.0.2.1","STUNPort":3478,"CanPort80":true},\
	{"Name":"1s","RegionID":1,"HostName":"stun1.example","STUNOnly":true}]},\
	"7":{"RegionID":7,"RegionCode":"sea","RegionName":"Seattle","Nodes":[\
	{"Name":"7a","RegionID":7,"HostName":"derp7a.example","IPv6":"none","DERPPort":8443}]},\
	"9":null},"OmitDefaultRegions":true,"Unknown":[1,2]}
	"""

@Suite("tailcat DERP map", .timeLimit(.minutes(1)))
struct DERPMapTests {
	// Each test fetches with its own cache. The long timeout keeps a loopback
	// fetch from racing Go's 10 s bound when parallel tests load the machine;
	// the suite's time limit still fails a fetch that never completes.
	let fetcher = DERPMapFetcher(timeout: .seconds(45))
	@Test("Go DERP map JSON decodes to the regions addresses carry")
	func decode() throws {
		let regions = try #require(DERPMapFetcher.decode(Array(mapJSON.utf8)))
		#expect(regions.keys.sorted() == [1, 7])
		#expect(regions[1]?.regionCode == "nyc")
		#expect(regions[1]?.nodes.map(\.name) == ["1a", "1s"])
		#expect(regions[1]?.nodes[1].stunOnly == true)
		#expect(regions[7]?.nodes[0].derpPort == 8443)
		#expect(DERPMapFetcher.decode([]) == nil)
		#expect(DERPMapFetcher.decode(Array("{".utf8)) == nil)
		#expect(DERPMapFetcher.decode(Array("{\"Regions\":{\"x\":{}}}".utf8)) == nil)
	}

	@Test("TestFetchDERPMapMemoryCache: a fresh cached map makes no request; the mode header is sent")
	func memoryCache() async throws {
		let server = try await LocalHTTPServer { _ in (.ok, [("ETag", "\"v1\"")], Array(mapJSON.utf8)) }
		for _ in 0..<2 {
			let regions = try await fetcher.regions(at: server.url, mode: .server)
			#expect(regions.count == 2)
		}
		let requests = server.requests.headers
		#expect(requests.count == 1)
		#expect(requests.first?.first(name: "Tailcat-Mode") == "server")
		#expect(requests.first?.first(name: "If-None-Match") == nil)
		try await server.close()
	}

	@Test("A failed fetch without a cached map is an error")
	func unavailable() async throws {
		let server = try await LocalHTTPServer { _ in (.internalServerError, [], []) }
		await #expect(throws: TailcatError.derpMapUnavailable) {
			try await fetcher.regions(at: server.url, mode: .client)
		}
		try await server.close()
		await #expect(throws: TailcatError.derpMapUnavailable) {
			try await fetcher.regions(at: "ftp://example.com/map", mode: .client)
		}
	}

	// Go Tailcat e99a945 (f57ba09) TestExpandSkipsNullDERPRegions, plus its
	// null-node half: an untrusted map's null region cannot be looked up, and a
	// null node is dropped while the rest of its region stays usable.
	@Test("TestExpandSkipsNullDERPRegions: null regions fail the lookup; null nodes are skipped")
	func nullRegionsAndNodes() async throws {
		let body = Array(
			"""
			{"Regions":{"1":null,"2":{"RegionID":2,"RegionCode":"two","Nodes":[\
			null,{"Name":"2a","RegionID":2,"HostName":"derp2a.example"},null]}}}
			""".utf8
		)
		let regions = try #require(DERPMapFetcher.decode(body))
		#expect(regions.keys.sorted() == [2])
		#expect(regions[2]?.nodes.map(\.hostName) == ["derp2a.example"])
		let server = try await LocalHTTPServer { _ in (.ok, [], body) }
		await #expect(throws: TailcatError.unknownRegion(1)) {
			try await RelayRegion.resolve(
				embedded: [],
				regionID: 1,
				derpMapURL: server.url,
				mode: .client,
				trustRoots: .default,
				fetcher: fetcher
			)
		}
		let region = try await RelayRegion.resolve(
			embedded: [],
			regionID: 2,
			derpMapURL: server.url,
			mode: .client,
			trustRoots: .default,
			fetcher: fetcher
		)
		#expect(region.nodes.map(\.hostName) == ["derp2a.example"])
		try await server.close()
	}

	@Test("Expand: embedded regions win; IDs are looked up; unknown IDs fail")
	func resolveRegions() async throws {
		let server = try await LocalHTTPServer { _ in (.ok, [], Array(mapJSON.utf8)) }
		let embedded = try await RelayRegion.resolve(
			embedded: [RelayRegion(nodes: [RelayNode(hostName: "own.example")])],
			regionID: 7,
			derpMapURL: server.url,
			mode: .client,
			trustRoots: .default,
			fetcher: fetcher
		)
		#expect(embedded.regionID == 1)
		#expect(embedded.nodes[0].regionID == 1)
		#expect(server.requests.headers.isEmpty)
		let looked = try await RelayRegion.resolve(
			embedded: [],
			regionID: 7,
			derpMapURL: server.url,
			mode: .client,
			trustRoots: .default,
			fetcher: fetcher
		)
		#expect(looked.regionCode == "sea")
		await #expect(throws: TailcatError.unknownRegion(42)) {
			try await RelayRegion.resolve(
				embedded: [],
				regionID: 42,
				derpMapURL: server.url,
				mode: .client,
				trustRoots: .default,
				fetcher: fetcher
			)
		}
		await #expect(throws: TailcatError.unknownRegion(0)) {
			try await RelayRegion.resolve(
				embedded: [],
				regionID: 0,
				derpMapURL: server.url,
				mode: .client,
				trustRoots: .default,
				fetcher: fetcher
			)
		}
		try await server.close()
	}

	@Test("Expand with -1: a random region when no relay answers the latency probe")
	func automaticFallback() async throws {
		let server = try await LocalHTTPServer { _ in (.ok, [], Array(mapJSON.utf8)) }
		let picked = try await RelayRegion.resolve(
			embedded: [],
			regionID: -1,
			derpMapURL: server.url,
			mode: .server,
			trustRoots: .default,
			fetcher: fetcher
		)
		#expect([1, 7].contains(picked.regionID))
		#expect(server.requests.headers.first?.first(name: "Tailcat-Mode") == "server")
		try await server.close()
	}

	@Test("Addr.Resolve embeds the region with at most two nodes and keeps full addresses")
	func resolveAddress() async throws {
		var regionNodes = mapJSON
		regionNodes = regionNodes.replacing(
			"{\"Name\":\"7a\",\"RegionID\":7,\"HostName\":\"derp7a.example\",\"IPv6\":\"none\",\"DERPPort\":8443}",
			with: (1...3).map { "{\"Name\":\"7\($0)\",\"HostName\":\"derp7\($0).example\"}" }.joined(separator: ",")
		)
		let body = Array(regionNodes.utf8)
		let server = try await LocalHTTPServer { _ in (.ok, [], body) }
		let node = NodePrivateKey()
		let short = ConnectionInfo(
			serverPublicKey: node.publicKey,
			serverDiscoPublicKey: node.tailcatDiscoKey().publicKey,
			presharedKey: .random(),
			regionID: 7
		).address.text
		let resolved = try await Client.resolve(address: short, derpMapURL: server.url, fetcher: fetcher)
		let info = try ConnectionInfo(parsing: Address(text: resolved))
		#expect(info.regionID == 0)
		#expect(info.regions.first?.nodes.map(\.hostName) == ["derp71.example", "derp72.example"])
		#expect(try await Client.resolve(address: resolved, derpMapURL: server.url, fetcher: fetcher) == resolved)
		// A client accepts the short form and resolves it when it runs.
		_ = try Client(address: short)
		try await server.close()
	}

	// Go Tailcat e99a945 (54b38e5) TestResolveEmbedsRelayNodes: STUN-only nodes
	// cannot relay, so the two embedded nodes are the first two that can.
	@Test(
		"TestResolveEmbedsRelayNodes: resolving skips STUN-only nodes before taking two",
		arguments: [
			("stun_only_prefix", ["s1", "s2", "d1", "d2", "d3"], ["d1", "d2"]),
			("interleaved_stun_only", ["d1", "s1", "d2", "s2", "d3"], ["d1", "d2"]),
			("three_relay_nodes", ["d1", "d2", "d3"], ["d1", "d2"]),
			("single_relay_node", ["s1", "d1"], ["d1"]),
		]
	)
	func resolveSkipsSTUNOnly(name: String, nodes: [String], want: [String]) async throws {
		let entries = nodes.map { node in
			node.hasPrefix("s")
				? "{\"Name\":\"\(node)\",\"HostName\":\"\(node).stun.example\",\"STUNOnly\":true,\"STUNPort\":3478}"
				: "{\"Name\":\"\(node)\",\"HostName\":\"\(node).derp.example\",\"IPv4\":\"192.0.2.1\",\"STUNPort\":3478,\"DERPPort\":443}"
		}
		let body = Array(
			"{\"Regions\":{\"1\":{\"RegionID\":1,\"RegionCode\":\"tst\",\"Nodes\":[\(entries.joined(separator: ","))]}}}"
				.utf8
		)
		let server = try await LocalHTTPServer { _ in (.ok, [], body) }
		let node = NodePrivateKey()
		let short = ConnectionInfo(
			serverPublicKey: node.publicKey,
			serverDiscoPublicKey: node.tailcatDiscoKey().publicKey,
			presharedKey: .random(),
			regionID: 1
		).address.text
		let resolved = try await Client.resolve(address: short, derpMapURL: server.url, fetcher: fetcher)
		let info = try ConnectionInfo(parsing: Address(text: resolved))
		#expect(info.regions.count == 1, "\(name)")
		#expect(info.regions.first?.nodes.map(\.hostName) == want.map { "\($0).derp.example" }, "\(name)")
		try await server.close()
	}
}
