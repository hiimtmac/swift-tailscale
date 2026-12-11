// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// golang.org/x/net v0.62.0 http/httpproxy/proxy_test.go (proxyForURLTests,
// UseProxyTests, TestInvalidNoProxy, TestAllNoProxy) and proxy/per_host_test.go
// (TestPerHost), as tailscale.com feature/useproxy applies them to DERP.
import Testing

@testable import ControlNative

@Suite("Proxy selection from the environment")
struct ProxyConfigurationTests {
	@Test(
		"proxyForURLTests: a value without a scheme and host is http://value",
		arguments: [
			("127.0.0.1:8080", ProxyURL(scheme: "http", host: "127.0.0.1", port: 8080)),
			("cache.corp.example.com:1234", ProxyURL(scheme: "http", host: "cache.corp.example.com", port: 1234)),
			("cache.corp.example.com", ProxyURL(scheme: "http", host: "cache.corp.example.com")),
			("localhost", ProxyURL(scheme: "http", host: "localhost")),
			("https://cache.corp.example.com", ProxyURL(scheme: "https", host: "cache.corp.example.com")),
			("https://127.0.0.1:8080", ProxyURL(scheme: "https", host: "127.0.0.1", port: 8080)),
			("socks5://127.0.0.1", ProxyURL(scheme: "socks5", host: "127.0.0.1")),
			("foo://host", ProxyURL(scheme: "foo", host: "host")),
			(
				"http://user%40corp:p%3Ass@[2001:db8::1]:3128/ignored",
				ProxyURL(scheme: "http", host: "2001:db8::1", port: 3128, username: "user@corp", password: "p:ss")
			),
			("http://alice@proxy", ProxyURL(scheme: "http", host: "proxy", username: "alice")),
		] as [(String, ProxyURL)]
	)
	func parse(text: String, expected: ProxyURL) {
		#expect(ProxyURL(environment: text) == expected)
	}

	@Test("proxyForURLTests: each scheme's proxy, and no proxy for other schemes")
	func schemes() {
		let both = ProxyConfiguration(environment: ["http_proxy": "http.proxy.tld", "https_proxy": "secure.proxy.tld"])
		#expect(
			both.httpProxy(scheme: "http", host: "insecure.tld") == ProxyURL(scheme: "http", host: "http.proxy.tld")
		)
		#expect(
			both.httpProxy(scheme: "https", host: "secure.tld") == ProxyURL(scheme: "http", host: "secure.proxy.tld")
		)
		let httpOnly = ProxyConfiguration(environment: ["HTTP_PROXY": "http.proxy.tld"])
		#expect(httpOnly.httpProxy(scheme: "https", host: "secure.tld") == nil)
		#expect(httpOnly.httpProxy(scheme: "ftp", host: "insecure.tld") == nil)
		// Lowercase names win in httpproxy; golang.org/s/cgihttpproxy.
		let lower = ProxyConfiguration(environment: ["https_proxy": "lower", "HTTPS_PROXY": "upper"])
		#expect(lower.httpsProxy?.host == "lower")
		let cgi = ProxyConfiguration(environment: ["HTTP_PROXY": "http://10.1.2.3:8080", "REQUEST_METHOD": "GET"])
		#expect(cgi.httpProxy == nil)
	}

	@Test(
		"UseProxyTests",
		arguments: [
			("localhost", false), ("127.0.0.1", false), ("127.0.0.2", false), ("::1", false), ("::2", true),
			("192.168.1.1", false), ("192.168.1.2", true), ("192.168.1.3", false), ("192.168.1.4", true),
			("10.0.0.2", false), ("2001:db8::52:0:1", false), ("2001:db8::52:0:2", true),
			("2001:db8::52:0:3", false), ("2002:db8:a::123", false), ("fe80::424b:c8be:1643:a1b6", true),
			("barbaz.net", true), ("www.barbaz.net", false), ("foobar.com", false), ("www.foobar.com", false),
			("foofoobar.com", true), ("baz.com", true), ("localhost.net", true), ("local.localhost", true),
			("barbarbaz.net", true), ("wildcard.io", true), ("nested.wildcard.io", false), ("awildcard.io", true),
		] as [(String, Bool)]
	)
	func useProxy(host: String, match: Bool) {
		let noProxy =
			"foobar.com, .barbaz.net, *.wildcard.io, 192.168.1.1, 192.168.1.2:81, 192.168.1.3:80, 10.0.0.0/30, "
			+ "2001:db8::52:0:1, [2001:db8::52:0:2]:443, [2001:db8::52:0:3]:80, 2002:db8:a::45/64"
		#expect(ProxyConfiguration.usesHTTPProxy(host: host, port: 80, noProxy: noProxy) == match)
		// TestAllNoProxy
		#expect(!ProxyConfiguration.usesHTTPProxy(host: host, port: 80, noProxy: "*"))
	}

	@Test("TC12: localhost bypasses the proxy in any capitalization")
	func localhostCapitalization() {
		#expect(!ProxyConfiguration.usesHTTPProxy(host: "LocalHost", port: 80, noProxy: ""))
	}

	@Test("TestInvalidNoProxy")
	func invalidNoProxy() {
		#expect(ProxyConfiguration.usesHTTPProxy(host: "example.com", port: 80, noProxy: ":1"))
	}

	@Test(
		"TestPerHost: NO_PROXY for ALL_PROXY dials",
		arguments: [
			(
				"localhost,*.zone,127.0.0.1,10.0.0.1/8,1000::/16", ["example.com", "1.2.3.4", "1001::"],
				[
					"localhost", "zone", "foo.zone", "127.0.0.1", "10.1.2.3", "1000::", "1000::%.example.com",
				]
			),
			("localhost", ["127.0.0.1"], ["localhost"]),
			("*.zone", ["foo.com"], ["foo.zone", "foo.bar.zone"]),
			("1.2.3.4", ["127.0.0.1", "11.2.3.4"], ["1.2.3.4"]),
			("10.0.0.0/24", ["10.0.1.1"], ["10.0.0.1", "10.0.0.255"]),
			("fe80::/10", ["fec0::1", "fec0::1%en0"], ["fe80::1", "fe80::1%en0"]),
			("fe80::%en0/10", ["fec0::1", "fec0::1%en0", "fe80::1", "fe80::1%en0", "fe80::1%en1"], []),
		] as [(String, [String], [String])]
	)
	func perHost(config: String, direct: [String], bypass: [String]) {
		for host in direct { #expect(!ProxyConfiguration.bypassesSOCKS(host: host, noProxy: config), "\(host)") }
		for host in bypass { #expect(ProxyConfiguration.bypassesSOCKS(host: host, noProxy: config), "\(host)") }
	}

	@Test("ALL_PROXY: only socks5 and socks5h, NO_PROXY read uppercase first")
	func allProxy() {
		let socks = ProxyConfiguration(environment: ["all_proxy": "socks5h://u:p@127.0.0.1:9050", "no_proxy": "*.lan"])
		#expect(
			socks.allProxy == ProxyURL(scheme: "socks5h", host: "127.0.0.1", port: 9050, username: "u", password: "p")
		)
		#expect(socks.allProxy?.effectivePort == 9050)
		#expect(socks.socksProxy(host: "derp.example.com") != nil)
		#expect(socks.socksProxy(host: "relay.lan") == nil)
		#expect(ProxyConfiguration(environment: ["ALL_PROXY": "http://proxy:3128"]).allProxy == nil)
		#expect(ProxyConfiguration(environment: ["ALL_PROXY": "socks5://proxy"]).allProxy?.effectivePort == 1080)
		let precedence = ProxyConfiguration(environment: [
			"ALL_PROXY": "socks5://upper", "all_proxy": "socks5://lower", "NO_PROXY": "a", "no_proxy": "b",
		])
		#expect(precedence.allProxy?.host == "upper" && precedence.allNoProxy == "a" && precedence.noProxy == "b")
		#expect(ProxyConfiguration(environment: [:]).isEmpty)
	}

	@Test("tshttpproxy GetAuthHeader: Basic credentials need a user and a password")
	func authorization() {
		#expect(
			ProxyURL(environment: "http://Aladdin:open%20sesame@proxy")?.basicAuthorization
				== "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
		)
		#expect(ProxyURL(environment: "http://alice@proxy")?.basicAuthorization == nil)
		#expect(ProxyURL(environment: "http://:secret@proxy")?.basicAuthorization == nil)
		#expect(ProxyURL(environment: "http://proxy")?.basicAuthorization == nil)
	}
}
