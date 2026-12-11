// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go 1.25.3 encoding/json is the wire authority; see the saved policy probes.
import Control
import Testing

@Suite("Control floating-point JSON syntax")
struct ControlNumericRegressionTests {
	@Test(
		"Known floating-point map values reject malformed or nonfinite numbers",
		arguments: [
			"1.", "01", "-01", "1e", "1e+", "1e-", "1.e2", "--1", "1+2",
			"1e10000", "-1e10000", #""NaN""#, #""Infinity""#,
		]
	)
	func malformed(_ token: String) {
		let text = "{\"RegionScore\":{\"1\":\(token)}}"
		#expect(throws: ControlJSONError.invalidJSON) {
			try DerpHomeParams.decodeFixture(text)
		}
	}

	@Test("Finite fraction and exponent spellings remain supported")
	func valid() throws {
		for (token, expected) in [("1.25", 1.25), ("-2e-2", -0.02), ("3E+2", 300), ("-0", -0.0)] {
			let value = try DerpHomeParams.decodeFixture("{\"RegionScore\":{\"1\":\(token)}}")
			#expect(value.regionScore["1"] == expected)
		}
	}

	@Test("Go finite floating-point underflow retains signed zero")
	func finiteUnderflow() throws {
		for (token, expected, negative) in [
			("1e-10000", 0.0, false), ("-1e-10000", -0.0, true),
			("5e-324", Double.leastNonzeroMagnitude, false), ("0e10000", 0.0, false),
		] {
			let model = try DerpHomeParams.decodeFixture("{\"RegionScore\":{\"1\":\(token)}}")
			let value = try #require(model.regionScore["1"])
			#expect(value == expected)
			#expect((value.sign == .minus) == negative)
		}
	}
}
