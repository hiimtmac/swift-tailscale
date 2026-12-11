// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

// Constants describe vocabulary, not implemented features.

package struct CapabilityVersion: ControlScalar, Sendable, Equatable, Comparable {
	package let rawValue: Int64

	package init(rawValue: Int64) {
		self.rawValue = rawValue
	}

	package init?(version: UInt16) {
		guard version >= 3, version != 35 else { return nil }
		rawValue = Int64(version)
	}

	/// The version this node and the browser report: Go v1.106's 152, reviewed
	/// per version in <doc:CapabilityVersions>.
	package static let current = Self.v152
	package static let v3 = Self(rawValue: 3)
	package static let v4 = Self(rawValue: 4)
	package static let v5 = Self(rawValue: 5)
	package static let v6 = Self(rawValue: 6)
	package static let v7 = Self(rawValue: 7)
	package static let v8 = Self(rawValue: 8)
	package static let v9 = Self(rawValue: 9)
	package static let v10 = Self(rawValue: 10)
	package static let v11 = Self(rawValue: 11)
	package static let v12 = Self(rawValue: 12)
	package static let v13 = Self(rawValue: 13)
	package static let v14 = Self(rawValue: 14)
	package static let v15 = Self(rawValue: 15)
	package static let v16 = Self(rawValue: 16)
	package static let v17 = Self(rawValue: 17)
	package static let v18 = Self(rawValue: 18)
	package static let v19 = Self(rawValue: 19)
	package static let v20 = Self(rawValue: 20)
	package static let v21 = Self(rawValue: 21)
	package static let v22 = Self(rawValue: 22)
	package static let v23 = Self(rawValue: 23)
	package static let v24 = Self(rawValue: 24)
	package static let v25 = Self(rawValue: 25)
	package static let v26 = Self(rawValue: 26)
	package static let v27 = Self(rawValue: 27)
	package static let v28 = Self(rawValue: 28)
	package static let v29 = Self(rawValue: 29)
	package static let v30 = Self(rawValue: 30)
	package static let v31 = Self(rawValue: 31)
	package static let v32 = Self(rawValue: 32)
	package static let v33 = Self(rawValue: 33)
	package static let v34 = Self(rawValue: 34)
	package static let v36 = Self(rawValue: 36)
	package static let v37 = Self(rawValue: 37)
	package static let v38 = Self(rawValue: 38)
	package static let v39 = Self(rawValue: 39)
	package static let v40 = Self(rawValue: 40)
	package static let v41 = Self(rawValue: 41)
	package static let v42 = Self(rawValue: 42)
	package static let v43 = Self(rawValue: 43)
	package static let v44 = Self(rawValue: 44)
	package static let v45 = Self(rawValue: 45)
	package static let v46 = Self(rawValue: 46)
	package static let v47 = Self(rawValue: 47)
	package static let v48 = Self(rawValue: 48)
	package static let v49 = Self(rawValue: 49)
	package static let v50 = Self(rawValue: 50)
	package static let v51 = Self(rawValue: 51)
	package static let v52 = Self(rawValue: 52)
	package static let v53 = Self(rawValue: 53)
	package static let v54 = Self(rawValue: 54)
	package static let v55 = Self(rawValue: 55)
	package static let v56 = Self(rawValue: 56)
	package static let v57 = Self(rawValue: 57)
	package static let v58 = Self(rawValue: 58)
	package static let v59 = Self(rawValue: 59)
	package static let v60 = Self(rawValue: 60)
	package static let v61 = Self(rawValue: 61)
	package static let v62 = Self(rawValue: 62)
	package static let v63 = Self(rawValue: 63)
	package static let v64 = Self(rawValue: 64)
	package static let v65 = Self(rawValue: 65)
	package static let v66 = Self(rawValue: 66)
	package static let v67 = Self(rawValue: 67)
	package static let v68 = Self(rawValue: 68)
	package static let v69 = Self(rawValue: 69)
	package static let v70 = Self(rawValue: 70)
	package static let v71 = Self(rawValue: 71)
	package static let v72 = Self(rawValue: 72)
	package static let v73 = Self(rawValue: 73)
	package static let v74 = Self(rawValue: 74)
	package static let v75 = Self(rawValue: 75)
	package static let v76 = Self(rawValue: 76)
	package static let v77 = Self(rawValue: 77)
	package static let v78 = Self(rawValue: 78)
	package static let v79 = Self(rawValue: 79)
	package static let v80 = Self(rawValue: 80)
	package static let v81 = Self(rawValue: 81)
	package static let v82 = Self(rawValue: 82)
	package static let v83 = Self(rawValue: 83)
	package static let v84 = Self(rawValue: 84)
	package static let v85 = Self(rawValue: 85)
	package static let v86 = Self(rawValue: 86)
	package static let v87 = Self(rawValue: 87)
	package static let v88 = Self(rawValue: 88)
	package static let v89 = Self(rawValue: 89)
	package static let v90 = Self(rawValue: 90)
	package static let v91 = Self(rawValue: 91)
	package static let v92 = Self(rawValue: 92)
	package static let v93 = Self(rawValue: 93)
	package static let v94 = Self(rawValue: 94)
	package static let v95 = Self(rawValue: 95)
	package static let v96 = Self(rawValue: 96)
	package static let v97 = Self(rawValue: 97)
	package static let v98 = Self(rawValue: 98)
	package static let v99 = Self(rawValue: 99)
	package static let v100 = Self(rawValue: 100)
	package static let v101 = Self(rawValue: 101)
	package static let v102 = Self(rawValue: 102)
	package static let v103 = Self(rawValue: 103)
	package static let v104 = Self(rawValue: 104)
	package static let v105 = Self(rawValue: 105)
	package static let v106 = Self(rawValue: 106)
	package static let v107 = Self(rawValue: 107)
	package static let v108 = Self(rawValue: 108)
	package static let v109 = Self(rawValue: 109)
	package static let v110 = Self(rawValue: 110)
	package static let v111 = Self(rawValue: 111)
	package static let v112 = Self(rawValue: 112)
	package static let v113 = Self(rawValue: 113)
	package static let v114 = Self(rawValue: 114)
	package static let v115 = Self(rawValue: 115)
	package static let v116 = Self(rawValue: 116)
	package static let v117 = Self(rawValue: 117)
	package static let v118 = Self(rawValue: 118)
	package static let v119 = Self(rawValue: 119)
	package static let v120 = Self(rawValue: 120)
	package static let v121 = Self(rawValue: 121)
	package static let v122 = Self(rawValue: 122)
	package static let v123 = Self(rawValue: 123)
	package static let v124 = Self(rawValue: 124)
	package static let v125 = Self(rawValue: 125)
	package static let v126 = Self(rawValue: 126)
	package static let v127 = Self(rawValue: 127)
	package static let v128 = Self(rawValue: 128)
	package static let v129 = Self(rawValue: 129)
	package static let v130 = Self(rawValue: 130)
	package static let v131 = Self(rawValue: 131)
	package static let v132 = Self(rawValue: 132)
	package static let v133 = Self(rawValue: 133)
	package static let v134 = Self(rawValue: 134)
	package static let v135 = Self(rawValue: 135)
	package static let v136 = Self(rawValue: 136)
	package static let v137 = Self(rawValue: 137)
	package static let v138 = Self(rawValue: 138)
	package static let v139 = Self(rawValue: 139)
	package static let v140 = Self(rawValue: 140)
	package static let v141 = Self(rawValue: 141)
	package static let v142 = Self(rawValue: 142)
	package static let v143 = Self(rawValue: 143)
	package static let v144 = Self(rawValue: 144)
	package static let v145 = Self(rawValue: 145)
	package static let v146 = Self(rawValue: 146)
	package static let v147 = Self(rawValue: 147)
	package static let v148 = Self(rawValue: 148)
	package static let v149 = Self(rawValue: 149)
	package static let v150 = Self(rawValue: 150)
	package static let v151 = Self(rawValue: 151)
	package static let v152 = Self(rawValue: 152)

	/// Go's version 152: the client supports tailscale/wireguard-go's hybrid
	/// post-quantum handshake, and Go v1.106 and later select it toward peers
	/// reporting this version or later.
	package static let hybridHandshakes = Self.v152

	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.rawValue < rhs.rawValue
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		let value = try decoder.deserializeNil() ? 0 : CheckedJSONInteger<Int64>.decodeValue(from: decoder)
		return Self(rawValue: value)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(rawValue)
	}
}
