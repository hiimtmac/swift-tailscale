// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.
package import Keys
package import Serialization
package import SerializationJSON

package struct MapRequest: ControlValue, Sendable {
	package var version: CapabilityVersion = .current
	package var compress: String = ""
	package var keepAlive: Bool = false
	package var nodeKey: NodePublicKey = .init(bytes: InlineArray(repeating: 0))
	package var discoKey: DiscoPublicKey = .init(bytes: InlineArray(repeating: 0))
	package var hardwareAttestationKey: HardwareAttestationPublicKey? = nil
	package var hardwareAttestationKeySignature: JSONBytes? = nil
	package var hardwareAttestationKeySignatureTimestamp: ControlTimestamp? = nil
	package var stream: Bool = false
	package var hostInfo: HostInfo? = nil
	package var mapSessionHandle: String = ""
	package var mapSessionSeq: Int64 = 0
	package var endpoints: [Endpoint] = []
	package var tkaHead: String = ""
	package var readOnly: Bool = false
	package var omitPeers: Bool = false
	package var debugFlags: [String] = []
	package var connectionHandleForTest: String = ""

	package init() {}

	private enum Field: String, CaseIterable, ControlRecordField {
		case version = "version"
		case compress = "compress"
		case keepAlive = "keepalive"
		case nodeKey = "nodekey"
		case discoKey = "discokey"
		case hardwareAttestationKey = "hardwareattestationkey"
		case hardwareAttestationKeySignature = "hardwareattestationkeysignature"
		case hardwareAttestationKeySignatureTimestamp = "hardwareattestationkeysignaturetimestamp"
		case stream = "stream"
		case hostInfo = "hostinfo"
		case mapSessionHandle = "mapsessionhandle"
		case mapSessionSeq = "mapsessionseq"
		case addresses = "endpoints"
		case types = "endpointtypes"
		case tkaHead = "tkahead"
		case readOnly = "readonly"
		case omitPeers = "omitpeers"
		case debugFlags = "debugflags"
		case connectionHandleForTest = "connectionhandlefortest"
		case unknown = ""
		static let knownFields = Self.allCases
		static let fieldIndex = ControlFieldIndex(knownFields)
	}
	package static var ignoresFieldNull: Bool { true }

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		var result = Self()
		result.version = CapabilityVersion(rawValue: 0)
		if try decoder.deserializeNil() { return result }
		// Go decodes these two arrays independently, including duplicate/null resets,
		// and combines them only after all fields have been processed.
		var addresses: [SocketAddressText] = []
		var types: [EndpointType] = []
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var field = Field.unknown
			var ordinal = 0
			try object.deserializeEachField { key throws(DeserializationError) in
				field = try key.deserialize(Field.self)
			} andValue: { (value: consuming _) throws(DeserializationError) in
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				switch field {
				case .version:
					try result.version.decodeField(
						default: CapabilityVersion(rawValue: 0),
						from: value,
						context: &context
					)
				case .compress:
					try result.compress.decodeField(default: "", from: value, context: &context)
				case .keepAlive:
					try result.keepAlive.decodeField(default: false, from: value, context: &context)
				case .nodeKey:
					try result.nodeKey.decodeField(
						default: NodePublicKey(bytes: InlineArray(repeating: 0)),
						from: value,
						context: &context
					)
				case .discoKey:
					try result.discoKey.decodeField(
						default: DiscoPublicKey(bytes: InlineArray(repeating: 0)),
						from: value,
						context: &context
					)
				case .hardwareAttestationKey:
					try result.hardwareAttestationKey.merge(from: value, context: &context)
				case .hardwareAttestationKeySignature:
					try result.hardwareAttestationKeySignature.merge(from: value, context: &context)
				case .hardwareAttestationKeySignatureTimestamp:
					try result.hardwareAttestationKeySignatureTimestamp.merge(from: value, context: &context)
				case .stream:
					try result.stream.decodeField(default: false, from: value, context: &context)
				case .hostInfo:
					try result.hostInfo.merge(from: value, context: &context)
				case .mapSessionHandle:
					try result.mapSessionHandle.decodeField(default: "", from: value, context: &context)
				case .mapSessionSeq:
					try result.mapSessionSeq.decodeField(default: 0, from: value, context: &context)
				case .addresses:
					try addresses.decodeField(default: [], from: value, context: &context)
				case .types:
					try types.decodeField(default: [], from: value, context: &context)
				case .tkaHead:
					try result.tkaHead.decodeField(default: "", from: value, context: &context)
				case .readOnly:
					try result.readOnly.decodeField(default: false, from: value, context: &context)
				case .omitPeers:
					try result.omitPeers.decodeField(default: false, from: value, context: &context)
				case .debugFlags:
					try result.debugFlags.decodeField(default: [], from: value, context: &context)
				case .connectionHandleForTest:
					try result.connectionHandleForTest.decodeField(default: "", from: value, context: &context)
				case .unknown: _ = try value.deserialize(JSONIgnoredValue.self)
				}
			}
		}
		result.endpoints = addresses.enumerated().map {
			Endpoint(address: $0.element, type: $0.offset < types.count ? types[$0.offset] : .unknown)
		}
		return result
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serializeDictionary { c throws(SerializationError) in
			var ordinal = 0
			try c.field("Version", version, ordinal: &ordinal, context: &context)
			try c.field("Compress", compress, ordinal: &ordinal, context: &context)
			try c.field("KeepAlive", keepAlive, ordinal: &ordinal, context: &context)
			try c.field("NodeKey", nodeKey, ordinal: &ordinal, context: &context)
			try c.field("DiscoKey", discoKey, ordinal: &ordinal, context: &context)
			try c.optional(
				"HardwareAttestationKey",
				hardwareAttestationKey,
				ordinal: &ordinal,
				context: &context
			)
			try c.optional(
				"HardwareAttestationKeySignature",
				hardwareAttestationKeySignature,
				ordinal: &ordinal,
				context: &context
			)
			try c.optional(
				"HardwareAttestationKeySignatureTimestamp",
				hardwareAttestationKeySignatureTimestamp,
				ordinal: &ordinal,
				context: &context
			)
			try c.field("Stream", stream, ordinal: &ordinal, context: &context)
			try c.field("Hostinfo", hostInfo, ordinal: &ordinal, context: &context)
			if !mapSessionHandle.isEmpty {
				try c.field("MapSessionHandle", mapSessionHandle, ordinal: &ordinal, context: &context)
			}
			if mapSessionSeq != 0 {
				try c.field("MapSessionSeq", mapSessionSeq, ordinal: &ordinal, context: &context)
			}
			if !endpoints.isEmpty {
				try c.field("Endpoints", endpoints.map(\.address), ordinal: &ordinal, context: &context)
				try c.field(
					"EndpointTypes",
					endpoints.map(\.type),
					ordinal: &ordinal,
					context: &context
				)
			}
			if !tkaHead.isEmpty { try c.field("TKAHead", tkaHead, ordinal: &ordinal, context: &context) }
			if readOnly { try c.field("ReadOnly", readOnly, ordinal: &ordinal, context: &context) }
			if omitPeers { try c.field("OmitPeers", omitPeers, ordinal: &ordinal, context: &context) }
			if !debugFlags.isEmpty {
				try c.field("DebugFlags", debugFlags, ordinal: &ordinal, context: &context)
			}
			if !connectionHandleForTest.isEmpty {
				try c.field(
					"ConnectionHandleForTest",
					connectionHandleForTest,
					ordinal: &ordinal,
					context: &context
				)
			}
		}
	}
}

extension MapRequest {
	/// DERP measurements replace only the NetInfo DERP fields, creating the
	/// Hostinfo and NetInfo containers when absent.
	package mutating func setDERP(
		preferred: Int,
		latencies: [String: Double]?
	) {
		var host = hostInfo ?? HostInfo()
		var net = host.netInfo ?? NetInfo()
		net.preferredDerp = preferred
		net.derpLatency = latencies
		host.netInfo = net
		hostInfo = host
	}
}
