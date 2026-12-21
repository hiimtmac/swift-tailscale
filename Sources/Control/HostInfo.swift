// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct HostInfo: ControlRecord, Equatable, Sendable {
	package var ipnVersion: String = ""
	package var frontendLogId: String = ""
	package var backendLogId: String = ""
	package var os: String = ""
	package var osVersion: String = ""
	package var container: Bool? = nil
	package var env: String = ""
	package var distro: String = ""
	package var distroVersion: String = ""
	package var distroCodeName: String = ""
	package var app: String = ""
	package var desktop: Bool? = nil
	package var packageName: String = ""
	package var deviceModel: String = ""
	package var pushDeviceToken: String = ""
	package var hostname: String = ""
	package var shieldsUp: Bool = false
	package var shareeNode: Bool = false
	package var noLogsNoSupport: Bool = false
	package var wireIngress: Bool = false
	package var ingressEnabled: Bool = false
	package var allowsUpdate: Bool = false
	package var machine: String = ""
	package var goArch: String = ""
	package var goArchVar: String = ""
	package var goVersion: String = ""
	package var routableIps: [IPPrefixText]? = nil
	package var requestTags: [String]? = nil
	package var wolMacs: [String]? = nil
	package var services: [Service]? = nil
	package var netInfo: NetInfo? = nil
	package var sshHostKeys: [String]? = nil
	package var cloud: String = ""
	package var userspace: Bool? = nil
	package var userspaceRouter: Bool? = nil
	package var appConnector: Bool? = nil
	package var servicesHash: String = ""
	package var exitNodeId: String = ""
	package var location: Location? = nil
	package var tpm: TPMInfo? = nil
	package var stateEncrypted: Bool? = nil

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case ipnVersion = "ipnversion"
		case frontendLogId = "frontendlogid"
		case backendLogId = "backendlogid"
		case os = "os"
		case osVersion = "osversion"
		case container = "container"
		case env = "env"
		case distro = "distro"
		case distroVersion = "distroversion"
		case distroCodeName = "distrocodename"
		case app = "app"
		case desktop = "desktop"
		case packageName = "package"
		case deviceModel = "devicemodel"
		case pushDeviceToken = "pushdevicetoken"
		case hostname = "hostname"
		case shieldsUp = "shieldsup"
		case shareeNode = "shareenode"
		case noLogsNoSupport = "nologsnosupport"
		case wireIngress = "wireingress"
		case ingressEnabled = "ingressenabled"
		case allowsUpdate = "allowsupdate"
		case machine = "machine"
		case goArch = "goarch"
		case goArchVar = "goarchvar"
		case goVersion = "goversion"
		case routableIps = "routableips"
		case requestTags = "requesttags"
		case wolMacs = "wolmacs"
		case services = "services"
		case netInfo = "netinfo"
		case sshHostKeys = "sshhostkeys"
		case cloud = "cloud"
		case userspace = "userspace"
		case userspaceRouter = "userspacerouter"
		case appConnector = "appconnector"
		case servicesHash = "serviceshash"
		case exitNodeId = "exitnodeid"
		case location = "location"
		case tpm = "tpm"
		case stateEncrypted = "stateencrypted"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}

	package static var decodingDefault: Self {
		Self()
	}

	package mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .ipnVersion:
			try ipnVersion.decodeField(default: "", from: decoder, context: &context)
		case .frontendLogId:
			try frontendLogId.decodeField(default: "", from: decoder, context: &context)
		case .backendLogId:
			try backendLogId.decodeField(default: "", from: decoder, context: &context)
		case .os:
			try os.decodeField(default: "", from: decoder, context: &context)
		case .osVersion:
			try osVersion.decodeField(default: "", from: decoder, context: &context)
		case .container:
			try container.merge(from: decoder, context: &context)
		case .env:
			try env.decodeField(default: "", from: decoder, context: &context)
		case .distro:
			try distro.decodeField(default: "", from: decoder, context: &context)
		case .distroVersion:
			try distroVersion.decodeField(default: "", from: decoder, context: &context)
		case .distroCodeName:
			try distroCodeName.decodeField(default: "", from: decoder, context: &context)
		case .app:
			try app.decodeField(default: "", from: decoder, context: &context)
		case .desktop:
			try desktop.merge(from: decoder, context: &context)
		case .packageName:
			try packageName.decodeField(default: "", from: decoder, context: &context)
		case .deviceModel:
			try deviceModel.decodeField(default: "", from: decoder, context: &context)
		case .pushDeviceToken:
			try pushDeviceToken.decodeField(default: "", from: decoder, context: &context)
		case .hostname:
			try hostname.decodeField(default: "", from: decoder, context: &context)
		case .shieldsUp:
			try shieldsUp.decodeField(default: false, from: decoder, context: &context)
		case .shareeNode:
			try shareeNode.decodeField(default: false, from: decoder, context: &context)
		case .noLogsNoSupport:
			try noLogsNoSupport.decodeField(default: false, from: decoder, context: &context)
		case .wireIngress:
			try wireIngress.decodeField(default: false, from: decoder, context: &context)
		case .ingressEnabled:
			try ingressEnabled.decodeField(default: false, from: decoder, context: &context)
		case .allowsUpdate:
			try allowsUpdate.decodeField(default: false, from: decoder, context: &context)
		case .machine:
			try machine.decodeField(default: "", from: decoder, context: &context)
		case .goArch:
			try goArch.decodeField(default: "", from: decoder, context: &context)
		case .goArchVar:
			try goArchVar.decodeField(default: "", from: decoder, context: &context)
		case .goVersion:
			try goVersion.decodeField(default: "", from: decoder, context: &context)
		case .routableIps:
			try routableIps.merge(from: decoder, context: &context)
		case .requestTags:
			try requestTags.merge(from: decoder, context: &context)
		case .wolMacs:
			try wolMacs.merge(from: decoder, context: &context)
		case .services:
			try services.merge(from: decoder, context: &context)
		case .netInfo:
			try netInfo.merge(from: decoder, context: &context)
		case .sshHostKeys:
			try sshHostKeys.merge(from: decoder, context: &context)
		case .cloud:
			try cloud.decodeField(default: "", from: decoder, context: &context)
		case .userspace:
			try userspace.merge(from: decoder, context: &context)
		case .userspaceRouter:
			try userspaceRouter.merge(from: decoder, context: &context)
		case .appConnector:
			try appConnector.merge(from: decoder, context: &context)
		case .servicesHash:
			try servicesHash.decodeField(default: "", from: decoder, context: &context)
		case .exitNodeId:
			try exitNodeId.decodeField(default: "", from: decoder, context: &context)
		case .location:
			try location.merge(from: decoder, context: &context)
		case .tpm:
			try tpm.merge(from: decoder, context: &context)
		case .stateEncrypted:
			try stateEncrypted.merge(from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		if !ipnVersion.isEmpty {
			try c.field("IPNVersion", ipnVersion, ordinal: &ordinal, context: &context)
		}
		if !frontendLogId.isEmpty {
			try c.field("FrontendLogID", frontendLogId, ordinal: &ordinal, context: &context)
		}
		if !backendLogId.isEmpty {
			try c.field("BackendLogID", backendLogId, ordinal: &ordinal, context: &context)
		}
		if !os.isEmpty { try c.field("OS", os, ordinal: &ordinal, context: &context) }
		if !osVersion.isEmpty {
			try c.field("OSVersion", osVersion, ordinal: &ordinal, context: &context)
		}
		try c.optional("Container", container, ordinal: &ordinal, context: &context)
		if !env.isEmpty { try c.field("Env", env, ordinal: &ordinal, context: &context) }
		if !distro.isEmpty { try c.field("Distro", distro, ordinal: &ordinal, context: &context) }
		if !distroVersion.isEmpty {
			try c.field("DistroVersion", distroVersion, ordinal: &ordinal, context: &context)
		}
		if !distroCodeName.isEmpty {
			try c.field("DistroCodeName", distroCodeName, ordinal: &ordinal, context: &context)
		}
		if !app.isEmpty { try c.field("App", app, ordinal: &ordinal, context: &context) }
		try c.optional("Desktop", desktop, ordinal: &ordinal, context: &context)
		if !packageName.isEmpty {
			try c.field("Package", packageName, ordinal: &ordinal, context: &context)
		}
		if !deviceModel.isEmpty {
			try c.field("DeviceModel", deviceModel, ordinal: &ordinal, context: &context)
		}
		if !pushDeviceToken.isEmpty {
			try c.field("PushDeviceToken", pushDeviceToken, ordinal: &ordinal, context: &context)
		}
		if !hostname.isEmpty { try c.field("Hostname", hostname, ordinal: &ordinal, context: &context) }
		if shieldsUp { try c.field("ShieldsUp", shieldsUp, ordinal: &ordinal, context: &context) }
		if shareeNode { try c.field("ShareeNode", shareeNode, ordinal: &ordinal, context: &context) }
		if noLogsNoSupport {
			try c.field("NoLogsNoSupport", noLogsNoSupport, ordinal: &ordinal, context: &context)
		}
		if wireIngress { try c.field("WireIngress", wireIngress, ordinal: &ordinal, context: &context) }
		if ingressEnabled {
			try c.field("IngressEnabled", ingressEnabled, ordinal: &ordinal, context: &context)
		}
		if allowsUpdate {
			try c.field("AllowsUpdate", allowsUpdate, ordinal: &ordinal, context: &context)
		}
		if !machine.isEmpty { try c.field("Machine", machine, ordinal: &ordinal, context: &context) }
		if !goArch.isEmpty { try c.field("GoArch", goArch, ordinal: &ordinal, context: &context) }
		if !goArchVar.isEmpty {
			try c.field("GoArchVar", goArchVar, ordinal: &ordinal, context: &context)
		}
		if !goVersion.isEmpty {
			try c.field("GoVersion", goVersion, ordinal: &ordinal, context: &context)
		}
		try c.optional("RoutableIPs", routableIps, ordinal: &ordinal, context: &context)
		try c.optional("RequestTags", requestTags, ordinal: &ordinal, context: &context)
		try c.optional("WoLMACs", wolMacs, ordinal: &ordinal, context: &context)
		try c.optional("Services", services, ordinal: &ordinal, context: &context)
		try c.optional("NetInfo", netInfo, ordinal: &ordinal, context: &context)
		try c.optional("sshHostKeys", sshHostKeys, ordinal: &ordinal, context: &context)
		if !cloud.isEmpty { try c.field("Cloud", cloud, ordinal: &ordinal, context: &context) }
		try c.optional("Userspace", userspace, ordinal: &ordinal, context: &context)
		try c.optional("UserspaceRouter", userspaceRouter, ordinal: &ordinal, context: &context)
		try c.optional("AppConnector", appConnector, ordinal: &ordinal, context: &context)
		if !servicesHash.isEmpty {
			try c.field("ServicesHash", servicesHash, ordinal: &ordinal, context: &context)
		}
		if !exitNodeId.isEmpty {
			try c.field("ExitNodeID", exitNodeId, ordinal: &ordinal, context: &context)
		}
		try c.optional("Location", location, ordinal: &ordinal, context: &context)
		try c.optional("TPM", tpm, ordinal: &ordinal, context: &context)
		try c.optional("StateEncrypted", stateEncrypted, ordinal: &ordinal, context: &context)
	}
}
