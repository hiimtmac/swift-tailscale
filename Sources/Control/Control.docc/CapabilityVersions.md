# Capability versions

The version this node reports to control, and what each version since the last one requires of it.

## Overview

A Tailscale client sends one integer, its capability version, in every registration and map request and in the control Noise handshake. Control and peers read it as a promise: the client implements, or safely ignores, every behavior that versions up to that number introduced. Go's `tailcfg.CapabilityVersion` documents each step. Control may start relying on a behavior once a client reports its version, and peers select per-peer behavior from the version in each map entry, as Go v1.106 does for hybrid handshakes at 152.

The project policy is to advertise the version of the latest reviewed Go release. Each upstream review that moves the Go reference also records here, for every new version, whether it is implemented, does not apply to this library, or is safe to ignore. ``CapabilityVersion/current`` changes only with that record, and the node and the browser share it.

## Versions 131 to 152

Reviewed against Go v1.106.3 on 2026-12-03.

| Version | Go behavior | Disposition |
| --- | --- | --- |
| 131 | Respects `NodeAttrDefaultAutoUpdate` | Not applicable: no client auto-update |
| 132 | Respects `NodeAttrDisableHostsFileUpdates` | Not applicable: no hosts file |
| 133 | `NodeAttrForceRegisterMagicDNSIPv4Only`; registers MagicDNS IPv6 with the OS | Not applicable: MagicDNS is in-process, with no OS registration |
| 134 | `NodeAttrDisableAndroidBindToActiveNetwork` | Not applicable: Android binding is the application's |
| 135 | Understands `NodeAttrCacheNetworkMaps` | Safe to ignore: it permits caching, which this node does not do |
| 136 | `NodeAttrDisableLinuxCGNATDropRule` | Not applicable: no kernel router |
| 137 | Handles 429 from `/machine/register` | Implemented: ``ControlRetryAfter`` |
| 138 | Handles c2n `/debug/tka` | Not applicable: no Tailnet Lock; c2n requests are served (<doc:/documentation/ControlNative/ControlRequests>) and this path answers 400 |
| 139 | Understands `NodeAttrEmitRuntimeMetrics` | Not applicable: no metrics upload |
| 140 | `NodeAttrDisableUDPGRO`, `NodeAttrDisableUDPGSO` and the TUN offload attributes | Implemented for UDP (U6, <doc:/documentation/TunnelIO/UDPSocketDriver>); the TUN attributes do not apply |
| 141 | Understands `NodeAttrNeverGSOEqualTail` | Implemented (U6) |
| 142 | Handles c2n `/remoteapi/localapi/*` | Not applicable: no LocalAPI; the path answers 400 |
| 143 | Ignores conn25 attributes unless enabled locally | Implemented: conn25 is not supported, so its attributes are ignored |
| 144 | Sends `TSMPDiscoKeyAdvertisement` around WireGuard handshakes | Implemented (DX6, <doc:/documentation/DataplaneNative/AuthenticatedDisco>) |
| 145 | Understands `NodeAttrScopeQuad100OnMacOS` | Not applicable: no OS DNS configuration |
| 146 | Understands `NodeAttrConnReject`; c2n `/debug/rejects` | Not applicable: no rejection diagnostics; the path answers 400 |
| 147 | Handles 429 and 503 with Retry-After from `/machine/` endpoints | Implemented: ``ControlRetryAfter`` |
| 148 | Understands `Node.StableTailnetID` | Safe to ignore: the field is decoded as unknown |
| 149 | Sentinel asking control to enable `NodeAttrCacheNetworkMaps` | Safe to ignore, as 135 |
| 150 | Handles `"mode": "magicip"` app connectors as conn25 | Not applicable: no app connectors |
| 151 | Understands `nodecap.LogUploadAuth` | Not applicable: no log upload |
| 152 | Supports hybrid post-quantum handshakes | Implemented (W10, <doc:/documentation/Tunnel/HybridHandshake>) |

TSMP pings (DX7) predate this range: `tailscale ping --tsmp` was unanswered before and is now answered.

## Topics

- ``CapabilityVersion``
- ``NodeCapability``
