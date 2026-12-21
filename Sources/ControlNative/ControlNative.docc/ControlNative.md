# ``ControlNative``

Native control-plane connections: TS2021 over NIO, registration, authorization, map polling, reconnects and persistent identity.

## Topics

### Connections

- <doc:ConnectingAndRegistering>
- <doc:AuthorizationOutcomes>
- ``ControlAuthorization``
- ``AuthResponse``

### Proxies

- <doc:Proxies>

### Map stream

- <doc:MapPolling>
- ``ControlMapPolling``

### Lifecycle

- <doc:ReconnectLifecycle>
- <doc:NodeKeyExpiry>
- <doc:ControlRequests>
- ``ControlLifecycle``
- ``ControlLifecycleUpdate``
- ``ControlLifecycleError``
- ``ConnectionMetrics``

### Identity and configuration

- <doc:IdentityAndConfiguration>
- ``NodeConfiguration``
- ``KeyFile``
- ``KeyFileError``
- ``ConfigurationURL``
