# ``Control``

Portable control-plane models, Go wire rules, map framing and netmap state.

## Topics

### Messages

- <doc:ControlModels>
- ``ControlJSON``
- ``ControlValue``
- ``ControlRecord``
- ``RegisterRequest``
- ``RegisterResponse``
- ``MapRequest``
- ``MapResponse``
- ``Node``
- ``HostInfo``
- ``FilterRule``
- ``RawJSON``
- ``ControlTimestamp``
- <doc:CapabilityVersions>
- ``CapabilityVersion``
- ``NodeCapability``

### Addresses

- <doc:ControlAddresses>
- ``IPAddressText``
- ``IPPrefixText``
- ``SocketAddressText``
- ``IPRange``

### Map stream

- <doc:NetmapUpdates>
- ``MapFrameDecoder``
- ``NetmapState``
- ``NetmapSnapshot``
- ``MapPollingError``

### Connection building blocks

- ``ControlEndpoint``
- ``ControlRegistration``
- ``RegistrationConfiguration``
- ``RegistrationError``
- ``ControlEarlyPayload``
- ``ControlHandshakeHeader``
- ``ControlNoiseHandler``
