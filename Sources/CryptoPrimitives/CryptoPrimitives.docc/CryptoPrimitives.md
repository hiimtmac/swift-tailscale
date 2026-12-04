# ``CryptoPrimitives``

The fixed hash, MAC, key-derivation and cipher constructions that Noise, WireGuard, DERP and Disco need beyond swift-crypto.

## Topics

### Hashing and key derivation

- <doc:BLAKE2sFamily>
- ``Blake2s256``
- ``HMACBlake2s256``
- ``HKDFBlake2s256``
- ``Blake2s128MAC``

### Authenticated encryption

- <doc:ChaChaPolyAdapter>
- ``ChaCha20Poly1305``
- ``XChaCha20Poly1305``
- ``AEADError``

### NaCl boxes

- <doc:NaClBoxes>
- ``SalsaBox``
- ``XSalsa20Poly1305``
