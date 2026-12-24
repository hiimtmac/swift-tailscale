#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

# Release builds use one scratch directory per package (scripts/validation-swift.py).
validation_scratch="$(python3 scripts/validation_cache.py packages build --configuration release)/$(basename "$PWD")"
output=.build/key-erasure-check
mkdir -p "$output"
scripts/validation-swift.py build --package-path . ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} -c release
bin="$(scripts/validation-swift.py build --package-path . ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} -c release --show-bin-path)"
# Native SwiftPM keeps Swift modules in Modules; adding the whole binary folder
# also exposes dependency ICU module maps that collide with the toolchain ICU.
settings=(
  -swift-version 6 -strict-concurrency=complete -strict-memory-safety
  -enable-experimental-feature Lifetimes
  -enable-upcoming-feature ExistentialAny
  -enable-upcoming-feature InternalImportsByDefault
  -enable-upcoming-feature MemberImportVisibility
  -enable-upcoming-feature ImmutableWeakCaptures
  -enable-upcoming-feature NonisolatedNonsendingByDefault
  -enable-upcoming-feature InferIsolatedConformances
  -package-name "$(basename "$PWD" | tr '-' '_')" -I "$bin/Modules"
)

# Positive control: compile the actual production wrappers and a consuming caller.
# Crypto owns erasure now; this check must not keep testing the deleted C shim.
swiftc "${settings[@]}" -O -wmo -parse-as-library -module-name Keys \
  -emit-ir Sources/Keys/*.swift scripts/keys/DestructionProbe.swift -o "$output/Keys.ll"

if [[ "$(uname -s)" == Linux ]]; then
  python3 - "$bin" "$output" "$validation_scratch" <<'PY'
from pathlib import Path
import json, re, subprocess, sys

binary, output, scratch = map(Path, sys.argv[1:])
crypto = scratch / 'checkouts/swift-crypto'
pin = next(p for p in json.loads(Path('Package.resolved').read_text())['pins'] if p['identity'] == 'swift-crypto')
# Crypto 5.4.0 review: SecureBytes, DH and SymmetricKeys are unchanged since
# 5.2.0. Zeroization calls OPENSSL_cleanse by its unprefixed Swift name, and the
# BoringSSL update keeps mem.cc's cleanse, now with an unconditional barrier.
# Retain full-capacity cleanup and every compiled check.
assert pin['state']['revision'] == 'df01f95c89b1e93435419ed15ffd51c9d98293db', 'review cleanup evidence when updating Crypto'
secure = (crypto/'Sources/Crypto/Util/SecureBytes.swift').read_text()
shared = (crypto/'Sources/Crypto/Key Agreement/DH.swift').read_text()
symmetric = (crypto/'Sources/Crypto/Keys/Symmetric/SymmetricKeys.swift').read_text()
assert 'var ss: SecureBytes' in shared
assert 'let sb: SecureBytes' in symmetric
wrapper = Path('Sources/Keys/SharedSecret.swift').read_text()
assert 'private let storage: Storage' in wrapper
storage = re.search(r'private enum Storage: Sendable \{([^}]+)\}', wrapper, re.S)
assert storage, 'review shared-secret storage before changing ownership checks'
# The native case still owns Crypto's SecureBytes-backed secret. The low-order
# compatibility case is a payload-free marker, so it has no secret to erase.
cases = re.sub(r'\s+', '', re.sub(r'//[^\n]*', '', storage[1]))
# `Crypto::SharedSecret` is the module-selector spelling of the same type.
assert cases in {'casenative(Crypto.SharedSecret)caselowOrder', 'casenative(Crypto::SharedSecret)caselowOrder'}, \
    'review new secret-storage alternatives'
assert 'self.storage = .native(storage)' in wrapper
assert 'private let key: SymmetricKey' in Path('Sources/CryptoPrimitives/ChaCha20Poly1305.swift').read_text()
assert 'let bytesToClear = self.header.capacity' in secure
assert 'memset_s(elementsPtr, bytesToClear, 0, bytesToClear)' in secure
zero = (crypto/'Sources/Crypto/Util/BoringSSL/Zeroization_boring.swift').read_text()
assert 'OPENSSL_cleanse(s, smax)' in zero
mem = (crypto/'Sources/CCryptoBoringSSL/crypto/mem.cc').read_text()
assert '__asm__ __volatile__("" : : "r"(ptr) : "memory")' in mem

# Inspect compiled dependency code, not freed memory. These compiler-specific
# checks intentionally require review if the optimizer changes their shape.
backing_object = binary / 'Crypto.build/SecureBytes.swift.o'
assert backing_object.is_file(), 'native Crypto SecureBytes object not found'
backing = subprocess.check_output(['llvm-objdump', '-dr', '--disassemble-symbols=$s6Crypto11SecureBytesV7BackingCfD', str(backing_object)], text=True)
assert 'CCryptoBoringSSL_OPENSSL_cleanse' in backing
assert backing.index('CCryptoBoringSSL_OPENSSL_cleanse') < backing.index('swift_deallocClassInstance')
(output/'CryptoBacking.asm').write_text(backing)
objects = list(binary.glob('CCryptoBoringSSL.build/crypto/mem.cc.o'))
assert len(objects) == 1, 'expected one optimized BoringSSL memory object'
cleanse = subprocess.check_output(['llvm-objdump', '-dr', '--disassemble-symbols=CCryptoBoringSSL_OPENSSL_cleanse', str(objects[0])], text=True)
assert re.search(r'\bmemset\b', cleanse), 'retained cleanup store/call needs review'
(output/'CryptoCleanse.asm').write_text(cleanse)
print('Crypto final-owner cleanup: full-capacity source invariant, retained cleanse before deallocation, retained memset.')
PY
else
  echo 'CryptoKit owns platform cleanup; Linux BoringSSL object evidence is not applicable on this host.'
fi

cat > "$output/WrongPurpose.swift" <<'SWIFT'
func wrongPurpose(_ node: consuming NodePrivateKey) -> MachinePrivateKey {
	node
}
SWIFT
cat > "$output/CopySecret.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copySecret(_ key: consuming NodePrivateKey) {
	requiresCopy(key)
}
SWIFT
cat > "$output/EscapeBytes.swift" <<'SWIFT'
@_lifetime(immortal)
func escapeBytes() throws(KeyImportError) -> Span<UInt8> {
	let key = try NodePrivateKey(bytes: InlineArray(repeating: 1))
	return key.withBytes { $0 }
}
SWIFT
cat > "$output/WrongAlgorithm.swift" <<'SWIFT'
func wrongAlgorithm(_ key: borrowing PrivateKey<NetworkLock>) {}
SWIFT
cat > "$output/NetworkLockLength.swift" <<'SWIFT'
func wrongLength() throws(KeyImportError) -> NetworkLockPrivateKey {
	try NetworkLockPrivateKey(bytes: InlineArray<32, UInt8>(repeating: 0))
}
SWIFT
cat > "$output/CopySharedSecret.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copySecret(_ secret: consuming SharedSecret) {
	requiresCopy(secret)
}
SWIFT
cat > "$output/CopyNodeState.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copyState(_ state: consuming NodeState) {
	requiresCopy(state)
}
SWIFT
cat > "$output/WrongPeerPurpose.swift" <<'SWIFT'
func wrongPeer(
	_ key: borrowing NodePrivateKey,
	peer: MachinePublicKey
) throws(KeyAgreementError) {
	_ = try key.sharedSecret(with: peer)
}
SWIFT
cat > "$output/EscapeSharedSecret.swift" <<'SWIFT'
@_lifetime(immortal)
func escape(_ secret: borrowing SharedSecret) -> Span<UInt8> {
	secret.withBytes { $0 }
}
SWIFT
cat > "$output/SerializePrivate.swift" <<'SWIFT'
#if canImport(FoundationEssentials)
	import FoundationEssentials
#else
	import Foundation
#endif

func serialize(_ key: borrowing NodePrivateKey) {
	_ = try? JSONEncoder().encode(key)
}
SWIFT
cat > "$output/SerializePersistState.swift" <<'SWIFT'
#if canImport(FoundationEssentials)
	import FoundationEssentials
#else
	import Foundation
#endif

func serialize(_ state: borrowing PersistState) {
	_ = try? JSONEncoder().encode(state)
}
SWIFT
for probe in WrongPurpose CopySecret EscapeBytes WrongAlgorithm NetworkLockLength CopySharedSecret CopyNodeState WrongPeerPurpose EscapeSharedSecret SerializePrivate SerializePersistState; do
  if swiftc "${settings[@]}" -c -wmo -parse-as-library Sources/Keys/*.swift \
      "$output/$probe.swift" -o "$output/$probe.o" > "$output/$probe.log" 2>&1; then
    echo "Unexpectedly accepted $probe" >&2
    exit 1
  fi
done
rg -q 'cannot convert return expression' "$output/WrongPurpose.log"
rg -q 'requires that .* conform to .Copyable' "$output/CopySecret.log"
rg -q 'requires that .* conform to .Escapable' "$output/EscapeBytes.log"
rg -q 'does not conform to protocol .KeyAgreementPurpose' "$output/WrongAlgorithm.log"
rg -q '(cannot convert value|requires the types)' "$output/NetworkLockLength.log"
rg -q 'requires that .* conform to .Copyable' "$output/CopySharedSecret.log"
rg -q 'requires that .* conform to .Copyable' "$output/CopyNodeState.log"
rg -q 'cannot convert value' "$output/WrongPeerPurpose.log"
rg -q 'requires that .* conform to .Escapable' "$output/EscapeSharedSecret.log"
rg -q 'requires that .* conform to .Encodable' "$output/SerializePrivate.log"
rg -q 'requires that .* conform to .Encodable' "$output/SerializePersistState.log"
echo 'Ownership checks: purpose, algorithm, byte count, implicit copying, escaping spans, and implicit private-key/state serialization rejected.'
