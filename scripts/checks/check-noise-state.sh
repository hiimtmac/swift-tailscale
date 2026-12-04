#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# Release builds use one scratch directory per package (scripts/validation-swift.py).
validation_scratch="$(python3 scripts/validation_cache.py packages build --configuration release)/$(basename "$PWD")"
output=.build/noise-state-check
mkdir -p "$output"
bin="$(scripts/validation-swift.py build ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} -c release --show-bin-path)"
# Swift 6.4 native SwiftPM identifies local packages by checkout directory.
package_identity="$(basename "$PWD" | tr '-' '_')"
settings=(
  -swift-version 6 -strict-concurrency=complete -strict-memory-safety
  -enable-experimental-feature Lifetimes
  -enable-upcoming-feature ExistentialAny
  -enable-upcoming-feature InternalImportsByDefault
  -enable-upcoming-feature MemberImportVisibility
  -enable-upcoming-feature ImmutableWeakCaptures
  -enable-upcoming-feature NonisolatedNonsendingByDefault
  -enable-upcoming-feature InferIsolatedConformances
  -I "$bin/Modules" -package-name "$package_identity" -module-name Noise -wmo -parse-as-library
)
# Noise exposes native NIO buffers; standalone swiftc needs their C module maps.
# Host-tool maps duplicate runtime module names in a native SwiftPM cache.
shopt -s nullglob
for map in "$bin"/C*.build/module.modulemap \
  "$validation_scratch"/out/Intermediates.noindex/GeneratedModuleMaps*/C*.modulemap \
  "$validation_scratch"/checkouts/{swift-atomics,swift-nio,swift-nio-ssl,swift-crypto,swift-system}/Sources/*/include/module.modulemap; do
  [[ "$map" == *-tool.build/* ]] && continue
  settings+=(-Xcc "-fmodule-map-file=$map")
done
cat > "$output/Valid.swift" <<'SWIFT'
import Keys
import CryptoPrimitives

func valid(
	_ state: consuming State,
	key: borrowing NodePrivateKey,
	peer: NodePublicKey,
	message: inout MutableSpan<UInt8>
) throws -> Session {
	var tag = InlineArray<16, UInt8>(repeating: 0)
	return try state.mixDH(privateKey: key, publicKey: peer)
		.seal(inPlace: &message, tag: &tag).finish(role: .initiator)
}

package func destroyState(_ state: consuming State) {}

package func destroyKeyedState(_ state: consuming StateWithAead) {}

package func destroySession(_ session: consuming Session) {}
SWIFT
swiftc "${settings[@]}" -O -emit-ir Sources/Noise/*.swift "$output/Valid.swift" -o "$output/Noise.ll"
cat > "$output/CopyState.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copyState(_ value: consuming State) {
	requiresCopy(value)
}
SWIFT
cat > "$output/CopyKeyed.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copyState(_ value: consuming StateWithAead) {
	requiresCopy(value)
}
SWIFT
cat > "$output/CopySession.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copyState(_ value: consuming Session) {
	requiresCopy(value)
}
SWIFT
cat > "$output/SealTwice.swift" <<'SWIFT'
import CryptoPrimitives

func twice(
	_ state: consuming StateWithAead,
	message: inout MutableSpan<UInt8>
) throws {
	var tag = InlineArray<16, UInt8>(repeating: 0)
	_ = try state.seal(inPlace: &message, tag: &tag)
	_ = try state.seal(inPlace: &message, tag: &tag)
}
SWIFT
cat > "$output/RetryConsumed.swift" <<'SWIFT'
import CryptoPrimitives

func retry(
	_ state: consuming StateWithAead,
	message: inout MutableSpan<UInt8>
) throws {
	let tag = InlineArray<16, UInt8>(repeating: 0)
	do { _ = try state.open(inPlace: &message, tag: tag) } catch {
		_ = try state.open(inPlace: &message, tag: tag)
	}
}
SWIFT
cat > "$output/EscapeStateBytes.swift" <<'SWIFT'
@_lifetime(immortal)
func escape(_ state: borrowing StateBytes) -> Span<UInt8> {
	state.withBytes { $0 }
}
SWIFT
cat > "$output/CopySent.swift" <<'SWIFT'
import Keys

func requiresCopy<T: Copyable>(_ value: T) {}

func copySent(_ value: consuming SentHandshake<Node>) {
	requiresCopy(value)
}
SWIFT
cat > "$output/CopyReceived.swift" <<'SWIFT'
import Keys

func requiresCopy<T: Copyable>(_ value: T) {}

func copyReceived(_ value: consuming ReceivedHandshake<Node>) {
	requiresCopy(value)
}
SWIFT
cat > "$output/RespondTwice.swift" <<'SWIFT'
import Keys

func twice(
	_ value: consuming ReceivedHandshake<Node>,
	output: inout MutableSpan<UInt8>
) throws {
	_ = try value.finish(output: &output)
	_ = try value.finish(output: &output)
}
SWIFT
cat > "$output/WrongHandshakePurpose.swift" <<'SWIFT'
import Keys

func wrong(
	_ value: inout SentHandshake<Node>,
	key: borrowing MachinePrivateKey,
	packet: Span<UInt8>
) throws {
	_ = try value.finish(packet: packet, staticKey: key)
}
SWIFT
cat > "$output/CopyControlCodec.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copyCodec(_ value: consuming ControlRecordCodec<ControlTx>) {
	requiresCopy(value)
}
SWIFT
cat > "$output/CopyControlHandshake.swift" <<'SWIFT'
func requiresCopy<T: Copyable>(_ value: T) {}

func copyHandshake(_ value: consuming ControlNoiseHandshake) {
	requiresCopy(value)
}
SWIFT
cat > "$output/FinishControlTwice.swift" <<'SWIFT'
import Keys

func twice(
	_ value: consuming ControlNoiseHandshake,
	response: Span<UInt8>,
	key: borrowing MachinePrivateKey
) throws {
	_ = try value.finish(response: response, machineKey: key)
	_ = try value.finish(response: response, machineKey: key)
}
SWIFT
cat > "$output/WrongControlDirection.swift" <<'SWIFT'
import NIOCore

func wrong(
	_ value: inout ControlRecordCodec<ControlRx>,
	output: inout ByteBuffer
) throws {
	try value.encode(Span(), into: &output)
}
SWIFT
for probe in CopyState CopyKeyed CopySession SealTwice RetryConsumed EscapeStateBytes CopySent CopyReceived RespondTwice WrongHandshakePurpose CopyControlCodec CopyControlHandshake FinishControlTwice WrongControlDirection; do
  if swiftc "${settings[@]}" -c Sources/Noise/*.swift "$output/$probe.swift" \
      -o "$output/$probe.o" > "$output/$probe.log" 2>&1; then
    echo "Unexpectedly accepted $probe" >&2
    exit 1
  fi
done
for probe in CopyState CopyKeyed CopySession CopySent CopyReceived CopyControlCodec CopyControlHandshake; do
  rg -q 'requires that .* conform to .Copyable' "$output/$probe.log"
done
rg -q 'consumed more than once' "$output/SealTwice.log"
rg -q 'consumed more than once' "$output/RetryConsumed.log"
rg -q 'consumed more than once' "$output/RespondTwice.log"
rg -q 'consumed more than once' "$output/FinishControlTwice.log"
rg -q 'cannot convert' "$output/WrongHandshakePurpose.log"
rg -q 'requires that .* conform to .Escapable' "$output/EscapeStateBytes.log"
python3 - "$output/Noise.ll" <<'PY'
from pathlib import Path
import re, sys
# Tie the actual stored fields to the SymmetricKey mapping and native cleanup
# inspected by check-key-erasure.sh. Fail closed if a storage change needs review.
state = Path('Sources/Noise/State.swift').read_text()
backing = Path('Sources/Noise/StateBytes.swift').read_text()
keyed = Path('Sources/Noise/StateWithAead.swift').read_text()
session = Path('Sources/Noise/Session.swift').read_text()
assert 'private var hash: StateBytes' in state
assert 'private var chainingKey: StateBytes' in state
assert 'private let storage: SymmetricKey' in backing
assert 'private var state: State' in keyed
assert 'private let aead: ChaCha20Poly1305' in keyed
assert 'package let initiatorToResponder: ChaCha20Poly1305' in session
assert 'package let responderToInitiator: ChaCha20Poly1305' in session
ir = Path(sys.argv[1]).read_text()
if sys.platform.startswith('linux'):
    assert '%T5Noise10StateBytesV = type <{ %T6Crypto12SymmetricKeyV }>' in ir
    assert '%T6Crypto12SymmetricKeyV = type <{ %T6Crypto11SecureBytesV }>' in ir
    for name, releases in [('destroyState', 2), ('destroyKeyedState', 3), ('destroySession', 2)]:
        body = re.search(r'define[^\n]*' + name + r'[^\n]*\{(.*?)^}', ir, re.S | re.M)
        assert body, f'missing optimized {name} probe'
        assert body[1].count('@swift_release(') == releases, f'review {name} owner cleanup'
    print('Noise optimized destruction releases both state owners, all three keyed-state owners, and both session keys.')
else:
    print('Noise storage mappings checked; Linux optimized layout/release evidence does not validate CryptoKit.')
PY
rg -q "requires the types .*ControlRx.*ControlTx.* be equivalent" "$output/WrongControlDirection.log"

echo 'Noise ownership: key/state/TS2021 copies, repeated handshakes, escaping bytes and wrong-purpose/direction operations rejected.'
