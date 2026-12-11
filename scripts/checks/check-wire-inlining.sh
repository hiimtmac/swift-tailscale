#!/usr/bin/env bash
# Diagnostic reproducer, not a correctness gate. Does not change package settings.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
output=.build/wire-inlining-check
mkdir -p "$output"
settings=(
  -swift-version 6 -strict-concurrency=complete -strict-memory-safety
  -enable-experimental-feature Lifetimes
  -enable-upcoming-feature ExistentialAny
  -enable-upcoming-feature InternalImportsByDefault
  -enable-upcoming-feature MemberImportVisibility
  -enable-upcoming-feature ImmutableWeakCaptures
  -enable-upcoming-feature NonisolatedNonsendingByDefault
  -enable-upcoming-feature InferIsolatedConformances
  -O -parse-as-library
)
# These toy types exist only in the generated probe module, never in Wire.
cat > "$output/Package.swift" <<'SWIFT'
package struct Plain {
	@usableFromInline let storage: Int

	@inlinable @inline(always) package init(_ input: Int) {
		storage = input
	}

	@inlinable @inline(always) package var value: Int { storage + 1 }
}
package struct Borrowed: ~Escapable {
	@usableFromInline let storage: Span<UInt8>

	@inlinable @inline(always) @_lifetime(copy input)
	package init(_ input: Span<UInt8>) {
		storage = input
	}

	@inlinable @inline(always) package var value: UInt8 { storage[0] }
}
SWIFT
cat > "$output/Client.swift" <<'SWIFT'
import InliningProbe

@inline(never) public func plain(_ input: Int) -> Int {
	Plain(input).value
}

@inline(never) public func borrowed(_ input: Span<UInt8>) -> UInt8 {
	Borrowed(input).value
}
SWIFT
sed 's/package /public /g' "$output/Package.swift" > "$output/Public.swift"
# Package APIs can keep ordinary imports while exposing their nominal type to
# serialized method bodies at the binary level. Preserve this control alongside
# the older package/public/SPI cases.
sed 's/^package struct/@usableFromInline package struct/' "$output/Package.swift" > "$output/PackageUsable.swift"
swiftc --version
for mode in Package Public PackageUsable; do
  swiftc "${settings[@]}" -package-name inlining_probe -module-name InliningProbe -emit-module \
    -emit-module-path "$output/InliningProbe.swiftmodule" "$output/$mode.swift"
  swiftc "${settings[@]}" -package-name inlining_probe -I "$output" \
    -emit-sil "$output/Client.swift" -o "$output/$mode.sil"
  if rg -q 'function_ref .*InliningProbe' "$output/$mode.sil"; then
    printf '%s access: client retains calls into the probe module.\n' "$mode"
  else
    printf '%s access: client has no calls into the probe module.\n' "$mode"
  fi
done
# Historical extraction control: compare direct SPI access with package access.
# Keep the original package/public controls, then vary only body visibility and
# inlining policy across a genuinely different package name. No library flags.
python3 - "$output" <<'PY'
from pathlib import Path
import sys
output = Path(sys.argv[1])
source = (output / 'Public.swift').read_text().replace('public ', '@_spi(Benchmarks) public ')
for name, attributes in {
    'SPIPlain': '',
    'SPIUsable': '',
    'SPIInlinable': '@inlinable',
    'SPIAlways': '@inline(always)',
    'SPIBoth': '@inlinable @inline(always)',
}.items():
    variant = source.replace('@inlinable @inline(always)', attributes)
    if name == 'SPIPlain':
        variant = variant.replace('@usableFromInline let', 'private let')
    (output / (name + '.swift')).write_text(variant)
(output / 'SPIClient.swift').write_text(
    (output / 'Client.swift').read_text().replace('import InliningProbe', '@_spi(Benchmarks) import InliningProbe'))
PY
for mode in SPIPlain SPIUsable SPIInlinable SPIAlways SPIBoth; do
  swiftc "${settings[@]}" -package-name inlining_probe -module-name InliningProbe -emit-module \
    -emit-module-path "$output/InliningProbe.swiftmodule" "$output/$mode.swift"
  swiftc "${settings[@]}" -package-name inlining_client -I "$output" \
    -emit-sil "$output/SPIClient.swift" -o "$output/$mode.sil"
  if rg -q 'function_ref .*InliningProbe' "$output/$mode.sil"; then
    printf '%s: client retains calls into the probe module.\n' "$mode"
  else
    printf '%s: client has no calls into the probe module.\n' "$mode"
  fi
done
printf 'Inspect optimized SIL in %s/{Package*,Public,SPI*}.sil.\n' "$output"
