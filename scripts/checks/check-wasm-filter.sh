#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

if [[ "$#" -ne 0 ]]; then
  echo 'Usage: scripts/checks/check-wasm-filter.sh' >&2
  exit 64
fi

# Ordinary Wasm intentionally does not enable Embedded. Select the SDK variant
# directory containing swift-sdk.json, not the enclosing artifact bundle.
: "${SWIFT_WASM_SDK:?Set SWIFT_WASM_SDK to the wasm32-unknown-wasip1 directory of the official Swift 6.4.3 Wasm SDK}"
[[ -f "$SWIFT_WASM_SDK/swift-sdk.json" ]] || {
  echo 'Missing Swift Wasm SDK variant metadata.' >&2
  exit 1
}
source scripts/embedded/swift-settings.sh
triple=wasm32-unknown-wasip1
output=".build/wasm-filter/$triple"
mkdir -p "$output"
settings+=(
  -target "$triple" -static-stdlib
  -sdk "$SWIFT_WASM_SDK/WASI.sdk"
  -resource-dir "$SWIFT_WASM_SDK/swift.xctoolchain/usr/lib/swift_static"
  -I "$output"
)
swiftc --version
command -v wasmkit >/dev/null
python3 scripts/embedded/build-collections.py "$triple" "$output" --swift-wasm-sdk "$SWIFT_WASM_SDK"
for module in Compatibility Bits BART PacketFilter; do
  printf 'Compiling %s for ordinary Wasm (Embedded disabled)\n' "$module"
  sources=(Sources/"$module"/*.swift)
  if [[ "$module" == PacketFilter ]]; then
    sources+=(scripts/embedded/RuleTableSelectionProbe.swift)
  fi
  swiftc "${settings[@]}" -module-name "$module" -emit-module \
    -emit-module-path "$output/$module.swiftmodule" \
    -c "${sources[@]}" -o "$output/$module.o"
done
swiftc "${settings[@]}" -module-name PacketFilterWasmSmoke \
  -Xlinker --strip-all \
  -Xclang-linker "-resource-dir=$SWIFT_WASM_SDK/swift.xctoolchain/usr/lib/clang" \
  scripts/embedded/PacketFilterEvaluationProbe.swift scripts/embedded/PacketFilterWasmMain.swift \
  "$output/Compatibility.o" "$output/Bits.o" "$output/BART.o" "$output/PacketFilter.o" \
  "$output/BitCollections.o" "$output/InternalCollectionsUtilities.o" \
  -o "$output/PacketFilterWasmSmoke.wasm"
wasmkit run "$output/PacketFilterWasmSmoke.wasm"
