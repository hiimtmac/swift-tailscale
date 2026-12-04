#!/usr/bin/env bash
# Run after the release build, in the bounded scope. Review alongside Sources/CryptoPrimitives/CryptoPrimitives.docc/NaClBoxes.md.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
output=.build/nacl-12-1/codegen
mkdir -p "$output"
bin="$(scripts/validation-swift.py build ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} -c release --show-bin-path)"
settings=(
  -swift-version 6 -strict-concurrency=complete -strict-memory-safety
  -enable-experimental-feature Lifetimes
  -enable-upcoming-feature ExistentialAny
  -enable-upcoming-feature InternalImportsByDefault
  -enable-upcoming-feature MemberImportVisibility
  -enable-upcoming-feature ImmutableWeakCaptures
  -enable-upcoming-feature NonisolatedNonsendingByDefault
  -enable-upcoming-feature InferIsolatedConformances
  -I "$bin/Modules"
  -package-name "$(basename "$PWD" | tr '-' '_')" -module-name CryptoPrimitives -wmo -parse-as-library -O
)
swift --version > "$output/compiler.txt"
for mode in ordinary consumer; do
  extra=()
  if [[ "$mode" == consumer ]]; then extra=(-enable-cmo-everything -package-cmo); fi
  swiftc "${settings[@]}" "${extra[@]}" -emit-ir Sources/CryptoPrimitives/*.swift -o "$output/$mode.ll"
  swiftc "${settings[@]}" "${extra[@]}" -emit-assembly Sources/CryptoPrimitives/*.swift -o "$output/$mode.s"
done
python3 - "$output" <<'PY'
from pathlib import Path
import re
import sys
out = Path(sys.argv[1])
for mode in ['ordinary', 'consumer']:
    ir = (out / f'{mode}.ll').read_text()
    functions = re.findall(r'^define ([^\n]+)\n(.*?)^}', ir, re.M | re.S)
    definitions = {re.search(r'@"([^"]+)"', header)[1]: (header, body)
                   for header, body in functions if '@"' in header}
    erasers = [(name, header, body) for name, (header, body) in definitions.items()
               if 'NaClScratch' in name and 'clear' in name and name.endswith('GnFZ')]
    assert len(erasers) == 3, f'{mode}: review cleanup overloads'
    outlined = [(name, header, body) for name, (header, body) in definitions.items()
                if 'NaClScratch' in name and 'clear' in name and name.endswith('GnFZTm')]
    assert len(outlined) == 1, f'{mode}: review compiler-outlined cleanup entry'
    common, common_header, common_body = outlined[0]
    assert re.search(r'call swiftcc void %2\(i64 %4, i64 %5\)', common_body)
    for name, header, body in [*erasers, *outlined]:
        attribute = re.search(r'#(\d+)', header)[1]
        attributes = re.search(r'^attributes #' + attribute + r' = (.*)', ir, re.M)[1]
        assert 'noinline' in attributes and 'optnone' in attributes
    for name, header, body in erasers:
        assert common in body, f'{mode}: protected forwarding entry missing'
        target = re.search(r'ptr @"([^"\n]*NaClScratch[^"\n]*overwrite[^"\n]*)"', body)[1]
        assert target in definitions
        wrapper = definitions[target][1]
        specialized = re.search(r'call swiftcc void @"([^"]+)"', wrapper)[1]
        assert specialized.startswith(target) and specialized in definitions
        loop = definitions[specialized][1]
        store = re.search(r'call.*@llvm.memset.p0.i64\(ptr align (\d+) (%\d+), i8 0, i64 (%\d+),', loop)
        assert store, f'{mode}: zero store missing'
        stride = 1 if 's5UInt8V' in target else 4 if 's6UInt32V' in target else 8
        assert int(store[1]) == stride
        assert re.search(re.escape(store[2]) + r' = inttoptr i64 %0 to ptr', loop)
        if stride == 1:
            assert store[3] == '%1', f'{mode}: incomplete byte-span clearing'
        else:
            shift = 2 if stride == 4 else 3
            assert re.search(re.escape(store[3]) + rf' = shl nuw i64 %1, {shift}', loop), \
                f'{mode}: incomplete word-span clearing'
        assert not re.search(r'call.*(?:swift_alloc|IndexingIterator)', loop)
    # Every scoped storage family must retain calls. Manual branch/dataflow review
    # uses the complete IR/assembly; counts alone do not prove constant time.
    # The prepared Salsa state now belongs to each message. The test-only
    # one-block convenience wrapper disappears from optimized production IR;
    # seal/open retain state erasure on their success/failure paths instead.
    for family, required in {'7Salsa20O': 2, '8SalsaBoxO': 3, '8Poly1305O': 6,
                             '16XSalsa20Poly1305O': 10}.items():
        bodies = [body for header, body in functions if family in header]
        calls = sum(len(re.findall(r'^.*call.*NaClScratch.*clear', body, re.M)) for body in bodies)
        assert calls == required, f'{mode}: review {family} cleanup paths ({calls}, expected {required})'
    def clearing_arguments(body, element):
        # LLVM may call the protected common entry directly rather than its
        # forwarding overload. Both entries and the selected overwrite target
        # are checked above; preserve the argument checks in either spelling.
        result = []
        for callee, arguments in re.findall(
                r'^.*call swiftcc void @"([^"\n]*NaClScratch[^"\n]*clear[^"\n]*)"\((.*)\)',
                body, re.M):
            if callee == common:
                target = re.search(r'ptr @"([^"\n]+)"', arguments)
                assert target and target[1] in definitions
                assert 'NaClScratch' in target[1] and 'overwrite' in target[1]
                if element not in target[1]:
                    continue
            elif element not in callee:
                continue
            else:
                assert any(callee == name for name, _, _ in erasers)
            result.append(arguments)
        return result

    for operation, copies in [('seal', 1), ('open', 2)]:
        bodies = [body for header, body in functions
                  if f'16XSalsa20Poly1305O4{operation}' in header]
        assert len(bodies) == 1
        for element, count in [('s6UInt32V', 16), ('s5UInt8V', 32), ('s5UInt8V', 64)]:
            calls = [arguments for arguments in clearing_arguments(bodies[0], element)
                     if re.match(rf'i64 %\d+, i64 {count}(?:,|$)', arguments)]
            assert len(calls) == copies, f'{mode}: {operation} must clear complete message scratch'
    # Native ChaCha has a stack path and an outlined heap-scratch closure.
    # Each retains the same complete byte-span clear on success and rejection.
    for operation in ['seal', 'open']:
        native = [(re.search(r'@"([^"]+)"', header)[1], body) for header, body in functions
                  if f'16ChaCha20Poly1305V4{operation}' in header and '7reusing' not in header]
        # Darwin may emit a closure's partial-apply entry (mangled suffix TA) as
        # its own definition: either a pure forwarder with no scratch, which is
        # skipped, or the closure body itself, which must keep both clears.
        bodies = [body for name, body in native if not (name.endswith('TA') and 'NaClScratch' not in body)]
        assert len(bodies) == 2, f'{mode}: review native {operation} scratch paths'
        for body in bodies:
            arguments = clearing_arguments(body, 's5UInt8V')
            assert len(arguments) == 2, f'{mode}: native {operation} must clear on success and error'
            spans = [re.match(r'(i64 %\d+, i64 %\d+)(?:,|$)', args) for args in arguments]
            assert all(spans) and spans[0][1] == spans[1][1], \
                f'{mode}: native {operation} cleanup must cover the same dynamic scratch span'
    # Transport sessions reuse caller-owned scratch. Each overload erases the
    # complete byte span on success and on rejection before returning.
    for operation in ['seal', 'open']:
        bodies = [body for header, body in functions
                  if f'16ChaCha20Poly1305V4{operation}' in header and '7reusing' in header]
        clearing = [len(clearing_arguments(body, 's5UInt8V')) for body in bodies]
        assert clearing.count(2) == 1 and sum(clearing) == 2, \
            f'{mode}: reused {operation} scratch must clear on success and error ({clearing})'
    calls = re.findall(r'^.*call.*NaClScratch.*clear.*$', ir, re.M)
    (out / f'{mode}-cleanup-calls.txt').write_text('\n'.join(calls) + '\n')
    print(f'{mode}: all three protected erasers retain clearing calls and optimized zero stores; {len(calls)} cleanup calls retained')
print('Inspect Salsa/Poly1305 arithmetic, addresses and tag comparison in the saved IR/assembly.')
PY
