#!/usr/bin/env bash
# Coverage-guided parser fuzzing with the swift-fuzz 1.0.0 adapter.
# Run inside the repository's bounded systemd scope (see Validation/Fuzzing/README.md).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

scratch="$PWD/.build/wire-fuzz"
build="$(python3 scripts/validation_cache.py fuzzing fuzz)"
mode="${1:---time}"
case "$mode" in
  --time)
    seconds="${2:-60}"
    [[ "$seconds" =~ ^[1-9][0-9]*$ ]] || { echo 'Expected a positive number of seconds.' >&2; exit 64; }
    [[ $# -le 2 ]] || exit 64
    ;;
  --replay|--coverage) [[ $# -eq 1 ]] || exit 64 ;;
  --reproduce)
    [[ $# -eq 2 && -f "$2" ]] || { echo 'Expected one existing crash file.' >&2; exit 64; }
    crash="$2"
    ;;
  *) echo 'Usage: scripts/fuzz-wire.sh [--time SECONDS | --replay | --coverage | --reproduce FILE]' >&2; exit 64 ;;
esac

# Invoke SwiftPM directly: swift-fuzz's command plugin has no explicit compiler
# job limit. --jobs here bounds compilation, and the binary runs one fuzz process.
# The separate scratch path keeps instrumentation out of tests and benchmarks.
# Instrument source-built C dependencies too: NIOHTTP1 uses the llhttp C parser.
# fuzzer-no-link instruments source-built modules without giving every executable
# libFuzzer's main. WireViews links that runtime itself. Official SwiftSyntax host
# prebuilts do not change coverage of runtime code or generated parsers.
swift build --package-path Validation/Fuzzing ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} --scratch-path "$build" \
  --product WireViews -Xswiftc -sanitize=fuzzer-no-link,address -Xswiftc -parse-as-library \
  -Xcc -fsanitize=fuzzer-no-link,address
bin="$(swift build --package-path Validation/Fuzzing ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} --scratch-path "$build" --show-bin-path)"
python3 scripts/checks/check-new-codable-dependency.py --checkout-root "$build/checkouts"
python3 scripts/references/generate-wire-fuzz-seeds.py "$scratch/Seeds/WireViews" \
  --new-codable-checkout "$build/checkouts/swift-new-codable"
mkdir -p "$scratch/Corpus/WireViews" Validation/Fuzzing/Crashes/WireViews
# Retain discoveries from the former experimental JSON corpus as input.
# libFuzzer writes only to its first corpus argument; retain these as input.
extra_corpora=()
if [[ -d "$PWD/.build/wire-fuzz-new-codable/Corpus/WireViews" ]]; then
  extra_corpora=("$PWD/.build/wire-fuzz-new-codable/Corpus/WireViews")
fi
export FUZZ_TARGET=WireViews
export ASAN_SYMBOLIZER_PATH="${ASAN_SYMBOLIZER_PATH:-$(command -v llvm-symbolizer)}"
export SWIFT_BACKTRACE=enable=no
export ASAN_OPTIONS="detect_leaks=0${ASAN_OPTIONS:+:$ASAN_OPTIONS}"
flags=(-rss_limit_mb=2048 -timeout=10 -max_len=65535 -use_value_profile=1 \
  -artifact_prefix="$PWD/Validation/Fuzzing/Crashes/WireViews/")
case "$mode" in
  --time)
    exec "$bin/WireViews" "${flags[@]}" "-max_total_time=$seconds" \
      "$scratch/Corpus/WireViews" "$scratch/Seeds/WireViews" "${extra_corpora[@]}"
    ;;
  --replay|--coverage)
    if [[ "$mode" == --coverage ]]; then flags+=(-print_coverage=1); fi
    exec "$bin/WireViews" "${flags[@]}" -runs=0 \
      "$scratch/Corpus/WireViews" "$scratch/Seeds/WireViews" "${extra_corpora[@]}" "$PWD/Validation/Fuzzing/Crashes/WireViews"
    ;;
  --reproduce) exec "$bin/WireViews" "${flags[@]}" "$crash" ;;
esac
