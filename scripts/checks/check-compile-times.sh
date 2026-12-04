#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

# Keep diagnostic-only frontend flags out of the reusable library manifest.
swift build --jobs 1 -c debug \
  -Xswiftc -Xfrontend -Xswiftc -warn-long-function-bodies=100 \
  -Xswiftc -Xfrontend -Xswiftc -warn-long-expression-type-checking=100 \
  "$@"
