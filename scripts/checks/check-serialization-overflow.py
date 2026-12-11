#!/usr/bin/env python3
"""Retained unguarded swift-serialization controls for the fork's overflow fix.

    check-serialization-overflow.py [debug|release|asan]

Builds the unguarded provider probe (scripts/serialization/OverflowProbe.swift) in
the prepared Runtime validation package, then runs every input in its own
process with a two-second deadline. Exit 1 retains an upstream failure/timeout;
only exit 0 establishes that every original control meets its expected result
promptly. Production uses separate checked-integer integration and tests. These
original process-bounded controls remain mandatory after the fork fixed the
upstream overflow defect. Run serially inside the bounded scope.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
MODES = {'debug': ([], 'test'), 'release': (['-c', 'release'], 'test'), 'asan': (['--sanitize', 'address'], 'asan')}


def build(mode):
    """The probe executable, built with the root lockfile's pins."""
    flags, profile = MODES[mode]
    python = [sys.executable]
    subprocess.run(python + [str(ROOT / 'scripts/prepare-serialization-validation.py')], cwd=ROOT, check=True)
    package = ROOT / '.build/serialization-validation/Runtime'
    scratch = subprocess.run(python + [str(ROOT / 'scripts/validation_cache.py'), 'runtime', profile], cwd=ROOT,
                             check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    swift = ['swift', 'build', '--package-path', str(package), '--scratch-path', scratch, '--build-system', 'native',
             *build_jobs.swift_flag()]
    subprocess.run(['swift', 'package', '--package-path', str(package), '--scratch-path', scratch, 'resolve'],
                   cwd=ROOT, check=True, stdout=sys.stderr)
    subprocess.run(swift + ['--force-resolved-versions', *flags, '--product', 'SerializationOverflowProbe'],
                   cwd=ROOT, check=True, stdout=sys.stderr)
    bin_path = subprocess.run(swift + [*flags, '--show-bin-path'], cwd=ROOT, check=True,
                              stdout=subprocess.PIPE, text=True).stdout.strip()
    return Path(bin_path) / 'SerializationOverflowProbe'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('mode', nargs='?', default='debug', choices=sorted(MODES))
    args = parser.parse_args()
    binary = str(build(args.mode))
    cases = [(value, False) for value in [
        '{"version":2}', '', '{', '[]', 'null', '{}',
        '{"version":"two"}', '{"version":true}', '{"version":2.5}',
        '{"version":2147483648}', '{"version":-2147483649}',
        '{"version":2,"tokenBucketBytesBurst":2147483648}',
        '{"version":2}false', '{"version":2}{"version":3}',
    ]] + [(value, True) for value in [
        '{"version":9223372036854775808}', '{"version":-9223372036854775809}',
    ]]
    failures = 0
    for value, native in cases:
        expected = "accepted version=2" if value == cases[0][0] else "rejected"
        try:
            result = subprocess.run([binary, value] + (["native-int"] if native else []), capture_output=True, text=True, timeout=2)
            actual = result.stdout.strip()
            status = "pass" if result.returncode == 0 and actual == expected else "failure"
            detail = {"exit": result.returncode, "stdout": actual, "stderr": result.stderr[-2000:]}
        except subprocess.TimeoutExpired:
            status, detail = "timeout", {"limit_seconds": 2}
        failures += status != "pass"
        print(json.dumps({"backend": "serialization", "integer_type": "Int" if native else "Int32", "input": value, "expected": expected, "status": status, **detail}), flush=True)
    return int(failures != 0)


if __name__ == "__main__":
    sys.exit(main())
