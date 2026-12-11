"""Checks for component benchmark captures.

A capture is a directory in .benchmarkBaselines/TailscaleBenchmarks holding the
Swift BenchmarkTool `results.json` and, for matched suites, the Rust
reference's `rust-results.txt`. Rust allocations are counted externally with
glibc `memusage`; every count is paired with a positive control that adds one
37-byte allocation per repetition. Every failed check raises CheckFailure.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[2]
CAPTURES = ROOT / '.benchmarkBaselines/TailscaleBenchmarks'
PLACEHOLDER = 'placeholder.integerSum'
RUST_ROW = re.compile(r'^([\w.]+): p50=(\d+) ns samples=(\d+) checksum=(\d+)$', re.M)


class CheckFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


# Swift results ---------------------------------------------------------------

def swift_rows(capture):
    """(workload name, metrics) pairs from a capture's Swift results."""
    rows = json.loads((CAPTURES / capture / 'results.json').read_text())['results']
    require(len(rows) % 2 == 0 and all(isinstance(row, dict) and 'name' in row for row in rows[::2]),
            'malformed Swift results')
    return [(name['name'], metrics) for name, metrics in zip(rows[::2], rows[1::2])]


def check_selection(rows, workloads, *, exact=True, controls=frozenset({PLACEHOLDER})):
    """Exactly the workloads plus controls, once each; or a superset when not exact."""
    names = [name for name, _ in rows]
    if exact:
        require(len(names) == len(set(names)), 'missing or duplicate Swift results')
        require(set(names) == set(workloads) | set(controls), 'missing or unexpected workload')
    else:
        require(set(workloads) <= set(names), 'missing workload')


def check_metrics(rows):
    """Each workload exports exactly the time and allocation metrics, all with samples."""
    for name, metrics in rows:
        wanted = {'wallClock', 'mallocCountTotal'}
        if name != PLACEHOLDER:
            wanted.add('mallocBytesCount')
        require(len(metrics) == len(wanted) and all(len(metric['metric']) == 1 for metric in metrics)
                and {next(iter(metric['metric'])) for metric in metrics} == wanted, f'unexpected metrics: {name}')
        require(all(metric['statistics']['histogram']['_totalCount'] > 0 for metric in metrics),
                f'empty samples: {name}')


def complete(capture, workloads):
    """Exactly these workloads plus the placeholder, each with time and allocation samples."""
    rows = swift_rows(capture)
    check_selection(rows, workloads)
    check_metrics(rows)
    print(f'Verified all {len(rows)} workloads have timing and allocation samples.', flush=True)


def median(histogram):
    """HdrHistogram's upper-equivalent p50, as used by package-benchmark."""
    total = 0
    for index, count in enumerate(histogram['counts']):
        total += count
        if total >= max(1, math.ceil(histogram['_totalCount'] / 2)):
            if histogram['maxValue'] == 0:
                return 0
            magnitude = histogram['subBucketHalfCountMagnitude']
            bucket = (index >> magnitude) - 1
            sub = (index & ((1 << magnitude) - 1)) + (1 << magnitude)
            if bucket < 0:
                sub -= 1 << magnitude
                bucket = 0
            return ((sub + 1) << (bucket + histogram['unitMagnitude'])) - 1
    raise CheckFailure('empty histogram')


def medians(metrics):
    return {next(iter(metric['metric'])): median(metric['statistics']['histogram']) for metric in metrics}


def clamped_measurements(capture):
    """Medians clamped to the observed range, as summarize-benchmarks.py reports them."""
    summarize = runpy.run_path(str(ROOT / 'scripts/benchmarks/summarize-benchmarks.py'))['summarize']
    return summarize(CAPTURES / capture / 'results.json')['measurements']


# Rust results and allocations --------------------------------------------------

def rust_result(capture, workload, checksum=None):
    """The reference's (p50 ns, samples, checksum) line; samples must be nonzero."""
    text = (CAPTURES / capture / 'rust-results.txt').read_text()
    match = re.search(re.escape(workload) + r': p50=(\d+) ns samples=(\d+) checksum=(\d+)', text)
    require(match and int(match[2]) > 0, f'missing Rust measurements: {workload}')
    p50, samples, value = map(int, match.groups())
    require(checksum is None or value == checksum, f'{workload}: checksum {value}, expected {checksum}')
    return p50, samples, value


def rust_complete(capture, workloads):
    """Exactly these Rust workload rows, each with samples."""
    rows = RUST_ROW.findall((CAPTURES / capture / 'rust-results.txt').read_text())
    require(len(rows) == len(workloads) and {row[0] for row in rows} == set(workloads),
            'incomplete Rust benchmark run')
    require(all(int(row[2]) > 0 for row in rows), 'missing Rust samples')
    print(f'Verified {len(rows)} Rust workloads and their samples.', flush=True)


def profile(binary, workload, repetitions, control=False):
    """(allocation calls, requested bytes) for one run of a reference workload."""
    environment = os.environ.copy()
    environment['LC_ALL'] = 'C'
    environment['SWIFT_TAILSCALE_ALLOCATION_WORKLOAD'] = workload
    environment['SWIFT_TAILSCALE_ALLOCATION_REPETITIONS'] = f'{repetitions:05}'
    environment.pop('SWIFT_TAILSCALE_ALLOCATION_CONTROL', None)
    if control:
        environment['SWIFT_TAILSCALE_ALLOCATION_CONTROL'] = '1'
    result = subprocess.run(['memusage', str(binary)], env=environment, capture_output=True, text=True, check=True)
    text = re.sub(r'\x1b\[[0-9;]*m', '', result.stderr)
    # Count allocations, not frees or peak residency. Realloc is included even
    # if the implementation can grow in place. Rows also report requested bytes.
    calls = requested = 0
    for operation in ('malloc', 'calloc', 'realloc'):
        match = re.search(rf'^\s*{operation}\|\s+(\d+)\s+(\d+)', text, re.M)
        if not match:
            raise CheckFailure(f'missing {operation} counters: {text}')
        calls += int(match[1])
        requested += int(match[2])
    return calls, requested


def allocation_delta(binary, workload, repetitions):
    """Steady-state (calls, bytes) for `repetitions` extra runs, after the positive control."""
    zero = profile(binary, workload, 0)
    repeated = profile(binary, workload, repetitions)
    control_zero = profile(binary, workload, 0, control=True)
    control = profile(binary, workload, repetitions, control=True)
    delta = tuple(b - a for a, b in zip(zero, repeated))
    control_delta = tuple(b - a for a, b in zip(control_zero, control))
    require(control_delta == (delta[0] + repetitions, delta[1] + repetitions * 37),
            f'{workload}: positive control failed {delta} {control_delta}')
    require(all(value >= 0 for value in delta), f'{workload}: negative allocations {delta}')
    return delta


# Matched suites ----------------------------------------------------------------

def matched(capture, reference, workloads, *, exact=True, repetitions=16, rust_zero=False, swift_zero=False,
            metrics=False, controls=frozenset({PLACEHOLDER})):
    """Workload selection, Rust checksums, Rust allocations and Swift medians.

    `workloads` maps each workload to its expected Rust checksum. Every Rust
    allocation count passes the positive control and divides by the
    repetitions; `rust_zero`/`swift_zero` also require no steady-state
    allocations.
    """
    rows = swift_rows(capture)
    check_selection(rows, workloads, exact=exact, controls=controls)
    selected = set(workloads) | set(controls)
    if metrics:
        check_metrics([row for row in rows if row[0] in selected])
    for name, checksum in workloads.items():
        rust_result(capture, name, checksum)
    for name in workloads:
        delta = allocation_delta(reference, name, repetitions)
        require(all(value % repetitions == 0 for value in delta), f'{name}: uneven allocations {delta}')
        if rust_zero:
            require(delta == (0, 0), f'{name}: Rust allocates {delta}')
        print(f'Rust {name}: calls={delta[0] // repetitions} bytes={delta[1] // repetitions}; '
              'positive control passed', flush=True)
    for name, values in rows:
        if name == PLACEHOLDER or name not in selected:
            continue
        values = medians(values)
        if swift_zero:
            require(values['mallocCountTotal'] == 0 and values['mallocBytesCount'] == 0, f'{name}: {values}')
        print(f'Swift {name}: {values}', flush=True)


def rust_allocations(binary, workloads, repetitions, *, expect=lambda name: 'zero'):
    """Rust-only steady-state allocation probe; `expect(name)` is 'zero', 'positive' or None."""
    for name in workloads:
        delta = allocation_delta(binary, name, repetitions)
        if expect(name) == 'zero':
            require(delta == (0, 0), f'{name}: Rust allocates {delta}')
        elif expect(name) == 'positive':
            require(delta[0] > 0 and delta[1] > 0, f'{name}: expected allocations, got {delta}')
        print(f'{name}: per batch calls={delta[0] / repetitions:g} bytes={delta[1] / repetitions:g}; '
              'positive control passed', flush=True)


# Suite-specific checks -----------------------------------------------------------

def disco(capture, reference, workloads, *, crypto_reference=None):
    """Codec workloads allocate nothing in either implementation; sealed/opened ones may.

    `workloads` may be a function, evaluated only when the check runs."""
    workloads = workloads() if callable(workloads) else workloads
    rows = swift_rows(capture)
    check_selection(rows, workloads)
    for name, checksum in workloads.items():
        rust_result(capture, name, checksum)
    for name in workloads:
        crypto = name.startswith('discoCrypto.')
        delta = allocation_delta(crypto_reference if crypto else reference, name, 16)
        require(all(value % 16 == 0 for value in delta), f'{name}: uneven allocations {delta}')
        if not crypto:
            require(delta == (0, 0), f'{name}: Rust allocates {delta}')
        print(f'{name}: calls={delta[0] // 16} bytes={delta[1] // 16}; positive control passed', flush=True)
    for name, metrics in rows:
        if name not in workloads:
            continue
        values = medians(metrics)
        if not name.startswith('discoCrypto.'):
            require(values['mallocCountTotal'] == 0 and values['mallocBytesCount'] == 0, f'{name}: {values}')
        print(f'Swift {name}: {values}', flush=True)


def netstack(capture, reference, workloads):
    """Matched netstack workloads plus the Array/ArraySnapshot receive relationship."""
    rows = swift_rows(capture)
    check_selection(rows, workloads)
    for name, expected in workloads.items():
        # Both Swift array variants have the same observable echo as Rust's Bytes
        # receive. ArraySnapshot explicitly measures our former extra conversion.
        reference_name = name.replace('ArraySnapshot', '').replace('Array', '')
        rust_result(capture, reference_name, expected)
        delta = allocation_delta(reference, reference_name, 16)
        require(all(value % 16 == 0 for value in delta), f'{name}: uneven allocations {delta}')
        print(f'Rust {name}: calls={delta[0] // 16} bytes={delta[1] // 16}; positive control passed', flush=True)
    swift = {}
    for name, metrics in rows:
        if name in workloads:
            values = medians(metrics)
            require(values['wallClock'] > 0 and values['mallocCountTotal'] > 0, f'{name}: {values}')
            swift[name] = values
            print(f'Swift {name}: {values}', flush=True)
    for transport in ['tcp4', 'tcp6', 'udp4', 'udp6']:
        packet = swift[f'netstack.{transport}Echo64']['mallocCountTotal']
        direct = swift[f'netstack.{transport}ArrayEcho64']['mallocCountTotal']
        snapshot = swift[f'netstack.{transport}ArraySnapshotEcho64']['mallocCountTotal']
        require(direct == packet and snapshot == direct + 64, f'{transport}: {packet} {direct} {snapshot}')
        print(f'Swift {transport}: array receives match packet allocations; old snapshot adds 64', flush=True)


def core_api(capture, reference, rust_allocations_per_run, swift_allocations, checksum):
    """Exact Rust and Swift allocation counts for the public byte conversions."""
    rows = swift_rows(capture)
    check_selection(rows, rust_allocations_per_run)
    for name, allocations in rust_allocations_per_run.items():
        p50, _, _ = rust_result(capture, name, checksum)
        delta = allocation_delta(reference, name, 16)
        require(delta[0] == allocations * 16, f'{name}: {delta}')
        print(f'Rust {name}: p50={p50} ns; allocations={delta[0] // 16}; bytes={delta[1] // 16}; '
              'positive control passed', flush=True)
    for name, metrics in rows:
        values = medians(metrics)
        if name == PLACEHOLDER:
            require(values['mallocCountTotal'] == 0, f'{name}: {values}')
            print('Swift allocation-free integer control passed', flush=True)
        elif name in swift_allocations:
            require(values['wallClock'] > 0 and values['mallocCountTotal'] == swift_allocations[name],
                    f'{name}: {values}')
            print(f'Swift {name}: {values}', flush=True)


def nacl(capture, workloads):
    """NaCl component checksums and exact Rust/Swift allocation calls (clamped medians)."""
    measurements = clamped_measurements(capture)
    require(set(measurements) == set(workloads) | {PLACEHOLDER}, 'missing or unexpected workload')
    binary = CAPTURES / capture / 'rust-reference'
    for name in sorted(workloads):
        checksum, rust_calls, swift_calls = workloads[name]
        p50, _, value = rust_result(capture, name, checksum)
        require(value > 0, f'{name}: zero checksum')
        delta = allocation_delta(binary, name, 16)
        require(delta[0] == 16 * rust_calls, f'{name}: {delta}')
        require(measurements[name]['mallocCountTotal'] == swift_calls, f'{name}: {measurements[name]}')
        print(f'{name}: Swift {measurements[name]}; Rust p50={p50} ns, checksum={value}, '
              f'calls={delta[0] // 16}, bytes={delta[1] // 16}; positive control passed', flush=True)


def udp_recovery(capture):
    """Socket overhead report; fails when the unchanged time or allocation guard is exceeded."""
    directory = CAPTURES / capture
    rows = swift_rows(capture)
    expected = {'udpSocket.rawLoopback256', 'udpSocket.recoveringLoopback256', 'udpSocket.allocationControl'}
    require({name for name, _ in rows} == expected, 'missing or unexpected workload')
    values = {name: medians(metrics) for name, metrics in rows}
    control = values['udpSocket.allocationControl']
    require(control['mallocCountTotal'] == 1 and control['mallocBytesCount'] >= 37, f'control: {control}')
    rust_ns, _, _ = rust_result(capture, 'udpSocket.loopback256', 256 * 128)
    raw, recovery = (values[f'udpSocket.{kind}Loopback256'] for kind in ('raw', 'recovering'))
    time_change = 100 * (recovery['wallClock'] / raw['wallClock'] - 1)
    allocation_change = recovery['mallocCountTotal'] - raw['mallocCountTotal']
    report = {'swift': values, 'rust_ns': rust_ns, 'timing_change_percent': time_change,
              'additional_allocations_per_256_exchanges': allocation_change,
              'time_guard_pass': time_change <= 5, 'allocation_guard_pass': allocation_change <= 0,
              'allocation_control_pass': True}
    if os.uname().sysname == 'Linux':
        binary = (directory / 'rust-reference').resolve()
        pure = 'udpSocket.allocationControl'
        zero, repeated = profile(binary, pure, 0), profile(binary, pure, 32)
        control_zero, control = profile(binary, pure, 0, control=True), profile(binary, pure, 32, control=True)
        delta = [b - a for a, b in zip(zero, repeated)]
        control_delta = [b - a for a, b in zip(control_zero, control)]
        require(delta == [32, 32 * 37], f'Rust control: {delta}')
        require(control_delta == [64, 64 * 37], f'Rust positive control: {control_delta}')
        report['rust_allocation_control_pass'] = True
        samples = []
        for _ in range(5):
            zero = profile(binary, 'udpSocket.loopback256', 0)
            repeated = profile(binary, 'udpSocket.loopback256', 32)
            samples.append({'calls_per_workload': (repeated[0] - zero[0]) / 32,
                            'bytes_per_workload': (repeated[1] - zero[1]) / 32})
        report['rust_async_allocation_samples'] = samples
    (directory / 'socket-comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2), flush=True)
    require(report['time_guard_pass'] and report['allocation_guard_pass'],
            'REVIEW REQUIRED: socket adapter overhead exceeds an unchanged regression guard; baseline not reset.')


def record_hashes(capture, names):
    """Write executable-sha256.txt (sha256sum format, root-relative paths) for copied files."""
    directory = CAPTURES / capture
    (directory / 'executable-sha256.txt').write_text(''.join(
        hashlib.sha256((directory / name).read_bytes()).hexdigest() + '  '
        + str((directory / name).relative_to(ROOT)) + '\n' for name in names))
