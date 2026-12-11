#!/usr/bin/env python3
"""Check every selected store declaration and runnable Rustdoc has one active mapping.

This verifies coverage inventory, not semantic equivalence of test bodies.
The explicit adaptations are reviewed in Sources/Store/Store.docc/StoreReferenceCoverage.md.
"""
import csv
from collections import Counter
import json
from pathlib import Path
import re
import runpy

ROOT = Path(__file__).resolve().parents[2]
PIN = json.loads((ROOT / 'Benchmarks/RustReference/upstream.json').read_text())['revision']
assert PIN == '850e4b73deeaff22d18c438ae6df59b71c592541', 'Review Store coverage for the new pin'
HISTORICAL = '161f742706465aa7292faeeefd0a59025e00aa49'
# The 5dfd5a0 selection, unchanged through v0.7.1 (a2a56c4).
SELECTED = '5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c'
rows = list(csv.DictReader(
    (line for line in (ROOT / 'Validation/References/Upstream/store-tests.tsv').read_text().splitlines()
     if not line.startswith('#')), delimiter='\t'))
assert len(rows) == 377
assert len({row['rust_path'] for row in rows}) == len(rows)
inventory = runpy.run_path(str(ROOT / 'scripts/references/inventory-upstream.py'))['inventory']
upstream = [r for r in inventory(HISTORICAL) if r[0] in ('ts_kv_store', 'ts_kv_store_tokio')]
tests = [r for r in upstream if r[3] == 'test']
assert len(tests) == 374
expected = Counter((Path(r[1]).stem, r[4]) for r in tests)
actual = Counter((r['rust_path'].split('::')[1], r['rust_path'].split('::')[-1])
                 for r in rows if '::rustdoc::' not in r['rust_path'])
assert actual == expected, (actual - expected, expected - actual)
assert len([r for r in upstream if r[3] == 'rustdoc-fence' and 'ignore' in r[4]]) == 9
assert len([r for r in upstream if r[3] == 'rustdoc-fence' and 'ignore' not in r[4]]) == 3
labels = {}
for file in (ROOT / 'Tests/StoreTests').glob('*.swift'):
    source = file.read_text()
    suite = re.search(r'@Suite\(\s*"([^"]+)"', source)
    for match in re.finditer(r'@Test\(\s*"([^"]+)"', source):
        label = match[1]
        prefixes = ('ts_kv_store::', 'ts_kv_store_tokio::')
        if not label.startswith(prefixes):
            if not suite or not suite[1].startswith(prefixes):
                continue
            label = suite[1] + '::' + label
        assert label not in labels, label
        labels[label] = str(file.relative_to(ROOT))
for row in rows:
    path = row['rust_path']
    if row['disposition'].startswith('compiler-negative'):
        assert path in (ROOT / row['swift_file']).read_text()
    else:
        assert labels.get(path) == row['swift_file'], row
assert len(labels) == 484
selected = list(csv.DictReader(
    (line for line in (ROOT / 'Validation/References/Upstream/store-tests-5dfd5a0.tsv').read_text().splitlines()
     if not line.startswith('#')), delimiter='\t'))
assert len(selected) == 433
assert len({r['rust_path'] for r in selected}) == len(selected)
upstream = [r for r in inventory(SELECTED) if r[0] in ('ts_kv_store', 'ts_kv_store_tokio')]
expected = Counter((r[0], Path(r[1]).stem, r[4]) for r in upstream if r[3] == 'test')
actual = Counter((parts[0], 'lib' if parts[0] == 'ts_kv_store_tokio' else parts[1], parts[-1])
                 for r in selected if '::rustdoc::' not in r['rust_path']
                 for parts in [r['rust_path'].split('::')])
assert len(list(expected.elements())) == 429
assert actual == expected, (actual - expected, expected - actual)
for row in selected:
    assert labels.get(row['rust_path']) == row['swift_file'], row
# The current pin: each test and runnable Rustdoc example has a Swift label, or a reviewed
# disposition with its evidence (the same statuses as parity-test-map.tsv).
current = list(csv.DictReader(
    (line for line in (ROOT / 'Validation/References/Upstream/store-tests-current.tsv').read_text().splitlines()
     if not line.startswith('#')), delimiter='\t'))
upstream = [r for r in inventory(PIN) if r[0] in ('ts_kv_store', 'ts_kv_store_tokio')]
expected = Counter((r[1], r[4]) for r in upstream if r[3] == 'test')
expected += Counter((r[1], f'rustdoc:{r[2]}') for r in upstream
                    if r[3] == 'rustdoc-fence' and 'ignore' not in r[4])
actual = Counter((r['rust_source'], r['rust_test']) for r in current)
assert actual == expected, (actual - expected, expected - actual)
assert len(list(expected.elements())) == 419
dispositions = Counter()
for row in current:
    if row['swift_label'] == '-':
        status, _, evidence = row['disposition'].partition(': ')
        assert status in ('equivalent', 'design-choice', 'not-applicable', 'platform-excluded') and evidence, row
        assert row['swift_file'] == '-', row
        dispositions[status] += 1
    else:
        assert labels.get(row['swift_label']) == row['swift_file'], row
assert sum(dispositions.values()) == 41, dispositions
assert len([r for r in upstream if r[3] == 'rustdoc-fence' and 'ignore' in r[4]]) == 7
assert not any('.disabled(' in file.read_text() for file in (ROOT / 'Tests/StoreTests').glob('*.swift'))
print(f'Store coverage: 415 current tests and 4 runnable Rustdoc examples ({len(current) - 41} with Swift '
      f'tests, 41 reviewed dispositions), 7 ignored syntax fences; the 433 5dfd5a0 and 377 historical '
      f'mappings retained, including the compiler rejection.')
