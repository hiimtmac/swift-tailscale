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
assert PIN == 'a2a56c41b1db72d50d59d71d35c6669ff9639d14', 'Review Store coverage for the new pin'
HISTORICAL = '161f742706465aa7292faeeefd0a59025e00aa49'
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
current = list(csv.DictReader(
    (line for line in (ROOT / 'Validation/References/Upstream/store-tests-current.tsv').read_text().splitlines()
     if not line.startswith('#')), delimiter='\t'))
assert len(current) == 433
assert len({r['rust_path'] for r in current}) == len(current)
upstream = [r for r in inventory(PIN) if r[0] in ('ts_kv_store', 'ts_kv_store_tokio')]
expected = Counter((r[0], Path(r[1]).stem, r[4]) for r in upstream if r[3] == 'test')
actual = Counter((parts[0], 'lib' if parts[0] == 'ts_kv_store_tokio' else parts[1], parts[-1])
                 for r in current if '::rustdoc::' not in r['rust_path']
                 for parts in [r['rust_path'].split('::')])
assert len(list(expected.elements())) == 429
assert actual == expected, (actual - expected, expected - actual)
for row in current:
    assert labels.get(row['rust_path']) == row['swift_file'], row
assert len([r for r in upstream if r[3] == 'rustdoc-fence' and 'ignore' in r[4]]) == 6
assert len([r for r in upstream if r[3] == 'rustdoc-fence' and 'ignore' not in r[4]]) == 4
assert not any('.disabled(' in file.read_text() for file in (ROOT / 'Tests/StoreTests').glob('*.swift'))
print('Store coverage: 429 current tests, 4 Rustdoc aliases, 6 ignored syntax fences; '
      'all 377 historical mappings retained, including the compiler rejection.')
