#!/usr/bin/env python3
"""Compare the pinned Go sender with the isolated RACK/RTO repair candidate.

Run in the normal bounded systemd scope. Only the three project regressions run;
the module cache, normal references, manifests and Swift builds stay unchanged.
The unmodified sender must fail both recovery regressions and pass the control.
"""
import sys
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go_toolchain import go_tool
import gvisor_reference

ROOT = Path(__file__).resolve().parents[2]
# The Go peer whose graph selects the reviewed module (gvisor_reference.PIN).
DRIVER = ROOT / 'Validation/Interop/GoConnectivity'
PACKAGE = 'gvisor.dev/gvisor/pkg/tcpip/transport/tcp'
TESTS = ('PartialACKDuringRTO', 'ReorderTimerDuringRTO', 'ReorderTimerOutsideRTO')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    go = go_tool()
    env = dict(os.environ, GOTOOLCHAIN='local', GOMAXPROCS='2', GOPROXY='off')
    pin = gvisor_reference.identity()
    patch = ROOT / pin['patch']
    harness = ROOT / 'scripts/runtime/GVisorRecoveryRegression.go'
    record = {'commands': [], 'patch_sha256': sha(patch), 'harness_sha256': sha(harness)}
    boundaries = {Path(name).name: hashes for name, hashes in pin['files'].items()}

    def run(label, command, expected=0, cwd=DRIVER):
        with (out / (label + '.log')).open('w') as log:
            result = subprocess.run(command, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
        record['commands'].append({'label': label, 'argv': command, 'exit_code': result.returncode})
        if result.returncode != expected:
            raise RuntimeError(f'{label}: exit {result.returncode}, expected {expected}; see retained log')
        return (out / (label + '.log')).read_text()

    source = None
    try:
        module = json.loads(run('module', [go, 'list', '-mod=readonly', '-m', '-json', 'gvisor.dev/gvisor']))
        if module['Version'] != pin['version'] or 'Replace' in module:
            raise RuntimeError('Review the changed reference before refreshing this diagnostic')
        source = Path(module['Dir']) / 'pkg/tcpip/transport/tcp'
        for name in ('snd.go', 'rack.go'):
            if sha(source / name) != boundaries[name]['original']:
                raise RuntimeError(f'Unreviewed original sender source: {name}')
        record['version'] = module['Version']
        record['go_version'] = run('go-version', [go, 'version']).strip()
        candidate = out / 'gvisor'
        shutil.copytree(module['Dir'], candidate)
        target = candidate / 'pkg/tcpip/transport/tcp'
        target.chmod(0o755)
        for name in ('snd.go', 'rack.go'):
            (target / name).chmod(0o644)
        shutil.copyfile(harness, target / 'swift_tailscale_rto_regression_test.go')
        modfile = out / 'probe.mod'
        shutil.copyfile(DRIVER / 'go.mod', modfile)
        shutil.copyfile(DRIVER / 'go.sum', out / 'probe.sum')
        run('isolated-modfile', [go, 'mod', 'edit', '-modfile=' + str(modfile),
                                '-replace=gvisor.dev/gvisor=' + str(candidate)])

        def test(label, expected, race=False):
            text = run(label, [go, 'test', '-mod=readonly', '-p=1', '-modfile=' + str(modfile),
                               '-run', '^TestSwiftTailscale', '-count=1', '-timeout=30s', '-v',
                               *(['-race'] if race else []), PACKAGE], expected)
            for index, name in enumerate(TESTS):
                status = 'FAIL' if expected and index < 2 else 'PASS'
                if f'--- {status}: TestSwiftTailscale{name} ' not in text:
                    raise RuntimeError(f'Missing expected {status} for {name}')
                for controller in ('reno', 'cubic'):
                    if f'--- {status}: TestSwiftTailscale{name}/{controller} ' not in text:
                        raise RuntimeError(f'Missing {controller} {status} for {name}')
            if expected and ('partial ACK restarted fast recovery' not in text
                             or 'reorder timer restarted fast recovery' not in text):
                raise RuntimeError('Original sender failed for an unexpected reason')

        test('original', 1)
        run('patch-candidate', ['patch', '--batch', '-p1', '-i', str(patch)], cwd=target)
        for name in ('snd.go', 'rack.go'):
            if sha(target / name) != boundaries[name]['candidate']:
                raise RuntimeError(f'Unexpected candidate source: {name}')
        test('candidate', 0)
        test('candidate-race', 0, race=True)
        record['complete'] = True
        print('Reno and CUBIC: original fails both recovery cases and passes the control; candidate passes all six cases, including -race.')
    finally:
        if source is not None:
            record['module_cache_unchanged'] = all(
                sha(source / name) == boundaries[name]['original'] for name in ('snd.go', 'rack.go'))
        (out / 'result.json').write_text(json.dumps(record, indent=2) + '\n')
        if source is not None and not record['module_cache_unchanged']:
            raise RuntimeError('Normal module cache identity changed')


if __name__ == '__main__':
    main()
