"""The Tailnet Lock scenario on Go's pinned testcontrol (no Headscale: it has no Tailnet Lock support).

The GoConnectivity `tailnet-lock` fixture runs, in one process, Go's
tstest/integration/testcontrol over plain HTTP on loopback, a TLS DERP server
signed by a CA it writes, and two Go tsnet nodes: one that locks the tailnet
and signs keys, and one that nobody signed. The Swift node checks what it
drops, joins with a pre-signed auth key, rotates its node key, and exchanges
data with the Go signer after each. It then follows added and removed trusted
keys, and exchanges updates both ways after control's history forks. No host
TUN, routing, DNS or firewall changes.
"""
import json
import os
import shutil
import subprocess

from harness import ROOT, one_test_passed, scenario, swift_test
import gvisor_reference
import tailnet_fixture as fixture
from scenarios_tailnet import go_build_info, sha256


@scenario('tailnet-lock', 'A Swift node on a tailnet that Go locked: dropped peers, a pre-signed auth key, '
          'key rotation, trusted-key changes and two-way synchronization (pinned testcontrol)', skip_build=True)
def tailnet_lock(run):
    work = run.work('tailnet-lock-')
    print(f'Tailnet Lock artifacts: {work}', flush=True)
    if not run.args.skip_build:
        run.call([*swift_test('debug', package_path=True), '--filter', 'TailnetLockLiveTests'])
    runner = run.test_runner('TailscaleTests', per_target='TailscaleTests')
    go = run.go()
    env = fixture.go_build_environment()
    override = ['-modfile=' + str(gvisor_reference.modfile(go, ROOT / 'Validation/Interop/GoConnectivity'))] \
        if not run.dry_run else []
    with (work / 'build.log').open('w') as log:
        run.go_build(go, 'GoConnectivity', './cmd/tailnet-lock', work / 'tailnet-lock', env, extra=override, log=log)
    run.live()
    (work / 'provenance.json').write_text(json.dumps({
        'sha256': {str(path): sha256(path) for path in (runner, work / 'tailnet-lock')},
        'go_build_info': go_build_info(go, work, ('tailnet-lock',), env),
        'go_compiler_sha256': sha256(go),
        'gvisor_recovery': gvisor_reference.provenance(go),
    }, indent=2) + '\n')
    state = work / 'state'
    state.mkdir()
    process = None
    try:
        with (work / 'go.log').open('w') as go_log:
            process = subprocess.Popen([str(work / 'tailnet-lock'), str(state)], env=dict(env, GOMAXPROCS='2'),
                                       stdout=go_log, stderr=go_log)
            fixture.wait_for(lambda: (state / 'ready.json').exists(), [process], timeout=90,
                             what='Go signer and unsigned node')
            with (work / 'swift.log').open('w') as swift_log:
                subprocess.run([str(runner), '--testing-library', 'swift-testing', '--filter',
                                'TailscaleTests.TailnetLockLiveTests', '--no-parallel'],
                               env=dict(os.environ, SWIFT_TAILSCALE_LOCK_DIR=str(state)),
                               stdout=swift_log, stderr=swift_log, timeout=200, check=True)
            process.wait(timeout=10)
            if process.returncode != 0:
                raise RuntimeError(f'Go fixture exited {process.returncode}')
        report = (work / 'swift.log').read_text()
        print(report, flush=True)
        if not one_test_passed(report):
            raise RuntimeError('expected exactly one enabled passing Tailnet Lock test')
        print(json.dumps({'scenario': 'tailnet-lock', 'artifacts': str(work)}), flush=True)
    finally:
        fixture.stop(process)
        for name in ('go-lock-signer', 'go-unsigned', 'swift'):
            shutil.rmtree(state / name, ignore_errors=True)
