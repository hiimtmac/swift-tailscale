"""Tailscale Services scenarios on Go's pinned testcontrol (no Headscale: it has no Services support).

The GoConnectivity `services` fixture runs, in one process, Go's
tstest/integration/testcontrol over plain HTTP on loopback, a TLS DERP server
signed by a CA it writes, a tagged tsnet host serving a TCP echo Service
through ListenService, and a Go tsnet client that checks the Service before
the Swift node joins. The Swift node then answers c2n requests and, once
control tags it, hosts its own Service, which control lists through c2n
GET /vip-services and the Go client reaches. No host TUN, routing, DNS or
firewall changes.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from harness import ROOT, one_test_passed, scenario, swift_test
import gvisor_reference
import tailnet_fixture as fixture
from scenarios_tailnet import go_build_info, sha256


@scenario('services', 'A Swift node reaching a Go tsnet-hosted Tailscale Service by name and address, '
          'answering c2n requests and hosting a Service for a Go client (pinned testcontrol)', skip_build=True)
def services(run):
    work = run.work('services-')
    print(f'Services artifacts: {work}', flush=True)
    if not run.args.skip_build:
        run.call([*swift_test('debug', package_path=True), '--filter', 'ServiceClientLiveTests'])
    runner = run.test_runner('TailscaleTests', per_target='TailscaleTests')
    go = run.go()
    env = fixture.go_build_environment()
    override = ['-modfile=' + str(gvisor_reference.modfile(go, ROOT / 'Validation/Interop/GoConnectivity'))] \
        if not run.dry_run else []
    with (work / 'services-build.log').open('w') as log:
        run.go_build(go, 'GoConnectivity', './cmd/services', work / 'services', env, extra=override, log=log)
    run.live()
    (work / 'provenance.json').write_text(json.dumps({
        'sha256': {str(path): sha256(path) for path in (runner, work / 'services')},
        'go_build_info': go_build_info(go, work, ('services',), env),
        'go_compiler_sha256': sha256(go),
        'gvisor_recovery': gvisor_reference.provenance(go),
    }, indent=2) + '\n')
    state = work / 'state'
    state.mkdir()
    process = None
    try:
        with (work / 'go.log').open('w') as go_log:
            process = subprocess.Popen([str(work / 'services'), str(state)], env=dict(env, GOMAXPROCS='2'),
                                       stdout=go_log, stderr=go_log)
            fixture.wait_for(lambda: (state / 'services-ready.json').exists(), [process], timeout=90,
                             what='Go Service host and client')
            ready = json.loads((state / 'services-ready.json').read_text())
            print(json.dumps({'go_client': ready['go_client']}), flush=True)
            with (work / 'swift.log').open('w') as swift_log:
                subprocess.run([str(runner), '--testing-library', 'swift-testing', '--filter',
                                'TailscaleTests.ServiceClientLiveTests', '--no-parallel'],
                               env=dict(os.environ, SWIFT_TAILSCALE_SERVICES_DIR=str(state)),
                               stdout=swift_log, stderr=swift_log, timeout=200, check=True)
            process.wait(timeout=10)
            if process.returncode != 0:
                raise RuntimeError(f'Go fixture exited {process.returncode}')
        report = (work / 'swift.log').read_text()
        print(report, flush=True)
        if not one_test_passed(report):
            raise RuntimeError('expected exactly one enabled passing Services test')
        print(json.dumps({'scenario': 'services', 'c2n': json.loads((state / 'c2n.json').read_text()),
                          'swift_host': json.loads((state / 'swift-host.json').read_text()),
                          'artifacts': str(work)}), flush=True)
    finally:
        fixture.stop(process)
        for name in ('go-service-host', 'go-service-client'):
            shutil.rmtree(state / name, ignore_errors=True)
