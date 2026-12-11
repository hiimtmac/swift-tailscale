#!/usr/bin/env python3
"""Native iOS Simulator URLSession/managed-proxy acceptance against the disposable Headscale fixture.

Builds Validation/AppleSimulator for a dedicated simulator device, trusts the
fixture CA only in that device's trust store (`simctl keychain add-root-cert`),
and runs the in-app probe matrix against the pinned Go tsnet peer over direct
and forced-DERP paths. The host keychain is never modified. Set
SWIFT_TAILSCALE_HEADSCALE_BINARY to a native Headscale built from the pinned source when
no container runtime is available.
"""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time


# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go_toolchain import go_tool
import build_jobs
import tailnet_fixture as fixture
from tailnet_fixture import free_port
from validation_cache import ROOT

BUNDLE = 'dev.swift-tailscale.SimulatorProbe'
PROJECT = ROOT / 'Validation/AppleSimulator/SimulatorProbe.xcodeproj'
PEER_NAME = 'go-proxy.registration.test'
# Disposable fixture state needs fsync and Unix sockets; keep it on a local volume.
FIXTURE_PARENT = Path(os.environ.get('SWIFT_TAILSCALE_FIXTURE_PARENT', '/tmp/swift-tailscale-simulator-fixtures'))


def simctl(*arguments, **kwargs):
    return subprocess.run(['xcrun', 'simctl', *arguments], check=True, text=True, capture_output=True, **kwargs).stdout


def wait_for(condition, processes, timeout, what):
    # In-app reports are files in the simulator container; poll them gently.
    return fixture.wait_for(condition, processes, timeout, what, interval=.25)


class OSRouteHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'os-route'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


def read_report(documents):
    try:
        return json.loads((documents / 'probe-result.json').read_text())
    except (OSError, ValueError):
        return None


def serve_fixture(args):
    work = fixture.fixture_directory(args.fixture, FIXTURE_PARENT)
    output = Path(os.environ['SWIFT_TAILSCALE_SIM_OUTPUT'])
    scenario = os.environ['SWIFT_TAILSCALE_SIM_SCENARIO']
    device = os.environ['SWIFT_TAILSCALE_SIM_DEVICE']
    transition = int(os.environ['SWIFT_TAILSCALE_SIM_BACKGROUND_SECONDS'])
    relay_port = os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT']
    directory = work / 'proxy'
    directory.mkdir()
    fixture.install_relay_certificate(work)
    with (output / f'{scenario}-certificate.log').open('w') as log:
        fixture.issue_certificate(work, directory, PEER_NAME, log)
    env = fixture.relay_environment(work, scenario, SWIFT_TAILSCALE_PROXY_LIFETIME_SECONDS='1200')
    os_server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), OSRouteHandler)
    threading.Thread(target=os_server.serve_forever, daemon=True).start()
    processes = []
    documents = None
    try:
        with (output / f'{scenario}-relay.log').open('w') as relay_log, (output / f'{scenario}-go.log').open('w') as go_log:
            processes.append(subprocess.Popen(
                fixture.derper_command(output / 'derper', f'127.0.0.1:{relay_port}', work, directory / 'derper.json'),
                env=env, stdout=relay_log, stderr=relay_log))
            processes.append(subprocess.Popen(
                [str(output / 'proxy-http'), str(directory), f'https://localhost:{args.control_port}/', str(work / 'auth.key'), scenario],
                env=env, stdout=go_log, stderr=go_log))
            ready = directory / 'go-ready.json'
            wait_for(ready.exists, processes, 120, 'Go peer readiness')
            addresses = json.loads(ready.read_text())
            ipv4 = next(address for address in addresses if ':' not in address)
            ipv6 = next(address for address in addresses if ':' in address)

            simctl('keychain', device, 'reset')
            simctl('keychain', device, 'add-root-cert', str(work / 'ca.pem'))
            documents = Path(simctl('get_app_container', device, BUNDLE, 'data').strip()) / 'Documents'
            documents.mkdir(exist_ok=True)
            (documents / 'probe-result.json').unlink(missing_ok=True)
            configuration = {
                'controlURL': f'https://localhost:{args.control_port}/',
                'authKey': (work / 'auth.key').read_text().strip(),
                'scenario': scenario, 'peerName': PEER_NAME, 'peerIPv4': ipv4, 'peerIPv6': ipv6,
                'osURL': f'http://127.0.0.1:{os_server.server_address[1]}/',
            }
            (documents / 'probe-config.json').write_text(json.dumps(configuration))
            simctl('launch', '--terminate-running-process', f'--stdout={output / f"{scenario}-app.log"}',
                   f'--stderr={output / f"{scenario}-app.log"}', device, BUNDLE)

            def phase(*names):
                report = read_report(documents)
                return report if report and (report['phase'] in names or report.get('failure')) else None

            report = wait_for(lambda: phase('awaiting-background', 'complete'), processes, 900, 'in-app matrix')
            if report['phase'] == 'awaiting-background' and not report.get('failure'):
                # Launching another app moves the probe to the background; relaunching resumes it.
                simctl('launch', device, 'com.apple.Preferences')
                wait_for(lambda: phase('backgrounded', 'complete'), processes, 60, 'background transition')
                time.sleep(transition)
                simctl('launch', device, BUNDLE)
                report = wait_for(lambda: phase('complete'), processes, transition + 240, 'resume checks')
            (directory / 'swift-done').touch()
            go_result = directory / 'go-result.json'
            peer = processes[1]
            wait_for(lambda: go_result.exists() or peer.poll() is not None, [], 30, 'Go path result')
            go = json.loads(go_result.read_text()) if go_result.exists() else {'exit': peer.returncode}
        (output / f'{scenario}-probe.json').write_text(json.dumps(report, indent=2) + '\n')
        (output / f'{scenario}-go-result.json').write_text(json.dumps(go, indent=2) + '\n')
        failed = [check['name'] for check in report['checks'] if not check['passed']]
        print(json.dumps({'scenario': scenario, 'checks': len(report['checks']), 'failed': failed,
                          'failure': report.get('failure'), 'go': go}))
        if failed or report.get('failure') or go.get('path') != scenario:
            raise RuntimeError(f'{scenario} acceptance failed; artifacts: {output}')
    finally:
        os_server.shutdown()
        if documents is not None:
            # The configuration holds the disposable fixture's auth key.
            (documents / 'probe-config.json').unlink(missing_ok=True)
        subprocess.run(['xcrun', 'simctl', 'terminate', device, BUNDLE], capture_output=True)
        subprocess.run(['xcrun', 'simctl', 'keychain', device, 'reset'], capture_output=True)
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        for secret in (work / 'localhost.key', directory / 'derper.json', directory / 'proxy.key'):
            secret.unlink(missing_ok=True)
        shutil.rmtree(directory / 'go-state', ignore_errors=True)


def device_identifier(name, device_type):
    devices = json.loads(simctl('list', 'devices', '--json'))['devices']
    for runtime, entries in devices.items():
        for entry in entries:
            if entry['name'] == name and entry.get('isAvailable'):
                return entry['udid'], False
    # Device-specific runtimes (for example `SimRuntime.iOS-27-2-iPhone19-4`) reject
    # other device types; use the general runtime of each version.
    runtimes = [r for r in json.loads(simctl('list', 'runtimes', '--json'))['runtimes']
                if r['platform'] == 'iOS' and r['isAvailable']
                and r['identifier'].rsplit('.', 1)[-1].count('-') == 2]
    runtime = max(runtimes, key=lambda r: [int(part) for part in r['version'].split('.')])
    return simctl('create', name, device_type, runtime['identifier']).strip(), True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', action='append', choices=['direct', 'relay'])
    parser.add_argument('--output', type=Path, default=ROOT / '.build/apple-simulator/latest')
    parser.add_argument('--device-name', default='swift-tailscale-simulator-probe')
    parser.add_argument('--device-type', default='iPhone 17')
    parser.add_argument('--configuration', choices=['Debug', 'Release'], default='Debug')
    parser.add_argument('--background-seconds', type=int, default=30)
    parser.add_argument('--keep-device', action='store_true', help='Keep the dedicated simulator after the run')
    parser.add_argument('--fixture', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--control-port', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.fixture:
        serve_fixture(args)
        return
    output = args.output.resolve()
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    go = go_tool()
    env = fixture.go_build_environment()
    fixture.build_peer_and_relay(go, output, 'proxy-http', 'proxy-http', env)
    device, created = device_identifier(args.device_name, args.device_type)
    derived = ROOT / '.build/apple-simulator/DerivedData'
    try:
        subprocess.run(['xcrun', 'simctl', 'boot', device], capture_output=True)
        simctl('bootstatus', device, '-b')
        with (output / 'xcodebuild.log').open('w') as log:
            subprocess.run(['xcodebuild', '-project', str(PROJECT), '-scheme', 'TailnetProbe', '-configuration', args.configuration,
                            '-destination', f'id={device}', '-derivedDataPath', str(derived), *build_jobs.xcodebuild_flag(),
                            # The pinned swift-serialization macro (SerializationMacros) would
                            # otherwise wait for interactive Xcode trust approval.
                            '-skipMacroValidation', '-skipPackagePluginValidation', 'build'],
                           check=True, stdout=log, stderr=log)
        app = derived / f'Build/Products/{args.configuration}-iphonesimulator/TailnetProbe.app'
        simctl('install', device, str(app))
        binary = app / 'TailnetProbe'
        (output / 'provenance.json').write_text(json.dumps({
            'device': json.loads(simctl('list', 'devices', device, '--json'))['devices'],
            'xcodebuild': subprocess.check_output(['xcodebuild', '-version'], text=True),
            'sha256': {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in [binary, output / 'proxy-http', output / 'derper'] if path.is_file()},
            'go_build_info': {name: subprocess.check_output([go, 'version', '-m', str(output / name)], env=env, text=True)
                              for name in ['proxy-http', 'derper']},
        }, indent=2) + '\n')
        status = 0
        for scenario in args.scenario or ['direct', 'relay']:
            fixture_env = dict(env, SWIFT_TAILSCALE_FIXTURE_RUNNER=str(Path(__file__).resolve()), SWIFT_TAILSCALE_SIM_OUTPUT=str(output),
                               SWIFT_TAILSCALE_FIXTURE_PARENT=str(FIXTURE_PARENT),
                               SWIFT_TAILSCALE_SIM_SCENARIO=scenario, SWIFT_TAILSCALE_SIM_DEVICE=device,
                               SWIFT_TAILSCALE_SIM_BACKGROUND_SECONDS=str(args.background_seconds),
                               SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
            with (output / f'{scenario}-fixture.log').open('w') as log:
                result = subprocess.run(['bash', str(fixture.CONTROL_MAP)], cwd=ROOT, env=fixture_env,
                                        stdout=log, stderr=subprocess.STDOUT)
            print((output / f'{scenario}-fixture.log').read_text(), flush=True)
            status = status or result.returncode
        sys.exit(status)
    finally:
        if created and not args.keep_device:
            subprocess.run(['xcrun', 'simctl', 'shutdown', device], capture_output=True)
            subprocess.run(['xcrun', 'simctl', 'delete', device], capture_output=True)


if __name__ == '__main__':
    main()
