#!/usr/bin/env python3
"""Profile separate public TCP diagnostics without changing the timing runner.

Run inside the usual bounded systemd scope. Attaches only to candidate PIDs;
records after readiness, then filters reports to the published payload window.
The cpu/syscalls modes require the already reviewed, privileged process-scoped
perf capability. The recorder mode needs no privilege: the swift-tailscale driver serves
in-process samples (swift-profile-recorder) on a Unix socket, requested once the
payload interval begins. Summarize either output with summarize-profile.py.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]


def read(path):
    return json.loads(path.read_text())


def stop(record):
    process = record['process']
    if process.poll() is None:
        subprocess.run(['sudo', '-n', 'kill', '-INT', '--', f'-{process.pid}'], check=True)
    process.wait(timeout=20)
    record['log'].close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--bytes', type=int, default=64 * 1024 * 1024)
    parser.add_argument('--mode', choices=['cpu', 'syscalls', 'recorder'], default='cpu')
    parser.add_argument('--recorder-samples', type=int, default=300,
                        help='recorder mode: snapshots to take; keep the window inside the payload interval')
    parser.add_argument('--recorder-interval-ms', type=int, default=10)
    parser.add_argument('--recorder-sampling', choices=['cpu', 'wall'], default='cpu',
                        help='cpu: running/runnable threads only; wall: every thread, including waits')
    parser.add_argument('--role', action='append', choices=['send', 'receive'])
    parser.add_argument('--scenario', choices=['direct', 'relay', 'nat'], default='direct')
    parser.add_argument('--connections', type=int, default=1)
    parser.add_argument('--nio-event-loops', type=int, choices=[1, 2, 4],
                        help='forwarded Swift-only NIO thread-count diagnostic')
    parser.add_argument('--candidate', action='append', choices=['swift-tailscale', 'go', 'rust', 'kit'])
    args = parser.parse_args()
    if not sys.platform.startswith('linux'):
        parser.error('this diagnostic requires Linux perf and /proc')
    if args.bytes < 1:
        parser.error('payload must be positive')
    if args.mode == 'recorder' and set(args.candidate or ['swift-tailscale']) != {'swift-tailscale'}:
        parser.error('recorder mode profiles only the swift-tailscale driver; use --candidate swift-tailscale')
    output = args.output.resolve()
    longest_socket = output / f'{args.scenario}-receive-c{args.connections}-0-swift-tailscale/control.sock'
    if len(os.fsencode(longest_socket)) >= 108:
        parser.error('output path is too long for the Linux fixture socket; use a short path under .build')
    output.mkdir(parents=True)  # Never replace a previous diagnostic.
    (output / 'profile-policy.json').write_text(json.dumps({
        'mode': args.mode, 'command': sys.argv,
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'window': 'published payload timestamp through observation of both receiver results',
        'completion_poll_seconds': .01,
        'cpu': '999 Hz user task-clock, candidate process only, frame-pointer call stacks',
        'syscalls': 'separate trace diagnostic; syscall entry counts are not packet counts',
        'recorder': {'samples': args.recorder_samples, 'interval_ms': args.recorder_interval_ms,
                     'sampling': args.recorder_sampling,
                     'note': 'in-process stop-and-unwind snapshots; perturbs timing more than perf'},
        'limitations': 'instrumented diagnostics, not headline timing; kernel CPU is absent from user samples',
    }, indent=2) + '\n')
    command = [sys.executable, str(ROOT / 'scripts/benchmarks/benchmark-four-way.py'),
               '--skip-build', '--scenario', args.scenario, '--connections', str(args.connections),
               '--samples', '1', '--bytes', str(args.bytes), '--output', str(output)]
    for candidate in args.candidate or (['swift-tailscale'] if args.mode == 'recorder' else []):
        command += ['--candidate', candidate]
    for role in args.role or []:
        command += ['--role', role]
    if args.nio_event_loops:
        command += ['--nio-event-loops', str(args.nio_event_loops)]
    environment = dict(os.environ)
    if args.mode == 'recorder':
        # The measured driver omits the sampler; build the separate trait binary.
        with (output / 'profiled-build.log').open('w') as log:
            subprocess.run([sys.executable, str(ROOT / 'scripts/four_way/build.py'), 'swift-tailscale-profiled'],
                           cwd=ROOT, stdout=log, stderr=log, check=True)
        environment['SWIFT_TAILSCALE_FOUR_WAY_PROFILE_RECORDER'] = '1'
        # {PID} keeps concurrent samples' sockets distinct; /tmp keeps the path under 108 bytes.
        environment['PROFILE_RECORDER_SERVER_URL_PATTERN'] = 'unix:///tmp/swift-tailscale-swipr-{PID}.sock'
    active = {}
    done = set()
    with (output / 'runner.log').open('w') as runner_log:
        runner = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=runner_log, stderr=runner_log)
        try:
            while runner.poll() is None or active:
                for ready in output.glob('*/candidate/ready.json'):
                    sample = ready.parent.parent
                    if sample in active or sample in done:
                        continue
                    pid = read(ready)['pid']
                    if not Path(f'/proc/{pid}').exists():
                        done.add(sample)
                        continue
                    profile = sample / 'profile'
                    profile.mkdir()
                    if args.mode == 'recorder':
                        active[sample] = {'process': None, 'log': None, 'profile': profile,
                                          'metadata': {'pid': pid, 'socket': f'/tmp/swift-tailscale-swipr-{pid}.sock'}}
                        continue
                    events = (['-e', 'task-clock:u', '-F', '999', '-g'] if args.mode == 'cpu' else
                              ['-e', ','.join('syscalls:sys_enter_' + name for name in
                                             ('sendto', 'sendmsg', 'sendmmsg', 'recvfrom', 'recvmsg', 'recvmmsg',
                                              'read', 'readv', 'write', 'writev', 'futex'))])
                    invocation = ['sudo', '-n', 'perf', 'record', *events,
                                  '--clockid', 'mono', '-p', str(pid),
                                  '-o', str(profile / 'capture.data')]
                    log = (profile / 'record.log').open('w')
                    process = subprocess.Popen(invocation, stdout=log, stderr=log, start_new_session=True)
                    threads = {}
                    for task in Path(f'/proc/{pid}/task').iterdir():
                        try:
                            threads[task.name] = (task / 'comm').read_text().strip()
                        except FileNotFoundError:
                            pass  # A runtime thread may exit during observation.
                    active[sample] = {'process': process, 'log': log, 'profile': profile,
                                      'metadata': {'command': invocation, 'pid': pid,
                                                   'threads_at_attach': threads,
                                                   'candidate_affinity': sorted(os.sched_getaffinity(pid)),
                                                   'attach_requested_ns': time.monotonic_ns()}}
                for sample, record in list(active.items()):
                    metadata = record['metadata']
                    payload = sample / 'candidate/payload'
                    if payload.exists() and 'payload_start_ns' not in metadata:
                        mono_before = time.monotonic_ns()
                        wall = time.time_ns()
                        mono_after = time.monotonic_ns()
                        mono = (mono_before + mono_after) // 2
                        target = int(payload.read_text())
                        metadata.update(payload_wall_ns=target, payload_start_ns=mono + target - wall,
                                        marker_observed_wall_ns=wall,
                                        clock_conversion_uncertainty_ns=(mono_after - mono_before + 1) // 2)
                    if args.mode == 'recorder' and 'payload_wall_ns' in metadata and record['process'] is None:
                        # The marker publishes a future common start; begin sampling then.
                        time.sleep(max(0, metadata['payload_wall_ns'] - time.time_ns()) / 1e9)
                        body = json.dumps({'numberOfSamples': args.recorder_samples,
                                           'timeInterval': f'{args.recorder_interval_ms}ms',
                                           'mode': args.recorder_sampling, 'demangle': True})
                        invocation = ['curl', '--silent', '--show-error', '--fail', '--unix-socket',
                                      metadata['socket'], '--data', body, '--output',
                                      str(record['profile'] / 'samples.perf'), 'http://localhost/sample']
                        record['log'] = (record['profile'] / 'record.log').open('w')
                        record['process'] = subprocess.Popen(invocation, stdout=record['log'], stderr=record['log'])
                        metadata.update(command=invocation, sampling_started_wall_ns=time.time_ns())
                    complete = all((sample / role / 'result.json').exists() for role in ('candidate', 'peer'))
                    failed = (sample / 'failure.json').exists() or runner.poll() is not None
                    if not complete and not failed:
                        continue
                    metadata.update(payload_end_ns=time.monotonic_ns(), receiver_complete=complete)
                    if args.mode == 'recorder':
                        if record['process'] is not None:
                            # The response completes after its fixed sample count; the
                            # process stays alive until the runner's stop barrier.
                            record['process'].wait(timeout=120)
                            record['log'].close()
                            metadata['curl_exit'] = record['process'].returncode
                            metadata['sampling_finished_wall_ns'] = time.time_ns()
                            metadata['payload_finished_wall_ns'] = time.time_ns() - (time.monotonic_ns() - metadata['payload_end_ns'])
                        (record['profile'] / 'window.json').write_text(json.dumps(metadata, indent=2) + '\n')
                        print(sample.name, 'recorder profile complete' if complete else 'failed transfer retained', flush=True)
                        done.add(sample)
                        del active[sample]
                        continue
                    stop(record)
                    metadata['perf_exit'] = record['process'].returncode
                    profile = record['profile']
                    subprocess.run(['sudo', '-n', 'chown', f'{os.getuid()}:{os.getgid()}',
                                    str(profile / 'capture.data')], check=True)
                    (profile / 'window.json').write_text(json.dumps(metadata, indent=2) + '\n')
                    if complete and 'payload_start_ns' in metadata:
                        window = f"{metadata['payload_start_ns']/1e9:.9f},{metadata['payload_end_ns']/1e9:.9f}"
                        # This exact capture was just returned to the invoking
                        # user; privileged perf needs --force to read it.
                        if args.mode == 'cpu':
                            with (profile / 'samples.txt').open('w') as samples:
                                subprocess.run(['sudo', '-n', 'perf', 'script', '--force', '--time', window,
                                                '-F', 'time,period,ip,sym,dso',
                                                '-i', str(profile / 'capture.data')],
                                               check=True, stdout=samples)
                            for name, options in [('flat', ['--no-children']), ('callgraph', [])]:
                                with (profile / f'{name}.txt').open('w') as report:
                                    subprocess.run(['sudo', '-n', 'perf', 'report', '--force', '--stdio',
                                                    '--time', window, '--sort=dso,symbol', '--percent-limit', '0.2',
                                                    *options, '-i', str(profile / 'capture.data')],
                                                   check=True, stdout=report, stderr=report)
                        else:
                            trace = subprocess.check_output(['sudo', '-n', 'perf', 'script', '--force',
                                                             '--time', window, '-F', 'time,event,trace',
                                                             '-i', str(profile / 'capture.data')], text=True)
                            counts = {}
                            for event in re.findall(r'(syscalls:sys_enter_[a-z]+):', trace):
                                counts[event] = counts.get(event, 0) + 1
                            if not counts:
                                raise RuntimeError('empty syscall profile')
                            (profile / 'syscalls.txt').write_text(trace)
                            (profile / 'syscalls.json').write_text(json.dumps(counts, indent=2) + '\n')
                    print(sample.name, 'profile complete' if complete else 'failed transfer retained', flush=True)
                    done.add(sample)
                    del active[sample]
                time.sleep(.01)
            status = runner.wait()
        finally:
            for record in active.values():
                if record['process'] is not None:
                    stop(record)
            if runner.poll() is None:
                # Let the fixture owner finish and clean its private namespaces.
                # Killing only the coordinator could orphan its separate-session
                # fixture process. A profiling failure must not leak that scope.
                runner.wait()
    raise SystemExit(status)


if __name__ == '__main__':
    main()
