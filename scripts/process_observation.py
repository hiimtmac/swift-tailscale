"""Sample a child process's CPU ticks and resident memory from /proc while it runs.

Linux only. Samples are process-scoped and independent of the cumulative
allocation counters; `SWIFT_TAILSCALE_BRIDGE_PROFILE=1` also attaches `perf record`.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def run_observed(command, env, log, output):
    """Process-scoped CPU/RSS observations; independent from cumulative allocations."""
    samples = []
    start = time.monotonic()
    process = subprocess.Popen(command, env=env, stdout=log, stderr=log)
    profiler = None
    perf_log = None
    try:
        if env.get('SWIFT_TAILSCALE_BRIDGE_PROFILE') == '1':
            perf_log = output.with_suffix('.perf.log').open('w')
            profiler = subprocess.Popen(['sudo', '-n', 'perf', 'record', '-e', 'task-clock:u', '-F', '999',
                                         '-g', '--clockid', 'realtime', '-p', str(process.pid),
                                         '-o', str(output.with_suffix('.perf.data'))], stdout=perf_log, stderr=perf_log)
        while process.poll() is None:
            try:
                stat = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()
                status = Path(f'/proc/{process.pid}/status').read_text().splitlines()
                memory = {line.split(':')[0]: int(line.split()[1]) for line in status
                          if line.startswith(('VmRSS:', 'VmHWM:'))}
                samples.append(dict(wall_ns=time.time_ns(), user_ticks=int(stat[11]),
                                    system_ticks=int(stat[12]), **memory))
            except FileNotFoundError:
                pass  # Process exit can race the final observation.
            if time.monotonic() - start > 175:
                raise subprocess.TimeoutExpired(command, 175)
            time.sleep(.01)
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, command)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        output.write_text(json.dumps({'pid': process.pid, 'ticks_per_second': os.sysconf('SC_CLK_TCK'),
                                     'poll_seconds': .01, 'samples': samples}, separators=(',', ':')) + '\n')
        if profiler is not None:
            initiating_error = sys.exception()
            try:
                profiler.wait(timeout=20)
                if profiler.returncode:
                    raise RuntimeError('perf recording failed; preserve this diagnostic attempt')
                subprocess.run(['sudo', '-n', 'chown', f'{os.getuid()}:{os.getgid()}',
                                str(output.with_suffix('.perf.data'))], check=True)
            except Exception as cleanup_error:
                if initiating_error is None:
                    raise
                initiating_error.add_note(f'Profiler cleanup also failed: {cleanup_error}')
            finally:
                perf_log.close()
