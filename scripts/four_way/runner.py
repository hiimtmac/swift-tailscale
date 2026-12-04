"""Sample files and fixture supervision shared by the four-way and application-path runners."""
import json
import os
from pathlib import Path
import signal
import subprocess

from measure import publish

ROOT = Path(__file__).resolve().parents[2]


def write(path, value):
    publish(path, json.dumps(value, indent=2) + '\n')


def read(path):
    return json.loads(path.read_text())


def paths(path):
    """Complete path-observation records from a peer's paths.jsonl; a partial last line is ignored."""
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.endswith('}')]


def run_fixture(command, env, log, work):
    """Run one sample's fixture in its own session; kill the whole group after 240 seconds."""
    process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=log, stderr=log, start_new_session=True)
    try:
        return process.wait(timeout=240)
    except subprocess.TimeoutExpired:
        write(work / 'failure.json', {'status': 'failed', 'error': 'fixture exceeded 240 seconds'})
        return 124
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
