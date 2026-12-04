#!/usr/bin/env python3
"""Positive CPU/RSS controls for the process sampler, outside timing captures."""
import json
import os
import subprocess
import sys
from measure import process_sample


def controls(go):
    allocation=json.loads(subprocess.check_output([str(go),'--allocation-control'],text=True,
        env=dict(os.environ,GOMAXPROCS='2',GOGC='100',GOMEMLIMIT='off')))
    program='''import sys,time
print("ready",flush=True)
sys.stdin.readline()
data=bytearray(64*1024*1024)
for i in range(0,len(data),4096):data[i]=1
end=time.monotonic()+.3
while time.monotonic()<end:pass
print("loaded",flush=True)
sys.stdin.readline()
'''
    p=subprocess.Popen([sys.executable,'-c',program],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    try:
        if p.stdout.readline().strip()!='ready':raise RuntimeError('memory control not ready')
        before=process_sample(p.pid)
        p.stdin.write('start\n');p.stdin.flush()
        if p.stdout.readline().strip()!='loaded':raise RuntimeError('memory control failed')
        after=process_sample(p.pid)
        if after['rss_bytes']-before['rss_bytes']<48*1024*1024:raise RuntimeError('RSS sampler missed positive control')
        if after['cpu_seconds']<=before['cpu_seconds']:raise RuntimeError('CPU sampler missed positive control')
        p.stdin.write('stop\n');p.stdin.flush()
        if p.wait(timeout=10):raise RuntimeError('control cleanup failed')
        return {'go_heap':allocation,'process':{'before':before,'after':after},'status':'passed'}
    finally:
        if p.poll() is None:p.kill();p.wait()


if __name__=='__main__':print(json.dumps(controls(sys.argv[1]),indent=2))
