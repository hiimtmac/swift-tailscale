#!/usr/bin/env python3
"""The existing 10.77/10.78 one-sided kernel NAT topology, with public API nodes.

Only private network namespaces receive interfaces/routes/firewall changes.
An opaque Unix/TCP bridge reaches the existing host Headscale fixture. DERP and
all measured application traffic remain inside the private kernel topology.
"""
import asyncio
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]


async def copy(reader,writer):
    while data:=await reader.read(65536):
        writer.write(data);await writer.drain()
    if writer.can_write_eof():writer.write_eof()


async def bridge(reader,writer,connect):
    other=None
    try:
        incoming,other=await connect()
        async with asyncio.TaskGroup() as group:
            group.create_task(copy(reader,other));group.create_task(copy(incoming,writer))
    except* (ConnectionError,OSError):
        # Control clients intentionally close/reconnect streams during node shutdown.
        pass
    finally:
        for stream in (writer,other):
            if stream:
                stream.close()
                try:await stream.wait_closed()
                except (ConnectionError,OSError):pass


async def host(fixture,port):
    work=Path(os.environ['FOUR_WAY_SAMPLE']);sock=work/'control.sock'
    async def accepted(reader,writer):
        await bridge(reader,writer,lambda:asyncio.open_connection('127.0.0.1',port))
    server=await asyncio.start_unix_server(accepted,path=sock)
    keys={'PATH','HOME','USER','LANG','LD_LIBRARY_PATH','SWIFT_TAILSCALE_CORE_API_RELAY_PORT','FOUR_WAY_SAMPLE','SWIFT_TAILSCALE_FOUR_WAY_PROFILE',
          'PROFILE_RECORDER_SERVER_URL_PATTERN','SWIFT_TAILSCALE_FOUR_WAY_RUNNER'}
    config={'fixture':str(fixture),'port':port,'namespace':os.readlink('/proc/self/ns/net'),
            'environment':{k:v for k,v in os.environ.items() if k in keys}}
    path=work/'nat-launch.json';path.write_text(json.dumps(config));path.chmod(0o600)
    process=None
    try:
        process=await asyncio.create_subprocess_exec('sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside',str(path))
        if await process.wait():raise RuntimeError('kernel NAT fixture failed')
    finally:
        if process and process.returncode is None:
            process.terminate();await process.wait()
        server.close();await server.wait_closed();sock.unlink(missing_ok=True);path.unlink(missing_ok=True)


async def inside(path):
    config=json.loads(path.read_text());work=Path(config['environment']['FOUR_WAY_SAMPLE'])
    if os.geteuid()!=0 or os.readlink('/proc/self/ns/net')==config['namespace']:
        raise RuntimeError('refusing topology changes outside private root namespace')
    uid,gid=int(os.environ['SUDO_UID']),int(os.environ['SUDO_GID'])
    commands=[];holders=[]
    def run(*args):
        commands.append(args)
        return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT)
    def ns(pid,*args):return run('nsenter','-t',str(pid),'-n',*args)
    process=None;server=None
    try:
        run('ip','link','set','lo','up')
        run('sysctl','-q','-w','net.ipv4.ip_forward=1')
        for name,subnet in [('candidate','77'),('peer','78')]:
            holder=subprocess.Popen(['unshare','--net','sleep','240']);holders.append(holder)
            deadline=time.monotonic()+5
            while os.readlink(f'/proc/{holder.pid}/ns/net')==os.readlink('/proc/self/ns/net'):
                if time.monotonic()>deadline:raise RuntimeError('namespace setup timeout')
                await asyncio.sleep(.01)
            run('ip','link','add',name,'type','veth','peer','name',name+'-in')
            run('ip','link','set',name+'-in','netns',str(holder.pid))
            run('ip','address','add',f'10.{subnet}.0.1/24','dev',name)
            run('ip','link','set',name,'up')
            ns(holder.pid,'ip','link','set','lo','up')
            ns(holder.pid,'ip','link','set',name+'-in','name','eth0')
            ns(holder.pid,'ip','address','add',f'10.{subnet}.0.2/24','dev','eth0')
            ns(holder.pid,'ip','link','set','eth0','up')
            ns(holder.pid,'ip','route','add','default','via',f'10.{subnet}.0.1')
        scenario=json.loads((work/'spec.json').read_text())['scenario']
        rules='''table ip four_way_nat {
 chain postrouting { type nat hook postrouting priority srcnat; policy accept;
  ip saddr 10.77.0.0/24 ip daddr 10.78.0.2 meta l4proto udp counter snat to 10.78.0.1:40000
 }
 chain forward { type filter hook forward priority 10; policy accept;
  iifname "peer" oifname "candidate" meta l4proto udp ct state new counter drop
 }
}
'''
        if scenario!='nat':
            verdict='drop' if scenario=='relay' else 'accept'
            rules=f'''table inet four_way_path {{
 chain forward {{ type filter hook forward priority 10; policy accept;
  meta l4proto udp counter {verdict}
 }}
}}
'''
        # Forwarded peer UDP, plus DERP TCP at the router, classify each payload
        # interval independently of either application's own path reports.
        relay=int(config['environment']['SWIFT_TAILSCALE_CORE_API_RELAY_PORT'])
        rules+=f'''table inet four_way_traffic {{
 chain forward {{ type filter hook forward priority 20; policy accept;
  meta l4proto udp counter
 }}
 chain input {{ type filter hook input priority 20; policy accept;
  tcp dport {relay} counter comment "derp-in"
 }}
 chain output {{ type filter hook output priority 20; policy accept;
  tcp sport {relay} counter comment "derp-out"
 }}
}}
'''
        (work/'nat.nft').write_text(rules);run('nft','-f',str(work/'nat.nft'))
        # Recovery diagnostics only; ordinary comparisons retain the default path.
        spec=json.loads((work/'spec.json').read_text())
        loss=spec.get('loss_percent',0)
        reorder=spec.get('reorder_percent',0)
        if loss or reorder:
            options=[]
            if reorder:options+=['delay','2ms','reorder',f'{reorder}%']
            if loss:options+=['loss',f'{loss}%']
            for name in ('candidate','peer'):
                run('tc','qdisc','add','dev',name,'root','netem',*options)
        async def accepted(reader,writer):
            await bridge(reader,writer,lambda:asyncio.open_unix_connection(work/'control.sock'))
        server=await asyncio.start_server(accepted,'10.77.0.1',config['port'])
        env=dict(config['environment'],FOUR_WAY_CANDIDATE_NS=str(holders[0].pid),
                 FOUR_WAY_PEER_NS=str(holders[1].pid),FOUR_WAY_CONTROL_ADDRESS='10.77.0.1')
        process=await asyncio.create_subprocess_exec('setpriv','--reuid',str(uid),'--regid',str(gid),'--clear-groups',
            sys.executable,config['environment'].get('SWIFT_TAILSCALE_FOUR_WAY_RUNNER',str(ROOT/'scripts/benchmarks/benchmark-four-way.py')),
            '--fixture',config['fixture'],'--control-port',str(config['port']),env=env)
        status=await process.wait()
        if loss or reorder:
            (work/'netem-counters.json').write_text(json.dumps({
                name:json.loads(run('tc','-j','-s','qdisc','show','dev',name))
                for name in ('candidate','peer')},indent=2)+'\n')
        counters=run('nft','list','ruleset');(work/'nat-counters.txt').write_text(counters)
        if status:raise RuntimeError('NAT application sample failed')
        result=json.loads((work/'result.json').read_text())
        if result['observed_path']=='direct' and not any(int(x)>0 for x in re.findall(r'counter packets (\d+)',counters)):
            raise RuntimeError('no kernel UDP/NAT packets observed for direct sample')
    finally:
        if process and process.returncode is None:process.terminate();await process.wait()
        if server:server.close();await server.wait_closed()
        for holder in holders:
            holder.terminate();holder.wait()
        (work/'topology-commands.json').write_text(json.dumps(commands,indent=2)+'\n')
        for name in ('nat.nft','nat-counters.txt','topology-commands.json'):
            if (work/name).exists():os.chown(work/name,uid,gid)


if __name__=='__main__':
    if sys.argv[1]=='--inside':asyncio.run(inside(Path(sys.argv[2])))
    else:asyncio.run(host(Path(sys.argv[1]),int(sys.argv[2])))
