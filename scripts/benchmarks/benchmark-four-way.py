#!/usr/bin/env python3
"""Four public application APIs, isolated processes, a pinned Go peer, local Headscale/DERP.

Linux: invoke in the repository's bounded systemd scope. macOS: use native
toolchains with SWIFT_TAILSCALE_HEADSCALE_BINARY (local fixture: direct and relay)
or an external test-tailnet profile; affinity and kernel NAT are unavailable.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'scripts/four_way'),str(ROOT/'scripts')]
from build import build, BASE, OUT, PINS, source_hashes, go_tool, reference_provenance, configure
from measure import balanced_order, darwin_thread_names, process_sample, validate, summarize, observation_complete, publish, candidate_environment, nio_thread_count, filter_policy
from controls import controls
from runner import paths, read, run_fixture, write
import tailnet_fixture as fixture

# Workloads that time whole connections (open, deliver, close) instead of a payload window.
CONNECTION_WORKLOADS=('churn','first-connection')


def kernel_counter():
    if not os.environ.get('FOUR_WAY_PEER_NS'):return None
    rules=json.loads(subprocess.check_output(['sudo','-n','nft','-j','list','chain','inet','four_way_traffic','forward'],text=True))
    counters=[expression['counter'] for item in rules['nftables'] if 'rule' in item
              for expression in item['rule']['expr'] if 'counter' in expression]
    if len(counters)!=1:raise RuntimeError('missing independent kernel traffic counter')
    return counters[0]


def serve(args):
    work=Path(os.environ['FOUR_WAY_SAMPLE'])
    spec=read(work/'spec.json')
    if spec.get('reference_profile','upstream')!=args.reference_profile:
        raise RuntimeError('Fixture reference profile differs from the recorded workload')
    control=args.fixture.resolve()
    external=read(Path(os.environ['FOUR_WAY_EXTERNAL'])) if os.environ.get('FOUR_WAY_EXTERNAL') else None
    ca=Path(external['ca_file']).resolve() if external and external.get('ca_file') else None if external else control/'ca.pem'
    port=int(os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT'])
    env=dict(os.environ,GOMAXPROCS='2',GOGC='100',GOMEMLIMIT='off',FOUR_WAY_CPUS='2',
             TS_DEBUG_ALWAYS_USE_DERP='true' if spec['scenario']=='relay' else 'false')
    env.pop('NIO_SINGLETON_GROUP_LOOP_COUNT',None)
    if ca:
        env['SSL_CERT_FILE']=str(ca)
        env['SWIFT_TAILSCALE_BENCHMARK_CA_DER']=str(fixture.write_ca_der(ca,work/'ca.der'))
    if not external:
        # Go 1.27 honors SSL_CERT_FILE on macOS and Rust reads the DER CA; the Swift
        # driver takes the disposable CA as its only trust root. The keychain is untouched.
        if platform.system()=='Darwin':env['SWIFT_TAILSCALE_FOUR_WAY_SWIFT_CA_DER']=env['SWIFT_TAILSCALE_BENCHMARK_CA_DER']
        fixture.install_relay_certificate(control)
    processes=[];logs=[]
    cpus=sorted(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else []
    # This orchestrator samples every candidate thread each 10 ms during payload;
    # keep that work on the support CPUs, beside the peer and relay, so it never
    # competes with the candidate on its own two CPUs. `launch` still pins each
    # child from `cpus`.
    if len(cpus)>2:os.sched_setaffinity(0,cpus[2:])

    def relay_snapshot(phase):
        if not spec.get('relay_diagnostics'):return
        # Separate diagnostic runs only; never add HTTP work inside payload timing.
        try:
            # expvar /vars renders MultiLabelMap as a name, not its counters.
            metrics=subprocess.check_output(['curl','--silent','--show-error','--fail',
                '--max-time','3','--cacert',str(ca),f'https://localhost:{port}/debug/varz'],text=True)
            write(work/f'relay-{phase}.json',{'format':'prometheus','text':metrics})
        except (subprocess.SubprocessError,ValueError) as error:
            write(work/f'relay-{phase}.json',{'unavailable':str(error)})

    def launch(name,command,candidate=False):
        launch_env=candidate_environment(env,spec['candidate'],spec.get('nio_event_loops')) if candidate else env
        log=(work/(name+'.log')).open('w');logs.append(log)
        if cpus:
            assigned=cpus[:2] if candidate else cpus[2:] or cpus[:2]
            command=['taskset','-c',','.join(map(str,assigned)),*command]
        if ca and candidate and spec['candidate']=='swift-tailscale' and platform.system()=='Linux':
            trust=work/'trust-launch.json'
            keys={'PATH','HOME','USER','LANG','LD_LIBRARY_PATH','SSL_CERT_FILE','GOMAXPROCS','GOGC','GOMEMLIMIT',
                  'FOUR_WAY_CPUS','TS_DEBUG_ALWAYS_USE_DERP','SWIFT_TAILSCALE_BENCHMARK_CA_DER','NIO_SINGLETON_GROUP_LOOP_COUNT','PROFILE_RECORDER_SERVER_URL_PATTERN'}
            write(trust,{'ca':str(ca),'uid':os.getuid(),'gid':os.getgid(),
                         'command':command,'environment':{k:v for k,v in launch_env.items() if k in keys}})
            command=['sudo','-n','unshare','--mount','--propagation','private',sys.executable,
                     str(ROOT/'scripts/four_way/linux_trust.py'),os.readlink('/proc/self/ns/mnt'),str(trust)]
        namespace=os.environ.get('FOUR_WAY_CANDIDATE_NS' if candidate else 'FOUR_WAY_PEER_NS') if name in ('candidate','peer') else None
        if namespace:
            runtime_keys=('PATH','HOME','USER','LANG','LD_LIBRARY_PATH','SSL_CERT_FILE','GOMAXPROCS','GOGC','GOMEMLIMIT',
                          'FOUR_WAY_CPUS','TS_DEBUG_ALWAYS_USE_DERP','SWIFT_TAILSCALE_BENCHMARK_CA_DER','NIO_SINGLETON_GROUP_LOOP_COUNT','PROFILE_RECORDER_SERVER_URL_PATTERN')
            command=['sudo','-n','nsenter','-t',namespace,'-n','setpriv','--reuid',str(os.getuid()),
                     '--regid',str(os.getgid()),'--clear-groups','env',
                     *[f'{k}={launch_env[k]}' for k in runtime_keys if k in launch_env],*command]
        process=subprocess.Popen(command,env=launch_env,stdout=log,stderr=log)
        processes.append(process)
        return process

    # Drivers pass the file's contents verbatim as the auth key, so an external
    # key file's trailing newline would reach control; use a trimmed private copy.
    auth=work/'auth.key'
    if external:
        auth.touch(mode=0o600)
        auth.write_text(Path(external['auth_file']).read_text().strip())
    try:
        if not external:
            relay=launch('derper',fixture.derper_command(OUT/'derper',f'0.0.0.0:{port}',control,work/'relay-secret.json',stun_port=3478))
        if not external:fixture.wait_for(lambda:fixture.port_open(port),processes)
        hostname=os.environ.get('FOUR_WAY_CONTROL_ADDRESS','localhost')
        base={'Control':external['control_url'] if external else f'https://{hostname}:{args.control_port}/',
              'Auth':str(auth) if external else str(control/'auth.key'),
              'Bytes':spec['bytes'],'Chunk':spec['chunk'],'Connections':spec['connections'],
              'Warmup':spec['warmup_bytes'],'Path':spec['scenario'],'FilterRules':spec.get('filter_rules',0),
              # Churn batches run on an established WireGuard session; the
              # first-connection workload keeps the cold session it starts with.
              'WarmSession':spec['workload']=='churn'}
        peer_dir=work/'peer';peer_dir.mkdir()
        peer_config=dict(base,Directory=str(peer_dir),Role='peer-receive' if spec['role']=='send' else 'peer-send',Peer='')
        write(work/'peer-config.json',peer_config)
        peer=launch('peer',[str(OUT/'go'),str(work/'peer-config.json')])
        fixture.wait_for(lambda:(peer_dir/'ready.json').exists(),processes,timeout=60)
        peer_pid=read(peer_dir/'ready.json')['pid']
        candidate_dir=work/'candidate';candidate_dir.mkdir()
        candidate_config=dict(base,Directory=str(candidate_dir),Role=spec['role'],Peer=read(peer_dir/'ready.json')['ip'])
        write(work/'candidate-config.json',candidate_config)
        born=time.monotonic_ns()
        binary=OUT/('swift-tailscale-profiled' if spec['candidate']=='swift-tailscale' and spec.get('profile_recorder') else spec['candidate'])
        candidate=launch('candidate',[str(binary),str(work/'candidate-config.json')],candidate=True)
        fixture.wait_for(lambda:(candidate_dir/'ready.json').exists(),processes,timeout=60)
        candidate_pid=read(candidate_dir/'ready.json')['pid']
        ready_ns=time.monotonic_ns()-born
        nio_threads=None
        if platform.system()=='Linux':
            names=[]
            for task in (Path('/proc')/str(candidate_pid)/'task').iterdir():
                try:names.append((task/'comm').read_text().strip())
                except FileNotFoundError:pass  # A runtime worker may finish during observation.
            nio_threads=nio_thread_count(names)
        elif platform.system()=='Darwin' and spec['candidate']=='swift-tailscale':
            nio_threads=nio_thread_count(darwin_thread_names(candidate_pid))
        if nio_threads is not None:
            if spec.get('nio_event_loops') is not None and nio_threads!=spec['nio_event_loops']:
                raise RuntimeError(f'NIO loop override not applied: observed {nio_threads}')
        discovery_start=time.time_ns()
        write(peer_dir/'target.json',{'IP':read(candidate_dir/'ready.json')['ip']})
        # Retain connected idle controls with independent process CPU and resident memory.
        idle=[]
        deadline=time.monotonic()+spec['idle_seconds']
        while time.monotonic()<deadline:
            idle.append(process_sample(candidate_pid));time.sleep(.05)
        if spec['workload']=='bulk':
            warmup_start=time.time_ns()+200_000_000
            publish(peer_dir/'start',str(warmup_start));publish(candidate_dir/'start',str(warmup_start))
            fixture.wait_for(lambda:all((p/'warm.json').exists() for p in (candidate_dir,peer_dir)),processes,timeout=60)
        settling_start=time.time_ns()
        # The peer's disco ping starts discovery; wait for a stable expected path.
        def path_ready():
            records=paths(peer_dir/'paths.jsonl')
            expected='direct' if spec['scenario']=='nat' else spec['scenario']
            return len(records)>=3 and all(p['path']==expected for p in records[-3:])
        path_start=time.monotonic_ns()
        try:fixture.wait_for(path_ready,processes,timeout=25)
        except RuntimeError:
            if spec['scenario']!='nat':raise
            records=paths(peer_dir/'paths.jsonl')
            if len(records)<3 or any(p['path']!='relay' for p in records[-3:]):raise
        path_wait_ns=time.monotonic_ns()-path_start
        if spec['workload']=='churn':
            # The peer's TSMP ping completes the handshake once its discovery
            # probe finishes (up to 20 s when the probe cannot succeed).
            fixture.wait_for(lambda:(peer_dir/'session-warmup.json').exists(),processes,timeout=30)
        # Outgoing application activity starts discovery in Swift/Rust. Peer
        # reachability can precede their five-second generation boundary, so
        # start this common floor after warmup, then verify actual payload bytes.
        fixture.wait_for(lambda:time.time_ns()>=settling_start+spec['path_settling_seconds']*1_000_000_000,processes,timeout=spec['path_settling_seconds']+10)
        start_path=paths(peer_dir/'paths.jsonl')[-1]
        established=next((p['time_ns'] for p in paths(peer_dir/'paths.jsonl') if p['path']=='direct'),None)
        relay_snapshot('before')
        kernel_before=kernel_counter()
        before=process_sample(candidate_pid);peer_before=process_sample(peer_pid)
        start_wall=time.time_ns()+200_000_000;start=time.monotonic_ns()
        publish(peer_dir/'payload',str(start_wall));publish(candidate_dir/'payload',str(start_wall))
        if spec['workload'] in CONNECTION_WORKLOADS:
            publish(peer_dir/'start',str(start_wall));publish(candidate_dir/'start',str(start_wall))
        loaded=[];peer_loaded=[]
        deadline=time.monotonic()+spec.get('transfer_timeout_seconds',30)
        while not all((p/'result.json').exists() for p in (candidate_dir,peer_dir)):
            if any(p.poll() is not None for p in processes):raise RuntimeError('application process exited before receiver completion')
            if time.monotonic()>deadline:raise TimeoutError('transfer timeout')
            if time.time_ns()>=start_wall:
                loaded.append(process_sample(candidate_pid));peer_loaded.append(process_sample(peer_pid))
            time.sleep(.01)
        elapsed=time.monotonic_ns()-start
        completed_wall=time.time_ns()
        after=process_sample(candidate_pid);peer_after=process_sample(peer_pid)
        kernel_after=kernel_counter()
        relay_snapshot('after')
        # Status counters are periodically published by tsnet; retain the lag separately.
        fixture.wait_for(lambda:observation_complete(paths(peer_dir/'paths.jsonl'),start_path,completed_wall,
                          spec['bytes']*spec['connections'],spec['role']),processes,timeout=10)
        observed=[start_path]+[p for p in paths(peer_dir/'paths.jsonl') if p['time_ns']>=start_wall]
        candidate_result=read(candidate_dir/'result.json');peer_result=read(peer_dir/'result.json')
        write(work/'observations.json',{'kernel_before':kernel_before,'kernel_after':kernel_after,
              'paths':observed,'candidate':candidate_result,'peer':peer_result})
        connection_times=[read(candidate_dir/f'connection-{i}.json')['elapsed_ns'] for i in range(spec['connections'])]
        if len(connection_times)!=spec['connections'] or any(x<=0 for x in connection_times):
            raise RuntimeError('missing connection establishment observations')
        validate(candidate_result,peer_result,observed,start_path['path'] if spec['scenario']=='nat' else spec['scenario'],spec['bytes']*spec['connections'])
        if kernel_before is not None:
            delivered_udp=kernel_after['bytes']-kernel_before['bytes']
            if start_path['path']=='direct' and delivered_udp<spec['bytes']*spec['connections']:
                raise RuntimeError('kernel did not observe the declared direct payload')
            if spec['scenario']=='relay' and delivered_udp!=0:
                raise RuntimeError('forwarded UDP during forced-DERP payload')
        # Bulk excludes setup. Churn includes the complete open/deliver/close batch.
        receiver=peer_result if spec['role']=='send' else candidate_result
        elapsed_ns=receiver['payload_elapsed_ns'] if spec['workload']=='bulk' else max(receiver['elapsed_ns'],candidate_result['elapsed_ns'],peer_result['elapsed_ns'])
        result={'spec':spec,'status':'passed','candidate':candidate_result,'peer':peer_result,
                'receiver_elapsed_ns':elapsed_ns,'orchestrator_elapsed_ns':elapsed,
                'completed_connections_per_second':spec['connections']/(elapsed_ns/1e9) if spec['workload'] in CONNECTION_WORKLOADS else None,
                'nio_event_loops_observed':nio_threads,
                'process_ready_ns':ready_ns,'startup':read(candidate_dir/'ready.json'),
                'idle':idle,'loaded':loaded,'peer_loaded':peer_loaded,'before':before,'after':after,
                'cpu_seconds':after['cpu_seconds']-before['cpu_seconds'],
                'peer_cpu_seconds':peer_after['cpu_seconds']-peer_before['cpu_seconds'],
                'paths':observed,'cpu_affinity':{'candidate':cpus[:2],'support':cpus[2:]} if cpus else None,
                'observed_path':start_path['path'],'path_wait_ns':path_wait_ns,
                'direct_establishment_ns':max(0,established-discovery_start) if established is not None else None,
                'connection_ns':connection_times,
                'kernel_window':{'before':kernel_before,'after':kernel_after},
                'idle_go_heap':read(candidate_dir/'idle-allocations.json') if spec['candidate']=='go' else None,
                'allocation_coverage':'Go runtime heap only' if spec['candidate']=='go' else 'unavailable: no verified whole-process allocation counter',
                'throughput_mib_s':spec['bytes']*spec['connections']/(1024**2)/(elapsed_ns/1e9)}
        (candidate_dir/'stop').touch();(peer_dir/'stop').touch()
        for p in (candidate,peer):
            if p.wait(timeout=20)!=0:raise RuntimeError('application cleanup failed')
        result['cleanup']='joined'
        write(work/'result.json',result)
    except Exception as error:
        relay_snapshot('failure')
        write(work/'failure.json',{'spec':spec,'status':'failed','error':str(error)})
        raise
    finally:
        for p in reversed(processes):fixture.stop(p)
        for log in logs:log.close()
        for name in ('candidate','peer'):shutil.rmtree(work/name/'state',ignore_errors=True)
        for path in (work/'relay-secret.json',work/'trust-launch.json',auth):path.unlink(missing_ok=True)
        if not external:(control/'localhost.key').unlink(missing_ok=True)


def main():
    global OUT
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-profile', choices=['upstream', 'recovery'],
                        default=os.environ.get('SWIFT_TAILSCALE_FOUR_WAY_PROFILE', 'upstream'),
                        help='recovery is an identified project reference, excluded from headline comparisons')
    parser.add_argument('--skip-build',action='store_true')
    parser.add_argument('--candidate',action='append',choices=['swift-tailscale','go','rust','kit'])
    parser.add_argument('--scenario',action='append',choices=['direct','relay','nat'])
    parser.add_argument('--role',action='append',choices=['send','receive'])
    parser.add_argument('--connections',type=int,action='append')
    parser.add_argument('--samples',type=int,default=PINS['samples'])
    parser.add_argument('--bytes',type=int,default=PINS['bytes_per_connection'])
    parser.add_argument('--chunk-bytes',type=int,default=PINS['chunk_bytes'],help='application read/write size; report separately from the default workload')
    parser.add_argument('--warmup-bytes',type=int,default=262144)
    parser.add_argument('--workload',choices=['bulk',*CONNECTION_WORKLOADS],default='bulk',
                        help='churn: connection batches on an established session; first-connection: one connection on the cold session after startup')
    parser.add_argument('--path-settling-seconds',type=int,default=6)
    parser.add_argument('--idle-seconds',type=int,default=PINS['idle_seconds'],help='connected-idle sampling window before warmup; a separate idle pass, not a timing baseline')
    parser.add_argument('--relay-diagnostics',action='store_true',help='separate local DERP counter diagnostic; do not pool with timing baselines')
    parser.add_argument('--loss-percent',type=float,default=0,help='random packet loss on the private router; a loss-recovery diagnostic, not a baseline')
    parser.add_argument('--reorder-percent',type=float,default=0,help='reorder with a 2 ms router delay; a recovery diagnostic, not a baseline')
    parser.add_argument('--nio-event-loops',type=int,choices=[1,2,4],help='Swift-only NIO thread-count diagnostic (Linux and macOS); defaults remain unchanged')
    parser.add_argument('--filter-rules',type=int,default=0,help='separate large-ACL workload: 2..1024 rules; 0 keeps the default fixture')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--external-profile',type=Path,help='JSON with control_url, auth_file, optional ca_file; use a disposable test tailnet')
    parser.add_argument('--fixture',type=Path,help=argparse.SUPPRESS)
    parser.add_argument('--control-port',type=int,help=argparse.SUPPRESS)
    args=parser.parse_args()
    OUT=configure(args.reference_profile)
    if args.fixture:serve(args);return
    if not 0<=args.loss_percent<=100 or not 0<=args.reorder_percent<=100:
        parser.error('loss and reorder percentages must be between 0 and 100')
    if (args.loss_percent or args.reorder_percent) and args.external_profile:
        parser.error('loss/reordering requires the disposable kernel router')
    if not 1<=args.chunk_bytes<=1048576:parser.error('--chunk-bytes must be between 1 and 1048576')
    if args.relay_diagnostics and args.external_profile:parser.error('relay diagnostics require the disposable local fixture')
    if args.filter_rules and (not 2<=args.filter_rules<=1024 or args.external_profile):parser.error('--filter-rules requires the local fixture and 2..1024 rules')
    if args.workload in CONNECTION_WORKLOADS:args.warmup_bytes=0
    if args.workload=='first-connection':
        if args.connections and args.connections!=[1]:parser.error('first-connection opens exactly one connection')
        args.connections=[1]
    if args.samples<1 or args.idle_seconds<1 or args.bytes<1 or args.warmup_bytes<0 or args.path_settling_seconds<0 or any(n<1 for n in args.connections or []):parser.error('selections must be nonempty and positive')
    selected=args.candidate or ['swift-tailscale','go','rust','kit']
    if args.nio_event_loops is not None and (selected!=['swift-tailscale'] or platform.system() not in ('Linux','Darwin')):
        parser.error('--nio-event-loops requires Linux or macOS and only --candidate swift-tailscale')
    if args.external_profile and 'nat' in (args.scenario or []):parser.error('kernel NAT requires the Linux disposable fixture')
    if platform.system()!='Linux' and not args.external_profile:
        if not os.environ.get('SWIFT_TAILSCALE_HEADSCALE_BINARY'):
            parser.error('macOS requires SWIFT_TAILSCALE_HEADSCALE_BINARY (native Headscale from the pinned source) or --external-profile')
        if 'nat' in (args.scenario or []):parser.error('kernel NAT requires the Linux disposable fixture')
    if not args.skip_build:build(selected)
    stamps=read(OUT/'built-sources.json')
    binaries=read(OUT/'binaries.json')
    for candidate in set(selected)|{'go'}:
        if stamps.get(candidate)!=source_hashes(candidate):
            raise RuntimeError(f'{candidate} sources changed; rebuild before measuring')
        if binaries[candidate]!=hashlib.sha256((OUT/candidate).read_bytes()).hexdigest():
            raise RuntimeError(f'{candidate} binary changed since build provenance was recorded')
    profiled=os.environ.get('SWIFT_TAILSCALE_FOUR_WAY_PROFILE_RECORDER')=='1'
    if profiled and (selected!=['swift-tailscale'] or binaries.get('swift-tailscale-profiled')!=hashlib.sha256((OUT/'swift-tailscale-profiled').read_bytes()).hexdigest()):
        raise RuntimeError('the profile recorder requires --candidate swift-tailscale and a recorded swift-tailscale-profiled build')
    if binaries['derper']!=hashlib.sha256((OUT/'derper').read_bytes()).hexdigest():
        raise RuntimeError('DERP binary changed since build provenance was recorded')
    go_reference = reference_provenance(go_tool(), dict(os.environ, GOTOOLCHAIN='local', GOWORK='off'))
    if read(OUT/'go-reference.json') != go_reference:
        raise RuntimeError('Go compiler or module graph changed; rebuild before measuring')
    output=args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='four-way-capture-',dir=ROOT/'.build'))
    output.mkdir(exist_ok=True,parents=True)
    metadata={'pins':PINS,'reference_profile':args.reference_profile,
              'headline_performance_eligible':args.reference_profile=='upstream' and not (profiled or args.loss_percent or args.reorder_percent or args.relay_diagnostics),
              'profile_recorder':profiled,
              'platform':platform.platform(),'machine':platform.machine(),'python':sys.version,
              'binaries':read(OUT/'binaries.json'),'gc':'GOGC=100; GOMEMLIMIT=off',
              'go_reference':go_reference,
              'go':subprocess.check_output([go_tool(),'version'],text=True),
              'go_compiler_sha256':hashlib.sha256(Path(go_tool()).read_bytes()).hexdigest(),
              'optimization':{'swift':'release','rust':'opt-level=3 for every crate (tailscale-rs size profile overridden), lto=true','go':'ordinary go build defaults'},
              'swift':subprocess.check_output(['swift','--version'],text=True),
              'rust':subprocess.check_output(['rustc','--version'],cwd=ROOT/'.build/four-way-rust',text=True) if 'rust' in selected else 'not selected',
              'git':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
              'command':sys.argv,'memory':'8 GiB / 4 GiB swap parent scope required on Linux'}
    sources=[ROOT/'Package.resolved',ROOT/'Package.swift',Path(__file__).resolve(),
             ROOT/'tailscale-rs/Cargo.lock',BASE/'Go/go.mod',BASE/'Go/go.sum',BASE/'Kit/go.mod',BASE/'Kit/go.sum',
             BASE/'references.json',BASE/'Swift/Package.resolved',ROOT/'tailscale-rs/rust-toolchain.toml',
             ROOT/'scripts/interop/interop-control-map.sh',ROOT/'scripts/go_toolchain.py',ROOT/'scripts/tailnet_fixture.py',
             ROOT/'Validation/Interop/GoDERP/go.mod',ROOT/'Validation/Interop/GoDERP/go.sum',ROOT/'Validation/Interop/GoDERP/toolchain.json',
             ROOT/'scripts/gvisor_reference.py',ROOT/'Validation/Interop/GoConnectivity/gvisor-reference.json',
             ROOT/'Validation/References/Go/gvisor-rto-candidate.patch',
             *ROOT.glob('Sources/**/*.swift'),*ROOT.glob('Benchmarks/FourWay/**/*.swift'),
             *ROOT.glob('Benchmarks/FourWay/**/*.go'),*ROOT.glob('Benchmarks/FourWay/**/*.rs'),
             *ROOT.glob('scripts/four_way/*.py')]
    # Exclude generated package checkouts from the source inventory.
    sources=[p for p in sources if '.build' not in p.relative_to(ROOT).parts]
    metadata['source_sha256']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    metadata['fixture']=('external profile' if args.external_profile else
        'disposable Headscale 0.29.8, local DERP and explicit STUN UDP/3478'+('' if platform.system()=='Linux' else
        '; macOS: native Headscale, shared host network, relay forced by TS_DEBUG_ALWAYS_USE_DERP without a kernel UDP counter'))
    if platform.system()=='Linux':metadata['cpu']=json.loads(subprocess.check_output(['lscpu','-J'],text=True))
    write(output/'provenance.json',metadata)
    write(output/'controls.json',controls(OUT/'go'))
    print(f'Four-way captures: {output}',flush=True)
    outcomes=[]
    for scenario in args.scenario or (['direct','relay'] if args.external_profile or platform.system()!='Linux' else ['direct','relay','nat']):
        for role in args.role or ['send','receive']:
            for connections in args.connections or PINS['connection_counts']:
                for sample in range(args.samples):
                    for candidate in balanced_order(selected,sample):
                        name=f'{scenario}-{role}-c{connections}-{sample}-{candidate}'
                        work=output/name;work.mkdir()
                        config={'candidate':candidate,'scenario':scenario,'role':role,'connections':connections,'workload':args.workload,
                                'sample':sample,'bytes':args.bytes,'warmup_bytes':args.warmup_bytes,
                                'chunk':args.chunk_bytes,'idle_seconds':args.idle_seconds,
                                'transfer_timeout_seconds':30}
                        config['path_settling_seconds']=args.path_settling_seconds
                        config['relay_diagnostics']=args.relay_diagnostics
                        config['loss_percent']=args.loss_percent
                        config['reorder_percent']=args.reorder_percent
                        config['reference_profile']=args.reference_profile
                        config['nio_event_loops']=args.nio_event_loops
                        config['filter_rules']=args.filter_rules
                        config['profile_recorder']=profiled
                        write(work/'spec.json',config)
                        env=dict(os.environ,SWIFT_TAILSCALE_FOUR_WAY_PROFILE=args.reference_profile,SWIFT_TAILSCALE_FOUR_WAY_RUNNER=str(Path(__file__).resolve()),FOUR_WAY_SAMPLE=str(work),SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(fixture.free_port()))
                        if args.filter_rules:
                            write(work/'filter-policy.json',filter_policy(args.filter_rules))
                            env['SWIFT_TAILSCALE_FOUR_WAY_FILTER_POLICY']=str(work/'filter-policy.json')
                        if not args.external_profile and platform.system()=='Linux':env['SWIFT_TAILSCALE_FOUR_WAY_KERNEL']='1'
                        if scenario=='nat':env['SWIFT_TAILSCALE_FOUR_WAY_NAT']='1'
                        command=['bash',str(ROOT/'scripts/interop/interop-control-map.sh')]
                        if args.external_profile:
                            if scenario=='nat':raise ValueError('kernel NAT requires the Linux disposable fixture; select direct/relay for an external profile')
                            env['FOUR_WAY_EXTERNAL']=str(args.external_profile.resolve())
                            command=[sys.executable,str(Path(__file__).resolve()),'--fixture',str(work),'--control-port','0']
                        with (work/'fixture.log').open('w') as log:
                            returncode=run_fixture(command,env,log,work)
                        result=read(work/'result.json') if returncode==0 and (work/'result.json').exists() else {'status':'failed','spec':config,'artifacts':str(work),
                            'error':read(work/'failure.json').get('error') if (work/'failure.json').exists() else f'fixture exit {returncode}'}
                        outcomes.append(result);write(output/'results.json',outcomes)
                        print(f'{name}: {result["status"]}'+(f' {result["throughput_mib_s"]:.2f} MiB/s' if result['status']=='passed' else f' ({work})'),flush=True)
    groups={}
    for item in outcomes:
        s=item['spec'];key=f'{s["scenario"]}/{s["role"]}/c{s["connections"]}/{s["candidate"]}'
        groups.setdefault(key,[]).append(item)
    write(output/'summary.json',{key:{'passed':sum(x['status']=='passed' for x in values),'failed':sum(x['status']!='passed' for x in values),
          'throughput_mib_s':summarize([x['throughput_mib_s'] for x in values if x['status']=='passed']) if any(x['status']=='passed' for x in values) else None} for key,values in groups.items()})
    if any(x['status']!='passed' for x in outcomes):raise SystemExit('Some cases failed; captures retained.')


if __name__=='__main__':main()
