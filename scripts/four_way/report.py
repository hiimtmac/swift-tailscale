#!/usr/bin/env python3
"""Render all four columns, failures and denominators from retained captures."""
import argparse
import json
import math
from pathlib import Path
import statistics

NAMES={'swift-tailscale':'swift-tailscale','go':'native tsnet','rust':'tailscale-rs','kit':'TailscaleKit'}
# Captures recorded before the project rename name the Swift candidate 'tswift'.
LEGACY_CANDIDATES={'tswift':'swift-tailscale'}


def candidate_name(spec):
    return LEGACY_CANDIDATES.get(spec['candidate'],spec['candidate'])


def ratio(left,right):
    if not left or not right or any(x['status']!='passed' for x in left+right):return 'unavailable'
    if any(x.get('spec',{}).get('reference_profile','upstream')!='upstream' for x in left+right):
        return 'recovery reference: no headline ratio'
    if any(x.get('spec',{}).get('profile_recorder') for x in left+right):
        return 'profile-recorder diagnostic: no headline ratio'
    if any(x.get('spec',{}).get('workload') in ('churn','first-connection') and x['spec']['connections']>1 for x in left+right):
        return 'opening strategies differ'
    paths={x['observed_path'] for x in left+right}
    if len(paths)!=1:return 'different or mixed paths'
    return f'{statistics.median(x["throughput_mib_s"] for x in left)/statistics.median(x["throughput_mib_s"] for x in right):.3f}×'


def label(key):
    text=f'{key[5]} / {key[0]} / {key[1]} / {key[2]} / {key[3]}'
    text+=(f' / NIO loops {key[6]}' if len(key)>6 and key[6] else '')
    text+=(f' / chunk {key[7]}' if len(key)>7 and key[7]!=16384 else '')
    return text+(f' / filter rules {key[8]}' if len(key)>8 and key[8] else '')


def group_key(spec):
    return (spec['scenario'],spec['role'],spec['connections'],spec['bytes'],spec['warmup_bytes'],
            spec.get('workload','bulk'),spec.get('nio_event_loops') or 0,spec.get('chunk',16384),spec.get('filter_rules',0))


def failure_evidence(captures):
    failures=[]
    for capture in captures:
        for result in json.loads((capture/'results.json').read_text()):
            if result['status']=='passed':continue
            s=result['spec']
            name=f'{s["scenario"]}-{s["role"]}-c{s["connections"]}-{s["sample"]}-{s["candidate"]}'
            work=capture/name
            log=lambda name:(work/name).read_text(errors='replace') if (work/name).exists() else ''
            states={role:{'ready':(work/role/'ready.json').exists(),
                          'connections':len(list((work/role).glob('connection-*.json'))),
                          'warm':(work/role/'warm.json').exists(),
                          'result':(work/role/'result.json').exists()} for role in ['candidate','peer']}
            if 'bind: address already in use' in log('derper.log'):
                classification='fixture: relay port collision before applications start'
            elif 'unexpected end of JSON input' in log('peer.log'):
                classification='peer control-file JSON parse failure; non-atomic publication implicated'
            elif log('peer.log').strip().endswith('EOF'):
                classification='peer exits with bare EOF; source unresolved (marker race possible)'
            elif 'early eof' in log('candidate.log'):
                classification='receiver premature EOF; Rust cancellation panic also logged'
            elif s.get('workload') in ('churn','first-connection') and states['candidate']['connections']<s['connections']:
                classification=f'incoming acceptance incomplete ({states["candidate"]["connections"]}/{s["connections"]}); peer completed'
            elif result.get('error')=='kernel did not observe the declared direct payload':
                classification='path validation: kernel counter did not verify direct payload'
            elif result.get('error')=='forwarded UDP during forced-DERP payload':
                classification='path validation: kernel observed UDP during forced relay payload'
            elif 'readiness timed out' in result.get('error',''):
                classification='receiver warmup incomplete at deadline'
            elif result.get('error')=='transfer timeout':
                classification='transfer deadline: verified receiver completion missing'
            else:
                classification='unclassified runner failure; see runner_error'
            failures.append({'capture':capture.name,'sample':name,'spec':s,'classification':classification,'states':states,
                             'runner_error':result.get('error','unavailable')})
    return failures


def render(captures):
    groups={}
    for capture in captures:
        provenance=capture/'provenance.json'
        if provenance.exists() and json.loads(provenance.read_text()).get('reference_profile','upstream')!='upstream':
            raise ValueError('Recovery references are correctness evidence, not headline four-way comparisons')
        for result in json.loads((capture/'results.json').read_text()):
            spec=result['spec']
            if spec.get('reference_profile','upstream')!='upstream' or spec.get('loss_percent',0) or spec.get('reorder_percent',0) or spec.get('relay_diagnostics',False) or spec.get('profile_recorder',False):
                raise ValueError('Recovery/loss/reordering/profiler cases cannot enter headline comparisons')
            key=group_key(spec)
            groups.setdefault(key,{}).setdefault(candidate_name(spec),[]).append(result)
    lines=['# Linux four-way public API measurements','',
           'These are application results through the public APIs. MiB/s is receiver-verified payload throughput; higher is better. Failures have no timing ratio.', '',
           '| Workload / scenario / role / connections / bytes each | swift-tailscale | native tsnet | tailscale-rs | TailscaleKit |',
           '| --- | ---: | ---: | ---: | ---: |']
    details=[]
    for key,candidates in sorted(groups.items()):
        cells=[]
        for candidate in NAMES:
            values=candidates.get(candidate,[])
            good=[x for x in values if x['status']=='passed']
            failed=len(values)-len(good)
            speeds=[x['throughput_mib_s'] for x in good]
            if speeds:
                observed_paths=sorted({x['observed_path'] for x in good})
                cells.append(f'{statistics.median(speeds):.2f} ({min(speeds):.2f}–{max(speeds):.2f}; n={len(good)}'+(f'; {failed} failed' if failed else '')+'; '+','.join(observed_paths)+')')
                idle=[statistics.median(s['rss_bytes'] for s in x['idle'])/(1024**2) for x in good]
                loaded=[statistics.median(s['rss_bytes'] for s in x['loaded'])/(1024**2) for x in good if x['loaded']]
                peaks=[x['after']['peak_rss_bytes']/(1024**2) for x in good if x['after']['peak_rss_bytes'] is not None]
                connections=sorted(ns/1e6 for x in good for ns in x['connection_ns'])
                rates=[x['completed_connections_per_second'] for x in good if x.get('completed_connections_per_second') is not None]
                details.append({'scenario':key,'candidate':candidate,'n':len(good),'failed':failed,
                    'mib_s_median':statistics.median(speeds),'mib_s_min':min(speeds),'mib_s_max':max(speeds),
                    'mib_s_stdev':statistics.stdev(speeds) if len(speeds)>1 else None,
                    'idle_rss_mib':statistics.median(idle),'loaded_rss_mib':statistics.median(loaded) if loaded else None,
                    'rss_growth_mib':statistics.median((statistics.median(s['rss_bytes'] for s in x['loaded'])-statistics.median(s['rss_bytes'] for s in x['idle']))/1024**2 for x in good if x['loaded']) if loaded else None,
                    'peak_rss_mib':statistics.median(peaks) if peaks else None,
                    'cpu_seconds':statistics.median(x['cpu_seconds'] for x in good),
                    'peer_cpu_seconds':statistics.median(x['peer_cpu_seconds'] for x in good),
                    'cpu_seconds_per_mib':statistics.median(x['cpu_seconds']/(x['spec']['bytes']*x['spec']['connections']/1024**2) for x in good),
                    'idle_cpu_seconds':statistics.median(x['idle'][-1]['cpu_seconds']-x['idle'][0]['cpu_seconds'] for x in good),
                    'connection_p50_ms':statistics.median(connections),
                    'connection_p95_ms':connections[min(len(connections)-1,math.ceil(.95*len(connections))-1)],
                    'batch_ms_median':statistics.median(x['receiver_elapsed_ns']/1e6 for x in good),
                    'connections_per_second':statistics.median(rates) if rates else None,
                    'startup_seconds':statistics.median(x['startup']['startup_ns']/1e9 for x in good),
                    'direct_establishment_ms':statistics.median(x['direct_establishment_ns']/1e6 for x in good if x.get('direct_establishment_ns') is not None) if any(x.get('direct_establishment_ns') is not None for x in good) else None,
                    'go_heap':{field:statistics.median(x['candidate'][field] for x in good) for field in ['mallocs','allocated_bytes','gc_cycles']} if candidate=='go' else None,
                    'go_idle_heap':{field:statistics.median(x['idle_go_heap'][field] for x in good) for field in ['mallocs','allocated_bytes']} if candidate=='go' else None,
                    'observed_paths':observed_paths})
            else:cells.append(f'failed ({failed}/{len(values)})' if values else 'not run')
        lines.append('| '+label(key)+' | '+' | '.join(cells)+' |')
    lines += ['', 'Values are medians with the complete min–max range and passing sample count. Failed attempts remain visible. NAT paths must be compared separately; a relay fallback is not a matched direct-path language comparison.', '',
              '| Workload / scenario / role / connections / bytes each | Swift ÷ Rust throughput | Swift ÷ Go throughput | Kit ÷ Go throughput |',
              '| --- | ---: | ---: | ---: |']
    for key,candidates in sorted(groups.items()):
        ratios=[]
        for numerator,denominator in [('swift-tailscale','rust'),('swift-tailscale','go'),('kit','go')]:
            left,right=candidates.get(numerator,[]),candidates.get(denominator,[])
            ratios.append(ratio(left,right))
        lines.append(f'| {label(key)} | '+' | '.join(ratios)+' |')
    lines += ['', 'Ratios divide median delivered throughput by the explicitly named denominator. Ratios are withheld when either group contains a failure or the observed paths differ.', '',
              '| Workload / scenario / role / connections / bytes each | Candidate | Idle / loaded / peak / growth RSS (MiB) | Startup (s) | Candidate / peer CPU (s) | Candidate CPU s/MiB | Idle CPU (s) |',
              '| --- | --- | ---: | ---: | ---: | ---: | ---: |']
    for d in details:
        key=d['scenario']
        number=lambda v:'unavailable' if v is None else f'{v:.2f}'
        lines.append(f'| {label(key)} | {NAMES[d["candidate"]]} | '+
                     ' / '.join(number(d[x]) for x in ['idle_rss_mib','loaded_rss_mib','peak_rss_mib','rss_growth_mib'])+
                     f' | {d["startup_seconds"]:.3f} | {d["cpu_seconds"]:.3f} / {d["peer_cpu_seconds"]:.3f} | {d["cpu_seconds_per_mib"]:.4f} | {d["idle_cpu_seconds"]:.3f} |')
    lines += ['', '| Workload / scenario / role / connections / bytes each | Candidate | Connection wait p50 / p95 (ms) | Batch (ms) | Completed connections/s |',
              '| --- | --- | ---: | ---: | ---: |']
    for d in details:
        key=d['scenario']
        rate='not a churn run' if d['connections_per_second'] is None else f'{d["connections_per_second"]:.1f}'
        batch='payload only' if key[5]=='bulk' else f'{d["batch_ms_median"]:.3f}'
        lines.append(f'| {label(key)} | {NAMES[d["candidate"]]} | '
                     f'{d["connection_p50_ms"]:.3f} / {d["connection_p95_ms"]:.3f} | {batch} | {rate} |')
    lines += ['', 'Connection waits are the caller’s connect/accept observations, including scheduling; incoming accept waits are not network RTTs. Percentiles use the nearest-rank empirical sample (median for p50); small samples cannot establish tail latency. Churn measures one bounded open/deliver/close batch on a ready node, with no warmup or payload barrier. It does not establish a sustained arrival-rate capacity. Swift/Kit open outgoing connections concurrently, Go/Rust sequentially before concurrent transfers. Eight-connection churn rates therefore describe these drivers, and cross-candidate ratios are withheld. All batch timings include per-connection JSON publication; these are not isolated API-call costs.', '']
    lines += ['| NAT workload / scenario / role / connections / bytes each | Candidate | Direct completed / attempted | First peer-observed direct path (ms) |',
              '| --- | --- | ---: | ---: |']
    for key,candidates in sorted(groups.items()):
        if key[0]!='nat':continue
        for candidate,values in candidates.items():
            good=[x for x in values if x['status']=='passed' and x['observed_path']=='direct']
            times=[x['direct_establishment_ns']/1e6 for x in good if x.get('direct_establishment_ns') is not None]
            timing=f'{statistics.median(times):.1f} ({min(times):.1f}–{max(times):.1f})' if times else 'unavailable'
            lines.append(f'| {label(key)} | {NAMES[candidate]} | {len(good)}/{len(values)} | {timing} |')
    lines += ['', 'Direct establishment is the first peer observation after candidate readiness, including the idle/setup interval. It is not the time when both directions have committed to direct traffic, nor a claim that failed transfers failed NAT traversal.', '',
              '| Native Go workload / scenario / role / connections / bytes each | Heap events / allocated bytes / GC cycles | Ready-to-start idle events / bytes | Events / allocated bytes per completed connection |',
              '| --- | ---: | ---: | ---: |']
    for d in details:
        if d['go_heap'] is None:continue
        values=lambda row:' / '.join(f'{row[field]:.0f}' for field in ['mallocs','allocated_bytes','gc_cycles'] if field in row)
        count=d['scenario'][2]
        lines.append(f'| {label(d["scenario"])} | {values(d["go_heap"])} | {values(d["go_idle_heap"])} | {d["go_heap"]["mallocs"]/count:.1f} / {d["go_heap"]["allocated_bytes"]/count:.0f} |')
    lines += ['', 'CPU samples include process activity around the synchronized payload phase and have host accounting resolution. RSS counts shared resident pages in each process and excludes kernel buffers. Growth is the median paired loaded-minus-idle difference. Peak is the observed process high-water mark through payload completion. Startup is cold public-API readiness; it is not reconnect time.', '',
              'Complete cross-runtime allocation totals are unavailable. Native Go counters include connection setup, warmup and background activity through completion; the separate idle interval runs from node readiness until the start marker, including path settling in churn mode, and is not subtracted. They exclude native allocations and must not be used as total TailscaleKit counts. Successful-sample resource statistics do not describe failed attempts.', '',
              'Capture directories:', '']
    lines += [f'- `{p}`' for p in captures]
    lines += ['', '| Capture / failed sample | Observed failure | Candidate / peer connection records |',
              '| --- | --- | ---: |']
    for failure in failure_evidence(captures):
        states=failure['states']
        lines.append(f'| {failure["capture"]} / {failure["sample"]} | {failure["classification"]} | {states["candidate"]["connections"]} / {states["peer"]["connections"]} |')
    return '\n'.join(lines)+'\n',details


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures',type=Path,nargs='+');parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    markdown,data=render(args.captures);args.output.write_text(markdown)
    args.output.with_suffix('.json').write_text(json.dumps(data,indent=2)+'\n')
    args.output.with_suffix('.failures.json').write_text(json.dumps(failure_evidence(args.captures),indent=2)+'\n')
