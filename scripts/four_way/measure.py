"""Portable sampling with explicit unavailable fields instead of fabricated zeros."""
import ctypes
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time


def publish(path, text):
    """Readers use file existence as readiness: expose only the complete value."""
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w') as output:
            output.write(text)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def balanced_order(candidates, index):
    if not candidates:raise ValueError('empty candidate selection')
    shift=index%len(candidates)
    return candidates[shift:]+candidates[:shift]


def summarize(values):
    if not values:raise ValueError('empty measurements')
    return {'n':len(values),'median':statistics.median(values),'min':min(values),
            'max':max(values),'mean':statistics.mean(values),
            'stdev':statistics.stdev(values) if len(values)>1 else None}


def validate(candidate, peer, paths, expected, size):
    if size<=0:raise ValueError('empty workload')
    for result in (candidate,peer):
        if result['bytes']!=size or result['elapsed_ns']<=0 or result.get('payload_elapsed_ns',0)<=0:
            raise ValueError('incomplete receiver work')
    if len(paths)<2 or any(p['path']!=expected for p in paths):raise ValueError('unverified or changed path')
    if paths[-1]['rx']<=paths[0]['rx'] or paths[-1]['tx']<=paths[0]['tx']:
        raise ValueError('no independently observed bidirectional traffic')


def observation_complete(records, initial, completed_ns, size, direction):
    if not records or records[-1]['time_ns']<completed_ns:return False
    last=records[-1]
    payload_counter='rx' if direction=='send' else 'tx'
    return (last[payload_counter]-initial[payload_counter]>=size and
            last['rx']>initial['rx'] and last['tx']>initial['tx'])


def _linux_context_switches(pid):
    """Voluntary plus involuntary switches summed over live threads; the process
    line alone counts only its main thread. Exited threads drop out, so compare
    rates over windows without thread churn (connected idle)."""
    total=0
    for task in (Path('/proc')/str(pid)/'task').iterdir():
        try:
            for line in (task/'status').read_text().splitlines():
                if line.startswith(('voluntary_ctxt_switches:','nonvoluntary_ctxt_switches:')):
                    total+=int(line.split(':')[1])
        except FileNotFoundError:
            continue
    return total


def process_sample(pid):
    now=time.time_ns()
    if platform.system()=='Linux':
        try:
            stat=(Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()
            status={line.split(':')[0]:line.split(':')[1].strip() for line in (Path('/proc')/str(pid)/'status').read_text().splitlines()}
            switches=_linux_context_switches(pid)
        except FileNotFoundError as error:
            raise RuntimeError(f'application process {pid} exited while sampling; inspect its log') from error
        if stat[0] == 'Z' or 'VmRSS' not in status:
            raise RuntimeError(f'application process {pid} exited while sampling; inspect its log')
        return {'time_ns':now,'cpu_seconds':(int(stat[11])+int(stat[12]))/os.sysconf('SC_CLK_TCK'),
                'rss_bytes':int(status['VmRSS'].split()[0])*1024,
                'peak_rss_bytes':int(status['VmHWM'].split()[0])*1024,
                'threads':int(status['Threads']),
                'context_switches':switches}
    return darwin_sample(pid,now)


class _RusageInfoV4(ctypes.Structure):
    # <sys/resource.h> struct rusage_info_v4: a UUID, then 39 uint64 fields.
    _fields_=[('uuid',ctypes.c_uint8*16),*((name,ctypes.c_uint64) for name in (
        'user_time','system_time','pkg_idle_wkups','interrupt_wkups','pageins','wired_size','resident_size',
        'phys_footprint','proc_start_abstime','proc_exit_abstime','child_user_time','child_system_time',
        'child_pkg_idle_wkups','child_interrupt_wkups','child_pageins','child_elapsed_abstime',
        'diskio_bytesread','diskio_byteswritten','cpu_time_qos_default','cpu_time_qos_maintenance',
        'cpu_time_qos_background','cpu_time_qos_utility','cpu_time_qos_legacy','cpu_time_qos_user_initiated',
        'cpu_time_qos_user_interactive','billed_system_time','serviced_system_time','logical_writes',
        'lifetime_max_phys_footprint','instructions','cycles','billed_energy','serviced_energy',
        'interval_max_phys_footprint','runnable_time'))]


class _TaskInfo(ctypes.Structure):
    # <sys/proc_info.h> struct proc_taskinfo (PROC_PIDTASKINFO).
    _fields_=[*((name,ctypes.c_uint64) for name in ('virtual_size','resident_size','total_user','total_system',
        'threads_user','threads_system')),*((name,ctypes.c_int32) for name in ('policy','faults','pageins',
        'cow_faults','messages_sent','messages_received','syscalls_mach','syscalls_unix','csw','threadnum',
        'numrunning','priority'))]


_darwin=None


def _darwin_library():
    global _darwin
    if _darwin is None:
        library=ctypes.CDLL('/usr/lib/libSystem.B.dylib',use_errno=True)
        timebase=(ctypes.c_uint32*2)()
        if library.mach_timebase_info(timebase)!=0:raise RuntimeError('mach_timebase_info failed')
        _darwin=(library,timebase[0]/timebase[1])
    return _darwin


def darwin_sample(pid, now):
    """Same-user libproc counters: no fork per sample, nanosecond CPU, exact peak.

    rusage times are Mach absolute units (scaled by the timebase). Physical
    footprint is the kernel's per-process memory accounting (what Activity
    Monitor and iOS memory limits use), a different quantity from RSS, so it is
    reported in its own fields; Darwin has no VmHWM-equivalent peak RSS.
    """
    library,scale=_darwin_library()
    usage=_RusageInfoV4();task=_TaskInfo()
    if library.proc_pid_rusage(pid,4,ctypes.byref(usage))!=0:
        raise RuntimeError(f'application process {pid} exited while sampling; inspect its log')
    if library.proc_pidinfo(pid,4,ctypes.c_uint64(0),ctypes.byref(task),ctypes.sizeof(task))!=ctypes.sizeof(task):
        raise RuntimeError(f'application process {pid} exited while sampling; inspect its log')
    return {'time_ns':now,'cpu_seconds':(usage.user_time+usage.system_time)*scale/1e9,
            'user_cpu_seconds':usage.user_time*scale/1e9,'system_cpu_seconds':usage.system_time*scale/1e9,
            'rss_bytes':usage.resident_size,'peak_rss_bytes':None,
            'phys_footprint_bytes':usage.phys_footprint,
            'peak_phys_footprint_bytes':usage.lifetime_max_phys_footprint,
            'idle_wakeups':usage.pkg_idle_wkups,'interrupt_wakeups':usage.interrupt_wkups,
            'unix_syscalls':task.syscalls_unix,'mach_syscalls':task.syscalls_mach,
            'context_switches':task.csw,'threads':task.threadnum}


class _ThreadInfo(ctypes.Structure):
    # <sys/proc_info.h> struct proc_threadinfo (PROC_PIDTHREADINFO).
    _fields_=[('user_time',ctypes.c_uint64),('system_time',ctypes.c_uint64),
              *((name,ctypes.c_int32) for name in ('cpu_usage','policy','run_state','flags','sleep_time',
                                                   'curpri','priority','maxpriority')),('name',ctypes.c_char*64)]


def darwin_thread_names(pid):
    """Same-user thread names through libproc; a worker may exit while listing."""
    library,_=_darwin_library()
    handles=(ctypes.c_uint64*512)()
    size=library.proc_pidinfo(pid,6,ctypes.c_uint64(0),handles,ctypes.sizeof(handles))
    if size<=0:raise RuntimeError(f'application process {pid} exited while listing threads')
    names=[]
    for handle in handles[:size//8]:
        info=_ThreadInfo()
        if library.proc_pidinfo(pid,5,ctypes.c_uint64(handle),ctypes.byref(info),ctypes.sizeof(info))==ctypes.sizeof(info):
            names.append(info.name.decode(errors='replace'))
    return names


def candidate_environment(environment, candidate, nio_event_loops=None):
    """An explicit Swift-only diagnostic; support processes retain their defaults."""
    result=dict(environment)
    result.pop('NIO_SINGLETON_GROUP_LOOP_COUNT',None)
    if nio_event_loops is not None:
        if candidate!='swift-tailscale' or nio_event_loops not in (1,2,4):
            raise ValueError('NIO loop override requires swift-tailscale and 1, 2 or 4 loops')
        result['NIO_SINGLETON_GROUP_LOOP_COUNT']=str(nio_event_loops)
    return result


def nio_thread_count(names):
    return sum(name.startswith('NIO-SGLTN-') for name in names)


def filter_policy(count):
    """Overlapping source rules with an eligible final destination rule.

    Distinct secondary source prefixes keep Headscale from coalescing rules.
    Ports 1..1023 precede the final full-port grant used by application traffic
    and its return path. This is an explicit workload, never the default ACL.
    """
    if not 2 <= count <= 1024:
        raise ValueError('filter policy requires 2..1024 rules')
    return {'acls': [{'action': 'accept',
        'src': ['100.64.0.0/10', f'10.{index // 256}.{index % 256}.1/32'],
        'dst': ['100.64.0.0/10:' + ('*' if index == count - 1 else str(index + 1))]}
        for index in range(count)]}
