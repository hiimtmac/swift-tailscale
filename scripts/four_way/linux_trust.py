#!/usr/bin/env python3
"""Exec a candidate with a disposable CA in a private mount namespace only.

The caller must use sudo unshare --mount --propagation private. No host trust
file is written. Root is dropped before executing any candidate code.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

host_namespace, config_path = sys.argv[1:3]
if os.geteuid()!=0 or os.readlink('/proc/self/ns/mnt')==host_namespace:
    raise SystemExit('refusing trust mount outside private root mount namespace')
c=json.loads(Path(config_path).read_text())
subprocess.run(['mount','--bind',c['ca'],'/etc/ssl/certs/ca-certificates.crt'],check=True)
subprocess.run(['mount','-o','remount,bind,ro','/etc/ssl/certs/ca-certificates.crt'],check=True)
os.setgroups([])
os.setgid(c['gid']);os.setuid(c['uid'])
os.execvpe(c['command'][0],c['command'],c['environment'])
