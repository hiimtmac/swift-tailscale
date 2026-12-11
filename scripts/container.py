#!/usr/bin/env python3
"""Run make targets for a package inside the official Swift image, so nothing
but Docker is installed on the host.

    container.py --package-path PACKAGE [--packages "nodejs npm"] TARGET [VAR=VALUE ...]

The image is `swift:<.swift-version>-noble`; each run apt-installs make, python3,
curl and adb (plus --packages), then runs `make TARGET ...` in the package. Every
download the targets make (Android SDK and NDK, Wasm SDK, Playwright and its
browsers, SwiftPM checkouts) lands in the `swift-tailscale-cache` volume, and the
package's and the core's `.build` directories are container-only volumes, so
host builds and container builds never mix. The package and its sibling
`swift-tailscale` checkout are bind-mounted in the same layout as the monorepo.

Android tests reach the host's adb server (start it with `adb -a start-server`
or `adb -a nodaemon server start`, so it listens beyond localhost). Private
sibling repositories resolve with DEPS_PAT when it is set. Privileged interop
(network namespaces, nft, TUN) and macOS/iOS targets stay on the host.
Environment: CONTAINER_MEMORY (default 8g), CONTAINER_ARGS (extra docker run
arguments), DOCKER (the docker command, default `docker`; for example `sudo -n docker`).
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys

CORE = Path(__file__).resolve().parents[1]
BASE_PACKAGES = 'make python3 curl adb'


def volume(name):
    return 'swift-tailscale-' + ''.join(c if c.isalnum() or c in '-_' else '-' for c in name)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--package-path', type=lambda p: Path(p).resolve(), default=Path.cwd())
    parser.add_argument('--packages', default='', help='additional apt packages')
    parser.add_argument('--dry-run', action='store_true', help='print the docker command')
    parser.add_argument('make', nargs='+', metavar='TARGET', help='make targets and VAR=VALUE assignments')
    args = parser.parse_args()
    package = args.package_path
    workspace = CORE.parent
    try:
        relative = package.relative_to(workspace)
    except ValueError:
        parser.error(f'{package} must sit beside {CORE}')
    version = (package / '.swift-version').read_text().strip()
    work = Path('/work') / relative
    uid, gid = os.getuid(), os.getgid()
    # As root for apt; afterwards Linux hosts get their files back (Docker
    # Desktop already maps bind-mount ownership to the host user on macOS).
    script = f"""set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq --no-install-recommends {BASE_PACKAGES} {args.packages} >/dev/null
if [ -n "${{DEPS_PAT:-}}" ]; then
  git config --global url."https://x-access-token:${{DEPS_PAT}}@github.com/hiimtmac/".insteadOf "https://github.com/hiimtmac/"
fi
status=0
make {shlex.join(args.make)} || status=$?
if [ "$(uname -s)" = Linux ] && [ "{sys.platform}" = linux ]; then
  find {work} /work/swift-tailscale -xdev -name .build -prune -o -user 0 -exec chown -h {uid}:{gid} {{}} + 2>/dev/null || true
fi
exit $status
"""
    mounts = [('bind', workspace, '/work'),
              ('volume', volume('cache'), '/cache'),
              ('volume', volume(f'build-{relative}'), work / '.build')]
    if package != CORE:
        mounts.append(('volume', volume('build-swift-tailscale'), '/work/swift-tailscale/.build'))
    command = [*shlex.split(os.environ.get('DOCKER', 'docker')), 'run', '--rm', '--init',
               '--memory', os.environ.get('CONTAINER_MEMORY', '8g'),
               # TSan maps its shadow memory at fixed addresses; the default seccomp profile blocks personality().
               '--security-opt', 'seccomp=unconfined',
               '--add-host', 'host.docker.internal:host-gateway',
               *[flag for kind, source, target in mounts
                 for flag in ('--mount', f'type={kind},source={source},target={target}')],
               '-w', str(work),
               '-e', 'HOME=/cache/home', '-e', 'XDG_CACHE_HOME=/cache/home/.cache',
               '-e', 'SWIFT_TAILSCALE_ANDROID_HOME=/cache/android-toolchain',
               '-e', 'WASM_SDKS=/cache/embedded-sdk',
               '-e', 'ADB_SERVER_SOCKET=tcp:host.docker.internal:5037',
               *(['-e', 'DEPS_PAT'] if os.environ.get('DEPS_PAT') else []),
               *(['-it'] if sys.stdin.isatty() and sys.stdout.isatty() else []),
               *shlex.split(os.environ.get('CONTAINER_ARGS', '')),
               f'swift:{version}-noble', 'bash', '-c', script]
    print('+ ' + shlex.join(str(part) for part in command[:-1]) + ' <setup; make ' + ' '.join(args.make) + '>',
          flush=True)
    if args.dry_run:
        return 0
    return subprocess.run([str(part) for part in command]).returncode


if __name__ == '__main__':
    sys.exit(main())
