#!/usr/bin/env python3
"""Cross-compile a swift-* package for Android and run its tests over adb.

    android.py build --package-path PACKAGE [--arch aarch64|x86_64] [--api 28]
    android.py test  --package-path PACKAGE [--arch ...] [--filter REGEX] [--serial DEVICE]

`build` installs the reviewed Swift Android SDK for the package's
`.swift-version` and the reviewed NDK (both checksum-verified, cached under
SWIFT_TAILSCALE_ANDROID_HOME, default <core>/.build/android-toolchain; an
existing ANDROID_NDK_HOME is used as is), then builds the package and its test
bundle for `ARCH-unknown-linux-android API`. `test` also pushes the test
executable, its resource bundles and the NDK's libc++_shared.so to the device
or emulator adb selects and runs XCTest and Swift Testing there. Use aarch64 for
devices and Apple-silicon emulators, x86_64 for emulators on x86_64 hosts. The
native build system is required: on arm64 hosts Swift Build picks the NDK's
x86_64 linker. Run serially inside
the repository's bounded scope.
"""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import urllib.request
import build_jobs
from validation_cache import resolution_flags

CORE = Path(__file__).resolve().parents[1]
# Reviewed Swift Android SDK bundles (swift.org release metadata); add a row per adopted toolchain.
SDKS = {
    '6.4.3': 'a78839edf4ec161e03b9f1e22a0ef94e565ece3f3ce5c03e3c79246c6b71f0a9',
    '6.4.4': '02cbb6152920de71709c135d21e4b6797ee136825f834ed68396246f4a20f770',
}
NDK = ('r30', '753611f410d002cfcd3f3dc2ef49aad532089d3180b436c060a90bf0fcb64df2')
REMOTE = '/data/local/tmp/swift-tests'


def run(command, **options):
    print('+ ' + shlex.join(str(part) for part in command), flush=True)
    return subprocess.run([str(part) for part in command], check=True, **options)


def download(url, destination, sha256):
    """Fetch `url` once into `destination` and verify its checksum."""
    if not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        print(f'+ download {url}', flush=True)
        partial = destination.with_suffix(destination.suffix + '.part')
        with urllib.request.urlopen(url) as response, partial.open('wb') as file:
            shutil.copyfileobj(response, file)
        partial.rename(destination)
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    if digest != sha256:
        destination.unlink()
        raise SystemExit(f'{destination.name}: checksum {digest}, expected {sha256}')
    return destination


def toolchain(package):
    """(swift-sdks path, SDK name, NDK path), installing what is missing."""
    home = Path(os.environ.get('SWIFT_TAILSCALE_ANDROID_HOME', CORE / '.build/android-toolchain'))
    version = (package / '.swift-version').read_text().strip()
    if version not in SDKS:
        raise SystemExit(f'No reviewed Android SDK for Swift {version}; add its checksum to SDKS in {__file__}')
    tag = f'swift-{version}-RELEASE'
    sdks = home / 'sdks'
    bundle = sdks / f'{tag}_android.artifactbundle'
    if not bundle.is_dir():
        archive = download(f'https://download.swift.org/swift-{version}-release/android-sdk/{tag}/{tag}_android.artifactbundle.tar.gz',
                           home / 'dl' / f'{tag}_android.artifactbundle.tar.gz', SDKS[version])
        run(['swift', 'sdk', 'install', archive, '--swift-sdks-path', sdks, '--checksum', SDKS[version]])
    if os.environ.get('ANDROID_NDK_HOME'):
        ndk = Path(os.environ['ANDROID_NDK_HOME'])
    else:
        ndk = home / f'android-ndk-{NDK[0]}'
        if not ndk.is_dir():
            archive = download(f'https://dl.google.com/android/repository/android-ndk-{NDK[0]}-linux.zip',
                               home / 'dl' / f'android-ndk-{NDK[0]}-linux.zip', NDK[1])
            # unzip, not zipfile: the NDK's symlinks and executable bits must survive.
            run(['unzip', '-q', archive, '-d', home])
    marker = bundle / f'.linked-{ndk.name}'
    if not marker.exists():
        run([bundle / 'swift-android/scripts/setup-android-sdk.sh'], env=dict(os.environ, ANDROID_NDK_HOME=str(ndk)))
        marker.touch()
    return sdks, f'{tag}_android', ndk


def swift_build(package, arch, api, *extra):
    sdks, sdk, ndk = toolchain(package)
    command = ['swift', 'build', '--package-path', package, *build_jobs.swift_flag(), *resolution_flags(package),
               '--build-system', 'native', '--swift-sdks-path', sdks,
               # Name the `.swift-version` SDK: a triple alone is ambiguous while
               # another version's Android SDK is still installed beside it.
               '--swift-sdk', sdk, '--triple', f'{arch}-unknown-linux-android{api}',
               '--scratch-path', package / f'.build/android-{arch}', '--build-tests', *extra]
    return command, ndk


def build(args):
    command, _ = swift_build(args.package_path, args.arch, args.api)
    run(command)


def test(args):
    command, ndk = swift_build(args.package_path, args.arch, args.api)
    run(command)
    bin_path = Path(run(command + ['--show-bin-path'], stdout=subprocess.PIPE, text=True).stdout.strip())
    runners = sorted(bin_path.glob('*PackageTests.xctest'))
    if len(runners) != 1:
        raise SystemExit(f'expected one test executable in {bin_path}, found {[r.name for r in runners]}')
    host = f'{platform.system().lower()}-x86_64'  # The NDK ships x86_64 host tools only.
    libcxx = ndk / f'toolchains/llvm/prebuilt/{host}/sysroot/usr/lib/{args.arch}-linux-android/libc++_shared.so'
    adb = ['adb', *(['-s', args.serial] if args.serial else [])]
    remote = f'{REMOTE}/{args.package_path.name}'
    run(adb + ['shell', f'rm -rf {remote} && mkdir -p {remote}'])
    for item in [runners[0], libcxx, *sorted(bin_path.glob('*.resources')), *sorted(bin_path.glob('*.so'))]:
        run(adb + ['push', item, f'{remote}/'], stdout=subprocess.DEVNULL)
    executable = f'cd {remote} && LD_LIBRARY_PATH=. ./{runners[0].name}'
    filter = f' --filter {shlex.quote(args.filter)}' if args.filter else ''
    # As `swift test` does on Linux: XCTest first, then Swift Testing.
    status = subprocess.run(adb + ['shell', executable + filter]).returncode
    status = subprocess.run(adb + ['shell', executable + ' --testing-library swift-testing' + filter]).returncode or status
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for name, function in (('build', build), ('test', test)):
        command = commands.add_parser(name)
        command.add_argument('--package-path', type=lambda p: Path(p).resolve(), default=Path.cwd())
        command.add_argument('--arch', choices=['aarch64', 'x86_64'], default='aarch64')
        command.add_argument('--api', default='28', help='Android API level of the SDK triple (default 28)')
        if name == 'test':
            command.add_argument('--filter', help='Swift test filter')
            command.add_argument('--serial', help='adb device serial (default: the only attached device)')
        command.set_defaults(function=function)
    args = parser.parse_args()
    return args.function(args) or 0


if __name__ == '__main__':
    sys.exit(main())
