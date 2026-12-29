#!/usr/bin/env python3
"""Run a live interoperability scenario against pinned Go, Headscale and derper peers.

    live.py list
    live.py run SCENARIO [--profile debug|release|asan|tsan] [--skip-build] [OPTIONS] [--dry-run]
    live.py run SCENARIO --help

Each scenario builds what it needs (Swift tests or interop executables for
the profile, pinned Go peers), starts its peers, runs the Swift side and
leaves every log, result and provenance file under .build. `--dry-run` prints
the build commands and stops before the first live process. `list` shows
each scenario's prerequisites. Scenarios are defined in scenarios_peers.py
(local Go peers), scenarios_tailnet.py (the Headscale fixture),
scenarios_host.py (privileged, host-network, public or credentialed runs),
scenarios_dns.py and scenarios_portmap.py (split DNS and port mapping, on the
host scenarios' namespace helpers) and
scenarios_services.py and scenarios_lock.py (Tailscale Services and Tailnet Lock
on Go's testcontrol).
A package that depends on this one registers its own scenarios by listing their
module files in SWIFT_TAILSCALE_INTEROP_SCENARIOS (separated by the platform's
path separator); its Makefile's `make interop` sets it.

Builds and peers run serially, for example:
    python3 scripts/interop/live.py run stun
"""
import argparse
import importlib.util
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
import scenarios_host  # noqa: E402,F401  (registers scenarios)
import scenarios_dns  # noqa: E402,F401
import scenarios_portmap  # noqa: E402,F401
import scenarios_peers  # noqa: E402,F401
import scenarios_tailnet  # noqa: E402,F401
import scenarios_lock  # noqa: E402,F401
import scenarios_services  # noqa: E402,F401


SCENARIO_MODULES = 'SWIFT_TAILSCALE_INTEROP_SCENARIOS'


def load_scenario_modules(value=None):
    """Import each module file listed in SWIFT_TAILSCALE_INTEROP_SCENARIOS; importing registers its scenarios.

    The modules import this directory's harness and the core's scripts like the core's own scenarios.
    Fixture callbacks re-enter live.py with the scenario's environment, so they load the same modules."""
    value = os.environ.get(SCENARIO_MODULES, '') if value is None else value
    for entry in filter(None, value.split(os.pathsep)):
        path = Path(entry).resolve()
        if not path.is_file():
            sys.exit(f'{SCENARIO_MODULES} names a missing scenario module: {path}')
        if (loaded := sys.modules.get(path.stem)) is not None:
            if Path(getattr(loaded, '__file__', None) or '').resolve() == path:
                continue
            sys.exit(f'{SCENARIO_MODULES}: module name {path.stem!r} of {path} is already in use')
        specification = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(specification)
        sys.modules[path.stem] = module
        specification.loader.exec_module(module)


def fixture_callback(argv):
    """interop-control-map.sh's runner hook: `live.py --fixture DIRECTORY --control-port PORT`."""
    parser = argparse.ArgumentParser(prog='live.py --fixture')
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--control-port', type=int, required=True)
    args = parser.parse_args(argv)
    name = os.environ.get(harness.CALLBACK)
    if name not in harness.CALLBACKS:
        parser.error(f'{harness.CALLBACK} must name a scenario with a fixture callback: {sorted(harness.CALLBACKS)}')
    return harness.CALLBACKS[name](args.fixture, args.control_port) or 0


def parser_for(scenarios):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('list', help='List the scenarios with their prerequisites')
    run = commands.add_parser('run', help='Run one scenario')
    names = run.add_subparsers(dest='scenario_name', required=True, metavar='SCENARIO')
    for name, item in sorted(scenarios.items()):
        sub = names.add_parser(name, help=item.summary, description=item.function.__doc__ or item.summary,
                               formatter_class=argparse.RawDescriptionHelpFormatter)
        if item.profiles:
            default = 'the SWIFT_TAILSCALE_INTEROP_* environment' if item.default_profile is None \
                else item.default_profile
            sub.add_argument('--profile', choices=item.profiles, default=item.default_profile,
                             help=f'Swift build profile (default: {default})')
        if item.skip_build:
            sub.add_argument('--skip-build', action='store_true', help='reuse the already built Swift tests')
        for flags, keywords in item.options:
            sub.add_argument(*flags, **keywords)
        sub.add_argument('--dry-run', action='store_true',
                         help='print the build commands and stop before the first live process')
        sub.set_defaults(subparser=sub)
    return parser


def list_scenarios(scenarios):
    for name, item in sorted(scenarios.items()):
        flags = []
        if item.profiles:
            flags.append('--profile ' + '|'.join(item.profiles))
        if item.skip_build:
            flags.append('--skip-build')
        flags += [flag[0] for flag, _ in item.options]
        print(f'{name:21} {item.summary}')
        replaces = f'; replaces {item.replaces}' if item.replaces else ''
        print(f'{"":21}   needs: {", ".join(item.requires) or "-"}{replaces}')
        if flags:
            print(f'{"":21}   options: {" ".join(flags)}')


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    load_scenario_modules()
    # A scenario's nodes must not ask this network's real router for a mapping; port-mapping has its own.
    os.environ.setdefault('TS_DISABLE_PORTMAPPER', '1')
    if argv[:1] == ['--fixture']:
        return fixture_callback(argv)
    if argv[:1] == ['internal'] and len(argv) > 1 and argv[1] in harness.INTERNAL:
        return harness.INTERNAL[argv[1]](argv[2:]) or 0
    args = parser_for(harness.SCENARIOS).parse_args(argv)
    if args.command == 'list':
        list_scenarios(harness.SCENARIOS)
        return 0
    item = harness.SCENARIOS[args.scenario_name]
    if item.check:
        item.check(args, args.subparser.error)
    run = harness.Run(args.scenario_name, args, dry_run=args.dry_run, error=args.subparser.error)
    try:
        return item.function(run) or 0
    except harness.DryRun as stop:
        print(f'(dry run: stopping before {stop})', flush=True)
        return 0
    finally:
        run.close()


if __name__ == '__main__':
    sys.exit(main())
