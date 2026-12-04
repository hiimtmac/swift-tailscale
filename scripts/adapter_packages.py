"""Sibling adapter packages and reviewed local dependency graphs."""
from contextlib import contextmanager
import json

from validation_cache import ROOT, write_if_changed

ADAPTERS = {
    'Browser': 'swift-tailscale-browser',
    'SSH': 'swift-tailscale-ssh',
    'GRPC': 'swift-tailscale-grpc',
    'Hummingbird': 'swift-tailscale-hummingbird',
    'Vapor': 'swift-tailscale-vapor',
    'AsyncHTTPClient': 'swift-tailscale-async-http-client',
    'ServiceLifecycle': 'swift-tailscale-service-lifecycle',
}
# Dependencies precede their consumers. Browser's core networking tests run on
# the host; its JavaScript resources require the existing WASI runner.
NATIVE_ADAPTERS = ('ServiceLifecycle', 'AsyncHTTPClient', 'SSH', 'GRPC', 'Hummingbird', 'Vapor')
def adapter_path(name, root=ROOT):
    return root.parent / ADAPTERS[name]


def package_paths(root=ROOT):
    return [root, *(adapter_path(name, root) for name in NATIVE_ADAPTERS)]


def validation_paths(root=ROOT):
    """Every package `make build` and `make test` visit: core, then the adapters
    present beside it (all of them in the monorepo; none in the core's own repository)."""
    siblings = package_paths(root)[1:]
    return [root, *(path for path in siblings if path.is_dir())]


def merged_resolution(ordinary, additional):
    pins = {pin['identity']: pin for pin in additional['pins']}
    for pin in ordinary['pins']:
        if pin['identity'] in pins:
            def normalized(value):
                return {**value, 'location': value.get('location', '').removesuffix('.git')}
            if normalized(pins[pin['identity']]) != normalized(pin):
                raise ValueError(f"Conflicting reviewed shared pin: {pin['identity']}")
        pins[pin['identity']] = pin
    return {**ordinary, 'pins': [pins[name] for name in sorted(pins)]}


@contextmanager
def reviewed_resolution(packages, root=ROOT):
    """Seed a generated consumer's pins; restore its lockfile even on failure."""
    resolution = root / 'Package.resolved'
    original = resolution.read_bytes()
    merged = json.loads(original)
    for package in packages:
        path = adapter_path(package, root) if isinstance(package, str) else package
        merged = merged_resolution(merged, json.loads((path / 'Package.resolved').read_bytes()))
    try:
        write_if_changed(resolution, (json.dumps(merged, indent=2) + '\n').encode())
        yield
    finally:
        write_if_changed(resolution, original)
