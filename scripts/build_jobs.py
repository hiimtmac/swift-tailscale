"""Build parallelism for the tracked runners.

`SWIFT_TAILSCALE_JOBS`, when set to a positive integer, limits how many
compiler jobs `swift`, `cargo` and `go build` run at once. When it is unset,
each tool uses its own default. Only compilation is affected: test
parallelism, `GOMAXPROCS` and benchmark run settings are configured separately.
"""
import os

VARIABLE = 'SWIFT_TAILSCALE_JOBS'


def jobs():
    """The requested job count as a string, or None for the tools' defaults."""
    value = os.environ.get(VARIABLE, '').strip()
    if not value:
        return None
    if not value.isdigit() or int(value) < 1:
        raise SystemExit(f'{VARIABLE} must be a positive integer, not {value!r}')
    return value


def swift_flag():
    """`--jobs N` for swift and cargo, or nothing."""
    value = jobs()
    return ['--jobs', value] if value else []


cargo_flag = swift_flag


def go_flag():
    """`-p N` for go build, run and vet, or nothing."""
    value = jobs()
    return ['-p', value] if value else []


def cargo_environment():
    """`CARGO_BUILD_JOBS` for nested cargo invocations, or nothing."""
    value = jobs()
    return {'CARGO_BUILD_JOBS': value} if value else {}


def xcodebuild_flag():
    """`-jobs N` for xcodebuild, or nothing."""
    value = jobs()
    return ['-jobs', value] if value else []
