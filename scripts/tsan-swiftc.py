#!/usr/bin/env python3
"""Omit TSan only from the documented compiler-workaround modules.

BasicContainers always; DequeModule only when Collections' UnstableContainersPreview
trait is enabled, the one configuration Swift 6.4.1 cannot compile with TSan;
whose lock-protected registry TSan cannot follow through `Mutex` handoffs.
Invoked by test-tsan.py, never selected for ordinary builds or ASan. The real
compiler, isolated cache and invocation log are configured by that runner.
"""
import json
import os
from pathlib import Path
import shlex
import sys


def expand(arguments, stack=()):
    result = []
    for argument in arguments:
        if argument.startswith("@") and Path(argument[1:]).is_file():
            path = Path(argument[1:]).resolve()
            if path in stack:
                raise ValueError(f"Recursive compiler response file: {path}")
            result.extend(expand(shlex.split(path.read_text()), (*stack, path)))
        else:
            result.append(argument)
    return result


def sanitizers(arguments):
    return [item for arg in arguments if arg.startswith("-sanitize=")
            for item in arg.removeprefix("-sanitize=").split(",") if item]


def defines(arguments):
    names = set()
    for index, argument in enumerate(arguments):
        if argument == "-D" and index + 1 < len(arguments):
            names.add(arguments[index + 1])
        elif argument.startswith("-D") and len(argument) > 2:
            names.add(argument[2:])
    return names


def omits_thread(module, arguments):
    if module == "BasicContainers":
        return True
    # RigidDeque+Consumption.swift's trait-only deinit fails to emit its module
    # under TSan ("lifetime-dependent variable 'self' escapes its scope").
    if module == "DequeModule" and "UnstableContainersPreview" in defines(arguments):
        return True
    return False


def condition(module):
    return {"DequeModule": "UnstableContainersPreview"}.get(module)


def rewrite(arguments):
    arguments = expand(arguments)
    module = None
    if "-module-name" in arguments:
        module = arguments[arguments.index("-module-name") + 1]
    requested = sanitizers(arguments)
    omitted = "thread" in requested and omits_thread(module, arguments)
    if omitted:
        changed = []
        for arg in arguments:
            if arg.startswith("-sanitize="):
                remaining = [item for item in arg.removeprefix("-sanitize=").split(",")
                             if item != "thread"]
                if remaining:
                    changed.append("-sanitize=" + ",".join(remaining))
            else:
                changed.append(arg)
        arguments = changed
    return arguments, {"module": module, "requested": requested,
                       "effective": sanitizers(arguments),
                       "omitted": ["thread"] if omitted else [],
                       "condition": condition(module) if omitted else None}


def main():
    compiler = Path(os.environ["SWIFT_TAILSCALE_REAL_SWIFTC"])
    # Preserve the swiftc spelling: swift-driver selects its mode from argv[0].
    if compiler.resolve() == Path(sys.argv[0]).resolve():
        raise ValueError("The real Swift compiler cannot be the TSan wrapper")
    arguments, record = rewrite(sys.argv[1:])
    # Each short JSON line is appended with a single write, including host jobs.
    log = os.open(os.environ["SWIFT_TAILSCALE_TSAN_WRAPPER_LOG"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(log, (json.dumps(record) + "\n").encode())
    finally:
        os.close(log)
    os.execv(str(compiler), [str(compiler), *arguments])


if __name__ == "__main__":
    main()
