#!/usr/bin/env python3
"""Run Swift tests with the BasicContainers and trait-scoped DequeModule TSan exceptions.

Run in the standard bounded scope. Source targets and tests remain instrumented;
routine runs allow official SwiftSyntax host prebuilts. Callers may pass
Swift Testing filters. Use --fully-instrumented to retain/recheck the original
compiler failure with source dependencies in its own cache. --interop-product
builds a native interop client from the local Interop package with the same
policy and prints only its executable path on stdout. See
Sources/JSONSupport/JSONSupport.docc/SerializationDependency.md (TSan exception and SwiftSyntax prebuilts).
"""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from validation_cache import compiler_key, resolution_flags, write_if_changed
import build_jobs


ROOT = Path(__file__).resolve().parent.parent


def check_native_test_plan(scratch, package, configuration):
    descriptions = list(scratch.glob(f"*/{configuration}/description.json"))
    if len(descriptions) != 1:
        raise ValueError("Expected one native test build description")
    products = json.loads(descriptions[0].read_text()).get("builtTestProducts", [])
    if not products or any(Path(product["packagePath"]).resolve() != package for product in products):
        raise ValueError(f"Native test plan does not belong to {package}")


def owned_checks(package):
    """The suite and checks a package declares in its own scripts/tsan-checks.json.

    An adapter's file covers the adapter itself ("package") and its validation or
    benchmark packages ("validation", keyed by path within the adapter). Returns
    (None, ()) for a package that declares none, such as the core's own.
    """
    for owner in [package, *package.parents]:
        if owner == ROOT.parent or owner == ROOT:
            break
        data_file = owner / "scripts" / "tsan-checks.json"
        if not data_file.is_file():
            continue
        data = json.loads(data_file.read_text())
        relative = package.relative_to(owner).as_posix()
        if relative == ".":
            return "adapter", [tuple(check) for check in data["package"]]
        if relative in data.get("validation", {}):
            return "adapter-validation", [tuple(check) for check in data["validation"][relative]]
        raise ValueError(f"{data_file} declares no TSan checks for {relative}")
    return None, ()


def package_adapter_checks(owned=(), *, core=True):
    checks = [
        ("Tailscale", "LoopbackTestSupport.swift.o", True),
        ("Tailscale", "NodeTestSupport.swift.o", True),
        ("TailscaleHTTPS", "ManagedCertificate.swift.o", True),
        ("TailscaleHTTPS", "ACMESession.swift.o", True),
        ("TailscaleHTTPS", "CertificateStorage.swift.o", True),
        ("TailscaleHTTPSTests", "ManagedCertificateTests.swift.o", True),
        ("TailscaleHTTPSTests", "NativeACMETests.swift.o", True),
        ("ControlNative", "ControlCertificateDNS.swift.o", True),
        ("ControlNative", "CertificateHTTP.swift.o", True),
        ("ControlTests", "CertificateLifecycleTests.swift.o", True),
        ("X509", "Certificate.swift.o", True),
        ("TailscaleURLSession", "URLSessionConfiguration+Tailscale.swift.o", True),
        ("TailscaleURLSessionTests", "ConfigurationTests.swift.o", True),
        ("TailscaleNIO", "TLSShutdownObserver.swift.o", True),
            ]
    if not core:
        # Dependency test targets are never built by an external package. Their
        # own package run verifies them; runtime/provider checks remain here.
        checks = [check for check in checks if not check[0].endswith("Tests")]
        # No adapter package links TailscaleURLSession; only a warm shared cache
        # (from the URLSession examples suite) ever held it, so a cold cache
        # failed this check (first seen 2026-11-22 with Swift 6.4.3).
        checks = [check for check in checks if check[0] != "TailscaleURLSession"]
    # The package's own checks, from its scripts/tsan-checks.json.
    checks.extend(owned)
    return list(dict.fromkeys(checks))


def approved_omission(record):
    return record["module"] == "BasicContainers" or (
        record["module"] == "DequeModule" and record.get("condition") == "UnstableContainersPreview")


def check_instrumentation(scratch, log, *, suite, interop_product=None, owned=(), output=None):
    records = [json.loads(line) for line in log.read_text().splitlines()]
    omissions = [record for record in records if record["omitted"]]
    if any(not approved_omission(record) for record in omissions):
        raise ValueError("Out-of-scope instrumentation omission")
    if not any(record["module"] == "BasicContainers" for record in omissions):
        raise ValueError("Missing BasicContainers instrumentation omission")
    for record in records:
        if not approved_omission(record) and record["requested"] != record["effective"]:
            raise ValueError(f"Instrumentation changed for {record['module']}")
    # Inspect generated machine code too; invocation logs alone do not prove
    # that the test binary uses the intended module artifacts.
    checks = [
        ("BasicContainers", "_HTable+Bitmap.swift.o", False),
        ("SerializationJSON", "JSONParserDeserializer.swift.o", True),
    ]
    deque = [record for record in records if record["module"] == "DequeModule"]
    if deque:
        # Shared caches append every compile; the newest one built the current object.
        if deque[-1]["omitted"]:
            # The trait build omits only DequeModule; the rest of Collections stays instrumented.
            checks.extend([
                ("DequeModule", "RigidDeque+Consumption.swift.o", False),
                ("ContainersPreview", "BidirectionalContainer.swift.o", True),
            ])
        else:
            checks.append(("DequeModule", "RigidDeque+Consumption.swift.o", True))
    if suite == "urlsession-examples":
        # URLSession Fetch runs the node and LocalProxy in its own task group.
        checks.extend([
            ("Tailscale", "TailscaleNode.swift.o", True),
            ("TailscaleProxy", "LocalProxy.swift.o", True),
            ("TailscaleProxy", "ProxyEndpoint.swift.o", True),
        ])
        checks.extend(("Fetch", name, True) for name in [
            "TailnetCommand.swift.o", "TailnetRequests.swift.o", "DirectCommand.swift.o", "HTTPRequests.swift.o",
        ])
        checks.extend([
            ("FetchCommandTests", "CommandTests.swift.o", True),
            ("ArgumentParser", "AsyncParsableCommand.swift.o", True),
        ])
    if suite == "project":
        checks.extend([
            ("Bits", "Bitset.swift.o", True),
            ("JSONSupport", "CheckedJSONInteger.swift.o", True),
            ("JSONSupportTests", "JSONIntegerTests.swift.o", True),
            ("Control", "ControlJSON.swift.o", True),
            ("Dataplane", "DataPlane.swift.o", True),
            ("ControlNative", "ControlConnection.swift.o", True),
            ("TransportNative", "NativeNetworkSocket.swift.o", True),
            ("DataplaneNative", "PeerRuntime.swift.o", True),
            ("DERPNative", "Client.swift.o", True),
            ("ControlTests", "ControlHTTPUpgradeTests.swift.o", True),
            ("NIOCore", "AsyncAwaitSupport.swift.o", True),
            ("DERP", "ClientInfoPayload.swift.o", True),
            ("JSONSupportTests", "SerializationConsumerTests.swift.o", True),
            ("Netstack", "TCPStreamReceiver.swift.o", True),
            ("Netstack", "UserspaceStack+TCP.swift.o", True),
            ("Tailscale", "TCPStream+NIO.swift.o", True),
            ("Tailscale", "SocketByteBuffer.swift.o", True),
            ("Tailscale", "TCPStreamReceiver.swift.o", True),
            ("Tailscale", "NodePacketIO.swift.o", True),
            ("TailscaleTests", "NodeReceiveCapabilityTests.swift.o", True),
            ("TailscaleTests", "NodeNIOBufferTests.swift.o", True),
            ("TailscaleTests", "NodeRelayShutdownTests.swift.o", True),
            ("TailscaleTests", "NodePacketCancellationTests.swift.o", True),
            ("TailscaleTests", "NodePacketReceiveShutdownTests.swift.o", True),
            ("TailscaleProxy", "LocalProxy.swift.o", True),
            ("TailscaleProxy", "ProxyConnection.swift.o", True),
            ("TailscaleProxy", "ProxyConnections.swift.o", True),
            ("TailscaleProxy", "ProxyInput.swift.o", True),
            ("TailscaleProxy", "ProxyTransfer.swift.o", True),
            ("TailscaleProxy", "SOCKSDecoder.swift.o", True),
            ("TailscaleProxy", "HTTPConnectHandler.swift.o", True),
            ("TailscaleProxyTests", "ProxyTransferTests.swift.o", True),
            ("TailscaleProxyTests", "ProxyTransferFailureTests.swift.o", True),
            ("TailscaleProxyTests", "ProxyDeadlineTests.swift.o", True),
            ("TailscaleProxyTests", "ProxyOwnershipTests.swift.o", True),
            ("NIOHTTP1", "HTTPDecoder.swift.o", True),
            ("NIOPosix", "SocketChannel.swift.o", True),
        ])
    elif suite == "interop":
        checks.extend([
            ("JSONSupport", "CheckedJSONInteger.swift.o", True),
            ("Control", "ControlJSON.swift.o", True),
            ("NIOCore", "AsyncAwaitSupport.swift.o", True),
            (interop_product, interop_product + ".swift.o", True),
            ("_InteropSupport", interop_product + ".swift.o", True),
            ("_InteropSupport", "InteropProbe.swift.o", True),
        ])
    elif suite == "runtime":
        checks.extend([
            ("SerializationRegressionTests", "RegressionTests.swift.o", True),
        ])
    elif suite == "proxy-consumer":
        # The core proxy tests built against the library products by an external package.
        checks.extend([
            ("Netstack", "UserspaceStack+TCP.swift.o", True),
            ("Tailscale", "TCPStreamReceiver.swift.o", True),
            ("Tailscale", "TailscaleNode+Sockets.swift.o", True),
            ("NIOCore", "AsyncAwaitSupport.swift.o", True),
            ("TailscaleProxy", "LocalProxy.swift.o", True),
            ("TailscaleProxy", "ProxyConnection.swift.o", True),
            ("TailscaleProxy", "ProxyConnections.swift.o", True),
            ("TailscaleProxy", "ProxyInput.swift.o", True),
            ("TailscaleProxy", "ProxyTransfer.swift.o", True),
            ("TailscaleProxy", "SOCKSDecoder.swift.o", True),
            ("TailscaleProxy", "HTTPConnectHandler.swift.o", True),
            ("TailscaleProxyTests", "ProxyTransferTests.swift.o", True),
            ("TailscaleProxyTests", "ProxyTransferFailureTests.swift.o", True),
            ("TailscaleProxyTests", "ProxyDeadlineTests.swift.o", True),
            ("TailscaleProxyTests", "ProxyOwnershipTests.swift.o", True),
        ])
    elif suite == "urlsession-examples":
        checks.extend([
            ("TailscaleURLSessionTests", "ConfigurationTests.swift.o", True),
            ("TailscaleProxy", "ProxyConnection.swift.o", True),
            ("Netstack", "UserspaceStack+TCP.swift.o", True),
            ("TailscaleURLSession", "URLSessionConfiguration+Tailscale.swift.o", True),
        ])
        checks.append(("Fetch", "Fetch.swift.o", True))
    elif suite == "adapter-validation":
        # An adapter's validation or benchmark package, from that adapter's scripts/tsan-checks.json.
        checks.extend(owned)
    if suite in {"project", "adapter"}:
        checks.extend(package_adapter_checks(owned, core=suite == "project"))
        checks.extend(("TailscaleNIO", name, True) for name in [
            "TCPChannelBridge.swift.o", "StreamChannel.swift.o", "StreamChannel+Options.swift.o", "StreamChannel+Read.swift.o",
            "StreamChannel+Write.swift.o", "StreamChannel+Executor.swift.o", "Channel+WriteCompletion.swift.o",
        ])
    if suite == "project":
        checks.extend(("TailscaleNIOTests", name, True) for name in [
            "BridgeIOTests.swift.o", "BridgeCancellationTests.swift.o", "BridgeChannelTests.swift.o",
        ])
    if suite in {"project", "adapter", "adapter-validation", "urlsession-examples", "proxy-consumer"}:
        checks.extend([
            ("Tailscale", "TailscaleNode.swift.o", True),
            ("Tailscale", "NodePacketIO.swift.o", True),
            ("Tailscale", "NodeDirectTransport.swift.o", True),
            ("Netstack", "SocketWaiters.swift.o", True),
            ("Netstack", "TCPConnection+Transmit.swift.o", True),
            ("Netstack", "TCPConnection+Receive.swift.o", True),
            ("Netstack", "UserspaceStack.swift.o", True),
        ])
        if suite == "project":
            checks.extend([
                ("NetstackTests", "SocketWaitersTests.swift.o", True),
                ("NetstackTests", "TCPNoDelayTests.swift.o", True),
                ("NetstackTests", "TCPLastAckWindowTests.swift.o", True),
            ])
    for module, filename, instrumented in checks:
        # The native builder uses -tool variants when macro tests participate.
        variants = {module + ".build", module + "-tool.build"}
        objects = [path for path in scratch.rglob(filename) if path.parent.name in variants]
        if not objects:
            raise ValueError(f"Missing {module} object for instrumentation check")
        for path in objects:
            symbols = subprocess.check_output(["nm", "-u", str(path)], text=True)
            present = "__tsan" in symbols
            if present != instrumented:
                raise ValueError(f"Unexpected TSan instrumentation in {path}")
    print("Verified TSan object references: " + ", ".join(
        f"{module} {'instrumented' if instrumented else 'omitted'}"
        for module, _, instrumented in checks), file=output, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-path", type=Path, default=ROOT)
    parser.add_argument("--fully-instrumented", action="store_true")
    parser.add_argument("--upstream-suite", choices=["runtime"])
    parser.add_argument("--interop-product", choices=["TunnelInterop", "DERPInterop", "ControlNoiseInterop",
                        "ControlRegistrationInterop", "ControlMapInterop", "DiscoCryptoInterop", "NetstackDeviceInterop",
                        "TailcatInterop"])
    parser.add_argument("--configuration", choices=["debug", "release"])
    args, extra = parser.parse_known_args()
    # The runner owns cache, compiler-job and sanitizer selection. Do not let
    # a caller accidentally reuse a regular cache or disable instrumentation.
    reserved = ("--scratch-path", "--sanitize", "--jobs", "-j", "--parallel", "--build-system", "--enable-build-manifest-caching", "--enable-all-traits", "--traits", "--disable-default-traits")
    if any(arg == flag or arg.startswith(flag + "=") for arg in extra for flag in reserved):
        parser.error("The runner owns scratch path, sanitizer, job and build-system options")
    if args.fully_instrumented and any(
            arg == "--enable-experimental-prebuilts" or arg.startswith("--enable-experimental-prebuilts=")
            for arg in extra):
        parser.error("--fully-instrumented requires source dependencies; do not enable prebuilts")
    package = args.package_path.resolve()
    owner_suite, owned = owned_checks(package)
    urlsession_examples = ROOT / "Validation/HTTP/URLSessionFetch"
    proxy_consumer = ROOT / "Validation/ProxyConsumer"
    if (owner_suite or package in {ROOT, urlsession_examples, proxy_consumer}) and args.upstream_suite:
        parser.error("Project validation always verifies project module instrumentation")
    if args.interop_product and (package != ROOT or args.upstream_suite or extra):
        parser.error("Interop builds select the local Interop package and do not accept test arguments")
    if package == ROOT / "Benchmarks":
        if args.upstream_suite:
            parser.error("Benchmark reference tests are project-owned")
        # Compatibility for existing commands; these targets now share package access.
        package = ROOT
    suite = "interop" if args.interop_product else "project" if package == ROOT else args.upstream_suite or "runtime"
    if package == urlsession_examples:
        suite = "urlsession-examples"
    elif package == proxy_consumer:
        suite = "proxy-consumer"
    if owner_suite:
        suite = owner_suite
    if args.interop_product:
        package = ROOT / "Validation" / "Interop"
    output = sys.stderr if args.interop_product else sys.stdout
    environment = os.environ.copy()
    environment.pop("SWIFT_EXEC", None)
    version = subprocess.check_output(["swift", "--version"], text=True, env=environment).splitlines()[0]
    known_toolchain = version in [
        "Swift version 6.4 (swift-6.4-RELEASE)",
        "Swift version 6.4.1 (swift-6.4.1-RELEASE)",
        # Widened 2026-11-22: 6.4.3 still cannot
        # emit a fully instrumented BasicContainers ("Broken module found").
        "Swift version 6.4.2 (swift-6.4.2-RELEASE)",
        "Swift version 6.4.3 (swift-6.4.3-RELEASE)",
    ]
    partial = (not args.fully_instrumented and known_toolchain and platform.system() == "Linux"
               and platform.machine() == "aarch64")
    label = "root" if package == ROOT else package.name.lower()
    shared_adapter_cache = bool(owner_suite) or package in {urlsession_examples, proxy_consumer}
    if shared_adapter_cache:
        # External consumer packages share reviewed provider graphs and sanitizer
        # settings. Serial runs reuse the cache; each suite still replans and
        # checks its own runtime/test objects and test executable.
        label = "tailscale-hummingbird"  # Retain the warmed external-consumer cache identity.
    # Never reuse wrapper libraries or artifacts from a different compiler.
    configuration = args.configuration or "debug"
    if args.configuration:
        extra.extend(["--configuration", args.configuration])
    for index, argument in enumerate(extra):
        if argument in {"-c", "--configuration"}:
            configuration = extra[index + 1]
        elif argument.startswith("--configuration="):
            configuration = argument.split("=", 1)[1]
    # Retain the existing debug-test directory and its instrumentation evidence.
    # Release testability and interop builds must not replace those artifacts.
    if configuration != "debug":
        label += "-" + configuration
    scratch = ROOT / ".build" / ("tsan-basiccontainers" if partial else "tsan-full") / compiler_key() / label
    scratch.mkdir(parents=True, exist_ok=True)
    log = scratch / "compiler-invocations.jsonl"
    if partial:
        target = json.loads(subprocess.check_output(["swiftc", "-print-target-info"], text=True, env=environment))
        toolchain = Path(target["paths"]["runtimeResourcePath"]).parent.parent
        wrapper_toolchain = scratch / "compiler"
        (wrapper_toolchain / "bin").mkdir(parents=True, exist_ok=True)
        wrapper = wrapper_toolchain / "bin/swiftc"
        write_if_changed(wrapper, (ROOT / "scripts/tsan-swiftc.py").read_bytes())
        if wrapper.stat().st_mode & 0o777 != 0o755:
            wrapper.chmod(0o755)
        libraries = wrapper_toolchain / "lib"
        if not libraries.exists():
            libraries.symlink_to(toolchain / "lib", target_is_directory=True)
        environment.update({"SWIFT_EXEC": str(wrapper), "SWIFT_TAILSCALE_REAL_SWIFTC": str(toolchain / "bin/swiftc"),
                            "SWIFT_TAILSCALE_TSAN_WRAPPER_LOG": str(log)})
        print("TSan: BasicContainers (and trait-scoped DequeModule) compiler workaround; "
              "all other source targets remain instrumented.", file=output, flush=True)
        print(f"Isolated cache: {scratch}; omission/instrumentation log: {log}", file=output, flush=True)
    else:
        print("TSan: source targets instrumented; no BasicContainers exception on this configuration.", file=output, flush=True)
    # Official SwiftSyntax prebuilts are host macro tools, not runtime code.
    # Keep runtime/generated-code instrumentation and the object checks below.
    # The explicit compiler reproducer still requires all-source instrumentation.
    # The native builder honors SWIFT_EXEC for each target. swiftbuild does not
    # currently provide an equivalent validated per-module compiler hook.
    command = ["swift", "build" if args.interop_product else "test",
               "--package-path", str(package), "--scratch-path", str(scratch),
               "--build-system", "native", *build_jobs.swift_flag(), "--sanitize", "thread"]
    if shared_adapter_cache:
        # SwiftPM can reuse another root's native test plan in a shared scratch
        # directory. Replan while retaining checkouts and compiled artifacts.
        command.append("--disable-build-manifest-caching")
    if args.fully_instrumented:
        command.append("--disable-experimental-prebuilts")
    if args.interop_product:
        command.extend(["--product", args.interop_product])
    else:
        command.extend(["--no-parallel", "--disable-xctest"])
    if suite in {"project", "adapter", "adapter-validation", "interop", "urlsession-examples", "proxy-consumer"}:
        # Test-local Swift Testing conditions own narrowly scoped runtime
        # exceptions. This generic marker does not select or suppress any test.
        command.extend(["-Xswiftc", "-DSWIFT_TAILSCALE_TSAN"])
    command.extend(extra)
    command.extend(resolution_flags(package))
    result = subprocess.run(command, env=environment, stdout=output)
    plan_failed = False
    if shared_adapter_cache:
        try:
            check_native_test_plan(scratch, package, configuration)
            print(f"Verified native test plan belongs to {package}", file=output, flush=True)
        except (OSError, ValueError, KeyError) as error:
            print(f"TSan test-package verification failed: {error}", file=sys.stderr)
            plan_failed = True
    if partial:
        try:
            check_instrumentation(scratch, log, suite=suite,
                                  interop_product=args.interop_product, owned=owned, output=output)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"TSan instrumentation verification failed: {error}", file=sys.stderr)
            return result.returncode or 1
    if args.interop_product and result.returncode == 0:
        directory = subprocess.check_output(command + ["--show-bin-path"], env=environment, text=True).strip()
        binary = Path(directory) / args.interop_product
        if not binary.is_file():
            print(f"Missing interop executable: {binary}", file=sys.stderr)
            return 1
        print(binary)
    return result.returncode or int(plan_failed)


if __name__ == "__main__":
    # Validates one package, the core by default; the monorepo workspace runs every package's own suite.
    sys.exit(main())
