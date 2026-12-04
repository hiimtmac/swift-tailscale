#!/usr/bin/env python3
"""Regression checks for the compiler workaround and runner; no Swift compilation."""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


spec = importlib.util.spec_from_file_location("tsan_swiftc", Path(__file__).resolve().parents[1] / 'tsan-swiftc.py')
wrapper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrapper)

spec = importlib.util.spec_from_file_location("test_tsan", Path(__file__).resolve().parents[1] / 'test-tsan.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class CompilerWrapperTests(unittest.TestCase):
    def test_only_basiccontainers_loses_thread_instrumentation(self):
        for module in ["BasicContainers", "NewCodable", "Control", "DERP", "Dataplane", "ControlNative", "DERPNative", "DataplaneNative", "TransportNative", "JSONSupportTests", "NewCodableMacros",
                       "FrameworkBoundaryTests", "TailscaleHummingbird", "TailscaleHummingbirdTests", "BridgePerformanceTests", "TailscaleNIO", "TailscaleGRPC", "TailscaleGRPCTests", "HummingbirdCore", "GRPCNIOTransportCore", "TailscaleSSH", "TailscaleSSHTests", "NIOSSH"]:
            with self.subTest(module=module):
                original = ["-module-name", module, "-sanitize=thread", "-g", "source.swift"]
                rewritten, record = wrapper.rewrite(original)
                self.assertEqual("-sanitize=thread" in rewritten, module != "BasicContainers")
                self.assertEqual(record["omitted"], ["thread"] if module == "BasicContainers" else [])
                if module != "BasicContainers":
                    self.assertEqual(rewritten, original)

    def test_dequemodule_loses_thread_instrumentation_only_with_the_preview_trait(self):
        for extra, omitted in [
            (["-DUnstableContainersPreview"], True),
            (["-D", "UnstableContainersPreview"], True),
            (["-DUnstableSortedCollections"], False),
            ([], False),
        ]:
            with self.subTest(extra=extra):
                original = ["-module-name", "DequeModule", "-sanitize=thread", *extra, "source.swift"]
                rewritten, record = wrapper.rewrite(original)
                self.assertEqual("-sanitize=thread" not in rewritten, omitted)
                self.assertEqual(record["omitted"], ["thread"] if omitted else [])
                self.assertEqual(record["condition"], "UnstableContainersPreview" if omitted else None)
        for module in ["OrderedCollections", "ContainersPreview", "BasicContainersTests", "TailscaleNIO"]:
            with self.subTest(module=module):
                original = ["-module-name", module, "-sanitize=thread", "-DUnstableContainersPreview"]
                self.assertEqual(wrapper.rewrite(original)[0], original)

    def test_other_sanitizers_and_compile_settings_survive(self):
        original = ["-module-name", "BasicContainers", "-sanitize=address", "-strict-memory-safety", "-swift-version", "6"]
        rewritten, record = wrapper.rewrite(original)
        self.assertEqual(rewritten, original)
        self.assertEqual(record["omitted"], [])
        rewritten, record = wrapper.rewrite(["-module-name", "BasicContainers", "-sanitize=thread,undefined"])
        self.assertEqual(rewritten[-1], "-sanitize=undefined")
        self.assertEqual(record["effective"], ["undefined"])

    def test_nested_response_files_and_quoted_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            inner = Path(folder) / "inner"
            outer = Path(folder) / "outer"
            inner.write_text('-module-name BasicContainers -sanitize=thread "source with spaces.swift"')
            outer.write_text(f'@"{inner}" -g')
            rewritten, record = wrapper.rewrite(["@" + str(outer)])
            self.assertEqual(rewritten, ["-module-name", "BasicContainers", "source with spaces.swift", "-g"])
            self.assertEqual(record["omitted"], ["thread"])
            inner.write_text(f'@"{outer}"')
            with self.assertRaises(ValueError):
                wrapper.rewrite(["@" + str(outer)])

    def test_exec_preserves_compiler_driver_name_and_logs_omission(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            driver = folder / "swift-driver"
            driver.write_text("#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\nassert Path(sys.argv[0]).name == 'swiftc'\nassert '-sanitize=thread' not in sys.argv\n")
            driver.chmod(0o755)
            compiler = folder / "swiftc"
            compiler.symlink_to(driver)
            log = folder / "invocations.jsonl"
            environment = dict(os.environ, SWIFT_TAILSCALE_REAL_SWIFTC=str(compiler), SWIFT_TAILSCALE_TSAN_WRAPPER_LOG=str(log))
            subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / 'tsan-swiftc.py'),
                            "-module-name", "BasicContainers", "-sanitize=thread"],
                           env=environment, check=True)
            self.assertEqual(json.loads(log.read_text())["omitted"], ["thread"])

    def test_driver_queries_and_linking_are_unchanged(self):
        for original in [["--version"], ["-sanitize=thread", "-o", "program"], ["-module-name", "BasicContainers"]]:
            self.assertEqual(wrapper.rewrite(original)[0], original)


class SanitizerRunnerTests(unittest.TestCase):
    def run_runner(self, arguments=(), suite="project"):
        with tempfile.TemporaryDirectory() as directory:
            # The runner resolves package paths; macOS temporary folders are symlinked.
            root = Path(directory).resolve() / "swift-tailscale"
            (root / "scripts").mkdir(parents=True)
            (root / "Benchmarks").mkdir()
            (root / "Package.resolved").write_text('{"version": 3, "pins": []}')
            (root / "scripts/tsan-swiftc.py").write_bytes(
                (Path(__file__).resolve().parents[1] / 'tsan-swiftc.py').read_bytes())
            options = []
            if suite in runner.NATIVE_ADAPTERS:
                options = ["--package-path", str(runner.adapter_path(suite, root))]
            if suite in {"runtime", "macros"}:
                options = ["--package-path", str(root / suite), "--upstream-suite", suite]
            elif suite == "benchmarks":
                options = ["--package-path", str(root / "Benchmarks")]
            elif suite == "interop":
                options = ["--interop-product", "ControlMapInterop"]
            elif suite in {"ahc-examples", "ahc-benchmarks", "urlsession-examples", "proxy-consumer", "hummingbird-benchmarks"}:
                packages = {
                    "ahc-examples": "../swift-tailscale-async-http-client/Validation/AsyncHTTPClientFetch",
                    "ahc-benchmarks": "../swift-tailscale-async-http-client/Benchmarks",
                    "urlsession-examples": "Validation/HTTP/URLSessionFetch",
                    "proxy-consumer": "Validation/ProxyConsumer",
                    "hummingbird-benchmarks": "../swift-tailscale-hummingbird/Benchmarks",
                }
                options = ["--package-path", str(root / packages[suite])]
            elif suite == "application-integration":
                options = ["--package-path", str(root.parent / "swift-tailscale-grpc/Validation/AdapterValidation")]
            binary_directory = root / "bin"
            binary_directory.mkdir()
            (binary_directory / "ControlMapInterop").touch()

            def output(command, **kwargs):
                if command == ["swift", "--version"]:
                    return "Swift version 6.4.1 (swift-6.4.1-RELEASE)\nTarget: aarch64-unknown-linux-gnu"
                if command == ["swiftc", "-print-target-info"]:
                    return json.dumps({"paths": {"runtimeResourcePath": str(root / "toolchain/lib/swift")}})
                if command[-1] == "--show-bin-path":
                    return str(binary_directory)
                self.fail(f"Unexpected command: {command}")

            with patch.object(runner, "ROOT", root), \
                    patch.object(runner, "compiler_key", return_value="test-compiler"), \
                    patch.object(runner.platform, "system", return_value="Linux"), \
                    patch.object(runner.platform, "machine", return_value="aarch64"), \
                    patch.object(runner.subprocess, "check_output", side_effect=output), \
                    patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run, \
                    patch.object(runner, "check_instrumentation") as verify, \
                    patch.object(runner, "check_native_test_plan") as plan, \
                    patch.object(sys, "argv", ["test-tsan.py", *options, *arguments]), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                result = runner.main()
                self.assertEqual(
                    plan.call_count,
                    int(
                        suite in runner.NATIVE_ADAPTERS or suite
                        in {
                            "application-integration", "hummingbird-benchmarks", "ahc-examples", "ahc-benchmarks",
                            "urlsession-examples", "proxy-consumer",
                        }
                    ),
                )
                return result, run.call_args_list, verify.call_args_list

    @patch.dict(os.environ, {"SWIFT_TAILSCALE_JOBS": "1"})
    def test_routine_suites_allow_prebuilts_and_keep_runtime_verification(self):
        for suite in ["project", "runtime", "macros", "interop", "benchmarks", "application-integration", "hummingbird-benchmarks", "ahc-examples", "ahc-benchmarks", "urlsession-examples", "proxy-consumer"]:
            with self.subTest(suite=suite):
                result, calls, checks = self.run_runner(suite=suite)
                self.assertEqual(result, 0)
                command = calls[0].args[0]
                self.assertNotIn("--disable-experimental-prebuilts", command)
                self.assertEqual(
                    "--disable-build-manifest-caching" in command,
                    suite
                    in {
                        "application-integration", "hummingbird-benchmarks", "ahc-examples", "ahc-benchmarks",
                        "urlsession-examples", "proxy-consumer",
                    },
                )
                self.assertEqual(command[command.index("--sanitize") + 1], "thread")
                self.assertEqual(command[command.index("--jobs") + 1], "1")
                if suite != "interop":
                    self.assertIn("--no-parallel", command)
                self.assertEqual("-DSWIFT_TAILSCALE_TSAN" in command, suite in {"project", "benchmarks", "interop", "application-integration", "hummingbird-benchmarks", "ahc-examples", "ahc-benchmarks", "urlsession-examples", "proxy-consumer"})
                self.assertIn("SWIFT_EXEC", calls[0].kwargs["env"])
                self.assertEqual(len(checks), 1)
                self.assertEqual(checks[0].kwargs["suite"], "project" if suite == "benchmarks" else suite)

    def test_adapters_select_their_package_and_instrumentation(self):
        for adapter in runner.NATIVE_ADAPTERS:
            with self.subTest(adapter=adapter):
                result, calls, checks = self.run_runner(suite=adapter)
                self.assertEqual(result, 0)
                command = calls[0].args[0]
                self.assertNotIn('--traits', command)
                self.assertIn('--force-resolved-versions', command)
                self.assertIn('--disable-build-manifest-caching', command)
                self.assertEqual(checks[0].kwargs['adapters'], [adapter])
                self.assertEqual(checks[0].kwargs['suite'], 'adapter')

    def test_retired_trait_options_are_rejected(self):
        for option in ['--traits=Hummingbird', '--disable-default-traits', '--enable-all-traits']:
            with self.subTest(option=option), self.assertRaises(SystemExit):
                self.run_runner([option])

    def test_owner_checks_preserve_provider_checks_without_dependency_tests(self):
        core = {module for module, _, _ in runner.package_adapter_checks()}
        self.assertIn('TailscaleURLSessionTests', core)
        self.assertNotIn('TailscaleHummingbirdTests', core)
        for adapter in runner.NATIVE_ADAPTERS:
            checks = runner.package_adapter_checks([adapter], core=False)
            modules = {module for module, _, _ in checks}
            self.assertIn('Tailscale' + adapter + 'Tests', modules)
            self.assertFalse({'TailscaleHTTPSTests', 'ControlTests', 'TailscaleURLSessionTests'} & modules)
            self.assertIn('TailscaleHTTPS', modules)
        ahc = runner.package_adapter_checks(['AsyncHTTPClient'], core=False)
        self.assertIn(('TailscaleAsyncHTTPClient', 'HTTPClientService.swift.o', True), ahc)
        hb = runner.package_adapter_checks(['Hummingbird'], core=False)
        self.assertIn(('TailscaleHummingbird', 'HTTPServerService.swift.o', True), hb)

    def test_interop_selects_local_package_and_configuration(self):
        result, calls, checks = self.run_runner(['--configuration', 'release'], suite='interop')
        self.assertEqual(result, 0)
        command = calls[0].args[0]
        self.assertEqual(Path(command[command.index('--package-path') + 1]).name, 'Interop')
        self.assertIn('interop-release', command[command.index('--scratch-path') + 1])
        self.assertEqual(command[command.index('--configuration') + 1], 'release')
        self.assertEqual(checks[0].kwargs['interop_product'], 'ControlMapInterop')

    def test_project_proof_cannot_bypass_its_instrumentation_checks(self):
        for suite in ["project", "application-integration", "hummingbird-benchmarks", "ahc-examples", "ahc-benchmarks", "urlsession-examples", "proxy-consumer"]:
            with self.subTest(suite=suite), self.assertRaises(SystemExit) as error:
                self.run_runner(["--upstream-suite", "runtime"], suite=suite)
            self.assertEqual(error.exception.code, 2)

    def test_benchmark_reference_tests_use_the_instrumented_root_cache(self):
        result, calls, checks = self.run_runner(suite="benchmarks")
        self.assertEqual(result, 0)
        command = calls[0].args[0]
        self.assertNotEqual(Path(command[command.index("--package-path") + 1]).name, "Benchmarks")
        self.assertTrue(command[command.index("--scratch-path") + 1].endswith("/root"))
        self.assertEqual(checks[0].kwargs["suite"], "project")

    def test_hummingbird_probe_keeps_instrumentation_in_the_shared_serial_cache(self):
        result, calls, checks = self.run_runner(suite="hummingbird-benchmarks")
        self.assertEqual(result, 0)
        command = calls[0].args[0]
        self.assertTrue(command[command.index("--scratch-path") + 1].endswith("/tailscale-hummingbird"))
        self.assertTrue(command[command.index("--package-path") + 1].endswith("/swift-tailscale-hummingbird/Benchmarks"))
        self.assertEqual(checks[0].kwargs["suite"], "hummingbird-benchmarks")

    def test_ahc_examples_keep_instrumentation_in_the_shared_serial_cache(self):
        result, calls, checks = self.run_runner(suite="ahc-examples")
        self.assertEqual(result, 0)
        command = calls[0].args[0]
        self.assertTrue(command[command.index("--scratch-path") + 1].endswith("/tailscale-hummingbird"))
        self.assertTrue(command[command.index("--package-path") + 1].endswith("/swift-tailscale-async-http-client/Validation/AsyncHTTPClientFetch"))
        self.assertEqual(checks[0].kwargs["suite"], "ahc-examples")

    def test_cached_plan_must_own_the_requested_package(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory).resolve()
            package = scratch / "ahc"
            with self.assertRaises(ValueError):
                runner.check_native_test_plan(scratch, package, "debug")
            description = scratch / "aarch64-unknown-linux-gnu/debug/description.json"
            description.parent.mkdir(parents=True)
            for owners in [[], [scratch / "hummingbird"], [package, scratch / "hummingbird"]]:
                description.write_text(json.dumps({"builtTestProducts": [{"packagePath": str(p)} for p in owners]}))
                with self.assertRaises(ValueError):
                    runner.check_native_test_plan(scratch, package, "debug")
            description.write_text(json.dumps({"builtTestProducts": [{"packagePath": str(package)}]}))
            runner.check_native_test_plan(scratch, package, "debug")

    def test_shared_cache_cannot_reenable_stale_plan_reuse(self):
        with self.assertRaises(SystemExit) as error:
            self.run_runner(["--enable-build-manifest-caching"], suite="ahc-examples")
        self.assertEqual(error.exception.code, 2)

    def test_explicit_prebuilt_preference_is_accepted(self):
        for flag in ["--enable-experimental-prebuilts", "--disable-experimental-prebuilts"]:
            with self.subTest(flag=flag):
                result, calls, checks = self.run_runner([flag])
                self.assertEqual(result, 0)
                self.assertIn(flag, calls[0].args[0])
                self.assertEqual(len(checks), 1)

    def test_full_reproducer_uses_source_and_no_compiler_wrapper(self):
        result, calls, checks = self.run_runner(["--fully-instrumented"])
        self.assertEqual(result, 0)
        command = calls[0].args[0]
        self.assertIn("--disable-experimental-prebuilts", command)
        self.assertEqual(command[command.index("--sanitize") + 1], "thread")
        self.assertIn("/tsan-full/", command[command.index("--scratch-path") + 1])
        self.assertNotIn("SWIFT_EXEC", calls[0].kwargs["env"])
        self.assertEqual(checks, [])

    def test_prebuilts_cannot_override_full_source_reproducer(self):
        with self.assertRaises(SystemExit) as error:
            self.run_runner(["--fully-instrumented", "--enable-experimental-prebuilts"])
        self.assertEqual(error.exception.code, 2)

    def test_prebuilts_do_not_relax_runtime_object_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            objects = {
                "BasicContainers": "_HTable+Bitmap.swift.o",
                "NewCodable": "JSONParserDecoder.swift.o",
                "NewCodableRegressionTests": "RegressionTests.swift.o",
            }
            records = []
            for module, filename in objects.items():
                target = scratch / (module + ".build") / filename
                target.parent.mkdir()
                target.touch()
                records.append({"module": module, "requested": ["thread"],
                                "effective": [] if module == "BasicContainers" else ["thread"],
                                "omitted": ["thread"] if module == "BasicContainers" else []})
            log = scratch / "compiler-invocations.jsonl"
            log.write_text("\n".join(json.dumps(record) for record in records))

            def symbols(command, **kwargs):
                return "" if "BasicContainers.build" in str(command[-1]) else "U __tsan_read8"

            # A host SwiftSyntax prebuilt supplies no local source objects.
            # The runtime and its tests must still contain sanitizer calls.
            with patch.object(runner.subprocess, "check_output", side_effect=symbols):
                runner.check_instrumentation(scratch, log, suite="runtime", output=io.StringIO())
            with patch.object(runner.subprocess, "check_output", return_value=""):
                with self.assertRaisesRegex(ValueError, "Unexpected TSan instrumentation.*NewCodable"):
                    runner.check_instrumentation(scratch, log, suite="runtime", output=io.StringIO())


    def test_dequemodule_omission_requires_its_trait_and_keeps_collections_instrumented(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            objects = {
                "BasicContainers": "_HTable+Bitmap.swift.o",
                "NewCodable": "JSONParserDecoder.swift.o",
                "NewCodableRegressionTests": "RegressionTests.swift.o",
                "DequeModule": "RigidDeque+Consumption.swift.o",
                "ContainersPreview": "BidirectionalContainer.swift.o",
            }
            for module, filename in objects.items():
                target = scratch / (module + ".build") / filename
                target.parent.mkdir()
                target.touch()
            omitted = {"BasicContainers", "DequeModule"}
            stripped = set(omitted)

            def write(condition):
                records = [{"module": module, "requested": ["thread"],
                            "effective": [] if module in omitted else ["thread"],
                            "omitted": ["thread"] if module in omitted else [],
                            "condition": condition if module == "DequeModule" else None}
                           for module in objects]
                log = scratch / "compiler-invocations.jsonl"
                log.write_text("\n".join(json.dumps(record) for record in records))
                return log

            def symbols(command, **kwargs):
                return "" if any(name + ".build" in str(command[-1]) for name in stripped) else "U __tsan_read8"

            with patch.object(runner.subprocess, "check_output", side_effect=symbols):
                runner.check_instrumentation(scratch, write("UnstableContainersPreview"), suite="runtime",
                                             output=io.StringIO())
                with self.assertRaisesRegex(ValueError, "Out-of-scope"):
                    runner.check_instrumentation(scratch, write(None), suite="runtime", output=io.StringIO())
            # Omitting more of Collections than DequeModule must fail the object check.
            stripped.add("ContainersPreview")
            with patch.object(runner.subprocess, "check_output", side_effect=symbols):
                with self.assertRaisesRegex(ValueError, "Unexpected TSan instrumentation.*ContainersPreview"):
                    runner.check_instrumentation(scratch, write("UnstableContainersPreview"), suite="runtime",
                                                 output=io.StringIO())


    def test_newest_dequemodule_compile_decides_its_object_check(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            objects = {
                "BasicContainers": "_HTable+Bitmap.swift.o",
                "NewCodable": "JSONParserDecoder.swift.o",
                "NewCodableRegressionTests": "RegressionTests.swift.o",
                "DequeModule": "RigidDeque+Consumption.swift.o",
            }
            for module, filename in objects.items():
                target = scratch / (module + ".build") / filename
                target.parent.mkdir()
                target.touch()

            def record(module, omitted):
                return {"module": module, "requested": ["thread"], "effective": [] if omitted else ["thread"],
                        "omitted": ["thread"] if omitted else [],
                        "condition": "UnstableContainersPreview" if omitted and module == "DequeModule" else None}

            # An earlier trait build in a shared cache, then an ordinary rebuild.
            log = scratch / "compiler-invocations.jsonl"
            log.write_text("\n".join(json.dumps(item) for item in [
                record("BasicContainers", True), record("NewCodable", False),
                record("NewCodableRegressionTests", False),
                record("DequeModule", True), record("DequeModule", False),
            ]))

            def symbols(command, **kwargs):
                return "" if "BasicContainers.build" in str(command[-1]) else "U __tsan_read8"

            with patch.object(runner.subprocess, "check_output", side_effect=symbols):
                runner.check_instrumentation(scratch, log, suite="runtime", output=io.StringIO())
            with patch.object(runner.subprocess, "check_output",
                              side_effect=lambda command, **kwargs: "" if any(
                                  name in str(command[-1]) for name in ["BasicContainers.build", "DequeModule.build"])
                              else "U __tsan_read8"):
                with self.assertRaisesRegex(ValueError, "Unexpected TSan instrumentation.*DequeModule"):
                    runner.check_instrumentation(scratch, log, suite="runtime", output=io.StringIO())


if __name__ == "__main__":
    unittest.main()
