#!/usr/bin/env python3
"""Check DocC target selection and invocation without compiling."""
import importlib.util
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

spec = importlib.util.spec_from_file_location('docs', Path(__file__).resolve().parents[1] / 'docs.py')
docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docs)

MANIFEST = {
    'products': [
        {'name': 'Tailscale', 'type': {'library': ['automatic']}, 'targets': ['Tailscale']},
        {'name': 'TailscaleBrowser', 'type': {'library': ['automatic']}, 'targets': ['TailscaleBrowser']},
        {'name': '_Benchmarks', 'type': {'executable': None}, 'targets': ['_Benchmarks']},
        {'name': '_FuzzingSupport', 'type': {'library': ['automatic']}, 'targets': ['WireFuzzSupport']},
    ],
    'targets': [
        {'name': 'Tailscale', 'type': 'regular'},
        {'name': 'TailscaleBrowser', 'type': 'regular'},
        {'name': 'TailscaleTests', 'type': 'test'},
        {'name': 'Transport', 'type': 'regular'},
        {'name': '_Benchmarks', 'type': 'executable'},
        {'name': 'WireFuzzSupport', 'type': 'regular'},
    ],
}


class DocsTests(unittest.TestCase):
    def test_modules_are_ordered_after_their_local_dependencies(self):
        manifest = {'targets': [
            {'name': 'Client', 'dependencies': [{'target': ['Core', None]}]},
            {'name': 'Core', 'dependencies': []},
        ]}
        self.assertEqual(docs.ordered_targets(manifest, ['Client', 'Core']), ['Core', 'Client'])

    def test_cyclic_module_dependencies_fail(self):
        manifest = {'targets': [
            {'name': 'A', 'dependencies': [{'byName': ['B', None]}]},
            {'name': 'B', 'dependencies': [{'target': ['A', None]}]},
        ]}
        with self.assertRaises(ValueError):
            docs.ordered_targets(manifest, ['A', 'B'])

    def test_consumer_documents_published_products_only(self):
        self.assertEqual(docs.published_targets(MANIFEST), ['Tailscale'])

    def test_contributor_adds_internal_modules_without_support_or_tests(self):
        self.assertEqual(docs.module_targets(MANIFEST), ['Tailscale', 'Transport'])

    @patch.dict(os.environ, {'SWIFT_TAILSCALE_JOBS': '1'})
    def test_only_contributor_lowers_access_level(self):
        with patch('docs.cache_path', return_value=Path('/cache')):
            consumer = docs.command('consumer', MANIFEST, Path('/out'))
            contributor = docs.command('contributor', MANIFEST, Path('/out'))
        self.assertNotIn('--symbol-graph-minimum-access-level', consumer)
        self.assertEqual(contributor[contributor.index('--symbol-graph-minimum-access-level') + 1], 'package')
        for invocation in (consumer, contributor):
            self.assertIn('--warnings-as-errors', invocation)
            self.assertNotIn('--enable-experimental-combined-documentation', invocation)
            self.assertEqual(invocation[invocation.index('--jobs') + 1], '1')

    def test_compiler_graphs_restore_package_signatures_and_preserve_snippets(self):
        import json
        import os
        import tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            extracted = root / 'extracted'
            (extracted / 'target-symbol-graphs').mkdir(parents=True)
            (extracted / 'target-symbol-graphs/Module.symbols.json').write_text('{"symbols": []}')
            (extracted / 'snippet.json').write_text('{"snippet": true}')
            emitted = root / 'emitted'
            emitted.mkdir()
            complete = '{"symbols": [{"identifier": "packageMethod"}]}'
            (emitted / 'Module.symbols.json').write_text(complete)
            (emitted / 'ModuleOther.symbols.json').write_text('{"unrelated": true}')
            def convert(command):
                graphs = Path(command[command.index('--additional-symbol-graph-dir') + 1])
                self.assertEqual((graphs / 'Module.symbols.json').read_text(), complete)
                self.assertFalse((graphs / 'target-symbol-graphs/Module.symbols.json').exists())
                self.assertTrue((graphs / 'snippet.json').is_file())
                self.assertFalse((graphs / 'ModuleOther.symbols.json').exists())
                self.assertIn('--warnings-as-errors', command)
                return SimpleNamespace(returncode=0)
            with patch.dict(os.environ, {'TAILSCALE_DOCC_EXECUTABLE': '/docc',
                                        'TAILSCALE_DOCC_SYMBOL_GRAPHS': str(emitted)}), \
                    patch('docs.subprocess.run', side_effect=convert):
                self.assertEqual(docs.invoke_docc(['convert', '--fallback-display-name', 'Module',
                    '--additional-symbol-graph-dir', str(extracted), '--warnings-as-errors']), 0)

    def test_target_selection_is_limited_to_the_audience(self):
        self.assertEqual(docs.selected_targets('contributor', MANIFEST, ['Transport']), ['Transport'])
        with self.assertRaises(ValueError):
            docs.selected_targets('consumer', MANIFEST, ['Transport'])

    def test_wasi_consumer_selects_provider_overrides_and_mirrors(self):
        import json
        import tempfile
        from types import SimpleNamespace
        def pin(identity, location, **state):
            return {'identity': identity, 'kind': 'remoteSourceControl', 'location': location, 'state': state}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            providers, package, consumer = root / 'providers', root / 'browser', root / 'consumer'
            (providers / '.swiftpm/configuration').mkdir(parents=True)
            (providers / '.swiftpm/configuration/mirrors.json').write_text('{"object": [], "version": 1}')
            (providers / 'Package.resolved').write_text(json.dumps({'pins': [
                pin('swift-nio-ssl', 'https://github.com/fork/swift-nio-ssl.git', revision='b' * 40),
                pin('swift-nio', 'https://github.com/apple/swift-nio.git', revision='a' * 40, version='2.105.3'),
                # Providers that are not overrides keep the browser package's own pin.
                pin('swift-nio-http2', 'https://github.com/apple/swift-nio-http2.git', version='1.46.0'),
                pin('javascriptkit', 'https://example.com/jsk.git', version='9.9.9'),
            ], 'version': 3}))
            package.mkdir()
            (package / 'Package.resolved').write_text(json.dumps({'originHash': 'x', 'pins': [
                pin('javascriptkit', 'https://example.com/jsk.git', version='0.63.0'),
                pin('swift-nio-ssl', 'https://github.com/apple/swift-nio-ssl.git', version='2.37.6'),
                pin('swift-nio', 'https://github.com/apple/swift-nio.git', version='2.105.0'),
                pin('swift-nio-http2', 'https://github.com/apple/swift-nio-http2.git', version='1.46.1'),
            ], 'version': 3}))
            dump = SimpleNamespace(stdout=json.dumps({'name': 'swift-tailscale-browser'}))
            with patch('docs.subprocess.run', return_value=dump):
                docs.wasi_consumer(consumer, package, providers)
            resolved = json.loads((consumer / 'Package.resolved').read_text())
            self.assertNotIn('originHash', resolved)
            self.assertEqual([p['state'] for p in resolved['pins']], [
                {'version': '0.63.0'}, {'revision': 'b' * 40}, {'revision': 'a' * 40, 'version': '2.105.3'},
                {'version': '1.46.1'}])
            manifest = (consumer / 'Package.swift').read_text()
            self.assertIn(f'.package(path: "{package}")', manifest)
            self.assertIn('swift-nio-ssl.git", revision: "' + 'b' * 40, manifest)
            self.assertIn('apple/swift-nio.git", exact: "2.105.3"', manifest)
            self.assertNotIn('swift-nio-http2', manifest)
            self.assertIn('.product(name: "TailscaleBrowser", package: "swift-tailscale-browser")', manifest)
            self.assertTrue((consumer / '.swiftpm/configuration/mirrors.json').is_file())
            (providers / 'Package.resolved').write_text('{"pins": []}')
            with self.assertRaises(ValueError):
                docs.wasi_consumer(consumer, package, providers)

    def test_invalidate_target_removes_only_that_module(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            debug = Path(directory) / 'wasm32-unknown-wasip1/debug'
            for path in ('TailscaleBrowser.build/a.o', 'Other.build/b.o', 'Modules/Other.swiftmodule'):
                (debug / path).parent.mkdir(parents=True, exist_ok=True)
                (debug / path).write_text('')
            (debug / 'Modules/TailscaleBrowser.swiftmodule').write_text('')
            (debug / 'Modules/TailscaleBrowser.swiftdoc').write_text('')
            docs.invalidate_target(directory, 'TailscaleBrowser')
            self.assertFalse((debug / 'TailscaleBrowser.build').exists())
            self.assertEqual(sorted(p.name for p in (debug / 'Modules').iterdir()), ['Other.swiftmodule'])
            self.assertTrue((debug / 'Other.build/b.o').exists())

    @patch.dict(os.environ, {'SWIFT_TAILSCALE_JOBS': '1'})
    def test_wasi_commands_emit_compiler_graphs_with_bounded_jobs(self):
        consumer = docs.wasi_commands('consumer', Path('/c'), Path('/s'), Path('/g'), Path('/t.docc'),
                                      Path('/out'), 'docc', Path('/sdks'))
        contributor = docs.wasi_commands('contributor', Path('/c'), Path('/s'), Path('/g'), Path('/t.docc'),
                                         Path('/out'), 'docc', Path('/sdks'))
        build, convert = consumer
        self.assertEqual(build[build.index('--jobs') + 1], '1')
        self.assertEqual(build[build.index('--swift-sdk') + 1], docs.WASI_SDK)
        self.assertIn('-emit-symbol-graph', build)
        self.assertNotIn('-symbol-graph-minimum-access-level', build)
        self.assertIn('-symbol-graph-minimum-access-level', contributor[0])
        self.assertEqual(convert[convert.index('--additional-symbol-graph-dir') + 1], '/g/TailscaleBrowser')
        self.assertIn('--warnings-as-errors', convert)

if __name__ == '__main__':
    unittest.main()
