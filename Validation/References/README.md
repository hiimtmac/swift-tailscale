# Retained validation references

These are development inputs, not library resources. They remain tracked so reference and dependency checks work in a fresh clone. SwiftPM production targets do not build, link or package this directory.

| Directory | Consumers |
| --- | --- |
| `Dependencies/` | swift-serialization fork origin and upstream tracking (`serialization.json`), read by its upstream check |
| `Upstream/` | Upstream source and test inventory, Store test coverage and the revision-specific Rust test and Rustdoc mapping |
| `Netstack/` | Pinned closing-window reproducer and separately reviewed current replay boundary used by the netstack reference builder |
| `Go/` | Reviewed gVisor recovery patch and its acceptance boundary |
| Adapter application lockfiles | Reviewed pins of each adapter's validation and benchmark packages; the adapter libraries track none |
| `Licensing/` | Exact source-header attribution mappings retained with the central notices |

Keep bytes and provenance unless a reference update deliberately changes them. Generated inventories are rewritten only by their generators, which also provide `--check` modes. Raw run results and transcripts are not tracked here.
