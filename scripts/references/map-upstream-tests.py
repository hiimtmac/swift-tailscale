#!/usr/bin/env python3
"""Map every Rust test and Rustdoc fence at the pinned tailscale-rs revision to Swift coverage.

Reads Validation/References/Upstream/upstream-tests.tsv (scripts/references/inventory-upstream.py) and the Swift
Testing display names under Tests, Benchmarks and Validation. A Rust
test is covered when an enabled Swift test carries its module path and name.
Any other test needs an explicit disposition below.
This is a static mapping, not an executed-test count or proof of identical inputs.
"""
import argparse
import csv
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
PIN = json.loads((ROOT / "Benchmarks/RustReference/upstream.json").read_text())
TARGET = ROOT / "Validation/References/Upstream/parity-test-map.tsv"

# Rust tests without an enabled path-named Swift port: (source, test) -> (status, evidence).
DISPOSITIONS = {
    ("crates/bindings/ts_ffi/src/config.rs", "sentinel_array"):
        ("not-applicable", "C pointer sentinel decoding for the C ABI; no C binding is ported"),
    ("crates/bindings/ts_ffi/src/net_types.rs", "sockaddr_set_port"):
        ("not-applicable", "C `sockaddr` port helper for the C ABI; no C binding is ported"),
    ("crates/bindings/ts_ffi/src/config.rs", "tags"):
        ("equivalent", "Tests/ControlTests/ConfigurationTests.swift maps tags into registration; "
                       "RegistrationTests pins that Rust still sends no RequestTags"),
    ("crates/net/underlay/ts_netmon/src/windows/addr_iter.rs", "iter_report"):
        ("platform-excluded", "Windows is outside the platform tiers (Sources/TransportNative/TransportNative.docc/HostNetworkMonitoring.md)"),
    ("crates/net/underlay/ts_netmon/src/windows/interface_report.rs", "report_to_interface"):
        ("platform-excluded", "Windows is outside the platform tiers (Sources/TransportNative/TransportNative.docc/HostNetworkMonitoring.md)"),
    ("crates/ts_runtime/src/retained_bus.rs", "basic"):
        ("not-applicable", "Rust actor bus plumbing; Swift uses actors and AsyncStream"),
    ("crates/ts_runtime/src/retained_bus.rs", "bus_basic"):
        ("not-applicable", "Rust actor bus plumbing; Swift uses actors and AsyncStream"),
    ("crates/utils/ts_http_util/src/http2.rs", "http2_over_tls_over_tcp"):
        ("interop", "opt-in live request to controlplane.tailscale.com; Control HTTP/2-over-TLS runs in "
                    "scripts/interop/live.py run control-noise and the Headscale gates"),
    ("crates/utils/ts_util/src/fmt/hex.rs", "ascii_for_byte"):
        ("equivalent", "Tests/BitsTests/HexdumpDocumentationTests.swift (alias in the display name)"),
    ("crates/utils/ts_util/src/fmt/hex.rs", "hex_chars_for_byte"):
        ("equivalent", "Tests/BitsTests/HexdumpDocumentationTests.swift (alias in the display name)"),
    **{("crates/utils/ts_util/src/fn_.rs", name):
        ("not-applicable", "Rust FnOnce/FnMut/Fn adaptation; native Swift closures and ownership")
       for name in ("test_fn_mut0", "test_fn_mut0_panics", "test_fn_sync0", "test_fn_sync0_panics")},
    **{("crates/utils/ts_util/src/futures/debounce.rs", name):
        ("design-choice", "generic stream debounce; its only consumer (BSD netmon) uses the "
                          "injected-clock 50 ms poll coalescing (Sources/TransportNative/TransportNative.docc/HostNetworkMonitoring.md)")
       for name in ("slow_transparent", "single_debounce", "multi_debounce")},
    **{("tests/basic.rs", name):
        ("interop", "live tailnet integration; scripts/interop/live.py run core-api (Sources/Tailscale/TailscaleSystems.docc/Articles/RunningANode.md)")
       for name in ("ipv4_addr", "ipv6_addr", "tcp_listen4", "tcp_listen6",
                    "tcp_connect4", "tcp_connect6", "udp4", "udp6")},
    # The Swift DynBitset port was retired on 2026-11-09; PacketFilter.RuleBitset uses swift-collections.
    **{("crates/data_structures/ts_dynbitset/src/lib.rs", name):
        ("design-choice", "Rust growable bitset; Swift's filter uses PacketFilter.RuleBitset over swift-collections "
                          "BitSet; the frozen Swift port was retired")
       for name in ("basic", "is_empty", "first_last_set", "debug_impl", "next_set_64", "set_on_boundary",
                    "intersection_top_multi_word", "is_empty_size_exhaustive", "set", "first_last_set_multi",
                    "bits", "next_set_empty", "next_set_single", "next_set_multi", "union", "intersection",
                    "intersection_top")},
    # Exact reviewed ts_actor identities; new tests still fail unmapped.
    ('crates/utils/ts_actor/src/actors/bus.rs', 'bus_basic'):
        ("not-applicable", 'typed Rust actor bus subscription/publication; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/actors/forward_stream.rs', 'fwd_once'):
        ("not-applicable", 'Rust process-linked stream forwarding and exit messages; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/actors/registry.rs', 'reg_unreg'):
        ("not-applicable", 'Rust process-name registry registration and removal; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/gen_server/typed.rs', 'typed'):
        ("not-applicable", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/mailbox.rs', 'recv'):
        ("not-applicable", 'Rust dynamically typed mailbox receive/filter/closure mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/mailbox.rs', 'recv_where'):
        ("not-applicable", 'Rust dynamically typed mailbox receive/filter/closure mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/mailbox.rs', 'try_recv'):
        ("not-applicable", 'Rust dynamically typed mailbox receive/filter/closure mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/mailbox.rs', 'try_recv_where'):
        ("not-applicable", 'Rust dynamically typed mailbox receive/filter/closure mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/mailbox.rs', 'sender_closed'):
        ("not-applicable", 'Rust dynamically typed mailbox receive/filter/closure mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/mailbox.rs', 'receiver_closed'):
        ("not-applicable", 'Rust dynamically typed mailbox receive/filter/closure mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/oneshot.rs', 'send_unchecked'):
        ("not-applicable", 'Rust oneshot channel send and dropped endpoint mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/oneshot.rs', 'send'):
        ("not-applicable", 'Rust oneshot channel send and dropped endpoint mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/oneshot.rs', 'drop_tx'):
        ("not-applicable", 'Rust oneshot channel send and dropped endpoint mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/oneshot.rs', 'drop_rx'):
        ("not-applicable", 'Rust oneshot channel send and dropped endpoint mechanics; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/supervisor/mod.rs', 'no_children'):
        ("not-applicable", 'Rust process supervision, restart and GenServer compatibility; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/supervisor/mod.rs', 'one_child'):
        ("not-applicable", 'Rust process supervision, restart and GenServer compatibility; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/src/supervisor/mod.rs', 'spawn_genserver'):
        ("not-applicable", 'Rust process supervision, restart and GenServer compatibility; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/tests/count.rs', 'count'):
        ("not-applicable", 'Rust process message counter and linked-process lifetime; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    ('crates/utils/ts_actor/tests/reg_count.rs', 'reg_count'):
        ("not-applicable", 'Rust registry-addressed message counter and linked-process lifetime; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    # tailscale-rs 850e4b7 (17.15ab): Store reorganization and config persistence, reviewed row by row.
    **{('crates/kv_store/ts_kv_store/src/index.rs', name):
        ('not-applicable', 'Mutation/deletion via an index handle belongs to the Rust Store API; Swift production uses PeerDatabase and PeerRuntime, and its standalone Store mutates via the base table')
       for name in ('index_with_mut_updates_row_and_index', 'index_with_mut_non_unique_index_key_rolls_back', 'index_upsert_inserts_when_absent', 'index_upsert_updates_when_present', 'index_try_upsert_non_unique_index_key_rolls_back', 'txn_mutate_via_each_index', 'txn_index_with_mut_updates_row_and_index', 'txn_index_with_mut_non_unique_index_key_fails_commit', 'txn_index_delete_removes_row', 'txn_index_upsert_inserts_and_updates', 'index_with_mut_and_delete',)},
    **{('crates/kv_store/ts_kv_store/src/index.rs', name):
        ('design-choice', 'Swift Store API differs; related coverage in Tests/StoreTests/ReconciledIndexTests.swift:mutatedIndex,pendingIndexRows,rollbackIndex,batchSwapSucceeds,caughtUniqueFailure')
       for name in ('txn_index_reads_see_mutations', 'base_changes_update_index', 'txn_mutations_visible_in_txn_and_rolled_back', 'txn_mutations_committed', 'try_with_mut_making_unique_index_non_unique', 'rollback_restores_index',)},
    **{('crates/kv_store/ts_kv_store/src/index.rs', name):
        ('design-choice', 'Generic macro collision modes and panic semantics; Swift uses typed Store errors and tests production conflicting keys in PeerRuntimeTests.conflictingKeys')
       for name in ('assert_distinct_keys_ok', 'replace_keeps_newest_row', 'ignore_keeps_oldest_row', 'assert_duplicate_base_insert_panics', 'txn_assert_caught_panic_fails_commit',)},
    **{('crates/kv_store/ts_kv_store/src/index.rs', name):
        ('design-choice', 'Swift Store API differs; related coverage in Tests/StoreTests/IndexTests.swift:index_iter_yields_all_rows; Tests/StoreTests/ReconciledIndexTests.swift:collidingValues')
       for name in ('get_returns_every_row', 'iteration',)},
    **{('crates/kv_store/ts_kv_store/src/index.rs', name):
        ('design-choice', 'Swift Store API differs; related coverage in Tests/StoreTests/ReconciledIndexTests.swift:multipleKeys,sharedKeyRollback; Tests/StoreTests/RetainTests.swift:updatesIndex,collisionRollback')
       for name in ('duplicate_computed_keys_are_indexed_once', 'multi_rollback_restores_index', 'iter_mut_and_retain_maintain_index',)},
    **{('crates/kv_store/ts_kv_store/src/index.rs', name):
        ('not-applicable', 'Rust Store macro/compiler example or internal maintenance probe; Swift Store declaration and API coverage live in DocumentationTests and SchemaBoundaryTests')
       for name in ('inner',)},
    **{('crates/kv_store/ts_kv_store/src/pub_sub.rs', name):
        ('design-choice', 'Swift Store API differs; related coverage in Tests/StoreTests/DefaultSingletonNotificationTests.swift:changedOnly,notifyCurrent; Tests/StoreTests/NotificationPortTests.swift:e2e_whole_table_subscription')
       for name in ('singleton_subscription_receives_upserts', 'e2e_subscribe_and_notify_table_sends_current_keys',)},
    **{('crates/kv_store/ts_kv_store/src/raw.rs', name):
        ('equivalent', 'Tests/StoreTests/DefaultSingletonTests.swift:startsWithDefault,deleteCommit,removeCommit,deleteRollback,deleteInsert,readSnapshot; StoreArchitectureTests.swift:mixedCollectionsAndClear')
       for name in ('get_returns_default_initially', 'delete_resets_to_default', 'remove_returns_value_and_resets_to_default',)},
    **{('crates/kv_store/ts_kv_store/src/storage/mod.rs', name):
        ('equivalent', 'Tests/StoreTests/DefaultSingletonTests.swift:startsWithDefault,deleteCommit,removeCommit,deleteRollback,deleteInsert,readSnapshot; StoreArchitectureTests.swift:mixedCollectionsAndClear')
       for name in ('clear_transaction_rolls_back_singleton',)},
    **{('crates/kv_store/ts_kv_store/src/transactions.rs', name):
        ('equivalent', 'Tests/StoreTests/DefaultSingletonTests.swift:startsWithDefault,deleteCommit,removeCommit,deleteRollback,deleteInsert,readSnapshot; StoreArchitectureTests.swift:mixedCollectionsAndClear')
       for name in ('txn_get_returns_default_initially', 'txn_delete_resets_to_default', 'ro_txn_get_returns_default_initially', 'txn_singleton_delete_then_commit_is_default', 'txn_singleton_remove_then_commit_is_default', 'txn_singleton_delete_then_insert_then_commit',)},
    **{('crates/kv_store/ts_kv_store_tokio/src/lib.rs', name):
        ('design-choice', 'Tokio notification batching; Swift tests atomic readers and ordered delivery in StoreConcurrencyTests, and merged control changes in PeerRuntimeIntegrationTests.controlDeltas')
       for name in ('transaction_notifications_arrive_in_one_batch',)},
    **{('src/config/mod.rs', name):
        ('equivalent', 'Tests/ControlTests/KeyFileTests.swift:createAndReload,insecureOrOversized; Swift persisted-state encoding is independently owned')
       for name in ('roundtrip',)},
    **{('src/config/unix.rs', name):
        ('equivalent', 'Tests/ControlTests/KeyFileTests.swift:createAndReload,insecureOrOversized; Swift persisted-state encoding is independently owned')
       for name in ('verify_perms',)},
    **{('src/config/windows/aligned_buf.rs', name):
        ('platform-excluded', 'Windows-only config ACL and aligned buffer implementation')
       for name in ('aligned_buf_is_aligned', 'resize', 'resize_zero_len', 'resize_over_size_panics', 'resize_zero_len_to_nonzero_panics',)},
    **{('src/config/windows/mod.rs', name):
        ('platform-excluded', 'Windows-only config ACL and aligned buffer implementation')
       for name in ('process_sid', 'set_dacl_basic', 'create_applies_dacl', 'open_for_write_new', 'open_for_write_existing', 'check_missing_admin', 'check_missing_user', 'check_wrong_user_perms', 'check_wrong_admin_perms', 'check_inheritance', 'check_empty_dacl', 'check_wrong_owner', 'fix_owner',)},
}


# Runnable or compile-only Rustdoc fences: "source:line" -> (status, Swift file, enabled test name).
# The inventory records some fences at their closing marker; each entry names the
# documented item's example. Non-executable fences (ignore, text, json, shell) need no port.
B, T, P = "Tests/BARTTests/", "Tests/TunnelTests/PacketBufferDocumentationTests.swift", "crates/utils/ts_packet/src/lib.rs:"
FENCES = {
    "crates/capabilities/ts_peercapability/src/lib.rs:47": ("ported", "Tests/ControlTests/ControlWireTests.swift", "peercap (Rustdoc)"),
    "crates/capabilities/ts_peercapability/src/lib.rs:195": ("ported", "Tests/ControlTests/ControlWireTests.swift", "Name::split (Rustdoc)"),
    "crates/control_plane/ts_control_serde/src/util.rs:70": ("ported", "Tests/ControlTests/ControlReferenceTests.swift", "mk_option_deserializer (Rustdoc)"),
    "crates/data_structures/ts_bart/src/allot.rs:19": ("ported", B + "BitmapTests.swift", "allot::prefix"),
    "crates/data_structures/ts_bart/src/base_index.rs:148": ("ported", B + "BaseIndexTests.swift", "parent"),
    "crates/data_structures/ts_bart/src/base_index.rs:166": ("ported", B + "BaseIndexTests.swift", "children"),
    "crates/data_structures/ts_bart/src/iptrie/lookup/mod.rs:96": ("ported", B + "TraversalTests.swift", "iptrie::lookup::lookup_address_all"),
    "crates/data_structures/ts_bart/src/iptrie/mod.rs:37": ("ported", B + "TableTests.swift", "contains"),
    "crates/data_structures/ts_bart/src/lpm.rs:14": ("ported", B + "BitmapTests.swift", "lpm::lookup"),
    "crates/data_structures/ts_bart/src/node/stride_ops/mod.rs:96": ("ported", B + "NodeExamplesTests.swift", "StrideOpsExt::with_child"),
    "crates/data_structures/ts_bart/src/node/stride_ops/prefix.rs:95": ("ported", B + "NodeExamplesTests.swift", "prefix::PrefixOpsExt::supersets_prefix"),
    "crates/data_structures/ts_bart/src/node/stride_ops/prefix.rs:127": ("ported", B + "NodeExamplesTests.swift", "prefix::PrefixOpsExt::with_prefix"),
    "crates/data_structures/ts_bart/src/node/stride_ops/prefix.rs:147": ("ported", B + "NodeExamplesTests.swift", "prefix::PrefixOpsExt::matching_prefixes"),
    "crates/data_structures/ts_bart/src/table/mod.rs:26": ("ported", B + "TableTests.swift", "contains"),
    "crates/data_structures/ts_bart/src/table/mod.rs:50": ("ported", B + "TableTests.swift", "insert"),
    "crates/data_structures/ts_bart/src/table/mod.rs:68": ("ported", B + "RemovalTests.swift", "table::RoutingTable::remove"),
    "crates/data_structures/ts_bart/src/table/mod.rs:98": ("ported", B + "TableTests.swift", "lookup"),
    "crates/data_structures/ts_bart/src/table/mod.rs:124": ("ported", B + "TableTests.swift", "lookup_prefix_exact"),
    "crates/data_structures/ts_bart/src/table/mod.rs:147": ("ported", B + "TableTests.swift", "lookup_prefix"),
    "crates/data_structures/ts_bart/src/table/mod.rs:167": ("ported", B + "TableTests.swift", "lookup_prefix_lpm"),
    "crates/data_structures/ts_bart/src/table/mod.rs:181": ("ported", B + "TableTests.swift", "size"),
    "crates/data_structures/ts_bart/src/table/mod.rs:278": ("ported", B + "ModificationTests.swift", "table::RoutingTableExt::modify"),
    "crates/data_structures/ts_bitset/src/lib.rs:256": ("ported", "Tests/BitsTests/BitsetDocumentationTests.swift", "Bitset::bits"),
    "crates/data_structures/ts_bitset/src/rank.rs:35": ("ported", "Tests/BitsTests/BitsetDocumentationTests.swift", "rank::Bitset256::rank256"),
    "crates/data_structures/ts_bitset/src/rank.rs:73": ("ported", "Tests/BitsTests/BitsetDocumentationTests.swift", "rank::Bitset::rank"),
    "crates/data_structures/ts_bitset/src/traits.rs:118": ("ported", "Tests/BitsTests/BitsetDocumentationTests.swift", "traits::BitsetStatic::bits"),
    "crates/data_structures/ts_dynbitset/src/lib.rs:41": ("design-choice", "-", "DynBitset::zero_from; the Swift DynBitset port was retired (PacketFilter.RuleBitset uses swift-collections)"),
    "crates/kv_store/ts_kv_store/src/lib.rs:7": ("ported", "Tests/StoreTests/DocumentationTests.swift", "lib.rs:7"),
    # The schema examples moved from schema.rs (287, 316, 342 at a2a56c4) to store_macros.rs in 850e4b7,
    # rewritten for always-valued singletons and renamed index modes; the Swift ports keep the
    # b44db0da labels and declare the same schemas (scripts/checks/check-store-coverage.py).
    "crates/kv_store/ts_kv_store/src/schema/store_macros.rs:18": ("equivalent", "Tests/StoreTests/DocumentationTests.swift", "schema.rs:186"),
    "crates/kv_store/ts_kv_store/src/schema/store_macros.rs:46": ("equivalent", "Tests/StoreTests/DefaultSingletonDocumentationTests.swift", "ts_kv_store::rustdoc::schema.rs:316"),
    "crates/kv_store/ts_kv_store/src/schema/store_macros.rs:75": ("equivalent", "Tests/StoreTests/DocumentationTests.swift", "schema.rs:213"),
    "crates/net/overlay/ts_netstack_smoltcp/src/netcore/command/mod.rs:126":
        ("not-applicable", "-", "try_response_as! is Rust command-response plumbing; Swift returns typed results"),
    "crates/net/overlay/ts_netstack_smoltcp/src/netcore/pipe.rs:13": ("ported", "Tests/NetstackTests/PacketPipeTests.swift", "netcore::Pipe documentation example: bidirectional hello"),
    "crates/net/overlay/ts_packetfilter_serde/src/ip_range.rs:57": ("ported", "Tests/ControlTests/FilterReferenceTests.swift", "ip_range::IpRange::iter_prefixes (Rustdoc)"),
    "crates/ts_runtime/src/task.rs:32":
        ("not-applicable", "-", "kameo Task::spawn_link; native structured tasks, with the ts_runtime::task::test cases ported"),
    **{P + str(line): ("ported", T, name) for line, name in [
        (32, "Packet::is_empty"), (45, "Packet::iter"), (61, "Packet::len"), (183, "PacketMut::new"),
        (204, "PacketMut::with_capacity"), (219, "PacketMut::capacity"),
        (235, "PacketMut::extend_from_slice (within capacity)"),
        (245, "PacketMut::extend_from_slice (beyond requested capacity)"), (311, "PacketMut::freeze"),
        (333, "PacketMut::is_empty"), (346, "PacketMut::iter"), (363, "PacketMut::iter_mut"), (378, "PacketMut::len"),
        (392, "PacketMut::truncate"), (411, "PacketMut::truncate_front"), (439, "PacketMut::split_off"),
        (470, "PacketMut::split_to")]},
    "crates/utils/ts_util/src/fmt/hex.rs:209": ("ported", "Tests/BitsTests/HexdumpDocumentationTests.swift", "AsHexExt::hex (ts_util::fmt::AsHexExt::hex)"),
    "crates/utils/ts_util/src/fmt/hex.rs:229": ("ported", "Tests/BitsTests/HexdumpDocumentationTests.swift", "AsHexExt::hexdump (ts_util::fmt::AsHexExt::hexdump)"),
    "crates/utils/ts_util/src/fmt/hex.rs:259": ("ported", "Tests/BitsTests/HexdumpDocumentationTests.swift", "hex_fmt (ts_util::fmt::hex_fmt)"),
    "crates/utils/ts_util/src/fmt/iter.rs:16": ("ported", "Tests/BitsTests/HexdumpDocumentationTests.swift", "iter::IterFmt (ts_util::fmt::IterFmt)"),
    "crates/utils/ts_util/src/futures/debounce.rs:329":
        ("design-choice", "-", "fold_debounce_with: no generic debounce combinator; see the debounce tests"),
    "src/axum.rs:5": ("equivalent", "swift-tailscale-hummingbird: Validation/HummingbirdHello", "no_run axum server example; the TailscaleHummingbird adapter example"),
    "src/lib.rs:30": ("ported", "Tests/TailscaleTests/NodeSocketTests.swift", "lib.rs UDP example: send, receive, truncation, and empty datagram"),
    "src/lib.rs:220": ("interop", "-", "no_run Device::new with a live control server; scripts/interop/live.py run core-api"),
    # Rust-only actor examples: fixed reviewed source/line identities.
    'crates/utils/ts_actor/src/actors/bus.rs:29':
        ("not-applicable", "-", 'typed Rust actor bus subscription/publication; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/context.rs:225':
        ("not-applicable", "-", 'Rust process context registration and selective mailbox receive; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/context.rs:254':
        ("not-applicable", "-", 'Rust process context registration and selective mailbox receive; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:163':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:227':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:287':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:345':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:404':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:456':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:507':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:550':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/gen_server/typed.rs:589':
        ("not-applicable", "-", 'Rust typed GenServer call/cast/request/reply protocol; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/message.rs:15':
        ("not-applicable", "-", 'Rust Any message construction and msg_match downcasts; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
    'crates/utils/ts_actor/src/message.rs:30':
        ("not-applicable", "-", 'Rust Any message construction and msg_match downcasts; unused by existing runtime at f75435f; native Swift actors/structured tasks retained'),
}


def enabled_test(file, name):
    if not (ROOT / file).is_file():
        return False
    text = (ROOT / file).read_text()
    return any(m.group(1) == name and ".disabled" not in m.group(2)
               for m in re.finditer(r'@Test\(\s*"([^"]+)"([^)]*)\)', text, re.S))


def fence_rows():
    revision = PIN["revision"]
    with (ROOT / "Validation/References/Upstream/upstream-tests.tsv").open() as inventory:
        records = [r for r in csv.reader(inventory, delimiter="\t")
                   if r and not r[0].startswith("#") and r[0] == revision and r[4] == "rustdoc-fence"]
    for _, crate, source, line, _, flags, owner in records:
        key = f"{source}:{line}"
        if any(flag in flags for flag in ("ignore", "text", "json", "shell")):
            yield (crate, source, line, "rustdoc:" + flags, "non-executable", "documentation-only fence")
        elif key in FENCES:
            status, file, name = FENCES[key]
            if status == "ported" and not enabled_test(file, name):
                yield (crate, source, line, "rustdoc:" + flags, "unmapped", f"missing enabled {file}: {name}")
            else:
                yield (crate, source, line, "rustdoc:" + flags, status, f"{file}: {name}")
        else:
            yield (crate, source, line, "rustdoc:" + flags, "unmapped", owner)


def swift_tests():
    active, disabled = {}, set()
    roots = [ROOT / "Tests", ROOT / "Benchmarks", ROOT / "Validation"]
    for root in roots:
        for path in sorted(root.rglob("*.swift")):
            # Development packages link Sources/Tests back to the root; count each file once.
            if ".build" in path.parts or not path.resolve().is_relative_to(root.resolve()):
                continue
            text = path.read_text()
            suites = re.findall(r'@Suite\(\s*"([^"]+)"', text)
            for match in re.finditer(r'@Test\(\s*"([^"]+)"([^)]*)\)', text, re.S):
                name, traits = match.group(1), match.group(2)
                for full in [name, *(suite + "::" + name for suite in suites)]:
                    if ".disabled" in traits:
                        disabled.add(full)
                    else:
                        active.setdefault(full, str(path.relative_to(ROOT)))
    return active, disabled


def module_path(crate, source):
    path = source.split("/src/", 1)[1] if "/src/" in source else source
    parts = [part for part in re.sub(r"\.rs$", "", path).split("/") if part not in ("lib", "mod", "main")]
    return "::".join([crate, *parts])


def rows():
    active, disabled = swift_tests()
    revision = PIN["revision"]
    with (ROOT / "Validation/References/Upstream/upstream-tests.tsv").open() as inventory:
        records = [r for r in csv.reader(inventory, delimiter="\t")
                   if r and not r[0].startswith("#") and r[0] == revision and r[4] == "test"]
    for _, crate, source, line, _, name, owner in records:
        base = module_path(crate, source)
        candidates = [f"{base}::{name}", f"{base}::tests::{name}", f"{base}::test::{name}", f"{crate}::{name}"]
        hit = next((c for c in candidates if c in active), None)
        if hit is None:
            hit = next((n for n in sorted(active) if n.startswith(crate) and n.endswith("::" + name)), None)
        if hit is not None:
            yield (crate, source, line, name, "ported", f"{active[hit]}: {hit}")
        elif (source, name) in DISPOSITIONS:
            yield (crate, source, line, name, *DISPOSITIONS[(source, name)])
        else:
            state = "disabled-only" if any(c in disabled for c in candidates) else "unmapped"
            yield (crate, source, line, name, state, owner)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    mapped = [*rows(), *fence_rows()]
    open_rows = [r for r in mapped if r[4] in ("unmapped", "disabled-only")]
    header = [f"# Generated by scripts/references/map-upstream-tests.py at tailscale-rs {PIN['revision']}; static mapping.",
              "crate\tsource\tline\ttest\tstatus\tevidence"]
    rendered = "\n".join([*header, *("\t".join(r) for r in mapped)]) + "\n"
    counts = {}
    for r in mapped:
        counts[r[4]] = counts.get(r[4], 0) + 1
    print(f"{len(mapped)} Rust tests and Rustdoc fences: {counts}")
    for r in open_rows:
        print("OPEN", *r)
    if args.check:
        assert TARGET.read_text() == rendered, "Upstream test map differs; regenerate and review"
    else:
        TARGET.parent.mkdir(parents=True, exist_ok=True)
        TARGET.write_text(rendered)
    raise SystemExit(1 if open_rows else 0)


if __name__ == "__main__":
    main()
