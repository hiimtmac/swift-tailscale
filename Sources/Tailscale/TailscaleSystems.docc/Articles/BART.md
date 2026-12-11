# BART and longest-prefix routing

Understand how an IP destination selects its most specific route, and why the project uses a bitmap-backed prefix tree for that lookup.

## Overview

Routers need to answer a simple question for every packet: **which next hop is responsible for this destination address?** A route table maps an IP prefix to an action or next hop. For example, `10.1.0.0/16` describes all IPv4 addresses whose first sixteen bits match that prefix.

The lookup must handle overlapping routes. If a table contains both `10.0.0.0/8` and `10.1.0.0/16`, an address inside `10.1.0.0/16` should use the `/16` route. The rule is called **longest-prefix match**: among all prefixes that contain the destination, choose the one with the most fixed leading bits.

BART is the name of the prefix-tree implementation used by the Rust reference and this project. A prefix tree follows address bits in order. The implementation uses compact bitmap indexes and compressed paths so it can find a specific prefix without scanning every route. BART answers the route-table question; it does not parse an IP packet, discover a peer, authenticate traffic or send a packet.

### Work a route by hand

Assume the routing table contains:

| Prefix | Next hop | Addresses covered |
| --- | --- | --- |
| `10.0.0.0/8` | `peer-east` | All `10.x.x.x` addresses |
| `10.1.0.0/16` | `peer-build` | All `10.1.x.x` addresses |
| `10.1.2.0/24` | `peer-ci` | All `10.1.2.x` addresses |

For `10.1.2.9`, all three prefixes match. The `/24` has the greatest prefix length, so BART returns `peer-ci`. For `10.1.8.4`, the `/24` does not match, but `/16` and `/8` do; the result is `peer-build`. For `10.9.0.1`, only the `/8` matches, so the result is `peer-east`. An address outside `10.0.0.0/8` has no match in this table.

The lookup is not “choose the numerically largest route” in general. It is “choose the matching prefix that fixes the most leading bits.” A more-specific prefix that does not contain the address is not a candidate.

For a guided trace, continue to <doc:BARTRouteWalkthrough>. The guide later explains the Swift ownership features used here in <doc:SwiftOwnership>.

### Why not scan a list?

A list can implement the same rule: compare the destination with every route and keep the matching prefix with the greatest length. That is a good choice for a small table or an infrequent lookup. Its work grows with the number of routes, and the caller must get prefix comparison and tie handling right on every scan.

A prefix tree shares work among routes with common leading bits. During a lookup, it follows the destination through the tree and records the most specific route seen so far. A deeper matching route replaces a broader one; when no deeper route matches, the remembered route is the answer. This makes the address width, rather than the total route count, the natural bound on the number of address-byte levels visited.

The data structure is useful because a dataplane may repeat this decision for many packets. That is a motivation to use an indexed structure, not evidence by itself that any particular implementation is faster. See the retained routing benchmarks for measured tradeoffs; no performance claim follows from the tree shape alone.

### How this BART stores routes

The project follows `tailscale-rs`'s BART implementation. It keeps separate roots for IPv4 and IPv6. Each tree level consumes one address byte, an eight-bit **stride**. Prefixes that end partway through that byte use a compact index for the covered leading bits; a complete byte selects a child slot.

Each node uses a 256-bit bitmap to say which prefix and child slots are present. The values for present slots live in a dense array rather than reserving all 256 value positions. A **rank** operation counts the set bits up to a slot; that count converts a sparse slot number into its dense-array position. For example, if slots 1, 32 and 64 are occupied, slot 64 has rank 3 and its value is at position 2 in the zero-based dense array.

Partial-byte prefixes have their own compact index. A `/0` through `/7` prefix uses an index from 1 through 255; the leading one in the index encodes the prefix length, and the remaining bits encode the address bits in that byte. Index zero is reserved. Intersecting the bitmap with the query's matching-prefix mask leaves the routes that cover the address. The most specific occupied prefix is the greatest matching index.

Child nodes have three shapes:

- A **leaf** stores a complete prefix and its route value. When only one route continues below a slot, the tree does not need to allocate every remaining level.
- A **fringe** stores a route ending exactly at the current byte boundary. Its slot already identifies the prefix.
- A **path** stores a child node when several routes share that part of the address.

After insertion or removal changes the number of routes below a node, the tree can expand or compress these shapes. A single surviving route can be represented as a leaf or fringe again. This is how the tree avoids retaining a long chain of nodes for one route.

IPv4 addresses contain four bytes, so an IPv4 lookup descends at most four byte-levels; IPv6 addresses contain sixteen. Prefixes within each byte are handled by the node's bitmap and prefix index rather than by another heap node for every bit.

### The Swift implementation

The BART code lives in `Sources/BART/`. `IPAddress` and `IPPrefix` store small address values. `Table` has independent IPv4 and IPv6 roots. `Node` and `Child` represent the stride tree, `BaseIndex` maps partial-byte prefixes to bitmap slots, and `Array256` stores only occupied entries. Overlay routers in `Sources/Dataplane/` use the table to select peers or other routing actions.

The Rust reference uses `Vec` for growable values and `Box` for uniquely owned child nodes. Swift uses `UniqueArray` and `UniqueBox`; `Child` is a noncopyable enum with the same leaf, fringe and path cases. The table and its nodes move their owned values as mutations expand, compress or replace routes. These are standard-library ownership tools, not raw pointers or custom allocation.

The Swift table is generic over its route value. A caller can store a small copyable peer identifier, or a noncopyable value that must have only one owner. Small addresses and bitmap masks use fixed-size inline storage. A fixed-size IPv4 address is only four bytes and an IPv6 address is sixteen; owning those bytes is simpler than carrying a borrowed view through every route operation.

Removal returns the previous route value and preserves a broader fallback. After a deletion, a child with only one route can collapse back into a leaf or fringe. This keeps the compressed tree shape aligned with the routes that remain. Modification uses a scoped callback that can edit an existing value, insert a replacement, remove the route or do nothing. The borrowed mutable reference is valid only during the callback; it cannot be saved and used after the tree has changed.

Traversal also uses scoped callbacks: matching routes can be visited from the most specific match toward broader fallbacks without allocating a result array. A callback can throw a specific error type with `throws(E)`, and the walk stops immediately when it throws. This favors bounded, immediate work; callers that need a retained snapshot must explicitly collect one.

### Advanced Swift features used here

These features express real ownership and storage requirements. They are not needed for every Swift collection or route table.

#### `~Copyable` makes ownership explicit

Swift types are normally copyable. Declaring `Table<Value: ~Copyable>` and `Table: ~Copyable` permits a table value or route payload that cannot be implicitly duplicated. This does not require every `Value` to be noncopyable: an `Int` still works. It lets the same generic table also store values such as a uniquely owned box.

When a route is inserted, a `consuming` parameter transfers the value into the table. A `borrowing` parameter lets a lookup inspect a value without taking ownership. The compiler then prevents a borrowed noncopyable route value from being returned as though the caller owned it.

Rust expresses a similar single-owner rule through ownership and moves. Swift uses its noncopyable type constraints and ownership modifiers to make the transfer visible in function signatures.

#### Inline storage and uniquely owned storage serve different sizes

`InlineArray` stores a fixed number of values inside the containing value. The IPv4/IPv6 byte arrays and small bitmaps have known sizes, so inline storage avoids a separately allocated growable buffer. Copying a small address value copies its bytes; that is not the same as allocating memory.

`UniqueArray` is for storage that grows as routes are inserted. It makes the owner noncopyable while allowing values to move in and out under exclusive mutation. `UniqueBox` gives each tree path a uniquely owned heap node. The tree therefore allocates for its actual route shape instead of embedding a complete maximum-depth tree in every table.

#### Borrowed spans avoid copying large storage

A `Span` is a temporary view of contiguous storage. It does not own or extend the storage's lifetime. BART uses a span when it needs to inspect an occupied slot in `Array256`; that avoids copying the stored value merely to read it. The compiler checks that the view is not saved past the owning array or used while the array is mutated.

The internal `slot(at:)` accessor uses `@_lifetime(borrow self)` to tie its returned span to the array that owns the slot. In simplified form, the useful relationship is that the slot view is borrowed from `children`; the view cannot outlive that array or overlap a mutation of it.

This is not a general recipe for adding lifetime annotations: use a borrowed view when it meaningfully avoids copying a large value, and prefer a small owned value when that makes the API clearer.

#### Typed throws preserve a callback's error type

Some table operations accept a callback and declare `throws(E)`, where `E` is the callback's concrete error type. Callers can use the operation without turning that error into an untyped existential error. This is helpful when the table should preserve a caller's behavior but should not decide how errors are handled.

### Pinned reference behavior

Longest-prefix lookup, exact-prefix lookup and membership are different operations. Exact lookup asks for one inserted prefix. Longest-prefix lookup finds the most specific covering prefix. Membership only asks whether any covering route exists and can stop as soon as it finds one. Choosing the right operation avoids accidentally treating an address lookup like a prefix-equality test.

The Swift port preserves observable quirks from its pinned Rust reference. They are compatibility requirements for this port, not recommended semantics for a new routing table:

- The reference's prefix-form longest-prefix lookup shadows its query value in one leaf branch. The comparison then checks the leaf against itself. With only `10.1.0.0/16` inserted, prefix queries for `10.2.0.0/16` and `10.0.0.0/8` can return that leaf. Ordinary address lookup still rejects an address outside the stored prefix.
- Exact lookup does not truncate its query. A leaf compares host bits, while a bitmap or fringe lookup may ignore them. Inserting another route can expand the leaf into a fringe, changing which exact-prefix query succeeds.
- A prefix-match result from a bitmap or fringe may reuse the query address with a shorter prefix length, retaining host bits. A leaf returns its stored truncated prefix. Call `truncated` when a canonical network address is needed.
- A `SimpleTable` is a single-family structure by contract, but the reference permits mixed-family inserts. A sufficiently deep IPv6 path followed by an exhausted IPv4 exact-prefix query can hit an unreachable assertion. `Table` keeps IPv4 and IPv6 in separate roots and returns no match for that query.

The maintained differential fixture corpus checks these boundaries against the pinned Rust table; its generator and reproducibility instructions are retained in `Sources/BART/BART.docc/BARTReferenceFixtures.md`.

For the packet-level separation between a BART lookup and an available peer transport, return to <doc:NetworkArchitecture>.

Previous: <doc:MagicDNS>. Continue to <doc:BARTRouteWalkthrough> for a worked lookup, then read <doc:PacketPolicy> to separate route selection from access grants.
