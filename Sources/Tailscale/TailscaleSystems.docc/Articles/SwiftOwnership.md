# Ownership in Swift systems code

Learn how this project decides which code owns packet data, when it borrows values, and why some storage cannot be copied.

## Overview

Systems code often passes keys, packets, buffers and sockets between components. If two components both believe they own a resource, cleanup and mutation become hard to reason about. If every component copies large data, the implementation does unnecessary work. Swift's ownership features let an API state whether a value is copied, borrowed temporarily or transferred to a new owner.

This article uses BART as a small example, then applies the same ideas to packets and sessions. Start with <doc:BART> for the route-table problem.

### Copying is not the same as allocating

Swift value types usually have value semantics: assigning a value gives the new variable its own logical value. For a small inline value such as a four-byte IPv4 address, that copy is a few bytes and needs no heap allocation. A large buffer, in contrast, may need explicit ownership or a borrowed view to avoid copying its contents.

The important questions are therefore: how large is the value, who may mutate it, and how long must it live? “Value type” alone does not answer whether the operation allocates or copies a large backing store.

### Borrowing inspects; consuming transfers

An API can take a `borrowing` parameter when it only needs temporary read access. The caller remains the owner. A `consuming` parameter transfers the value to the callee; the caller cannot continue using that same noncopyable value as an owner after the transfer.

```swift
func inspect(_ packet: borrowing Packet) { /* read while the call runs */ }
func enqueue(_ packet: consuming Packet) { /* take ownership */ }
```

These signatures describe different contracts. Borrowing is appropriate for classification or lookup. Consuming is appropriate when a queue or router becomes responsible for the packet's next step. Use the simpler copyable API when the value is small and copying is part of its intended semantics.

Rust has analogous shared and mutable references, plus moves. Swift's `borrowing` and `consuming` modifiers put the transfer choice at the function boundary, while Swift's exclusivity rules prevent conflicting mutation.

### Noncopyable values express one-owner resources

`~Copyable` removes the implicit copy operation from a type. The type can still be moved to a new owner. This is useful for a socket, session or unique tree node when accidentally keeping two independent-looking owners would be misleading.

In a generic declaration, `Value: ~Copyable` means the container supports both copyable and noncopyable payloads. It does not force every payload to be noncopyable. A BART table can store `Int` or a unique box under the same API.

Swift's `UniqueArray` and `UniqueBox` are standard-library containers for noncopyable owned storage. `UniqueArray` grows as values are appended. `UniqueBox` owns one heap value, such as a child node. Mutations use exclusive access and move values between owners; no raw pointer is needed to express the tree's ownership.

### Inline arrays and spans

Use `InlineArray<N, Element>` when the number of elements is fixed by the representation. The values are stored inline in the containing value. This fits an IP address or a four-word bitmap.

Use `Span<Element>` when a function needs a temporary view of contiguous data without owning that data. A span does not make the buffer live longer. The compiler checks that its use stays within the source owner's lifetime. A mutable view should be scoped to one operation so reads and writes do not overlap unexpectedly.

In the routing table, fixed-size addresses are small owned values, while a borrowed span is appropriate for inspecting a slot in a growable node array. This is a design boundary: borrowing every tiny value would add lifetime complexity without avoiding a meaningful copy.

### Lifetimes connect a view to its owner

Swift's experimental `Lifetimes` feature can express that a returned borrowed view is valid only as long as the value it views. The BART `slot(at:)` accessor uses the internal `@_lifetime(borrow self)` form so a returned span cannot outlive its `Array256` storage.

The annotation does not extend storage or make an unsafe pointer safe. It describes an existing ownership relationship so the compiler can check it. Prefer a scoped closure or an owned small value when a borrowed return would make the API harder to use. Never use a lifetime annotation to bypass a compiler rejection.

### When to use each tool

| Requirement | Swift tool | Reason |
| --- | --- | --- |
| Small fixed representation | `InlineArray` or an owned value | The data is small and its size is known. |
| Growable uniquely owned elements | `UniqueArray` | Values move through one owner as the collection grows. |
| One uniquely owned heap object | `UniqueBox` | The heap allocation is explicit and cannot be copied as an owner. |
| Temporary contiguous read access | `Span` | The caller keeps ownership and the view is checked not to escape. |
| Transfer data to a queue or next stage | `consuming` | The new component becomes responsible for it. |
| Read without transfer | `borrowing` | The current owner remains responsible after the call. |

Choose the least complex representation that matches the ownership and performance requirements. Measure hot paths before adding lifetime or specialization complexity solely to avoid a small inline copy.

Previous: <doc:PacketJourney>. Continue to <doc:SwiftConcurrency> for how the same ownership reasoning applies to long-lived services, cancellation and shutdown. Return to <doc:BART> for a concrete data-structure example.
