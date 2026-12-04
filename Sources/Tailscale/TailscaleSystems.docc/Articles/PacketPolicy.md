# Packet filters decide access

Separate the question “which peer owns this address?” from “may this peer send this packet here?”

## Overview

A route table chooses where a packet should go. A packet filter checks whether a peer is allowed to send a particular kind of packet. These are different decisions: a route to a peer does not grant permission, and an access grant does not create a route.

In this project, the dataplane authenticates and decrypts an incoming WireGuard packet, checks that its source address belongs to the authenticated peer, then evaluates the packet filter. Only accepted plaintext reaches the inbound overlay router and userspace network stack. The filter is therefore an inbound grant check, not an outbound firewall around every application write.

### A rule combines source, protocol and destination

The evaluator receives a small `PacketInfo`: source IP address, destination IP address, IP protocol number and destination port. A rule grants access only when all three parts match:

1. Its protocol list contains the packet's protocol, such as TCP (`6`) or UDP (`17`).
2. Its source matches either a source IP prefix or a capability attached to the authenticated peer.
3. At least one destination entry matches both its IP prefix and its inclusive port range.

The source prefix and capability are alternatives. The protocol requirement is combined with the source requirement, and a destination entry must match both address and port. For example, a rule with destination entries `10.20.0.0/16:443` and `10.30.0.0/16:8443` does not grant `10.20.5.8:8443`; combining the first entry's address with the second entry's port would create a permission that neither entry contains.

An empty rule set grants no traffic, and there is no separate deny-rule language. Grants decide who may *start* traffic toward this node; replies to traffic the node started need no grant, as in Go's `tailscaled`:

- TCP segments other than a bare SYN, so a connection this node opened works while a peer still needs a grant to open one;
- ICMP echo replies and errors;
- UDP datagrams answering one of the 512 UDP flows this node sent most recently.

Any other packet without a matching grant is dropped. Source ownership and the check that the destination is this node's own address apply to replies too.

### Work through one decision

Suppose an authenticated peer has capability `tag:builder`. The packet has source `100.70.0.8`, destination `10.20.5.8`, protocol TCP and destination port `443`. A rule grants this request if it contains TCP, accepts either the source address or `tag:builder`, and has one destination entry covering `10.20.5.8:443`.

Change only the port to `8443`. The packet still has the right peer and protocol, but it fails the destination entry's port range and is denied. Change only the destination prefix to `10.30.5.8`; it is also denied unless an entry for that address and port exists. Authentication answers who sent the packet; the filter separately answers whether this packet matches a grant.

### How the implementation evaluates grants

Rules and their source, protocol and destination constraints arrive through control state. `MapFilter` checks the stored rules directly. `BartFilter` compiles constraints into indexes: BART finds matching source prefixes, capability and protocol indexes find candidate rules, and a destination-prefix and port trie checks the same destination entry. The compiled evaluator keeps rule IDs attached across those indexes so unrelated constraints cannot be combined into a false grant.

The Swift `Rule` and `Ruleset` values are copyable configuration. Their arrays use copy-on-write storage, which makes a configuration snapshot convenient. The compiled `BartFilter` is `~Copyable`: its several indexes must change together, and one owner performs each update. A `Span<String>` borrows peer capabilities during a lookup instead of copying the collection just to inspect it. These choices fit different jobs; making every value noncopyable would make ordinary configuration harder to use without improving its ownership contract.

The implementation lives in `Sources/PacketFilter/` and is called by `Sources/Dataplane/DataPlane.swift`. The detailed rule semantics, reference differences, fixtures, benchmark tradeoffs and Embedded compiler limitation remain in `Sources/PacketFilter/PacketFilter.docc/PacketFilterRules.md` and `Sources/PacketFilter/PacketFilter.docc/PacketFilterEvaluation.md`.

Previous: <doc:BARTRouteWalkthrough>. Continue to <doc:UserspaceNetworkStack> to see where accepted packets go. For the route lookup that selects a peer for outbound traffic, return to <doc:BART>. The <doc:PacketJourney> tutorial then combines naming, routing, encryption, relay transport and inbound policy.
