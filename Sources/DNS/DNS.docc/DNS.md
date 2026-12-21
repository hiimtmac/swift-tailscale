# ``DNS``

DNS messages, the DNS policy a node applies to names outside the tailnet, and Go's name lookup over it.

## Overview

``DNSQuery`` builds one A or AAAA query with recursion desired and an EDNS(0) buffer of 1232 bytes; ``DNSResponse`` reads a reply to it, checking the ID and question, following CNAME chains from the queried name and reporting the lowest TTL along the chain. Compression pointers must point backward, so a crafted reply cannot loop the parser, as golang.org/x/net dns/dnsmessage requires.

``DNSPlan`` ports Go v1.106.3 `dnsConfigForNetmap`, with or without a selected exit node: control's default resolvers, split routes and search domains; with an exit node, the exit's peer-API DNS over HTTPS when it can proxy DNS, control's `UseWithExitNode` resolvers and routes instead when there are any, a WireGuard-only exit node's advertised resolvers, and control's fallback resolvers when nothing else resolves. MagicDNS roots and control's extra records get empty, authoritative routes. ``DNSPlan/route(for:)`` reads the plan as Go's embedded resolver does under tsnet: a name inside any empty route is answered locally, others go to the most specific route with resolvers and then to the default resolvers; ``DNSPlan/hasConfiguredRoute(for:)`` is Go's `HasConfiguredRouteFor`. ``PublicDoHProviders`` is Go's `publicdns` table, and ``DoHTarget`` parses the `http://` and `https://` resolver URLs Go's forwarder accepts. ``ResolverSchedule`` is Go's `resolversWithDelays`: the order and start delays used to race a route's resolvers, which first asks a well-known numeric resolver over DoH. ``ForwarderRace`` is Go v1.106.3 `forwardWithDestChan`, the race itself: the first ``ResolverReply`` that is not a UDP or TCP SERVFAIL or REFUSED wins, and such a reply is held until every resolver has failed or until ``ForwarderRace/rcodeHoldGrace`` after the last resolver started, with Go's precedence among held errors.

``NameLookup`` is Go v1.106.3 tsnet's `lookupIP` without its sockets: it trims the host, tries the search candidates in resolv.conf `ndots:1` order, asks for A and AAAA records in parallel through a caller's query function, and classifies the outcome as tsnet does, so a name found under no candidate is ``NameLookupError/notFound`` and a failure is ``NameLookupError/serverFailure``. A name that no route covers and whose every query failed falls back to a caller's host lookup, under its original spelling, unless it is absolute. ``NameLookup/classify(_:for:)`` reads one reply as tsnet's `parseResponse`. ``DNSName/validated(_:)`` is Go's `dnsname.ToFQDN` check.

The module is portable: it depends only on `Control` and `BART`. Exchanges over sockets are in `DNSNative`; the node chooses and reaches resolvers in `Tailscale` (ResolvingNames). Differences EX2 and EX3 in the reference-difference registry cover reaching exit-node resolvers only through the tailnet and never using the host resolver with an exit node; MD3 covers the host fallback's single address.

## Topics

### Messages

- ``DNSQuery``
- ``DNSResponse``
- ``DNSRecordType``
- ``DNSMessageError``
- ``DNSName``

### Resolver selection

- ``DNSPlan``
- ``DNSRoute``
- ``ResolverSource``
- ``ResolverSchedule``
- ``ScheduledResolver``
- ``ForwarderRace``
- ``ForwarderOutcome``
- ``ResolverReply``
- ``PublicDoHProviders``
- ``DoHTarget``

### Looking up names

- ``NameLookup``
- ``LookupFamilies``
- ``DNSQueryOutcome``
- ``HostLookupOutcome``
- ``NameLookupError``
