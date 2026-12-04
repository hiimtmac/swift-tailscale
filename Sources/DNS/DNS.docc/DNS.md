# ``DNS``

DNS messages and the resolver selection a node uses for public names while an exit node is selected.

## Overview

``DNSQuery`` builds one A or AAAA query with recursion desired and an EDNS(0) buffer of 1232 bytes; ``DNSResponse`` reads a reply to it, checking the ID and question, following CNAME chains from the queried name and reporting the lowest TTL along the chain. Compression pointers must point backward, so a crafted reply cannot loop the parser, as golang.org/x/net dns/dnsmessage requires.

``ExitNodeDNSPlan`` ports Go v1.104.7 `dnsConfigForNetmap` for a selected exit node: the exit's peer-API DNS over HTTPS when it can proxy DNS, control's `UseWithExitNode` resolvers instead when there are any, and for an older exit node control's default and then fallback resolvers. MagicDNS roots and control's extra records get empty, authoritative routes. ``PublicDoHProviders`` is Go's `publicdns` table, and ``DoHTarget`` parses the `http://` and `https://` resolver URLs Go's forwarder accepts. ``ResolverSchedule`` is Go's `resolversWithDelays`: the order and start delays used to race a route's resolvers, which first asks a well-known numeric resolver over DoH.

The module is portable: it depends only on `Control` and `BART`. Exchanges over sockets are in `DNSNative`; the node chooses and reaches resolvers in `Tailscale` (ResolvingNames, "Public names through an exit node"). Differences EX2 and EX3 in the reference-difference registry cover reaching resolvers only through the tailnet.

## Topics

### Messages

- ``DNSQuery``
- ``DNSResponse``
- ``DNSRecordType``
- ``DNSMessageError``

### Resolver selection

- ``ExitNodeDNSPlan``
- ``ResolverSource``
- ``ResolverSchedule``
- ``ScheduledResolver``
- ``PublicDoHProviders``
- ``DoHTarget``
