# Certificate lifecycle

How the service proves the node's name, validates and stores what it receives, and decides when to renew.

## Overview

ACME (RFC 8555) is the protocol certificate authorities use to issue certificates automatically. A client holds an *account key*, signs every request with it, and places an *order* for a name. The authority answers with a *challenge*; for the DNS-01 challenge used here, the client must publish a TXT record at `_acme-challenge.<name>` whose value is derived from the challenge token and the account key. Once the authority sees the record, the client submits a *certificate signing request* (CSR) containing a fresh key for the server and downloads the issued chain.

The node cannot edit `ts.net` DNS itself. Tailscale's control plane publishes the record for it when asked over the node's authenticated control session, and only for a name control has listed in the node's `CertDomains`. Every other step runs in this target.

## Issuing a certificate

``ManagedCertificate/run()`` performs these steps, each over verified HTTPS:

1. Check that control currently lists the exact name.
2. Fetch the ACME directory and register, or reuse, the P-256 account (agreeing to the terms of service).
3. Create an order for one DNS identifier. When the authority supports renewal information, a renewal order names the certificate it replaces; if the authority rejects that order with a 4xx response other than 429, the service retries once without the ARI `replaces` field, as in Go v1.106.0. The field is advisory under RFC 9773. A CA can refuse it when it already considers the certificate replaced or when it issued the certificate to another account.
4. For a pending authorization, verify that it is for the requested identifier, reject wildcard authorizations and publish the `dns-01` TXT record through control. Control rechecks eligibility before publishing. Once publication succeeds, wait 30 seconds on the issuance clock before telling the authority to validate DNS. An already valid authorization skips publication and the wait.
5. Poll the order until it is ready, honoring `Retry-After`, then finalize it with a CSR for a new P-256 server key whose subject and only subject alternative name are the requested name.
6. Poll until the order is valid, then download the chain.
7. Validate the chain, check eligibility again, persist the key and chain, and publish them to adapters.

Requests are signed as ES256 JSON Web Signatures. Each uses a fresh nonce from the previous response or from the directory's nonce endpoint; a `badNonce` rejection is retried with the new nonce, at most three signed attempts in all. Authority errors become ``ManagedHTTPSError/acme(status:problem:retryAfter:)`` with the RFC 7807 problem type and any `Retry-After` delay, capped at 30 days. Order polling stops after 120 rounds. Untrusted tokens and nonces must be URL-safe base64 of at most 512 bytes.

ACME requests have a 30-second deadline and a 1 MiB response limit. The DNS publication request has a 120-second deadline and must return exactly HTTP 200 with a JSON object or `null` body. Cancellation joins all network and timer work.

## Validating a chain

Before a chain is stored or served, the leaf must match the stored private key, the chain must contain one to ten certificates and it must validate for the exact name at the current time. A certificate the authority has just issued is evaluated no earlier than its issuance time instead (MH4):

- On Linux, swift-certificates builds the path to the system trust roots and applies RFC 5280, server-identity and TLS server-usage policies. The usage policy requires every certificate's extended key usage to allow server authentication, the leaf's key usage to allow digital signatures and each issuer's to allow certificate signing.
- On Apple platforms, `SecTrust` evaluates the chain with an SSL policy for the name at the current time, which checks the system anchor, host name, validity and server-authentication usage. swift-certificates provides system roots only on Linux and directs Darwin to Security.framework.

The two `SecTrust` calls that return values through stack-local out-parameters are the target's only `unsafe` expressions, under the project's operating-system interoperability exception in the coding policy. `ACMESessionTests` checks that the platform verifier rejects the test-fixture authority. Tests validate with a fixed time through swift-certificates' validation-time SPI; production uses the wall clock, except for MH4.

A validated certificate becomes three NIOSSL server contexts, one advertising `http/1.1` and one `h2` through ALPN and one without ALPN for `TCPChannelBridge.withTLSConnection(stream:on:certificate:body:)`, plus the chain and key for TLS stacks that load credentials per handshake. The current snapshot is published under a short synchronous `Mutex`; ACME, file and renewal work stay on the actor. Each new connection reads the snapshot and checks expiry; no lock is held across an `await` or a TLS handshake.

## Storage

``ManagedCertificate`` keeps its state through ``ManagedCertificateStorage``: an account key for each ACME directory and the latest credentials for each directory and name. The manager generates and saves a missing account key before registering it, validates loaded credentials, and saves new credentials only after they pass validation. <doc:CustomCertificateStorage> describes the contract for application storage.

### Directory layout

``ManagedCertificateDirectory``, used by the `storageDirectory:` initializers, holds:

| File | Contents |
| --- | --- |
| `account-<hash>.pem` | Account key for one ACME directory |
| `certificate-<hash>-<generation>.pem` | Server private key followed by its chain |

Hashes are SHA-256 of the directory URL, or of the directory URL and the name, so accounts and certificates are separated per authority. Each save writes a new numbered generation as a newly created file, synchronizes the file and the directory, and only then deletes older generations; creating the new file is the commit, so a crash can never pair a new key with an old chain. A failed cleanup is logged and leaves the committed generation in place. NIO's `replaceItem` is not used, because it unlinks the destination before moving the replacement. Reads are limited to 1 MiB and more than 32 generations is treated as corrupt storage. An invalid cached certificate is replaced by a new issuance. The layout is specific to this service and is not interchangeable with Go's certificate files.

## Renewal schedule

| Situation | Next attempt |
| --- | --- |
| Authority offers ACME Renewal Information (ARI) | A uniformly random instant in its suggested window |
| ARI missing, failing or slower than 5 s | Two-thirds of the certificate's lifetime |
| Right after a successful issuance | At least 60 s later, even if the ARI window has passed |
| After a failed renewal | 60 s, doubling to at most one hour, or a longer `Retry-After` |

The ARI identifier combines the leaf's authority key identifier with its serial number as an unsigned magnitude, without DER sign padding. While waiting, the service sleeps at most an hour at a time and rechecks eligibility, so wall clock corrections and revoked names are noticed without traffic. A recheck that fails for any reason other than revoked eligibility or a stopped node keeps the certificate and is retried at the next check, as Go's refresh loop does.

## Reference behavior

Selected behavior follows Tailscale Go v1.104.2: `feature/acme/{cert,certstore,refresh}.go`, `setDNSNoise` in `control/controlclient/direct.go`, `tailcfg.SetDNSRequest` and `tsnet.Server.ListenTLS`. The pinned Rust reference has no certificate manager. The service is structured: one owner runs it and adapters read its published snapshot, where Go obtains certificates from request-triggered goroutines behind a mutex and cache.

- The DNS publication request reports the same capability version as registration and map requests, now 152, as Go v1.106 does. MH1, which recorded the earlier gap from 130 to Go's 148, is retired.
- [Go #21810](https://github.com/tailscale/tailscale/pull/21810) adds a 30-second DNS propagation wait after successful publication. Swift follows that wait for its single-identifier orders. Publication can succeed before the authority can see the new TXT record, and telling it to validate immediately can fail issuance. Cancelling the certificate manager cancels this wait and ends issuance before the acknowledgement.
- **MH2**: the DNS publication request has a 120-second deadline. Go sets no per-request deadline but bounds certificate refresh with a two-minute context. Tailscale's hosted control plane held the request for more than 30 seconds while publishing the record, so the control session's default 30-second deadline was too short.
- **MH3**: the on-disk cache uses its own generation layout instead of Go's certificate store files, keyed per ACME directory and name.
- **MH4**: a freshly issued chain is validated before it is stored, which Go does not do; Go checks a certificate's time only when it reads its cache. Swift evaluates a fresh chain at the later of the wall clock and its issuance time: its `notBefore`, or 2 seconds after its latest embedded Certificate Transparency timestamp. Apple's TLS policy rejects a certificate whose SCT is not yet in the past (to the next whole second; `-67825`, "not standards compliant"), so a host clock one second behind the authority rejected a certificate Let's Encrypt had logged moments earlier, and a clock more than about an hour behind fails `notBefore` (`-67818`). Both were reproduced with a live Let's Encrypt chain on macOS. Chain, anchor, host name and usage checks are unchanged, and cached certificates are still checked against the wall clock, as Go's certificate store does. A tolerated lag is logged at `info`.

This table maps selected Go tests and ACME behavior to Swift coverage.

| Go test | Swift coverage |
| --- | --- |
| `TestValidLookingCertDomain`, exact-name cases of `TestResolveCertDomain` | `CertificateDomainTests` |
| `TestGetCertPEMWithValidityTrimsTrailingDot` | Trailing-dot eligibility |
| `TestCertRequest` | CSR signature, public key, common name and SAN |
| `TestShouldStartDomainRenewal` | Age and lifetime cases with boundaries |
| `TestCertStoreRoundTrip`, `TestGetCertPEMWithValidity` | Persistence, restart, permissions, corrupt key and chain |
| `tempfork/acme.TestDNS01ChallengeRecord` with the shared P-256 fixture | Thumbprint, coordinates and TXT value |
| RFC 8555 order and JWS tests, `badNonce` and rate limits | Synthetic authority checks signatures, nonces, account, DNS proof, CSR and issuance |
| DNS becomes visible after publication | `ACMESessionTests` covers initial issuance, renewal, and cancellation during the wait with an injected clock |
| Renewal order rejected with ARI `replaces` | `ManagedCertificateTests` verifies one new order without the field after a 409 response |
| `TestGetRenewalURL`, `TestUnmarshalRenewalInfo` | Unsigned serial, window selection and past-window bound |

Go vectors live in `Tests/TailscaleHTTPSTests/Fixtures/GoACMEVectors.swift`.
