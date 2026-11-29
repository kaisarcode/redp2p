# REDP2P implementation tasks

Track the reconstruction defined in [PLAN.md](PLAN.md). Check an item only
when its implementation and stated acceptance conditions are satisfied.
Record commit references, actual validation results and blockers in the
corresponding milestone. Unexecuted validation remains open.

## Baseline

- [x] Preserve the repository structure and self-contained build infrastructure.
- [x] Remove the discarded implementation from slave.
- [x] Preserve the agreed protocol, security and build requirements.
- [x] Inspect the native backup and public contracts of relevant kclibs.
- [ ] Verify exact dependency revisions, direct dependencies and target support
    before implementing.
- [ ] Review the applicable workspace instructions, KCS and Kaiman precedent.

## Contract

- [ ] Define index, publisher, consumer and publisher-client public handles.
- [ ] Define options, errors, callback lifetimes, ownership and concurrency.
- [ ] Define publication, connection and directional stream state machines.
- [ ] Specify wire operations, bounded encoding and security invariants.
- [ ] Specify retry, restart, timeout, cancellation and cleanup behavior.
- [ ] Verify public contracts against the native backup and agreed exclusions.

## Build foundation

- [ ] Introduce the new public header, library implementation and test entry.
- [ ] Restore compilation using the retained build system and remove the guard.
- [ ] Align manifest dependencies, includes and archive composition.
- [ ] Verify static and shared artifacts and the statically composed CLI build.

## Index

- [ ] Compose TCP and incremental HTTP per connection with optional TLS.
- [ ] Support independent listener configuration and public HTTP/HTTPS URLs.
- [ ] Require certificates and keys only for native TLS; verify HTTPS clients.
- [ ] Support external TLS termination over an HTTP backend.
- [ ] Define trusted proxy handling for source limits and observed candidates.
- [ ] Preserve control-secret protection and authorization in HTTP mode;
    document confidentiality and trust boundaries.
- [ ] Bound connection count, request size, parser resources and timeouts.
- [ ] Implement expiring server-issued libpow challenges using public APIs.
- [ ] Enforce backend/effort policy, operation binding and single consumption.
- [ ] Bound challenge issuance and replay state; prune expired entries.
- [ ] Implement registration, global password and VIP admission.
- [ ] Enforce total and reserved seats and active-ID replacement protection.
- [ ] Implement private control credentials and monotonic sequences.
- [ ] Implement authenticated heartbeat, candidate updates and deregistration.
- [ ] Implement public lookup and listing of live publishers.
- [ ] Implement per-source and per-publisher connection rate limiting.
- [ ] Enforce per-publisher/global pending limits and signaling byte bounds.
- [ ] Implement scoped pending request retrieval and enrollment signaling.
- [ ] Implement expiry, atomic mutations and cleanup of associated state.
- [ ] Test direct HTTP, native HTTPS, external TLS termination, invalid
    certificates, no insecure downgrade and spoofed forwarding headers.
- [ ] Test malformed requests, admission, capacity, authorization, replay,
    cross-publisher access, rate limits and expiry in both transport modes.

## Publication and connection lifecycle

- [ ] Implement publisher registration and lease maintenance.
- [ ] Implement controlled registration recovery and candidate refresh.
- [ ] Implement consumer discovery and transport selection by publisher ID.
- [ ] Implement independent pending connection state and timeouts.
- [ ] Keep the publisher active while accepting multiple consumers.
- [ ] Implement orderly deregistration and failure cleanup.
- [ ] Test concurrent consumers, renewal, replacement rejection, reconnection
    and independence of client lifetimes.

## Direct UDP path

- [ ] Compose libstun mapping and datagram transport on the same UDP socket.
- [ ] Implement validated host, server-reflexive and observed candidates.
- [ ] Implement bounded direct path selection and connection checks.
- [ ] Implement shared publisher transport and per-session dispatch.
- [ ] Implement mapping keepalive, refresh and path failure handling.
- [ ] Test candidate rejection, STUN mapping, concurrent routes, unknown
    session traffic and failed establishment with a local STUN responder.

## Pact and peer security

- [ ] Implement implicit invite, join and confirm through authorized signaling.
- [ ] Bind enrollment and confirmation to the intended connection.
- [ ] Enforce invitation expiry, single use and cleanup of abandoned state.
- [ ] Implement authenticated peer record framing and session/direction binding.
- [ ] Implement replay rejection, bounded framing and secure entropy failure.
- [ ] Protect payload and transport-control records.
- [ ] Expose established channels without application-specific trust policy.
- [ ] Test tampering, replay, cross-session substitution, unauthorized signaling,
    failed enrollment, revocation and independent concurrent sessions.
- [ ] Verify that application admission can occur before sensitive data is sent.

## Transport

- [ ] Compose librstrm per TCP connection using its public callbacks and API.
- [ ] Handle backpressure, ordered byte delivery, EOF and directional shutdown.
- [ ] Preserve UDP datagram boundaries and unreliable delivery semantics.
- [ ] Implement bounded send/receive resources and transport error propagation.
- [ ] Implement independent client response, close and publisher-wide shutdown.
- [ ] Test TCP and UDP bidirectional transfer, packet loss and reordering,
    backpressure, half-close, timeouts, isolation and close races.

## CLI

- [ ] Implement idx command with HTTP/HTTPS listener and index policy options;
    require TLS identity only for native HTTPS.
- [ ] Implement pub and con commands using the public library only.
- [ ] Implement local TCP/UDP adapters and independent concurrent connections.
- [ ] Resolve local TCP half-close with a consumer-owned adapter if required.
- [ ] Implement help, version, argument validation and meaningful exit status.
- [ ] Test separate idx/pub/con processes, multiple consumers and actual
    TCP/UDP service traffic through local endpoints.

## Integration and delivery

- [ ] Reconcile relevant native backup tests with the new implementation.
- [ ] Verify bounded state, failure cleanup and callback lifetime under load.
- [ ] Run local native end-to-end tests over HTTP, native HTTPS and externally
    terminated HTTPS, with isolated STUN and Pact state.
- [ ] Verify self-contained static archive, shared library and CLI dependencies.
- [ ] Run KCS and resolve introduced violations.
- [ ] Build and test applicable platform targets; record actual results.
- [ ] Update README, protocol and build docs to describe implemented behavior.
- [ ] Review the trust model and confirm no unsupported guarantees are claimed.
- [ ] Remove obsolete rewrite-status documentation only after acceptance.
- [ ] Record unresolved limitations and complete the implementation review.

## Evidence

Baseline: [e411db57](https://gitlab.com/kaisarcode/redp2p/-/commit/e411db57c1a57234918bb2a40a8e617169e4778c)
removed the discarded source while retaining the build infrastructure and
rewrite requirements. The dependency and backup review was static.
No new implementation, build or executable test has been completed.
