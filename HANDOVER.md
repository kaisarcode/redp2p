# Handover

## Current checkpoint

Branch: slave.

Source baseline: `5e481c7b1a0c3be4ba7668d9b3fe023ab7fbb1b2`.

The persistent identity and uniform role management contract is specified
in [PLAN.md](PLAN.md). [TASKS.md](TASKS.md) records implementation and
acceptance conditions.

The first task is implemented. The old private snapshot backend has
been replaced by typed metadata stored on Pact relationships. REDP2P
now pins libpact v1.3.0 (tag commit
`80256b4196f6f07e3f18606cc564dc1378169618`). The user validated the
library and published that tag. Its native and Wine test suites both
contain 18 cases. The user confirmed the REDP2P first-task validation
at `a96a95c4b3b7bd11a68ed730ce9c9cdc00d47bcf`.

The private contract module supports bounded versioned records,
canonical authorities, prepared/ready/revoking phases, role-filtered
snapshots and reconciliation of managed incomplete transactions.
Pact supplies persistence, secure file operations, and cryptographic
relationship inspection. Recovery preserves untagged transient and
other-role relationships. Compound operations require caller serialization
and recovery requires exclusive role ownership.

## Existing runtime

The index allocates ordinary IDs and retains confirmed Pact owners
independently of active grants. Named registration requires configured
VIP credentials. Explicit addresses resume persistent ownership through
a fresh challenge and session-bound control. Peer relationships remain
scoped to individual channels. The CLI still prints port=N; public
address and management projection remain separate tasks.

## Identifier policy

Generated publication IDs now use an eight-character Base36 candidate
generator and a shared ASCII canonicalization policy. Publication
identifiers are case-insensitive and normalized to lowercase, including
VIP reservations, wire registration, authenticated control and persisted
metadata. Connection IDs and Pact UIDs retain their existing formats.
The generator is tested independently; allocation against durable
ownership and VIP reservations is part of the still-open second task.
The user confirmed local validation of `78d0763d`.

## Next increment

The second task now integrates assigned IDs, durable ownership, private
STUN activation, activity renewal, exclusive index runtime ownership
and session-bound resume. Persisting unused VIP reservation definitions
independently of startup configuration remains outstanding.

The agreed ordinary identity inactivity policy defaults to 180 days.
It is configurable and explicitly disableable. Enrollment initializes
the deadline; successful activated leases and authenticated renewals
refresh durable last activity. Lease expiry does not itself revoke
ownership. Startup and periodic maintenance reclaim expired ordinary
IDs only after successful Pact revocation. VIP ownership and
reservations remain indefinite. Expired contracts must fail resume
without silent replacement. See the lifetime section in PLAN.md.
The private ownership registry in src/ownership.c and src/ownership.h
implements bounded allocations, reserved VIP names, prepared and
confirmed ownership, durable activity, expiry sweeps and namespace
release after successful Pact revocation. The RDP2 metadata codec
stores UTC activity and reads legacy RDP1 records using Pact timestamps
for index owners. Tests use real Pact relationships and explicit clock
values. This module requires an exclusive role owner and serialized
operations. Index admission, authenticated lease renewal, restart expiration and
resume are integrated. C options select identity capacity and retention
independently of transient leases. CLI and JavaScript option projection
remain separate tasks.

## Validation

The libpact release is published and its tag is verified. The first
REDP2P task and the identifier policy change have been locally
validated by the user. The user confirmed KCS, builds and native/Wine validation of the
ownership registry and retention tests at `06316975`. The integrated
protocol and tests await local validation. No REDP2P release
metadata or tags have changed.

```sh
git pull --ff-only origin slave
kcs . && make all && make test && make test wine && make test js && make test wine js && make dist all
```
