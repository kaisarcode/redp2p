# Handover

## Current checkpoint

Branch: slave.

Source baseline: `5e481c7b1a0c3be4ba7668d9b3fe023ab7fbb1b2`.

The persistent identity and uniform role management contract is specified
in [PLAN.md](PLAN.md). [TASKS.md](TASKS.md) records implementation and
acceptance conditions.

The first task is implemented. The old private snapshot backend has
been replaced by typed metadata stored on Pact relationships. The initial
implementation pinned libpact v1.3.0 (tag commit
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
a fresh challenge and session-bound control. Durable peer trust is
separate from transient channel contexts. C publisher and publishing
bridge handles expose immutable canonical addresses. Local management
C operations are implemented. CLI readiness and JavaScript projection
remain separate tasks.

## Identifier policy

Generated publication IDs now use an eight-character Base36 candidate
generator and a shared ASCII canonicalization policy. Publication
identifiers are case-insensitive and normalized to lowercase, including
VIP reservations, wire registration, authenticated control and persisted
metadata. Connection IDs and Pact UIDs retain their existing formats.
The generator and allocation against durable ownership and reserved VIP
names are implemented.
The user confirmed local validation of `78d0763d`.

## Next increment

The second task is implemented, including assigned IDs, durable
ownership, private STUN activation, activity renewal, exclusive index
runtime ownership and session-bound resume. Administrator VIP policy
is stored in a private versioned configuration, independently of
Pact ownership. Startup adds new explicit reservations and rejects
conflicting passwords. Omitted reservations remain configured.
The third task is implemented. Publisher ownership survives close.
New admission prepares local metadata before confirmation and commits
it after confirmation. Authenticated resume promotes a prepared local
Pact after an ambiguous confirmation response. Automatic recovery is
resume-only, including after local credential loss, and never reuses a
VIP password. Canonical addresses remain immutable until handle close.
The C queries are kc_redp2p_publisher_address and kc_redp2p_bridge_address.
The fourth task implements durable peer trust and authenticated resume.
The consumer selects its canonical address contract before first use;
the publisher resolves the supplied remote UID within the publication
scope. Both initial and resumed enrollment bind a fresh publisher
challenge, rendezvous ID, role and Pact UIDs. A captured consumer-store
directory provides a nonblocking enrollment lock across processes.
Ready contracts remain after channel close. Ambiguous confirmation
retains prepared trust for authenticated recovery. The next task
implements local role management and independent index instances.
The user specified that an unqualified index list enumerates running
local indexes, while contract list and delete require the selected
local listening endpoint. Each index must have its own persistent
store, reservations, runtime lock and local administration channel.
See PLAN.md for the revised contract. Local administrative storage
helpers and identity snapshot types were added at `bf9e8799`.
The user published libpact v1.4.0 (tag commit
`1739c3d428cf1c20d66afcaa3160e7d566632d4c`), which provides
kc_pact_init_path for independent explicit directories. REDP2P pins
that tag. The fifth task is implemented. Numeric bound endpoints select
independent child stores under the index scope or explicit override.
The runtime lock and a fresh generation distinguish a live instance
from an offline or stale registration. The index worker executes
correlated private requests under its registry mutex. Offline operations
take exclusive ownership and restore the same registry. Publisher and
consumer deletion acquires an address-specific gate, publishes durable
deletion intent, waits for all matching runtime locks to drain and
revokes exact local contracts. POSIX permissions and Windows account
DACLs protect the local coordination records. Tests cover concurrent
indexes, cross-process deletion, offline snapshots, restart isolation,
stale discovery and local record authorization. Local validation of the
fifth task is pending.

The user extended the lifecycle contract: CLI idx, pub and con starts
must return after readiness and leave a detached owner. All three roles
gain address-qualified -c/--close preserving persistent contracts.
Index endpoint-only -d/--delete removes the entire selected instance,
including VIP reservations; endpoint plus publisher ID deletion retains
the existing per-owner semantics. PLAN.md specifies the updated forms.
The local lifecycle increment is implemented. Public C functions
kc_redp2p_index_close_local, kc_redp2p_index_delete_instance,
kc_redp2p_publisher_close_local and kc_redp2p_consumer_close_local
implement address-qualified operations independently of the CLI.
The index worker stops network and registry resources before releasing
its runtime lock, retaining the caller-owned handle until handle close.
A stable private endpoint gate in the parent serializes startup and
management; a durable parent marker commits full instance deletion
before shutdown. Restart or administration completes interrupted
removal before exposing the endpoint. Close requests are separate from
revocation requests and preserve persistent trust. Tests exercise
cross-process close, preserved peer identity, offline and online
deletion, fresh initialization, concurrent purge and recovery.
The user validated KCS, all 21 builds and all 86 native tests at
`45804044`, including all prior failing native cases. Wine reported 85
failures, including cases without network or storage operations. The
common fixture cleanup path can turn successful cases into failures.
The Windows coordination layer now uses explicit private security
descriptors at file creation, rather than relying on inherited ACLs.
Directory policy uses the kernel security descriptor API. Cleanup
diagnostics identify failing fixture stores. Subsequent Wine execution
passed 85 of 86 cases, including local lifecycle and detached CLI
traffic. Only the nonprivate-record security case failed. The Windows
fixture now grants Everyone read access explicitly using
SetKernelObjectSecurity and restores the original descriptor; the
production permission checks are unchanged. Wine revalidation is
pending.

The CLI and JavaScript projection increment is implemented. CLI idx,
pub and con starts use a bounded parent-child readiness exchange and
acknowledgement, then return while the runtime owner continues in a
separate POSIX session or detached Windows process. Windows limits
inherited handles to the startup channels and diagnostic sink.
The publisher prints its canonical address; index and consumer
print their bound port. All management forms delegate to public C.
The public bridge status query allows the detached owner to exit when
the runtime has been closed. On iOS the detached CLI start is
unavailable; C handles retain their normal in-process lifecycle.
JavaScript retains explicit handle ownership, exposes the publisher
address and provides index, publisher and consumer local management.
Native process tests exercise detached endpoint traffic and both
ordinary and reserved publication reuse. The JS fixture host dispatches
local operations directly through C. Local KCS, cross-build, native,
Wine and JavaScript validation remain pending. Reader documentation is reconciled with the implemented interfaces.
The next increment is the full validation matrix.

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
independently of transient leases. The index CLI exposes --max-ids and
--id-ttl (seconds, zero disables retention). JavaScript projection
remains a separate task.

## Validation

The libpact release is published and its tag is verified. The first
REDP2P task and the identifier policy change have been locally
validated by the user. The user confirmed KCS, builds and native/Wine validation of the
ownership registry and retention tests at `06316975`. The user
confirmed the integrated index protocol and recovery suite at
`ab74bda7`. The user accepted `3eb8acb6` and proceeded to the third
task. At `11176f33`, the user confirmed KCS and all 21 cross-target builds.
The native suite passed 77 of 79 cases, failing publisher addresses and
default-role UDP channels. Wine did not run. The uppercase localhost
authority bypassed the TLS fixture root selection; the index target now
normalizes ASCII hostname case before TLS. Opening failures in the two
tests report their specific stage and status. The UDP failure remains
unresolved in the supplied test log; the user directed continuation
after `2e920f92` without supplying a new log. Peer persistence and
resume tests now await local execution.
No REDP2P release metadata or tags have changed.

```sh
git pull --ff-only origin slave
kcs . && make all && make test && make test wine && make test js && make test wine js && make dist all
```

Reader-facing documentation now covers assigned IDs, retained address
reuse, per-endpoint stores, detached startup, local close and deletion,
C ownership, JavaScript host operations, authenticated resume and the
v2 peer record format. Examples were checked against current source
and the existing artifact integration cases; no new artifact execution
was performed during this documentation-only increment. The user
requested continuation after the remaining Wine ACL fixture fix.
The final full build, native, Wine, JavaScript and distribution matrix
remains the next checkpoint.

The user reported 85 of 86 native cases passing, with the independent
index management case failing during the combined publisher startup
and snapshot phase. Private POSIX record reads now permit an already
opened private inode to be unlinked by concurrent atomic replacement,
while still rejecting multiple hard links. The test reports individual
startup statuses and snapshot mismatches. The precise cause of the
reported failure remains unconfirmed; native revalidation is pending.

The isolated native management case failed at second VIP publisher
startup with ENET. Added test-only link wrappers to identify the failing
network, TLS, enrollment or mapping stage without logging credentials
or changing the production path. The network cause is still unverified.

The management trace identified a TLS receive failure during concurrent
peer enrollment. libtls v1.0.2 had PSA global state enabled without
Mbed TLS threading. With explicit user authorization, libtls v1.0.3
adds backend synchronization, once-only initialization and a concurrent
session test. The user confirmed local validation and publication;
the tag resolves to `9f94821cfa1161d97cc80730019a707ed590fa88`.
REDP2P now pins that release. The isolated case and full matrix still
require local validation with the new dependency.

At `7494b2d5dba1d3dbb7c8235f4eea7438f489e77a` the user reported
all nine pinned dependencies ready, KCS successful, all 21 targets
built and 86 of 86 native cases passed, including case 72. Wine did
not start: the temporary output name lacked the final .exe suffix,
consistent with MinGW appending .exe before the subsequent rename.
The Wine recipe now uses a temporary name ending in .exe. Temporary
TLS trace wrappers were removed after the successful native run;
fixture phase and status diagnostics remain. The final matrix on
this revision is pending.

At `142a7586774984522579d82468a8d40186ce2486`, KCS and all 86 native
cases passed again. Wine staging still failed because the compiler
output argument used a single dollar before the shell variable tmp.
Make expanded it before invoking the shell. The corrected recipe uses
the escaped shell variable consistently. No production code changed.
The successful cross-build and native results stand; only Wine,
JavaScript, Wine JavaScript and distribution validation remain.

The user confirmed the native and Wine suites passed. Native JavaScript
then failed at the expected NOT_FOUND assertion after the test had
closed and deleted the index, correctly receiving ENET instead. The
fixture now checks missing discovery while the index is still running.
JavaScript test output identifies each case and reports bounded stack
text with readable module locations instead of dumping the base64
module. No production code changed. JavaScript, Wine JavaScript and
distribution validation remain pending.

## Final validation

The persistent identity and contract management plan is complete.
The user completed the matrix at `34c38baf3711db1ddf72748fb1223ad9a0425771`.
The production sources and dependency pins are unchanged since
`7494b2d5dba1d3dbb7c8235f4eea7438f489e77a`; later commits correct
only test fixtures, test recipes and documentation.

| Check | Result | Tested revision |
| --- | --- | --- |
| KCS | PASS | `34c38baf` |
| Cross-build | 21/21 | `7494b2d5` |
| Native C tests | 86/86 | `142a7586` |
| Wine C tests | PASS (user confirmed) | `52a29d43` or later |
| Native JavaScript | 5/5 | `34c38baf` |
| Wine JavaScript | 5/5 | `34c38baf` |
| Distribution ZIPs | 21/21, v0.1.0 | `34c38baf` |

All required checks passed. Earlier validation failures are historical
and resolved in the accepted matrix. No additional build or test run
was performed for this documentation-only closure. No REDP2P release
tag was created or moved. The separate external STUN item remains in
TODO.md outside the completed plan.
