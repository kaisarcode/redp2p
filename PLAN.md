# Persistent identity and contract management

## Objective

Assign ordinary publication identifiers at the index and retain their
Pact ownership independently of publication availability. Preserve
explicitly configured VIP names. Reuse existing contracts across
process restarts and provide uniform local contract management in the
three existing CLI roles.

This is the implementation plan. The current released interface remains
documented in [CLI reference](doc/cli.md) until each change is implemented.

## CLI contract

```text
redp2p idx [HOST:PORT] [options]
redp2p idx -l|--list
redp2p idx HOST:PORT -l|--list
redp2p idx HOST:PORT -c|--close
redp2p idx HOST:PORT -d|--delete
redp2p idx HOST:PORT PUBLISHER_ID -d|--delete
redp2p pub HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
redp2p pub ID@HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
redp2p pub -l|--list
redp2p pub ID@HOST[:PORT] -c|--close
redp2p pub ID@HOST[:PORT] -d|--delete
redp2p con ID@HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
redp2p con -l|--list
redp2p con ID@HOST[:PORT] -c|--close
redp2p con ID@HOST[:PORT] -d|--delete
```

Retain only the verbs idx, pub and con. Index management without an
endpoint lists running local index instances. Index contract management
requires an explicit local listening endpoint. Publisher and consumer
management selects the role's local contract store. Management calls
do not open a network listener or require bridge transport arguments.
Reject mixed execution and management options. Retain existing global
help and version behavior, role help and transport configuration.

An index authority has implicit HTTPS and port 443. Canonicalize it
consistently before indexing local contracts; keep different authorities
and nondefault ports distinct. Use the existing alphanumeric ID grammar.
Do not introduce local aliases, an identity option or a separate
revocation verb.

A publisher's successful readiness line is its complete usable
ID@index address. Index and consumer readiness remain port=N. All
addresses printed by the publisher are accepted directly by the consumer
and by publisher resume, close and deletion. Diagnostics remain on stderr.

## CLI process lifecycle

Successful idx, pub and con starts are nonblocking after readiness.
Launch an independent background owner, wait for actual startup success
or failure, print the existing readiness line exactly once, and exit
the invoking command. The owner remains alive after the command exits,
its standard streams close, or the terminal session ends. Failed starts
return a nonzero status without publishing readiness or leaving an
orphaned process. Use a bounded parent-child startup handshake and
platform-appropriate detachment on desktop POSIX and Windows. The
invoking process acknowledges successful readiness before the owner
releases its startup channels. On iOS, detached CLI owners are not
available; the C library retains its in-process handle semantics.
Keep internal bootstrap mechanisms out of the public CLI.
Do not detach C or JavaScript handles; preserve their explicit lifetime
and existing callback semantics.

The close operation selects the exact local index endpoint or canonical
publisher/consumer address. It gracefully stops all matching local
runtime resources and waits for their closure before returning. Preserve
all persistent Pact relationships, publication identities, peer trust
and VIP reservations. Closing a consumer address stops every matching
local consumer instance, without affecting other addresses. An already
stopped retained contract can be closed successfully; an unknown target
returns NOT_FOUND. No transport arguments are required for close.

Retain the existing list semantics: idx without an endpoint lists only
running indexes; pub and con list all retained contracts, including
offline ones. Keep stdout machine-readable and bounded. Use the private
owner-mediated management path for close, without a public protocol
operation or raw process-ID signaling.

Publisher and consumer list operations print one stored ID@index per
line, in deterministic order, including offline contracts. Index list
without an endpoint prints one running local index listening endpoint
per line, in deterministic order. Index list with an endpoint prints
ID, online or offline, and public or vip, including unused VIP
reservations belonging to that instance. Empty listings succeed without
output. Unknown endpoints, unknown contracts and storage failures return
explicit failure statuses.

## Independent local index instances

Permit multiple concurrent index instances under the same local account.
Each instance owns a distinct persistent Pact scope, ownership registry,
VIP configuration, runtime lock, transient state and local administration
endpoint. The canonical local listening endpoint identifies the instance,
independently of its externally advertised HTTPS URL. Wildcard and
specific bind addresses remain distinct. Normalize equivalent endpoint
spellings and use the actual assigned port when an ephemeral port is
requested. The same endpoint restores its own contracts and reservations
after restart. A second owner of the same instance is rejected.

```sh
redp2p idx --list
redp2p idx 0.0.0.0:8001 --list
redp2p idx 0.0.0.0:8002 --list
redp2p idx 0.0.0.0:8001 --close
redp2p idx 0.0.0.0:8002 --delete
redp2p idx 0.0.0.0:8001 storage --delete
redp2p idx 0.0.0.0:8002 storage --delete
```

Discover running instances through protected local runtime registration.
Verify liveness and exclude stale registrations after shutdown or crash.
The endpoint-qualified operations address only the selected instance,
including its offline persistent contracts when the instance is stopped.
Never create a new instance store merely to list or delete an unknown
endpoint. Do not discover instances by probing arbitrary network ports.
Keep per-instance management local and authorized by the operating
system's local account boundary. The index scope is a private parent
directory; each numeric endpoint selects a separate child store using
kc_pact_init_path. KC_PACT_DIR selects the parent when explicitly set.
Local administrative calls use protected coordination files and locks
rather than a public signaling operation.

## Ordinary publication

```sh
redp2p pub index.example.com --tcp 8080
```

The index assigns an identifier using operating-system entropy. Use
eight unbiased Base36 characters, canonical lowercase ASCII, without a
prefix. All publication IDs, including VIP names, are case-insensitive.
The generated namespace contains 2,821,109,907,456 possible IDs.
Check collision and capacity atomically against both persistent
ownership and configured VIP reservations before issuing an invitation.
An entropy failure fails closed. Connection IDs and Pact UIDs retain
their existing independent formats.

A bare authority explicitly requests a new identity, even if other
contracts exist locally for that authority. Multiple services may
therefore use independent identities without extra naming options.

The initial admission policy applies to new identities, including the
configured global password and registration proof of work. Bind the
assigned ID to the confirmed Pact relationship and commit the durable
ownership before reporting readiness. Do not accept a caller-selected
ordinary identifier in any admission request.

For example, a successful publisher may print:

```text
a7k2xb9m@index.example.com
```

Reopen that identity explicitly:

```sh
redp2p pub a7k2xb9m@index.example.com --tcp 8080
```

Resume authenticates with the existing Pact contract. Do not reapply
initial enrollment, generate a replacement ID or disclose credentials.
An unknown, locally deleted or remotely revoked ordinary identity
fails rather than becoming a new registration.

## VIP publication

Only the index administrator defines named VIP reservations:

```sh
redp2p idx 127.0.0.1:8002 --url https://index.example.com --vip storage:example-password
```

A publisher uses a reservation that already exists:

```sh
redp2p pub storage@index.example.com --tcp 8081 --pass example-password
```

The password authorizes use of that specific reserved name. It does
not create the reservation. A global password cannot authorize a
requested name. A confirmed existing owner resumes through Pact;
neither a correct password nor a second process may displace an
existing owner silently. Reservation and ownership are separate.

Retain reservation definitions across index restarts. Reconcile
explicit administrator configuration with durable reservations without
silently changing ownership or replacing credentials. Remove a VIP
reservation only through explicit index administration. Deleting its
current owner contract leaves the reserved name available for
subsequent authorized use. An offline reservation remains in the
index listing.

## Consumer contracts

```sh
redp2p con storage@index.example.com --tcp 9000
redp2p con --list
redp2p con storage@index.example.com --delete
```

On first successful peer enrollment, persist the relationship between
the canonical publisher address and the peer Pact UIDs at both ends.
The consumer retains one contract per publisher address. The publisher
retains independent peer contracts; the consumer does not acquire a
public publication ID merely by consuming.

A subsequent connection uses the known peer contract, with a fresh
authenticated channel context, rather than a new Pact invitation.
The index's authenticated publisher ownership binds the address to the
correct publisher during initial enrollment. A known but invalid peer
contract must fail authentication without a silent trust reset. A
consumer that explicitly deletes its local contract can perform a new
first-use enrollment, subject to publisher admission policy.

Persistent trust does not define application identity, authorization,
user accounts or pairing UX. QR codes and application secrets belong
to applications. Keep independent peer channel protection, transport
and lifecycle behavior.

## Lifetime and revocation

Separate durable index ownership, local publisher identities, durable
peer trust, live publication leases, pending rendezvous and live
channels. Durable trust is revoked by explicit deletion or by the
index's ordinary identity inactivity policy. Process close, index
shutdown, network interruption, lease expiry, mapping expiry and channel
close retire transient state only.

Ordinary identities expire after 180 days without a successful activated
lease or authenticated lease renewal, by default. Enrollment initializes
the inactivity deadline. Make this duration configurable at the index;
an explicit disabled policy retains ordinary identities indefinitely.
VIP identities and reservations never expire through inactivity.
Store the last qualifying activity as a durable UTC timestamp. Do not
derive inactivity from process uptime or the transient lease deadline.
Persist successful activity before acknowledging activation or renewal.
An unauthenticated request, failed activation, resume challenge or
failed renewal does not extend retention.

Reconcile expired ordinary identities during startup and periodic
maintenance, under the same registry mutation discipline as admission
and explicit deletion. Revoke their Pact contracts durably before
releasing their IDs. Do not release an ID when revocation fails.
Retain valid active leases and reject expired ownership at resume,
including when periodic cleanup has not run yet. Use a controllable
clock in tests; handle backward clock movement without unsigned
underflow or premature expiration. A publisher holding an expired
contract receives an explicit failure and must request a new identity.
Never silently enroll a replacement.

Ordinary IDs remain allocated while offline until their inactivity
deadline or explicit deletion. A resumed publication
obtains new mapping evidence and STUN credentials and cannot be
discovered until activated. Permit at most one active publication
per identity. Existing transient grants and channel states must not
be reused across new sessions.

Deletion is scoped to the selected local role and exact target:
- Index instance: close the selected local index if running, revoke
    all of its persistent ownership and remove its complete private
    instance store, including VIP definitions and runtime registrations.
    Restarting the same endpoint creates an empty new instance.
    No other index or local publisher/consumer store is affected.
- Index publisher: revoke the selected publisher ownership within the specified
    local index instance, immediately remove its active publication and
    pending rendezvous, and preserve its VIP reservation if one exists.
    Equal publication IDs in other instances remain untouched.
- Publisher: revoke its selected local publisher contract and retire
    dependent live local publication and peer state.
- Consumer: revoke its selected local peer contract and close dependent
    local connections.

Full index deletion must serialize against startup and administrative
operations using a stable coordination gate outside the removable store.
Mark deletion durably before destructive changes; reconcile interrupted
deletion without restoring revoked identities. Do not remove an active
lock inode and thereby permit a second owner. Operate only on the exact
validated instance directory, never follow links or remove its parent.
Close alone never marks or removes durable contracts.

The other endpoint may retain a stale contract after unilateral
deletion. It cannot authenticate against a revoked Pact relationship.
A local publisher deletion does not free the index's persistent
allocation immediately; the inactivity policy or explicit index
administration can reclaim that orphan.
Direct channels already established at other endpoints are independent
of the index; index revocation immediately prevents new signaling.

When a role is running, serialize management mutations through the
local owner and reflect them in live state. Use protected local IPC
or an equivalent owner-mediated mechanism. Do not expose management
over the public signaling endpoint. Offline management uses the same
persistent store and exclusive mutation discipline. Index list must
report current availability from the selected live owner, or offline
when that instance has no owner, rather than persisting a stale online
flag. Instance discovery reports only running local owners.

## Persistence and composition

Use libpact v1.4.0 role-scoped and explicit-path stores for
cryptographic material and application-defined metadata. The metadata belongs to its Pact
relationship; no parallel contract store or private Pact file access
is required. Pact implements secure persistence, locking, enumeration
and recovery of incomplete records. REDP2P serializes higher-level
role mutations and owns its enrollment and revocation policy.

Store role, canonical index authority where applicable, ID, relationship
kind, VIP flag and lifecycle phase in an exact bounded versioned binary
record. Index ownership metadata also retains the last qualifying lease
activity timestamp. Preserve compatibility with the metadata codec's
existing record version or explicitly migrate it. Derive local and
remote UIDs and cryptographic state from the Pact public inspection API. Never duplicate keys or store passwords
in relationship metadata. Preserve VIP policy separately as
administrator-owned configuration.

The private contract module validates every managed record, exposes
sorted snapshots and tracks prepared, ready and revoking phases.
Only authenticated completion commits a prepared confirmed relationship.
Recovery under exclusive role ownership retires prepared and revoking
records and fails closed on damaged ready contracts. Untagged transient
relationships are not removed by the metadata recovery module; runtime
enrollment and startup own their cleanup. A runtime must reconcile
before admitting new work, and serialize all related metadata mutations.

Commit metadata and Pact changes with recoverable intermediate states.
An interrupted enrollment must not become a confirmed owner or leak
unbounded reservations. A confirmed owner must survive a lost reply.
Use durable revocation markers before removing keys so a crash cannot
resurrect revoked authority. Reconcile incomplete records and orphaned
credentials without removing valid unrelated contracts. Fail closed
on corrupt, unsafe or inaccessible storage. Do not silently create
a new identity when a previously known contract cannot be restored.

Pact owns private permissions, safe record access, atomic replacement
and durable writes under the store lock. REDP2P bounds restored metadata
and serializes compound transitions through the owning role. Use separate
role scopes and independent endpoint-scoped index stores. Reject
conflicting live owners of the same index instance.

## Signaling and security

Split registration admission and persistent ownership from transient
grant admission. Extend the private protocol coherently on both sides.
An assigned ID is bound to the exact Pact confirmation. Resume uses a
fresh index challenge and a new authenticated session context bound to
the persistent owner, requested publication and protocol.

Bind every subsequent protected control exchange to that context.
Do not reuse old sequences, cached replies, STUN generations or peer
replay windows across sessions or index restarts. Preserve exact retries
within one context and use bounded recoverable initial enrollment and
resume operations. Prove UDP reachability through the existing private
STUN policy before discovery or rendezvous admission.

Peer resume similarly proves both persistent Pact endpoints against a
fresh context and the current authenticated rendezvous. Retain fresh
channel IDs and independent replay protection. An untrusted consumer
cannot access another peer contract or pending slot. Verify existing
relationships before admitting application traffic.

Enforce separate limits for persistent identities, active publications,
pending connections, challenges, caches and peer contracts. Proposed
initial index identity limit: 4096. Retain the existing 512 publication
and 4096 pending defaults. Reserve appropriate capacity for VIP owners.
New identity admission must not exhaust resume capacity or allow
unbounded offline allocations; apply bounded admission and storage
budgets. Reclaim ordinary identities only through the configured
inactivity policy or explicit deletion, independently of lease expiry.

## Public API projection

Keep the C library responsible for creation, reuse, listing, local
close and deletion. CLI and JavaScript delegate to these operations. Expose an immutable
publication address from the successful publisher and publishing bridge
handles. Retain existing open, close, send and callback semantics.
Specify owned listing snapshots and explicit release in C.

The JavaScript projection of the intended contract is:

```javascript
const first = await redp2p.publish({
    index: "index.example.com",
    protocol: "tcp"
});
const address = first.address;
await first.close();
const [id, index] = address.split("@");
const publisher = await redp2p.publish({index, id, protocol: "tcp"});
await publisher.close();
const contracts = await redp2p.publisher.list();
await redp2p.publisher.delete(address);
const peers = await redp2p.consumer.list();
await redp2p.consumer.delete(address);
const indexes = await redp2p.index.list();
const identities = await redp2p.index.list("0.0.0.0:8001");
await redp2p.index.delete("0.0.0.0:8001", id);
```

The projection preserves callable index, publish and consume
entrypoints. The index function also exposes local list, close and
delete operations. The publisher and consumer namespaces expose the
same operations for their retained addresses. An index deletion with
no publisher ID deletes the entire selected instance. Handle close
remains available for callers that own a live handle. Management
works without opening a live transport handle. The existing handle
index.list operation remains active discovery, separate from local
administrative snapshots.

The JavaScript host returns a canonical address in successful publisher
open responses using kc_redp2p_js_address. The host dispatches
localList, localClose and localDelete to the public C operations,
copies owned snapshots, releases them with kc_redp2p_free and
preserves the native status in every response. No separate registry
or detached process is introduced in the scripting adapter.

## Implementation sequence

Implement in the order recorded in [TASKS.md](TASKS.md). Keep each
increment coherent and test its real native behavior. Update reader
documentation only with implemented interfaces. Validate the complete
native and Wine matrices, JavaScript projections and distribution builds
before accepting the feature. Retain the separate external STUN item
in [TODO.md](TODO.md) without implementing it here.
