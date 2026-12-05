# Lifecycle

Publication, discovery and individual channel lifetimes are independent.
The library owns network workers and protocol state. Applications own
their public handles and callback context.

## Handle lifetime and termination

An owned handle returned by `*_open` remains valid until the application calls
its matching `close`. Terminal transport events, timeouts, fatal errors and
callbacks never free or invalidate an owned handle. Callback handles are
borrowed: a publisher client remains valid until it is explicitly closed or
its publisher closes it, and the final disconnect callback receives it while
still valid.

Address-qualified local close and deletion stop matching runtime
resources but leave caller-owned handles allocated. The owner still
calls handle close to release them. A synchronous management operation
must not wait for its own callback to return.

The application must serialize calls on one handle and synchronize `close`
with those calls; the library does not make concurrent calls or a concurrent
close safe. The library guarantees only that callbacks for one channel do not
overlap. `close` is the sole operation that invalidates an owned handle, and
the handle must not be used after it returns. Closing from a callback is
allowed; the borrowed handle remains valid until that callback returns. No
callback observes freed state.

## Conceptual state machines

These tables describe lifecycle phases, not public enum values.
Index state separates confirmed Pact ownership, current STUN credential,
fresh Binding evidence and activation. Pact confirmation grants control
authority only. Persistent identity capacity is separate from active grant capacity.
VIP reservations retain their names indefinitely. Ordinary ownership
expires under the inactivity policy (default 180 days), independently
of the active lease.

| Publication | Meaning and next states |
| --- | --- |
| NEW | Options validated; no index state. Moves to REGISTERING. |
| REGISTERING | ID and seat reserved with zero candidates; Pact enrollment (including bound PAKE when required) pending. Moves to INACTIVE or FAILED. |
| INACTIVE | Confirmed grant; obtain STUN authorization and mapping before the original reservation expires. Moves to ACTIVE on activate, or FAILED. |
| ACTIVE | Activation accepted; lease and mapping current. May renew, suspend, recover or deregister. |
| RENEWING | Heartbeat or STUN renewal in progress; discoverable only while activation remains valid. |
| SUSPENDED | Grant and seat retained; no discovery, new rendezvous or polling. Restore valid mapping and activate before lease expiry, or recover. |
| RECOVERING | Retry uncertain operations exactly; authenticate retained ownership to acquire a fresh grant. Moves through INACTIVE or FAILED on conflict. |
| DEREGISTERING | Authenticated grant retirement even while inactive or suspended; retained ownership survives. Moves to CLOSED. |
| FAILED / CLOSED | Final notifications complete; an owned handle stays valid until close. |

First activation starts the publication lease. Subsequent activation does
not extend it. Heartbeat before first activation is rejected. After initial
activation an empty heartbeat may renew the lease even while suspended,
but never reactivates the grant. Candidate-bearing heartbeats require
current mapping evidence and cannot replace explicit activation.

| Pending connection | Meaning and next states |
| --- | --- |
| RECEIVED | Rate, capacity and active-publication checks pass. Moves to RESERVED or CLOSED. |
| RESERVED | Slot and ID reserved; consumer Pact enrollment incomplete. Moves to INACTIVE or EXPIRED. |
| INACTIVE | Confirmed consumer grant; obtain authorization and mapping and activate before the original deadline. Moves to QUEUED or EXPIRED. |
| QUEUED | Activated slot eligible for retrieval by its publisher. Moves to DELIVERED, CLOSED or EXPIRED. |
| DELIVERED | Retrieved once by the owning publisher. Moves to AUTHORIZED, CLOSED or EXPIRED. |
| AUTHORIZED | Scoped candidate exchange and peer enrollment. Retire the grant on establishment or failure. |
| EXPIRED / CLOSED | Slot freed, control/STUN credentials and mailboxes revoked. |

The pending phase is independent of current eligibility. Both grants must
be active for polling and signaling posts/takes. A suspended publication
hides its queued slots without resetting delivery state or deadlines.
The publisher also gates pending admission and pauses index signaling
while its local lease or STUN authorization is suspended or expired.
Close blocks new work and retires the local STUN client before attempting
authenticated deregistration. Remote cleanup failure is reported; grant
expiry bounds residual index state. Failed local revocation is retryable.
A consumer may restore eligibility with the same snapshot. A changed
local mapping after posting a candidate snapshot cancels the attempt;
a fresh rendezvous and ID are required. Reactivation never resets delivery
or mailbox state. Authenticated cancellation is permitted in any confirmed
phase, even while suspended, including by the owner.

| Connection and channel | Meaning and next states |
| --- | --- |
| DISCOVERING | Lookup pending; consumer only. Moves to REQUESTING. |
| REQUESTING | Reserve consumer slot and confirm index Pact grant. Moves to MAPPING or FAILED. |
| MAPPING | Obtain private STUN authorization, map actual UDP socket and activate. Moves to WAITING or FAILED. |
| WAITING | Exchange candidate snapshots through scoped signaling. Moves to ENROLLING or FAILED. |
| ENROLLING | First-use invite/join/confirm or authenticated peer resume. Moves to PROBING or FAILED. |
| PROBING | Bounded authenticated candidate checks. Moves to ESTABLISHED or FAILED. |
| ESTABLISHED | Verified route with renewable consent; retire consumer grant. Application admission precedes receive callbacks. |
| WRITE_SHUT | Local write direction closed; queued output preserved, receive remains. TCP only. |
| READ_EOF | Remote EOF reported; local writes remain until shutdown or close. TCP only. |
| CLOSED / FAILED | Final disconnect delivered before release; timeout, cancellation, transport failure or peer close. |

`consumer_open` returns only from ESTABLISHED. Failure of one connection never
changes the publication or another client. UDP channels have OPEN and CLOSED
only; `shutdown_write` is rejected.

Consumer discovery accepts the advertised publisher mode when the requested
mode is zero; an explicit mode must match. Each pending consumer generates a
fresh 128-bit random connection identifier encoded as 32 hexadecimal digits.
The rendezvous layer uses a local monotonic deadline bounded by the configured
connection timeout and the 30-second pending lifetime. It checks that deadline
before and after network operations. The HTTPS transport has its own connection
and response deadlines; blocking DNS and in-flight calls are not preempted by
the rendezvous timer. Canceling a pending slot does not deregister its publisher.

Signaling authorization is per participant. A consumer presents the live
lookup result, its unguessable connection ID and its own Pact enrollment
record for that connection, and may read or write only its own slot. The
publisher presents an authenticated control credential for the target
publication and may access only pending slots owned by that publication.
Neither a public publication ID nor a connection ID alone authorizes
signaling, and one consumer cannot drain, replace or confirm another
consumer's session. Candidate records carried by signaling are data, not proof
of UDP reachability.

## Lease, timeout, retry, cancellation and cleanup

- The default lease is 120 seconds. A successful authenticated heartbeat
    returns the actual lease duration as four big-endian bytes. The publisher
    schedules renewal every 15 seconds or at half a shorter lease. It uses
    bounded retries and verified discovery before attempting recovery.
    Host candidate changes are carried by the next accepted heartbeat.
    A changed reflexive mapping requires explicit activation. The publisher
    suspends local admission on mapping loss or expiry and renews private
    authorization on the bound socket. Discovery is gated by the index's
    credential and evidence lifetime. If both authorization responses are
    lost and the generation cannot be reconciled, retire the confirmed
    grant and resume using the retained ownership contract.
- A lost lease response moves the publisher to RECOVERING. Recovery
    authenticates the saved index relationship with a fresh challenge.
    Absent or revoked ownership fails rather than enrolling a replacement.
- Pending requests have a 30-second TTL and are returned four at a
    time. The publisher fetches them on WebSocket notification and
    checks for pending work after reconnecting. Enrollment and
    authenticated path checks are bounded by `connect_timeout_ms`.
    Expired slots are pruned, connection IDs are one-use and repeated
    signaling returns the stored result.
- `close` cancels timers, pending calls and all clients. In-flight work
    observes `KC_REDP2P_ECANCELED`; the final disconnect is delivered before
    release. Callback-driven termination follows the same path.
- Publisher and index restarts preserve durable ownership. Resume
    creates a fresh session-bound control context. Old grants, mappings,
    mailboxes and control sequences cannot be reused.
- Expiry, deregistration and failure retire transient registrations,
    challenges, pending slots, streams and timers. Confirmed peer trust
    survives normal channel close; abandoned enrollment is revoked.
    Durable deletion and ordinary identity expiry revoke selected
    contracts. Allocation failure fails closed.

Authenticated control and grant confirmation retry the exact encoded
request at most once after a network error or timeout. The index returns
the cached authenticated control response, so a destructive poll or
mailbox read is not executed again. An initial invitation request is not
automatically repeated: if its response is lost, no client grant is
installed, and the unactivated reservation expires at the index. An
operation may have committed even when both response attempts fail.
Do not blindly retry a destructive operation with a new sequence.

## Local shutdown and deletion

CLI starts return after a bounded readiness handshake; detached owners
stop when the public C runtime reports closure. Handle close and local
address-qualified close retain persistent contracts. Local deletion
stops matching runtimes before revoking durable relationships. Index
identity deletion removes the active grant and ownership but preserves
any reserved VIP. Full index deletion records intent in the private
parent, stops the index, removes its instance store and reconciles an
interrupted deletion before a new start. Unrelated stores remain intact.

## Consent expiry

Established channels perform direct authenticated checks without index
or mapping dependencies. A channel whose consent expires terminates
with the existing timeout disconnect reason, including when idle.
The runtime stops draining application queues and reliable-stream
events, aborts the association and releases its resources. No close
record is sent after consent expiry. If a link carries several TCP
flows, they all lose the expired route. Channels on other links are
unaffected. Already queued UDP datagrams expire in libnetl
at their original consent deadline. A new connection requires fresh
establishment; late responses cannot revive the expired channel.

## Reliable stream composition

Each TCP channel has its own reliable stream using librstrm's public
API. When both endpoints are TCP bridges and negotiate shared flows,
concurrent flows to the same publication can use one verified,
authenticated peer link. Each flow has its own ordering, credit and
directional EOF. A link failure closes its flows; closing an individual
flow does not close the link. The runtime limits active flows and
retires idle links.

The owning runtime services bounded stream events and protects
outgoing transport datagrams on the selected link. For a shared link,
a flow identifier routes each authenticated datagram to its stream.
Temporary transport rejection retains the output event for retry.
UDP associations do not instantiate a reliable stream.

## Local TCP lifecycle

The public REDP2P library owns local TCP/UDP endpoint bridging when used
in bridge mode. Direct channel callbacks remain available for applications
that handle bytes themselves. Configure libnetl directional mode and
bounded queues.
On EBUSY retain the unsent bytes and retry on drain; never resend bytes
already accepted. Forward ordered receive data into the matching stream
and propagate local remote-EOF to stream shutdown. Forward stream EOF to
kc_netl_peer_shutdown_write only after preceding bytes have been queued.
Keep the reverse direction open until its independent EOF. Use peer queue
accounting, deadlines, disconnect_ex and abort for bounded lifecycle and
failure handling. Do not retain a peer beyond its final disconnect callback.
The publisher bridge opens a separate local service association per remote
channel; the consumer bridge binds a local endpoint and opens a TCP
flow per local connection or a UDP association per source endpoint.
TCP flows may share an authenticated peer link. The library owns
association lifetime, backpressure, deadlines and cleanup. The CLI only
configures and invokes public bridge operations. Readiness and ownership
are defined in the public header.

## UDP datagram delivery

A UDP connection sends each application datagram as one protected payload
record, including an empty payload. An oversized payload is rejected
without fragmentation. Authenticated datagrams are delivered individually
in arrival order if their sequence remains fresh within the replay window.
Missing sequences do not delay later delivery. Duplicates and stale records
are discarded, and neither retransmission nor ordered stream composition
is performed for UDP. The owning runtime preserves the record boundary
when invoking the public receive callback or forwarding to a local UDP
endpoint.

## Public endpoint bridge API

`kc_redp2p_bridge_open` selects a publisher or consumer role through its
options. The publisher owns a local service interface for each remote
channel. The consumer binds a listener and reserves independent channel
slots for TCP peers or UDP source endpoints. Consumer bridge readiness is
verified discovery, matching authentication mode and a bound listener.
Application traffic requires an authenticated peer connection; TCP flows
can reuse an eligible established link.
An explicitly rejected shared secret during consumer channel establishment
terminates the consumer bridge and releases its listener. Other channel
failures do not by themselves terminate the bridge; publishers continue
serving independent peers. The direct channel API retains its
synchronous establishment contract. Consumer bridge port zero requests an
assigned listener port, and the actual port is returned by the bridge port
query. Local endpoints default to loopback. Bridge mode uses the role error
callback but no direct application receive or admission callbacks. The CLI
uses only the public bridge operations and never manages individual sockets.

The runtime copies accepted outgoing bytes to bounded per-channel queues.
Reliable streams additionally retain their own bounded protocol buffers.
Only the owning runtime submits peer records and each submission checks
current consent. libnetl also enforces the immutable deadline on already
queued UDP output; expiry is a terminal channel timeout rather than an
index failure.

Local TCP reads pause when their byte credit is exhausted. Credit returns
when the reliable stream accepts bytes. Stream receive credit returns when
the local TCP destination accepts output. If the destination cannot accept
a write, the bridge retains the bytes and waits for libnetl's drain
callback. UDP overflow may still lose datagrams.
UDP close records are best effort on the unreliable transport. The owner
joins its workers and releases network state while retaining owned public
handles until their explicit close. The bridge API supports concurrent
independent local peers and owns every endpoint it opens.

The runtime completes a graceful TCP channel on the stream disconnect event,
and, for endpoint bridges, after the local TCP association has also ended.
No elapsed drain interval is used. The event follows acceptance of prior
output by the owner transport; acceptance by libnetl is asynchronous and
does not guarantee delivery of the final datagram to the remote endpoint.

See the [API reference](../api.md) for public operations and status
codes. The [connectivity guide](connectivity.md) explains mapping and
path lifetimes in detail.
