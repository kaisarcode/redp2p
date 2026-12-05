# Security

REDP2P authenticates and encrypts established peer channels and protects
the index control plane. This page explains the security boundary of the
native library and CLI.

## Trust model

REDP2P is a general-purpose peer communication infrastructure. Its
security model separates discovery and connection establishment,
protection of the peer transport, and the security policy of the
application using that transport.

- **Index:** discovery, rendezvous, publication ownership, admission and
    authenticated signaling. The index also provides private STUN for NAT
    traversal. It does not relay application data or establish application
    identities.
- **REDP2P:** authenticated and encrypted peer channels, persistent
    cryptographic relationships, replay protection and authenticated path
    verification.
- **Application:** the confidentiality, identity, integrity and
    authorization requirements appropriate to its own use case, including
    any independent end-to-end protection it needs.

This separation is deliberate. Independent, self-hostable indexes and
application-owned trust policies preserve decentralized operation without
requiring a global identity authority or a particular mechanism for
exchanging application credentials.

### Initial enrollment and retained trust

Verified HTTPS protects signaling between the client and its TLS
termination point. With external termination, the proxy and its
backend hop are part of the trusted deployment. Authenticated control
relationships with the index are separate from the peer relationship.

For public publications, the index coordinates initial peer enrollment
and must be trusted for that exchange. An honest index forwards the enrollment messages
without participating in the resulting peer cryptographic relationship.
Observing the enrollment does not by itself enable the index to decrypt
the established peer transport. An actively malicious index could,
however, substitute enrollment information and induce separate
relationships with an intermediary during first contact.

Later channels authenticate retained trust against a fresh challenge.
Invalid retained trust fails rather than silently enrolling a replacement.
Pact authenticates the resulting scoped cryptographic relationship.
It does not independently establish the remote application's identity.
Individual Pact enrollment and control records do not provide forward
secrecy against later compromise of the recipient's static key.
Established peer sessions use ephemeral Noise key agreement in both
directions. Later compromise of static Pact credentials alone does not
recover previously established peer traffic keys after their erasure.
This does not protect a session if its live keys or endpoint are
compromised, or repair an already substituted first-contact relationship.

### Optional shared-secret authentication

A publication may require a shared secret using `--secret` in the CLI
or the `secret` option in C and JavaScript. Configure the same secret
at the consumer through an independent channel. Public publications
omit this option. The index admission password is separate. The public
registration advertises only whether a secret is required, allowing
consumers to reject a mode mismatch during discovery, before admission,
STUN authorization or listener startup. The advertisement does not
replace the peer's authentication check.

REDP2P uses libpake's CPace exchange with explicit confirmation, bound to
the exact Pact enrollment or resume proofs, the canonical index
authority and the fresh connection context. Only public PAKE shares and
confirmation tags pass through the index. A malicious index that
substitutes Pact enrollment information cannot authenticate two different
Pact relationships by relaying the PAKE messages between them. New
relationships are provisional until authentication, and direct route
checks and payload remain disabled until enrollment completes. Every
protected connection repeats PAKE, including resumed trust. A missing
or mismatching secret fails rather than falling back to public mode.

The secret authenticates knowledge of that credential, not a unique
person among everyone who knows it. The index can still deny service
or relay attempts for online password guessing; existing bounded pending
slots and deadlines apply. It does not acquire the secret or derived
key from the protocol. The key is erased after confirmation; Pact still
provides the transport encryption and its existing security properties.
REDP2P retains the secret only in the endpoint runtime. Supply it again
when restarting a protected publication. Applications remain responsible
for credential distribution and any additional application-level identity
or encryption requirements.

### Application security

Different applications have different security requirements.

**Public microblog or public feed.** Published content is intended to
be read by anyone, so additional content confidentiality may not be
necessary. The application may accept any established REDP2P channel
and use its transport protection directly. If independently verifiable
authorship or content integrity is required, the application may sign
publications and distribute or verify author keys according to its own
trust policy. A public publication does not require a private
application credential merely to use REDP2P.

**Private messaging.** Two people may exchange a secret in person,
for example on a piece of paper, before communicating over REDP2P.
Their applications can use that secret for authenticated encryption
and independent peer authentication, with appropriate nonce and
replay handling. Encryption and decryption take place at the
application endpoints, outside the REDP2P transport. The resulting
ciphertext is carried as ordinary application data through the
encrypted peer channel. An intermediary that compromises the
REDP2P enrollment cannot read or forge those independently protected
messages without the application credential.

Applications may also use their own authenticated protocols with
ephemeral key agreement when they require independent forward secrecy. These
mechanisms can be added without modifying the REDP2P wire protocol,
the index or the transport API.

The publication ID is discovery information rather than an application
access credential. The index's publication admission policy does not
authorize access to the application behind a publication. The optional
peer secret is a separate endpoint access policy. Application
security guarantees depend on the application's own threat model and
credential handling in addition to the transport guarantees described
here.

## Signaling transport

Native index TLS requires a server certificate and matching key.
Peers automatically verify the index hostname using system trust
and never retry failed HTTPS as HTTP. Pact protects direct peer
channels independently of TLS.
An explicitly trusted proxy may report externally terminated HTTPS
when the index public URL is HTTPS. Only a configured numeric socket
peer may supply forwarding headers; the client address must be numeric.

Plain HTTP supports unsealed challenge, lookup and list. Registration,
rendezvous, heartbeats, polling, signaling, deregistration and private
STUN control require protected signaling. Even over HTTPS, authenticated
control frames are Pact-sealed and scoped to the confirmed relationship.

A publisher obtains a short-lived, single-use WebSocket ticket through
its Pact-sealed relationship with the index. Keep the ticket out of
proxy logs. The notification connection reveals that work may be
pending; retrieving the pending work still requires authenticated
control. It never carries application data.

## Admission and state

The index checks the global password or the named VIP credential,
reserved seats, total capacity and proof policy before allocating a
publication. An existing ID cannot be replaced by another owner.
Ordinary IDs are assigned from eight lowercase Base36 characters
using operating-system entropy. Retained ownership is independent of
active leases; VIP reservations survive revocation of their owner.
Inactive grants count against active capacity until removed.

Consumer slots are independent and subject to source, publisher and
global limits. A consumer cannot read or replace another connection's
mailbox. Publication and connection IDs alone do not authorize
signaling. Lookup and list expose active public discovery records only.

Registration proof uses HashWX when enabled. Private STUN always
requires positive HashWX effort. Challenges are scoped, bounded,
expiring and consumed once on successful authorization. Proof of work
limits resource abuse; control authority is established separately
through Pact enrollment.

## Control authentication

For initial enrollment, the index issues a one-use invitation over
protected signaling.
The peer joins and supplies a confirmation and sealed bind proof.
Confirmation is bound to the expected UID; a mismatched confirmation
does not consume another invitation. Publisher resume proves the saved
UID pair and exact intent against a fresh 32-byte challenge. Resumed
control records bind that session context.

Sealed requests and responses bind operation, direction, status,
correlation, sender and recipient UIDs, publication, connection,
sequence, nonce and payload. The receiver rejects altered contexts,
stale sequences and replay. Exact retry responses are cached within
bounded state and checked for current eligibility. An expired or
revoked credential cannot be restored by replaying a cached response.

The [internal protocol reference](protocol.md) describes framing. The
[connectivity guide](connectivity.md) describes private STUN activation,
credential rotation, replay limits and authenticated path verification.

## Direct peer protection

Durable peer trust belongs to the canonical publication and peer UID.
Each connection uses a fresh 16-byte publisher context and rendezvous
ID, independent counters and replay state. Invalid retained trust fails
authentication rather than silently falling back to first enrollment.
Candidate advertisements and authenticated source evidence do not
authorize payload. Public advertised endpoints must match index-observed
STUN evidence; private candidates must match the receiving peer's
current on-link interface and route policy. Only authenticated challenges
introduce source evidence, and they cannot introduce a new public IP.
A copied valid record presented from another eligible source still does
not prove that source is controlled by the credential holder. The
return-reachability check and pre-verification budgets bound this risk.
A protected challenge response must match the live token and its
numeric UDP source before the route is selected.

The peer session binds the fresh context, connection, publication,
authentication policy and both ordered identities. Records authenticate
their headers, use independent directional packet numbers and admit
only unseen records within a bounded 65536-record replay window.
TCP retransmissions use fresh protected records. Directional keys
rotate without reusing packet numbers. Entropy failure aborts
authentication rather than substituting predictable randomness.

Established routes require independent periodic return-reachability
consent. Only an exact-source response matching the outstanding fresh
challenge extends the 15-second lease; replay, application traffic and
index operations cannot extend it. A failed lease terminates the channel.
Every established datagram carries an absolute monotonic output deadline
enforced by libnetl before transmission. The deadline cannot be extended
for a datagram already in the output queue. Route admission and consent
renewal verify that the durable relationship still exists and matches
the expected local identity. An out-of-band relationship removal is
detected at the next consent check, not by reading the trust store for
every data packet.

## Pre-verification traffic budgets

A pending path sends only session-protected challenges and responses
after enrollment, including PAKE where required. The output deadline is the earlier of the one-second
check lifetime and the pending attempt deadline. libnetl enforces it
before actual socket transmission. Every send attempt is charged before queueing,
including failed queue submissions. The same counter follows the
pending slot across candidate updates and invalidation; these changes
also preserve the authenticated replay window. A new session
cannot reset the process, destination or authenticated remote UID
balances. Every path check requires an authenticated remote UID.

| Scope | Packet burst | Packets/s | Byte burst | Bytes/s |
| --- | ---: | ---: | ---: | ---: |
| Attempt | 24 | 12 | 12 KiB | 6 KiB |
| Authenticated remote UID | 64 | 16 | 32 KiB | 8 KiB |
| Destination IP | 128 | 32 | 64 KiB | 16 KiB |
| Process | 512 | 128 | 256 KiB | 64 KiB |

Each pending attempt has an absolute lifetime budget of 256 packets
and 128 KiB, with the existing 30-second pending deadline. The largest
allowed pre-verification UDP payload is 1024 bytes. Accounting charges
the actual UDP payload and an additional 48 bytes for IPv6/UDP headers
(conservative for IPv4, excluding link-layer framing and optional
network headers). Over any 30-second interval a process can admit at
most 4352 such datagrams and 2176 KiB, and a destination IP at most
1088 datagrams and 544 KiB, regardless of session, identity or port
rotation. Each authenticated UID is capped at 544 datagrams and
272 KiB over that interval. All scopes must have sufficient credit.
The burst allows simultaneous checks over several candidates, while
refill preserves repeated attempts within the pending deadline. The
round-robin session scheduler continues other destinations when one
is throttled. Exhausted lifetime credit never refills. Contention on
the process budget is treated as temporary backpressure rather than
blocking another socket worker. Fairness is local to each session
table; the shared quota does not promise a guaranteed allocation to
each process-local runtime under saturation.

The two process-wide key tables have 4096 entries each. They retain
keys for at least 120 seconds after the last successful debit, longer
than every full refill interval. No unexpired key is evicted; a new
key is denied when its table is full. This is a per-process bound,
not a system-wide or network-wide bound. Established route payloads
and index STUN traffic remain outside these provisional quotas.

Index admission has independent global and source buckets for new
registration challenges, registrations, rendezvous and resume requests
(256 burst, 64/s globally; 64 burst, 16/s per source). There are at
most 64 provisional grants per original signaling source, including
not-yet-activated publishers and pending consumers. Existing rendezvous limits remain
20 burst, 5/s per source and 40 burst, 10/s per publication. Publication
credit is keyed by the canonical publication name, not by its grant;
authenticated resume credit is 8 burst, 2/s per persistent UID.
Each keyed index table retains up to 4096 keys for 120 seconds and
fails closed when full. Cancellation, lease maintenance and cached
sealed retries are not charged as new allocations. Existing private
STUN authentication, mandatory proof policy and STUN budgets remain
independent.

## Credential storage and cleanup

Invitations are bearer secrets without a built-in Pact expiry. REDP2P
bounds them by its own deadlines and revokes abandoned relationships.
Normal close, expiry, cancellation and index restart retire transient
grant state. Confirmed ownership and peer trust persist until explicit
revocation or applicable identity expiry. Failed remote cleanup is
bounded by lease expiry; full index deletion intent is recoverable.

Local administration uses private account-owned directories, locks and
records, not a remote endpoint. POSIX checks ownership and restrictive
permissions; Windows checks account ACLs and uses protected creation
security. An endpoint gate outside the index store prevents competing
ownership during deletion. Local administration is available to
processes authorized under the same account. Restrict native host
exposure to trusted callers.

The Pact store contains unencrypted keys. Protect process accounts,
directory access, backups, swap and dumps. Revocation is local and
does not guarantee physical erasure. See [deployment](../deployment.md)
for store isolation and the
[libpact contract](https://gitlab.com/kaisarcode/libpact.c/-/blob/v1.4.0/doc/integration.md)
for storage restrictions.

## Limits

Initial authenticated path challenges can reach an eligible destination
that does not belong to the authenticated peer. An on-link address and
an authenticated record do not establish ownership of that address.
An attacker with a valid peer credential may elicit bounded initial
traffic to eligible local destinations or ports on its verified public
IP. Per-attempt, destination, UID and process quotas bound admission;
they do not prove ownership or eliminate all initial traffic. The rate
limits measure queue admissions, including failed submissions. Socket
scheduling can bunch already admitted datagrams; the bounded output
queue also limits that backlog. Route checks describe the current
operating system routing context, not an atomic reservation of the
network until the datagram is sent.

Consent prevents continued application transmission after loss of
return reachability, with at most the remaining 15-second lease before
expiry. A packet already submitted to the OS cannot be recalled.
These controls do not defend against a peer that can continuously
receive and correctly answer fresh challenges at the selected endpoint.

The index does not provide a relay, universal NAT traversal, application
identity certification or anonymous access protection for every service.
UDP may lose or reorder datagrams. TCP queues and protocol buffers
are bounded; resource failure can terminate an association. Delivery of
a final acknowledgment is subject to the underlying UDP path.

[Architecture](architecture.md) | [Lifecycle](lifecycle.md)
