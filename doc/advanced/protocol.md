# Internal protocol

This is a maintainer reference for the native REDP2P implementation.
It describes private binary formats and validation rules used by the
current C library. These formats are not a public interoperability
specification or a commitment to wire compatibility between releases.
Use the [C API](../api.md) or [CLI](../cli.md) to integrate REDP2P.

## Index signaling envelope

All operations use HTTP/1.1 POST requests to `/v1/<operation>`, with bodies
built by `kc_http_request` and responses by `kc_http_response`. One incremental
`kc_http_parser_t` and, for native HTTPS, one `kc_tls_t` session serve each TCP
connection.

The envelope is exactly 12 octets before the payload. It is implemented by
[protocol.c](../../src/protocol.c) and [protocol.h](../../src/protocol.h):

| Offset | Size | Field | Exact rule |
| --- | --- | --- | --- |
| 0 | 1 | version | Must be 1. |
| 1 | 1 | operation | One of the identifiers below. |
| 2 | 1 | flags | Request: bit 0 is `CONTROL`, bits 1-7 zero. Response: zero. |
| 3 | 1 | status | Request: 0 (`NONE`). Response: one of the status identifiers below. |
| 4 | 4 | sequence | Unsigned 32-bit big-endian; echoed in the response. |
| 8 | 4 | payload length | Unsigned 32-bit big-endian. |
| 12 | n | payload | Exactly the declared number of octets. |

The complete message is at most 65536 octets, so the payload is at most 65524
octets. The decoder rejects a short header, an unknown version, an unknown
operation, an undefined status, invalid flags, a declared length above the
payload bound, an arithmetic overflow, any truncation and any trailing octet.

| Operation | Identifier |
| --- | --- |
| challenge | 1 |
| register | 2 |
| lookup | 3 |
| list | 4 |
| heartbeat | 5 |
| punch_req | 6 |
| punch_poll | 7 |
| signaling | 8 |
| deregister | 9 |
| stun_challenge | 10 |
| stun_authorize | 11 |
| activate | 12 |

| Wire status | Public status | Wire status | Public status |
| --- | --- | --- | --- |
| 1 | OK | 9 | EPROTO |
| 2 | NOT_FOUND | 10 | EBUSY |
| 3 | EINVAL | 11 | ECLOSED |
| 4 | ENOMEM | 12 | EEXIST |
| 5 | EAUTH | 13 | ECANCELED |
| 6 | EFULL | 14 | EVERIFY |
| 7 | ETIMEOUT | 15 | ETOOBIG |
| 8 | ENET | | |

A payload is zero or more fields, at most 64. Each field has a nonzero one-octet
identifier, a one-octet type, a two-octet big-endian value length and exactly
that many value octets. Types 1-4 are unsigned integers of 1, 2, 4 and 8
octets in big-endian order with matching declared lengths; type 5 is an opaque
byte string of 0-65535 octets. Unknown types, zero identifiers, fixed-length
mismatches, truncation and extra octets are rejected. Operation handlers
validate field order and semantics; the codec only enforces these structural
bounds. `kc_pow_size` and `kc_pact_size` determine complete opaque entities
before verification or decryption.

| Operation | Payload and effect |
| --- | --- |
| challenge | Requested operation and context; returns one opaque libpow challenge bound in index state. |
| register | Registration intent, PoW solution and admission data; atomically checks policy and ID availability and starts enrollment. |
| lookup | Publication ID; returns only a live public descriptor and candidates. |
| list | No payload; returns live public IDs only. |
| heartbeat | Sealed control frame with updated candidates; renews the lease and returns its duration as an unsigned 32-bit big-endian millisecond value inside the authenticated response. |
| punch_req | Publication ID and new connection ID; admits one bounded pending slot. |
| punch_poll | Sealed control frame; fetches the publisher's pending work or issues its watch ticket. |
| signaling | Connection ID and enrollment or candidate record; one-use exchange scoped to that connection. |
| deregister | Sealed control frame; retires the active grant and dependent transient state, retaining durable publisher ownership. |
| stun_challenge | Sealed control frame; returns a grant-bound HashWX challenge. |
| stun_authorize | Sealed control frame; consumes proof and issues or renews STUN credentials. |
| activate | Sealed control frame; verifies mapping evidence and activates the grant with validated candidates. |

Payload fields are validated before allocation: IDs follow the 1..63
alphanumeric grammar, candidates use the registration codec, connection IDs
are at most 63 characters and opaque blobs are capped by the request bound.
Default limits preserve the native scale: a 65536-octet request including the
envelope, 8 candidates, 4096 pending requests globally, 32 per publisher and 4
items per poll. Proof effort is an expected nonce-attempt count passed to libpow without
bit conversion. Zero registration effort disables registration challenges
only. HTTP status carries the
transport-level outcome; the body status field carries the public REDP2P
status.

## HTTP framing and request fields

The index listener accepts one bounded HTTP/1.1 request per TCP connection,
rejects conflicting, chunked, oversized and truncated framing, and closes the
connection after the response unless it upgrades to WebSocket. Native TLS is inserted between libnetl and
libhttp only when a certificate and private key are configured. A listener with
an `https://` public URL and no native TLS terminates externally forwarded
HTTPS: `X-Forwarded-Proto: https` is required for protected operations and
`X-Forwarded-For` is used only when the socket peer is a configured trusted
proxy. A native TLS peer remains protected even when its address is also a
configured proxy and it sends no forwarded headers. Everything else uses the
socket peer address for source accounting and is unprotected unless it is a
verified native TLS session.

The core request fields are listed below. Private STUN and activation
fields are defined in the corresponding sections of this document.

| Operation | Request fields | Reply |
| --- | --- | --- |
| challenge | 1 operation ID, 2 registration intent | One opaque challenge entity. |
| register | 1 intent, 2 password, 3 challenge entity, 4 proof | 1 remote Pact UID, 2 one-use invitation, 3 canonical assigned or reserved ID. |
| register confirmation | 5 remote UID, 6 local UID, 7 confirmation, 8 bind proof | Status only. |
| register resume challenge | 9 inactive intent, 10 sender UID, 11 recipient UID | 1 fresh 32-byte session challenge. |
| register resume proof | Same fields, plus 12 sealed session-bound intent | 1 sealed session-bound acknowledgment containing ASCII resume. |
| punch_req | 1 publication ID, 2 connection ID | Remote Pact UID and one-use invitation. |
| punch_req confirmation | 5 remote UID, 6 local UID, 7 confirmation, 8 bind proof | Status only. |
| lookup | 1 publication ID | One live registration intent. |
| list | none | Length-prefixed live publication IDs. |
| control (heartbeat, punch_poll, signaling, deregister) | 1 sender UID, 2 recipient UID, 3 connection ID, 4 sealed control record | One sealed control record. |

Initial ordinary registration uses a six-octet intent with zero ID
length and zero candidates. The index assigns an unbiased lowercase
Base36 ID of length eight. An explicit new ID must be an available
reserved VIP. Confirmation persists ownership separately from the
grant. Resume checks the saved UID pair and exact inactive intent;
it does not create a replacement identity. The resume proof uses
register correlation 5 after the challenge at correlation 4.

The bind proof is an authenticated control record with field id `8`, payload
`bind`, request sequence and operation context. It is consumed before a grant
becomes locally bound. A control record binds the request and response contexts as described
in the control record section. Exact retries return the cached sealed response;
a stale sequence, repeated nonce or altered context is rejected.

## Publisher notifications

A publisher with an eligible active grant requests a ticket with a
sealed `punch_poll` body containing the single byte `1`. It opens
`GET /v1/watch` on the HTTPS listener with a WebSocket upgrade and
`Authorization: Bearer <ticket>`. The ticket expires after 15 seconds
and is consumed on accepted upgrade. The index allows one watch per
publisher identity.

A notice indicates pending work may be available. It carries no
publication payload or rendezvous record. The publisher checks for
pending work when the watch opens and again on notice, using the
ordinary sealed `punch_poll` request with an empty body. This operation
also remains available to older polling publishers.

## Rendezvous mailboxes

Signaling uses a one-byte record prefix followed by the opaque message: type
`1` posts into the target's mailbox, type `2` takes one message, and type `3`
closes the scoped connection. Each participant has one bounded mailbox per
connection, so neither side can read or replace the other's pending record.

Native defaults are a 120-second lease, 30-second pending and replay lifetime,
60-second challenge lifetime, at most eight outstanding challenges per source
and 256 globally, four pending results per poll, 32 consumers per publisher,
4096 pending requests globally, and a 64-entry, 65536-byte replay cache with
4096 bytes per response. Plain HTTP rejects credential-bearing operations with
`KC_REDP2P_EAUTH` before modifying state.

## Sealed control records

The actual layout is implemented in [control.c](../../src/control.c).
The outer request fields are four byte-string fields in order: sender
UID, recipient UID, connection ID and sealed entity. A publication
control request uses an empty connection ID unless operating on a
specific scoped connection. The receiver resolves the publication
from the authenticated grant. The response carries one byte-string
field containing the sealed entity.

The canonical plaintext consists of these consecutive fields:

| Field | Size |
| --- | --- |
| ASCII domain REDP2P-CTRL-v1 or REDP2P-CTRL-v2 | 14 octets |
| Operation | 1 octet |
| Direction (1 request, 2 response) | 1 octet |
| Wire status (0 request) | 1 octet |
| Transport correlation | 4 octets, big-endian |
| Sender UID | 36 octets |
| Recipient UID | 36 octets |
| Publication length and ID | 1 octet length, then ID |
| Connection length and ID | 1 octet length, then ID |
| Resume session | 32 octets, present only in v2 records. |
| Control sequence | 8 octets, big-endian, nonzero |
| Nonce | 8 octets, big-endian |
| Payload length | 4 octets, big-endian |
| Payload | Declared length |

Newly enrolled grants use v1; resumed grants use v2 with the fresh
session bytes after the connection ID. The receiver validates the
complete opaque Pact entity and exact plaintext context. Responses reverse the UIDs and bind the original
sequence and nonce. The index scopes replay state to the grant and
requires a fresh sequence for new operations. Exact retries are
correlated with cached requests and sealed responses. The cache has
64 entries and a total request/response byte bound of 65536; entries
expire and are subject to current grant eligibility.

## Private STUN control fields

Operations stun_challenge (10), stun_authorize (11) and activate (12)
require CONTROL, a confirmed grant and protected HTTPS. The outer fields
remain sender UID, recipient UID, connection ID and sealed record. A
publisher uses an empty connection ID; a consumer uses its own ID.
The existing sealed response envelope and status values remain unchanged.
Inner bodies use the existing field codec in exactly the listed order.
Integers are big-endian. Reject unknown, duplicate, missing, out-of-order
or trailing fields and invalid types or lengths. Non-success responses
have empty inner bodies.

| Operation | Request inner fields | Success response inner fields |
| --- | --- | --- |
| stun_challenge | 1 U8 purpose (1 issue, 2 renew) | 1 U64 generation, 2 bytes opaque challenge, 3 U32 remaining milliseconds |
| stun_authorize | 1 U8 purpose, 2 U64 generation, 3 bytes opaque challenge, 4 bytes opaque proof | 1 U64 generation, 2 bytes username, 3 bytes key, 4 bytes host, 5 U16 port, 6 U32 remaining milliseconds |
| activate | 1 U64 generation, 2 bytes registration snapshot | 1 U32 remaining grant milliseconds |

Generation begins at 1 and increments on successful authorization, never
wrapping. Issue requires no previous credential; renewal requires a
previous issued generation, even if expired, while the grant remains live.
Bind the challenge to the grant, purpose and next generation. At most one
outstanding challenge per grant; a new challenge replaces the previous
one. Exact retries reuse the original result. Verify exact opaque entity
lengths with kc_pow_size; challenge and proof are each bounded to 512
octets. Require KC_POW_BACKEND_HASHWX and a byte-identical stored challenge.
Verify with kc_pow_verify and consume once at successful authorization.

Use 16 OS-random octets encoded as 32 lowercase hexadecimal ASCII
characters for USERNAME, without a terminator on the wire. Generate an
independent 32-octet binary key for short-term KC_STUN_HMAC_SHA256.
Resolve username uniqueness globally across live credentials; fail closed
on collision or entropy failure. No realm, nonce negotiation or SHA1
fallback. Advertised host is 1-255 ASCII octets, a DNS hostname or
unbracketed numeric IPv4/IPv6 address without scheme, path, zone or NUL.
Port is 1-65535. Resolve before Binding; verify the exact selected numeric
response source endpoint.

The existing registration intent encoding remains. Initial registration
carries zero candidates and the actual nonzero local UDP port. Activation
requires a valid snapshot with reserved ID and mode and exactly one
reflexive candidate matching current Binding evidence. Host candidates
retain existing destination and duplicate validation. Consumer snapshots
use the target publication ID and mode. Empty or mismatched snapshots
cannot activate. Initial confirmation, heartbeat and sealed punch_req
cannot perform initial activation; only activate can. Signaling candidate
snapshots must agree with the activated reflexive endpoint and role.

## Registration intent encoding

A registration snapshot describes routing information as an exact
binary message. The inactive intent codec also accepts the six-octet
empty-ID form for ordinary registration.
The six initial octets contain version (1), mode (TCP 1 or UDP 2 in
bits 0-6; bit 7 announces required shared-secret authentication), UDP port
(two octets, big-endian), ID length and candidate count. The ID consists of
1 to 63 ASCII letters or digits. Publication IDs use canonical lowercase
ASCII; incoming mixed-case IDs are normalized. Connection identifiers retain
their exact spelling. Up to eight candidates follow in probe
order. Each contains kind (host 1 or server-reflexive 2), family (4 or 6),
nonzero big-endian UDP port and four or sixteen network-order address bytes.

The decoder rejects duplicate destinations, trailing bytes, loopback,
unspecified, IPv4 multicast and class E, IPv6 multicast, IPv4-compatible
and mapped IPv6, and IPv6 link-local addresses lacking a scope. Use native
IPv4 encoding for an IPv4 candidate. Private LAN unicast addresses are valid.
An index-observed candidate can only be derived locally from trusted source
information. The declared UDP port and the source of a TCP request alone
do not establish reachability. This message identifies an intent only.
Admission, possession of the control credential and publication creation
require additional authenticated operations.

## Candidate signaling

A candidate snapshot is a signaling record of type 1 (one octet), followed
by the exact registration intent above. Its ID denotes the target
publication for either sender, and its mode must match the selected
publication mode. The port and candidate records describe the sender's
own bound UDP transport. Both participants can post a snapshot to the
other participant's scoped mailbox. The receiver checks the type, length,
publication, mode and candidate validity before accepting the snapshot.
The consumer respects its pending rendezvous deadline.

UDP sources observed locally are not encoded as advertised candidates.
Only a successfully authenticated and answered path challenge can add
source evidence to an existing enrolled pending slot. The slot retains
up to eight distinct eligible observed endpoints. A protected response
must match a live outstanding challenge at the exact source address and
port before that source becomes the selected route. The protected peer
record header below is the only peer datagram framing. Before Pact
enrollment completes, the session does not transmit or accept peer
datagrams.

## Confirmation binding

The index passes the remote Pact UID assigned to the selected grant to
`kc_pact_confirm(trust, uid, confirmation)`. The scoped API verifies the
expected UID under its store lock before mutating a relationship.
Mismatches are rejected without consuming either invitation. The index
then authenticates the existing publication and connection bind proof.
Peer enrollment uses the same scoped confirmation operation.

### Peer join ownership

Peer enrollment requires a join that creates a fresh local relationship.
The pinned libpact release rejects occupied UIDs under the store
lock without allocating outputs or modifying the existing relationship.
The caller retains the first confirmation for signaling retries.
REDP2P owns invitation expiry and abandoned enrollment cleanup.
The private enrollment exchange is described below.

## Peer enrollment exchange

After both candidate snapshots are consumed, the owner initializes one
enrollment per authorized pending connection. The publisher sends a
fresh challenge; the consumer requests first enrollment or proves
its saved relationship. The signaling header contains the type byte, one
publication-length byte, the publication identifier, and the exact 32
lowercase hexadecimal connection bytes.

- Type 2: invited endpoint UID (36 bytes) followed by the opaque code.
- Type 3: inviter UID (36 bytes), two-byte big-endian confirmation length,
    opaque confirmation and Pact-sealed confirmation proof. In public mode
    the proof is followed by the 48-byte consumer Noise message.
- Type 4: Pact-sealed acknowledgment proof, followed by the 48-byte
    publisher Noise response in public mode.
- Type 5: fresh 16-byte publisher challenge and one version/policy
    octet. Its high six bits encode version 2, bit one offers shared TCP
    flows, and bit zero requires CPace.
- Type 6: first-use request containing one capability-selection octet.
- Type 7: capability-selection octet, sender UID (36 bytes), recipient
    UID (36 bytes), sealed resume proof and, in public mode, the 48-byte
    consumer Noise message.
- Type 8: CPace initiator public share (32 bytes).
- Type 9: CPace responder share (32 bytes) and confirmation (64 bytes).
- Type 10: CPace initiator confirmation (64 bytes) and the 48-byte
    consumer Noise message.
- Type 11: Pact-sealed acknowledgment after successful PAKE followed by
    the 48-byte publisher Noise response.
- Type 14: consumer session-key confirmation (24 bytes).

The sealed proof contains the ASCII domain REDP2P-ENROLL-v2, the same
canonical signaling header, 16-byte challenge context, sender UID
and recipient UID. The publisher
confirms against the remote UID it owns, validates the confirmation proof,
then seals the acknowledgment for that remote UID. The consumer verifies
the acknowledgment before initiating the next exchange. Resume authenticates
an exact retained relationship and returns the same type 4 acknowledgment.
Invalid retained trust fails rather than initiating replacement enrollment.
Exact framing, kind and context are checked before processing opaque Pact
values. No private Pact encoding is inspected.

In public mode, type 4 completes durable trust authentication. In protected mode,
both endpoints must require PAKE. The consumer rejects a missing or
unexpected protected-mode marker. The type 3 or 7 request and type 4
acknowledgment are retained exactly as sent and received, including their
headers and authenticated ciphertexts. The CPace context is the
NUL-terminated ASCII domain REDP2P-PAKE-v1, the NUL-terminated canonical
index authority, and those two records in order, each prefixed by its
two-byte big-endian length. The session identifier is the fresh 16-byte
publisher challenge. The consumer initiates PAKE; the publisher responds.
Binding the exact Pact ciphertexts prevents an intermediary from simply
relaying PAKE between different Pact relationships, even with copied UIDs.

Fresh protected trust stays in the authenticating metadata phase until
local CPace verification promotes it. Unverified trust cannot resume.
The publisher commits after verifying type 10 and sends type 11. A
protected peer repeats CPace on resume. The first 32 bytes of the
confirmed CPace output are used only as the Noise PSK, not as a traffic
key. Both sides wipe the output after supplying it to Pact.

The endpoints run Noise KK in public mode and Noise KKpsk2 in protected
mode. The handshake messages share the durable trust confirmation or
resume exchange instead of adding separate signaling requests. Verify
the Pact proof and, where required, CPace confirmation before accepting
the Noise messages. The binding includes the version,
protection policy, offered and selected sharing capability, publication,
new connection ID, fresh publisher challenge, index authority and both
ordered Pact identities. The
consumer initiates; the publisher responds. The key-confirmation record
authenticates the empty payload with its signaling header as associated
data. No direct path check or application data is enabled before the
session exchange. An incompatible version is rejected; there is no
fallback to individual peer records.

The caller supplies the original monotonic pending deadline; enrollment
caps it at 30 seconds from opening and never extends it. Check before
and after mailbox operations, including before processing received data.
Mailbox pressure retains the original outgoing record. During a mapping
rotation on a previously active grant with a fresh credential, authenticated
participants receive a retry status without posting or consuming mail.
The original deadline still applies. Transport errors,
malformed or unauthenticated records and expiry terminate the attempt,
wipe buffered messages and revoke abandoned unconfirmed credentials.
Confirmed or uncertain confirmed trust is retained across channel
close. The owner separately retires the transient rendezvous grant.
Local role deletion revokes saved peer trust.
Credential readiness precedes all direct peer UDP traffic.
The [connectivity guide](connectivity.md) describes those checks.

## Authenticated peer records

The version 2 record contains the bytes 0x81, 0x52 and version 2, the
16-byte binary connection ID, one record type byte, an eight-byte
big-endian packet number, the ciphertext and a 16-byte authentication
tag. Only the UDP datagram boundary determines payload length. The
20-byte header is authenticated as associated data. It locates an
enrolled session but never authorizes a route.

- Type 1: payload (UDP datagram or reliable stream transport segment).
- Type 2: path establishment or consent challenge, exactly 16 bytes.
- Type 3: matching path response, exactly 16 bytes.
- Type 4: close, no payload.
- Type 5: open an independent reliable flow (four-byte big-endian ID).
- Type 6: accept that flow (four-byte ID).
- Type 7: reliable transport datagram prefixed by its four-byte flow ID.
- Type 8: abort that flow (four-byte ID).

Flow records require a verified route and authenticated negotiation of
the shared TCP bridge mode. The consumer allocates nonzero increasing
IDs; the publisher remembers the recent admitted or rejected IDs.
A repeated open for a live flow returns its prior admission, not a
second local socket. A retired ID never opens another flow. Opening is
retried within the original local admission deadline. Stream data is
not delivered to the consumer until acceptance. Each stream preserves
its own credit, ordering and two EOF directions. A flow abort does not
close the link. Loss of the link invalidates all borrowed streams.
Bounded idle links are discarded without weakening consent checks.

A valid response consumes its matching outstanding challenge and starts
a 15-second consent lease. Subsequent renewal uses the same record
types and exact selected endpoint, with a fresh token every attempt.
The renewal interval is five seconds and a challenge expires after
one second or at lease expiry, whichever occurs first. A response
after expiration cannot revive a route. Both establishment and renewal
control carry local output deadlines capped by their respective attempt
or consent deadline and the one-second check lifetime. These deadlines
are not transmitted in the wire record. No additional wire fields or
public timeout settings are introduced.

The maximum record payload is 65000 bytes and the complete datagram
cannot exceed 65507 bytes. Before route verification, only protected
path control is admitted and the datagram limit is 1024 bytes. Each
session direction uses independent traffic keys and a monotonically
increasing packet number starting at zero. A 65536-record replay window
accepts unseen out-of-order records. An invalid authentication tag
does not advance freshness state. Noise REKEY advances the traffic key
every 1048576 packet numbers without resetting the number. The receiver
retains the preceding key only while its records can still be fresh.
Exhausted counters never wrap. Retransmitted transport segments receive
fresh packet numbers.

Reliable TCP streams subtract the fixed 44-byte authenticated envelope
from 1232 bytes of UDP payload, leaving 1188 bytes for a transport
datagram at the IPv6 minimum MTU, or 1184 bytes after a shared flow ID.
This avoids fragmentation on ordinary
IPv4 and IPv6 paths.
Application UDP datagram limits and boundaries remain unchanged.

The shared UDP transport queues at most 256 received datagrams and 1 MiB
of allocated datagram storage per socket. Storage is allocated according to
actual datagram size. The owner processes at most 128 datagrams per service
call. Saturation drops new datagrams rather than growing the queue without
bound; reliable streams recover through their transport retransmissions.

TCP bridges reserve bounded byte queues and propagate read credit from the
local TCP socket to the reliable stream and from that stream to the local
destination. Local socket reads stop when outgoing capacity is exhausted.
Reliable delivery stops when downstream receive credit is exhausted, so KCP
retains remaining records in its bounded receive window. Capacity is restored
only after the next layer accepts bytes. Byte queues preserve ordered data
independently of callback boundaries. Saturated UDP output may discard
datagrams for reliable retransmission. EOF and channel cleanup remain ordered;
a canceled rendezvous does not close an independent consumer listener. Only
explicit shared-secret confirmation failure is fatal to that listener.

The ready peer retains a borrowed trust context independently of its
index grant; the owner can retire the index rendezvous while retaining
the peer credential. Closing a channel releases its transient context
and retains confirmed durable trust.
The record codec does not itself authenticate the source address, generate
path challenge tokens, or authorize application traffic. The runtime must
apply those checks before delivering any payload or transport control.

Local management is not part of this wire protocol. Private local
coordination files and locks implement list, close and delete; no
remote administrative operation is added to the route table.

The public C API and the runtime own message and channel semantics.
For operational and security details see [connectivity](connectivity.md),
[lifecycle](lifecycle.md) and [security](security.md).
