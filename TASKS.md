# Tasks

## Persistent identities and contract management

- [ ] Implement secure role-scoped metadata persistence using the pinned
    dependencies. Verify portable restore, bounded records, concurrent
    mutation, failed writes, unsafe paths, crash recovery and revocation
    reconciliation.
    - Private transactional snapshot backend and initial integration
        test implemented. Native and Wine validation pending.
    - Typed contract records, fault injection and Pact reconciliation
        remain pending before completing this task.
- [ ] Separate persistent index ownership and VIP reservations from active
    publication leases. Implement index-assigned ordinary IDs, atomic
    admission, durable confirmed enrollment, replay-safe resume and
    separate capacity. Test rejection of arbitrary names, collisions,
    entropy failure, VIP credentials, lost responses, concurrent owners,
    offline expiry and index restart.
- [ ] Implement persistent publisher contracts, explicit resume by
    address and immutable address queries for publisher and bridge
    handles. Test multiple identities, close, restart, lost lease,
    mapping changes, stale credentials and remote revocation.
- [ ] Persist consumer and publisher peer relationships independently of
    rendezvous and channels. Implement authenticated peer resume with
    fresh channel context. Test TCP and UDP, restart on either endpoint,
    concurrent peers, unilateral revocation, replay and trust mismatch.
- [ ] Implement local list and delete operations in each role, including
    running-index administration, local authorization, deterministic
    snapshots and coordinated deletion of active resources. Test offline
    and online listings, revocation, VIP reservation retention, role
    isolation, unknown IDs and cross-process concurrency.
- [ ] Integrate CLI syntax and readiness output, C ownership and errors,
    and the JavaScript host projection. Verify all three roles, short
    and long management options, exact address reuse, malformed syntax,
    public and VIP publication and independent endpoint traffic.
- [ ] Reconcile README, CLI, C API, JavaScript, examples, deployment,
    architecture, protocol, lifecycle, security and troubleshooting with
    the implemented contract. Verify examples against real artifacts.
- [ ] Run KCS and the complete cross-build, native, Wine, JavaScript,
    Wine JavaScript and distribution validation matrix. Record the
    tested revision and actual results.
