# TODO

## Persistent identities and contract management

- [ ] Assign ordinary IDs at the index, preserve Pact contracts across
    restarts, retain administrator-defined VIP reservations and provide
    uniform role-local list and delete operations. See [PLAN.md](PLAN.md)
    and [TASKS.md](TASKS.md).

## Optional external STUN

- [ ] Support peer-configured external STUN servers for publishers and
    consumers, allowing indexes to operate exclusively over HTTPS behind
    NAT, CGNAT or Cloudflare Tunnel without a public UDP listener.
    - Retain index-provided authenticated STUN as the default.
    - Discover external mappings using the actual peer transport socket.
    - Adapt activation and candidate validation to distinguish peer-reported
        mappings from index-verified mappings.
    - Preserve authenticated signaling, Pact-protected peer route validation,
        bounded resource usage and mapping refresh.
    - Cover mixed STUN configurations, mapping changes, failures and
        HTTPS-only index deployments in tests and documentation.
