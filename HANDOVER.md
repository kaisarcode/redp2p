# Handover

## Current checkpoint

Branch: slave.

Source baseline: `5e481c7b1a0c3be4ba7668d9b3fe023ab7fbb1b2`.

The persistent identity and uniform role management contract is specified
in [PLAN.md](PLAN.md). [TASKS.md](TASKS.md) records implementation and
acceptance conditions. This checkpoint contains planning documentation
only. The source, build manifest, dependencies and released CLI
reference are unchanged. No new tests have run.

## Existing implementation

The index currently stores active grants in memory and revokes Pact
credentials when grants expire or are removed. The publisher currently
requests a caller-selected publication ID and enrolls on open.
Peer relationships are scoped to individual channels. The current CLI
prints port=N for all three roles. Existing role-specific Pact stores
use libpact v1.2.0. The pinned libkv v1.0.1 supports bounded in-memory
metadata and portable serialization.

## Next increment

Implement secure role-scoped durable metadata storage as specified by
the first task. Review the existing store resolution and platform
behavior before choosing filesystem mechanics. Keep the current
public behavior intact until the corresponding identity and runtime
contract is implemented. Do not change independent dependencies,
release metadata or tags without separate authorization.

## Validation

The plan was reviewed against current CLI, lifecycle, public header,
index grant removal, and the pinned Pact and KV public APIs. The
actual KCS validator and all implementation tests remain pending.

Use the existing local checkout and validation commands:

```sh
git pull --ff-only origin slave
kcs . && make all && make test && make test wine && make test js && make test wine js && make dist all
```
