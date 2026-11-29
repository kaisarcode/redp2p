# Build and validation

## Dependencies

The project fetches its kclib dependencies into `lib/kaisarcode/` from their
own repositories on `master`. `make` clones only the libraries that are
missing; the directory is ignored by Git:

- `libb64`: Base64 helpers retained for the Pact dependency.
- `libhttp`: HTTP/1.1 parsing and building.
- `libkv`: in-memory registration, mailbox and replay state.
- `libnetl`: TCP for the index and UDP for peer transport.
- `libpact`: invitation, mutual trust and sealed records.
- `libpow`: HashWX proof of work.
- `librstrm`: ordered reliable stream over UDP datagrams.
- `libstun`: mapping, hole punching and datagram I/O.
- `libtls`: TLS sessions over caller-supplied transport.

`manifest.json` is the version and license authority. CMake reads the version
from it and injects `KC_REDP2P_VERSION` into the native library and CLI.

## Commands

```sh
make
make test
make windows/x86_64
make test wine
make all
```

`make` builds the native target and any dependency artifact it needs.
`make test` runs the existing test binary without rebuilding dependencies.
`make windows/x86_64` and `make windows/i686` build the supported Windows
targets. `make test wine` runs the same contract suite under Wine against the
existing `windows/x86_64` artifacts; it requires Wine, `winepath` and the MinGW
compiler. `make test-wine` remains a direct alias for that same run. `make all`
builds every configured target whose toolchain is installed.

Native artifacts are written to `bin/<target>/`. Dependency archives and shared
objects are copied to `.build/deps/<target>/`. These are generated locations and
are preserved between runs; `make clean` is not part of the supported workflow.

WASM is not configured. `libnetl` does not support that target, so no partial
JavaScript projection is published.

## Tests

`src/test.c` exercises the public contracts available without a STUN server:

- version and status descriptions;
- UID generation and rendezvous key derivation;
- HashWX issue, verification, replay rejection and domain separation;
- HTTPS publish, lookup, seats and mailbox signaling;
- implicit Pact bootstrap, confirmation binding and sealed records in both
    directions, using separate trust directories.

The test index uses a local self-signed certificate embedded in `src/index-identity.h`.
No external service is required.
