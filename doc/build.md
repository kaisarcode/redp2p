# Build contract

The native build produces the REDP2P library, CLI and contract tests.

## Source conventions

Follow the current [Kaiman project](https://gitlab.com/kaisarcode/kaiman.c)
and [KaisarCode Standards](https://gitlab.com/kaisarcode/kcs).

Keep the public library header and implementation in `src/libredp2p.h`
and `src/libredp2p.c`, the CLI in `src/redp2p.c`, and tests in
`src/test.c`. Add responsibility-specific source files only as needed,
using short lowercase names. Keep the CLI as a consumer of the library API.

## Dependencies

Compose the independent kclibs through their public contracts. Fetch them
from their own repositories under `lib/kaisarcode/`. The manifest
declares the exact direct dependencies and revisions.
Use `make deps` to synchronize them explicitly.

Use libtls for verified HTTPS clients and optional native index TLS.
External TLS termination must work without index-side certificates.
Enabled proof of work requires the HashWX backend of libpow; REDP2P
never falls back to SHA-256.

Do not change upstream dependencies to accommodate REDP2P, reproduce their
internal implementations or depend on their private representations.

## Artifacts

The build contract remains:

- `make` builds the native target.
- `make all` builds configured targets.
- `make <platform>/<architecture>` builds one target.
- `make test` tests existing native artifacts.
- `make test wine` tests existing Windows artifacts through Wine.
- `make dist all` packages the configured target artifacts.

The Linux and Wine runners exercise the same 67 cases, including
independent CLI processes with local TLS identity files and isolated
Pact state. They cover TCP with native HTTPS and UDP with external
HTTPS termination, verify exact application traffic, orderly process
shutdown and resource cleanup. Both runners close a private standard
input pipe with the CLI's `--exit-on-eof` option and require successful
process exit. Neither runner requires an external STUN server.

Use Make, CMake and Ninja. Keep the version in `manifest.json`.
Place build intermediates under `.build/` and artifacts under
`bin/<platform>/<architecture>/`.

Publish a self-contained static library and platform shared library
(`libredp2p.a`, `libredp2p.so`, `libredp2p.dylib` or
`libredp2p.dll`, as applicable), incorporating the required dependency
objects. Link the CLI statically against the composed library. Consumers
must not need separate kclib archives, shared libraries or source trees.
Platform system libraries remain permitted.

## Validation

The final refactor checkpoint at `8a174c96` was validated locally by the
maintainer: KCS, all configured builds, 67 native tests, 67 Wine tests
and distribution packaging passed. The completed task record is retained
in [Git history](https://gitlab.com/kaisarcode/redp2p/-/blob/e8cec1638cd1d6b086447eb13deb6d890e9dd9a0/TASKS.md).
These tests do not establish interoperability across every external NAT
configuration.
