# Build and distribution

Build REDP2P from its own project directory. The build produces a CLI,
a self-contained static library, a platform shared library and the
public header for each selected target.

## Requirements

Use Git, GNU Make, CMake 3.19 or later for dependency resolution,
Ninja and the appropriate C compiler and archiver. Cross-builds require
the selected platform SDKs and toolchains. ZIP packaging requires
`zip`. Windows tests on Linux require Wine, winepath and the x86_64
MinGW toolchain. Native memory checks require Valgrind.

Runtime dependency for the prebuilt Linux x86_64 CLI and shared library:
glibc 2.38 or later.

## Native build

```sh
make deps
make
```

`make deps` synchronizes the exact Git revisions declared in
[manifest.json](../manifest.json). Ordinary builds also resolve and
compile the dependencies for the selected target.

Dependency repositories live at their declared project-relative paths
under `lib/kaisarcode/`. The resolver checks the origin and local changes
before selecting a detached revision. It does not upgrade to newer tags
automatically or overwrite unrelated local directories. Build
intermediates are stored under `.build/`.

On x86_64 Linux, verify the executable:

```sh
./bin/linux/x86_64/redp2p --version
```

## Targets

Build a specific target, for example:

```sh
make windows/x86_64
```

| Platform | Configured architectures |
| --- | --- |
| Linux | x86_64, i686, aarch64, armv7, armv7hf, riscv64, powerpc64le, mips, mipsel, mips64el, s390x, loongarch64 |
| Windows | x86_64, i686 |
| macOS | x86_64, aarch64 |
| iOS | aarch64 |
| iOS simulator (iossim) | aarch64, x86_64 |
| Android | aarch64, armv7 |

Linux uses the corresponding GCC cross-compilers and Windows uses
MinGW. Apple cross-builds use `OSXCROSS_ROOT` with the corresponding
compiler, archiver and SDK; `IPHONEOS_SDK`, `IPHONESIMULATOR_SDK`
and `IOS_DEPLOYMENT_TARGET` configure iOS builds. Android uses
`ANDROID_HOME`, `NDK_VERSION`, `NDK_BIN` and the NDK toolchain.
See [Makefile](../Makefile) for the exact tool names and defaults.

```sh
make all
```

This builds all configured targets and requires all their toolchains.
Cross-compilation does not itself execute the resulting software.

## Link an application

The static archive incorporates the required dependency objects.
Consumers do not need separate kclib archives or headers.
Use `libredp2p.h` and the artifact for the matching architecture.
For a Linux x86_64 application source named `app.c`:

```sh
cc -std=c11 -Isrc app.c bin/linux/x86_64/libredp2p.a -pthread -ldl -lm -o app
```

Other targets need their own system libraries. Some 32-bit Linux
targets also link `-latomic`. MinGW uses Winsock, crypt32, bcrypt,
advapi32, iphlpapi and the math library. Apple builds link Security
and CoreFoundation frameworks, SystemConfiguration for route checks on
Apple mobile SDKs, and the math library. Android uses
its system loader and math library. The target-specific link flags
are maintained in [Makefile](../Makefile).

Shared-library consumers use `libredp2p.so`, `libredp2p.dylib` or
`libredp2p.dll` as applicable. Windows also provides
`libredp2p.dll.a` for import linking. Place the shared library where
the operating system's loader can find it. The CLI links the
composed static archive and does not require a separate REDP2P DLL.

## Test

Build the required artifacts first:

```sh
make
make test
make windows/x86_64
make test wine
```

The Linux and Wine runners exercise the same contract cases, including
actual detached index, publisher and consumer processes, native and
externally terminated HTTPS, TCP and UDP application traffic, resource
bounds, callback lifetime, address reuse, local administration, orderly
shutdown and credential cleanup.
Tests use local fixtures and isolated Pact state; no external STUN
server is required. Both runners exercise entropy failure with their
configured test-only wrappers. Their HTTPS fixtures link a test-only
TLS wrapper that supplies an isolated root for local test servers
without changing hostname verification. The CLI integration uses a
fixture built from the same CLI source; production binaries never
include the wrapper or fixture trust root. Tests also check that
unmodified system trust rejects the fixture certificate and that
a mismatched hostname is rejected.

For Valgrind memory checks on the native build:

```sh
make
make test valgrind
```

This runs the same native test executable against the existing build
artifacts under Memcheck, preserving the standard test output. Valgrind
diagnostics are written to `.build/test/valgrind.log` and printed only
on failure. The default options enable full leak checks, all leak kinds,
origin tracking and a nonzero error exit code. Override `VALGRIND` or
`VALGRIND_FLAGS` as needed. By default, Memcheck instruments the test
runner, including its in-process library calls, rather than separately
executed CLI processes. Run Wine and Valgrind tests separately.

Both native and Wine test runners include the native JavaScript host adapter cases.
The JavaScript projection is distributed with the native library;
no separate JavaScript runtime or test target is required.

Run `kcs .` for project authoring standards when the
[KCS validator](https://gitlab.com/kaisarcode/kcs) is installed.

The test matrix does not certify every external NAT topology or execute
all cross-built targets. Validate the intended deployment separately.

## Package

After building, create a distribution for one target:

```sh
make dist linux/x86_64
```

Or package all existing target artifacts:

```sh
make dist all
```

The output is `dist/redp2p-PLATFORM-ARCH.zip`. Each archive contains a
`redp2p/` directory with the CLI, header and static and shared libraries,
the JavaScript ES module and native adapter header, plus the import
archive on Windows. Apple mobile targets package the
generated `redp2p.app` bundle; device installation requires the
appropriate platform signing and deployment setup. iOS supports
in-process library handles, not detached CLI startup.

Packaging uses existing artifacts and does not rebuild them. To remove
generated binaries and intermediates, including dependency build caches
under `.build/`, run `make clean`. Dependency source checkouts and
distribution archives remain. REDP2P does not reuse build caches inside
dependency checkouts.

[Documentation](readme.md)
