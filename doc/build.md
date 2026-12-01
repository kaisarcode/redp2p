# Build and distribution

Build REDP2P from its own project directory. The build produces a CLI,
a self-contained static library, a platform shared library and the
public header for each selected target.

## Requirements

Use Git, GNU Make, CMake 3.19 or later for dependency resolution,
Ninja and the appropriate C compiler and archiver. Cross-builds require
the selected platform SDKs and toolchains. ZIP packaging requires
`zip`. Windows tests on Linux require Wine, winepath and the x86_64
MinGW toolchain.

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

## Linux x86_64 runtime baseline

The reviewed Linux x86_64 artifacts require glibc 2.38. Use 2.38 as the
provisional minimum for remediation validation; the supported minimum
is confirmed only after inspecting and executing the new artifacts.
The default Linux x86_64 GCC and its sysroot determine the runtime
requirements of the CLI, shared library and composed dependency archives.
Record the actual compiler version and sysroot for the validated build.

After building and packaging, inspect the actual distribution:

```sh
gcc -dumpfullversion
gcc -print-sysroot
unzip -t dist/redp2p-linux-x86_64.zip
stage=$(mktemp -d)
unzip -q dist/redp2p-linux-x86_64.zip -d "$stage"
readelf --version-info "$stage/redp2p/redp2p"
readelf --version-info "$stage/redp2p/libredp2p.so"
```

Check that neither references a GLIBC version later than 2.38. If either
does, rebuild all target objects and dependency archives with a compiler
and sysroot compatible with the selected minimum. Execute the extracted
CLI and a shared-library client on a glibc 2.38 runtime, and link and
execute a static-library client with the flags below. Verify that the ZIP
contains the inspected CLI, libraries and public headers. Record the
runtime and build inputs in the remediation validation record.

On the minimum runtime, in the extracted `redp2p` directory, build
and execute a minimal client against each packaged library:

```sh
getconf GNU_LIBC_VERSION
./redp2p --version
cat > smoke.c <<'EOF'
#include "libredp2p.h"
#include <stdio.h>

int main(void) {
    puts(kc_redp2p_version());
    return 0;
}
EOF
cc -std=c11 smoke.c ./libredp2p.a -pthread -ldl -lm -o smoke-static
cc -std=c11 smoke.c -L. -lredp2p -o smoke-shared
./smoke-static
LD_LIBRARY_PATH=. ./smoke-shared
```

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
and CoreFoundation frameworks and the math library. Android uses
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
actual independent index, publisher and consumer processes, native and
externally terminated HTTPS, TCP and UDP application traffic, resource
bounds, callback lifetime, orderly shutdown and credential cleanup.
Tests use local fixtures and isolated Pact state; no external STUN
server is required. Both runners exercise entropy failure with their
configured test-only wrappers. Their HTTPS fixtures link a test-only
TLS wrapper that supplies an isolated root for local test servers
without changing hostname verification. The CLI integration uses a
fixture built from the same CLI source; production binaries never
include the wrapper or fixture trust root. Tests also check that
unmodified system trust rejects the fixture certificate and that
a mismatched hostname is rejected.

The JavaScript projection and native adapter have additional integration
tests. With Node.js installed:

```sh
make test js
make test wine js
```

These run the same JavaScript module against the native and Wine test
host, respectively. The Node runtime is a test-only dependency.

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
appropriate platform signing and deployment setup.

Packaging uses existing artifacts and does not rebuild them. To remove
generated binaries and intermediates, run `make clean`; dependency
repositories and distribution archives remain.

[Documentation](readme.md)
