# libmpq

[![CI](https://github.com/mbroemme/libmpq/actions/workflows/ci.yml/badge.svg)](https://github.com/mbroemme/libmpq/actions/workflows/ci.yml)
[![Coverage](https://mbroemme.github.io/libmpq/coverage.svg)](https://mbroemme.github.io/libmpq/)
[![GitHub
release](https://img.shields.io/github/release/mbroemme/libmpq?style=flat&label=release&cacheSeconds=21600)](https://github.com/mbroemme/libmpq/releases)
[![GitHub
issues](https://img.shields.io/github/issues/mbroemme/libmpq?style=flat&label=issues&cacheSeconds=21600)](https://github.com/mbroemme/libmpq/issues)
[![GitHub
forks](https://img.shields.io/github/forks/mbroemme/libmpq?style=flat&label=forks&cacheSeconds=21600)](https://github.com/mbroemme/libmpq/network/members)
[![GitHub
stars](https://img.shields.io/github/stars/mbroemme/libmpq?style=flat&label=stars&cacheSeconds=21600)](https://github.com/mbroemme/libmpq/stargazers)
[![License:
LGPL-2.1-or-later](https://img.shields.io/badge/license-LGPL--2.1--or--later-blue.svg)](COPYING.LESSER)
[![GitHub
downloads](https://img.shields.io/github/downloads/mbroemme/libmpq/total?style=flat&label=downloads&cacheSeconds=21600)](https://github.com/mbroemme/libmpq/releases)

A portable, open-source C library for reading, creating, modifying, and
extracting Blizzard MPQ (MoPaQ) archives.

libmpq supports MPQ v1-v4, MPQE wrapping, compression, encryption,
decryption, archive signatures, and transactional modifications. It provides
a native C API and language bindings across multiple platforms.

## Overview

MPQ is a proprietary archive format created by Mike O'Brien in 1996. It is
used by Blizzard games including Diablo, Diablo II, StarCraft, Warcraft II:
Battle.net Edition, Warcraft III, and World of Warcraft.

libmpq reads, creates, and modifies MPQ v1-v4 archives, including
HET/BET extended tables, MPQE wrapping, compression, encryption, and
signatures. Its C API supports transactional add, replace, remove, and rename
operations and patch archive creation. Internal patch views apply ordered
multi-layer patch chains. Python, Java, and D bindings expose the public C
API.

[mpq-tools](https://github.com/mbroemme/mpq-tools) provides command-line
utilities for working with MPQ archives using libmpq.

## Features

* Read, inspect, and extract MPQ archives, including archives embedded at a
  non-zero file offset.
* Stream and seek within logical archive members without requiring a complete
  file buffer.
* Open MPQ and MPQE archives from filesystem paths or caller-provided
  random-access I/O callbacks.
* Create seekable archives with configurable capacity, sector size, optional
  listfiles and attributes, and encrypted file payloads.
* Add raw, single-unit, sectorized, and multi-sector files through streaming,
  memory-buffer, and filesystem-path APIs.
* Modify filesystem MPQs, embedded MPQ containers, and MPQE-wrapped
  archives transactionally with named-file add, replace, remove, and rename.
* Create MPQ or MPQE-wrapped replacement and deletion patch archives without
  changing the base MPQ; apply COPY/BSD0 multi-layer chains through internal
  patch views.
* Read and create MPQE-wrapped MPQ archives using a caller-supplied
  authentication code.
* Replace arbitrary fixed-size ranges within existing archive members,
  including encrypted and compressed files, through transactional updates.
* Read and write PKWARE implode, Huffman, zlib, bzip2, SPARSE, and mono or
  stereo WAVE ADPCM compression, plus LZMA and multi-compression payloads.
* Inspect archive, file, and block metadata, including names, sizes, flags,
  packed block sizes, compression methods, and stored attributes.
* Read and create attributes, including CRC32, MD5 and timestamps; generate
  and verify sector checksums and file integrity metadata.
* Detect, verify, and create weak MD5/RSA-512 internal signatures and strong
  SHA-1/RSA-2048 external signatures using caller-supplied keys. Both
  mechanisms are legacy compatibility features, not modern authenticity
  protection.
* Support little- and big-endian hosts through explicit little-endian MPQ
  serialization.
* Provide a stable C API with installed headers, API manual pages,
  `pkg-config` metadata, and `libmpq-config`.
* Provide optional Python 3.11+, D, and Java bindings.

See the [developer guide](DEVELOPER.md) for API examples, optional metadata,
checksum verification, archive signatures, and writer compression policies.

Security note: MPQE creation and updates use private plaintext staging files.
Cleanup is best effort; abnormal process or system termination may leave them
behind. See [transactional modification](DEVELOPER.md#transactional-modification)
for staging and publication details.

## Requirements

The native library requires a C compiler and development headers and libraries
for zlib, bzip2, and lzma. Build tools depend on the platform:

* Linux and BSD: a C99-capable compiler, GNU Autoconf, Automake, Libtool,
  and GNU Make on BSD.
* OmniOS and Oracle Solaris: GCC, GNU Autoconf, Automake, Libtool, and GNU Make.
* macOS: Xcode or the standalone Command Line Tools for Xcode, providing
  Apple Clang, the Apple linker, make, and the macOS SDK. Git checkouts also
  require GNU Autoconf, Automake, and GNU Libtool; the CI-tested setup obtains
  these build-generation tools through Homebrew.
* MinGW-w64: a C99-capable compiler, GNU Autoconf, Automake, and Libtool.
* Native MSVC: Visual Studio's C++ build tools, CMake 3.21 or newer, and vcpkg.

The Python, D, and Java bindings are maintained and distributed through their
native package ecosystems. They are included in source distributions but are
not installed by the native Autotools build.

The Java binding is built independently with Maven and requires JDK 22 or
newer. It uses the Foreign Function and Memory API, maps the stable public C
API, and uses an externally supplied native library. See the binding-specific
documentation below for build, test, and library-loading instructions.

## Building

Use Autotools for builds on Linux (glibc and musl), FreeBSD, OpenBSD,
NetBSD, OmniOS (illumos), Oracle Solaris, macOS (x86_64 and ARM64), and
Windows with MinGW-w64. CMake is exclusively for native Windows builds
with Microsoft MSVC (x64 and ARM64).
Linux release shared libraries use Libtool versioning and carry the SONAME
`libmpq.so.4`.

Linux i686 and ARMv7 hard-float source builds use glibc. See the
[ILP32 qualification and toolchain requirements](DEVELOPER.md#linux-ilp32-qualification).

### Unix (Autotools)

For build and install use the commands below. If `--prefix=/usr` is used, the
`make install` command must be run as root. It installs the native shared
library, public headers, the libmpq-config script, and manual pages. Language
bindings are built and installed separately with their native package managers.

```sh
./configure --prefix=/usr &&
make &&
make install
```

On FreeBSD, OpenBSD, NetBSD, OmniOS and Oracle Solaris, use GNU Make
(`gmake`) instead of `make` in these commands.

Use `./configure --prefix=DIR` to select a different installation prefix. Use
`./configure --help` to list the available configuration options. C99 is the
default language standard; callers may select another supported dialect through
`CFLAGS`, for example `CFLAGS="-std=c17"`.

Git checkouts require `sh autogen.sh` before `./configure`. Release source
archives already include the generated Autotools files, including `configure`,
so their users do not need to run `autogen.sh`.

#### Debian or Ubuntu

Install the build tools and compression-library development packages with:

```sh
sudo apt install build-essential autoconf automake libtool \
  zlib1g-dev libbz2-dev liblzma-dev
```

#### Fedora

Install the compiler, Autotools, and compression-library development packages
with:

```sh
sudo dnf install gcc make autoconf automake libtool \
  zlib-devel bzip2-devel xz-devel
```

#### openSUSE

Install the compiler, Autotools, and compression-library development packages
with:

```sh
sudo zypper install gcc make autoconf automake libtool \
  zlib-devel libbz2-devel liblzma-devel
```

#### Arch Linux

Install the base build tools and required libraries with:

```sh
sudo pacman -S --needed base-devel autoconf automake libtool \
  zlib bzip2 xz
```

#### FreeBSD

Install the Autotools packages and GNU Make with appropriate administrative
privileges. The compiler and compression libraries are in the base system:

```sh
pkg install autoconf automake libtool gmake
```

#### OpenBSD

Install Autotools, GNU Make, bzip2 and xz with appropriate administrative
privileges. Select the installed Autotools versions and package search paths:

```sh
pkg_add autoconf%2.72 automake%1.19 libtool gmake bzip2 xz
export AUTOCONF_VERSION=2.72
export AUTOMAKE_VERSION=1.19
export CPPFLAGS="-I/usr/local/include ${CPPFLAGS:-}"
export LDFLAGS="-L/usr/local/lib ${LDFLAGS:-}"
```

#### NetBSD

Install Autotools and GNU Make with appropriate administrative privileges.
The compiler and compression libraries are in the base system:

```sh
pkg_add autoconf automake libtool-base gmake
export PATH="/usr/pkg/bin:${PATH}"
```

#### OmniOS

Install GCC, system headers, compression libraries, Autotools and GNU Make
with appropriate administrative privileges. Prefer native utilities in the
build shell:

```sh
pkg install developer/gcc14 system/header \
    library/zlib compress/bzip2 compress/xz
pkg install developer/build/autoconf developer/build/automake \
    developer/build/libtool developer/build/gnu-make
export PATH="/usr/bin:/usr/gnu/bin:${PATH}"
```

#### Oracle Solaris

Install GCC, system headers, compression libraries, Autotools and GNU Make
with appropriate administrative privileges. Prefer native utilities in the
build shell:

```sh
pkg install developer/gcc-14 system/header \
    library/zlib compress/bzip2 compress/xz
pkg install developer/build/autoconf developer/build/automake \
    developer/build/libtool developer/build/gnu-make
export PATH="/usr/bin:/usr/gnu/bin:${PATH}"
```

The OmniOS and Oracle Solaris CI images already provide GCC and the
development files for zlib, bzip2 and liblzma (XZ).

### macOS (Apple toolchain with Autotools)

libmpq builds natively with Apple Clang, the Apple linker, the macOS SDK,
and the Apple-provided `/usr/bin/make`. GNU Autotools supplies the build frontend.
Use either full Xcode or the standalone Command Line Tools for Xcode. If you
do not need the Xcode IDE, install the standalone tools:

```sh
xcode-select --install
```

The supported SDK lacks the liblzma development headers. Install them through
Homebrew and add only their include directory, keeping system library linking:

```sh
brew install xz
export CPPFLAGS="-I$(brew --prefix xz)/include ${CPPFLAGS:-}"
```

Release source archives include the generated Autotools files and need no
Homebrew bootstrap tools. With the headers available, configure, build, test,
and optionally install:

```sh
./configure --prefix="${HOME}/.local"
/usr/bin/make -j"$(sysctl -n hw.ncpu)"
/usr/bin/make check
/usr/bin/make install
```

For a Git checkout, first install the GNU build-generation tools through
Homebrew and make GNU Libtool's commands available:

```sh
brew install autoconf automake libtool
export PATH="$(brew --prefix libtool)/libexec/gnubin:${PATH}"
```

Then bootstrap and build libmpq with the Apple toolchain:

```sh
sh autogen.sh
./configure --prefix="${HOME}/.local"
/usr/bin/make -j"$(sysctl -n hw.ncpu)"
/usr/bin/make check
/usr/bin/make install
```

Homebrew places the GNU Libtool commands in `libexec/gnubin` so they do not
conflict with Apple's `/usr/bin/libtool`. The `autogen.sh` script requires GNU
Libtool's `libtoolize` command.

CI also installs `pkg-config` through Homebrew to validate the native SDK
metadata and external consumers. It is not required by `autogen.sh` or the
normal source configuration.

The supported macOS CI configuration uses Homebrew's liblzma headers and links
zlib, bzip2, and liblzma from its macOS SDK/system environment. No Homebrew
library directory is added to the linker search path. The official macOS SDK
archives do not bundle private copies of these codec libraries.

### Windows

The native C library supports Microsoft MSVC x64 and ARM64 through CMake.
Regular CI runs the CTest suite on both architectures. Release packaging also
checks installed SDK consumers. Autotools remains the POSIX and MinGW-w64
build frontend, including native aarch64 via MSYS2 CLANGARM64.

Both Windows C SDKs provide `mpq.dll`. For Windows binding packages
and requirements, see the [Python](bindings/python/README.md),
[Java](bindings/java/README.md), and [D](bindings/d/README.md) guides.

#### MSVC (CMake)

Install CMake, Visual Studio's C++ build tools, and vcpkg. From a Developer
PowerShell, install the native dependencies and build (x64 example):

```powershell
vcpkg install zlib:x64-windows bzip2:x64-windows liblzma:x64-windows
cmake -S . -B build -A x64 -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

For a native ARM64 build, use an ARM64 developer environment, replace
`x64-windows` with `arm64-windows`, and use `-A ARM64`.

Consumers include `libmpq/mpq.h` and link the DLL import library or static
library, without special preprocessor definitions. Use `-DBUILD_SHARED_LIBS=OFF`
for a static CMake build. Static consumers also link the codec and Windows
system libraries.

#### MinGW-w64 (Autotools)

MinGW-w64 uses Autotools on native Windows runners for MINGW64 x86_64 and
CLANGARM64 aarch64. For example, in an MSYS2 MINGW64 shell:

```sh
sh autogen.sh
./configure --host=x86_64-w64-mingw32 --enable-shared --disable-static
make
make check
make install
```

For ARM64, use an MSYS2 CLANGARM64 shell on Windows ARM64. Install
`mingw-w64-clang-aarch64-clang`, `mingw-w64-clang-aarch64-llvm-tools`,
`mingw-w64-clang-aarch64-zlib`, `mingw-w64-clang-aarch64-bzip2`,
`mingw-w64-clang-aarch64-xz`, and `mingw-w64-clang-aarch64-pkgconf`, plus
`autoconf automake libtool make diffutils`. Use `CC=clang` and
`--host=aarch64-w64-mingw32`; compiler and binary tools must resolve from
`/clangarm64/bin`. This uses native Clang/LLVM, not a cross compiler.

Provide MinGW-built zlib, bzip2, and lzma libraries. For cross-builds, set the
include and library search paths for the target dependencies. Run the full
`make check` suite on Microsoft Windows.
For a static-only build use `--disable-shared --enable-static`; the generated
`libmpq-config --cflags --libs` supplies the include path and required libraries.

#### Filesystem behavior

Public filesystem paths are UTF-8 on Windows, converted to UTF-16 for native
filesystem calls. Both slash styles and absolute or relative paths are
accepted. Archive sources always use binary mode. Clone identity checks use
the opened file's volume and file ID.

MPQE creation retains the destination directory independently of cwd changes.
Windows temporary files use exclusive creation, system-generated randomness,
and non-inheritable handles. Plaintext has a protected owner-only ACL; encrypted
output inherits the destination directory's normal ACL. Publication replaces
the destination in one same-directory operation, only after finalization and
plaintext cleanup. Handled failures attempt cleanup; crashes can leave temps.

## Usage

Include `<libmpq/mpq.h>` and link against libmpq. With `pkg-config`, compile
an application using:

```sh
cc -std=c99 -Wall -Wextra mpq-example.c -o mpq-example \
  $(pkg-config --cflags --libs libmpq)
```

See the [native API example](DEVELOPER.md#native-api-example) for opening an
archive, reading a file, and handling errors. Installed API documentation is
available through `man 3 libmpq`.

## Native C SDK packages

Prebuilt native C SDKs are available from
[GitHub Releases](https://github.com/mbroemme/libmpq/releases) for Linux glibc
and musl (both x86_64 and aarch64), macOS arm64 and x86_64, Windows MSVC x64
and ARM64, and Windows MinGW-w64 x86_64 and aarch64 (MSYS2 CLANGARM64). Each
SDK includes public headers, a shared library, platform-appropriate import
libraries or development metadata, licenses, and documentation. The macOS SDKs
are relocatable, architecture-specific `.tar.gz` development archives, not
application installers.

BSD platforms, OmniOS and Oracle Solaris are supported through source
builds. No binary SDKs are published for BSD, illumos or Oracle Solaris.

Linux and macOS SDKs use their relevant system runtime and codec dependencies.
Windows SDK ZIPs bundle the required non-system runtime DLLs under `bin/`;
choose the MSVC or MinGW-w64 package to match your compiler. No special
libmpq consumer preprocessor define is required. See the
[SDK setup instructions](DEVELOPER.md#native-c-sdk-packages) and
[release package summary](RELEASING.md#release-package-summary).

## Bindings

Optional language bindings are distributed through their native ecosystems:

* [Python](bindings/python/README.md): Python 3.11+ ctypes bindings on
  [PyPI](https://pypi.org/project/libmpq/).
* [D](bindings/d/README.md): high-level wrappers and native declarations on
  [DUB](https://code.dlang.org/packages/libmpq).
* [Java](bindings/java/README.md): JDK 22+ FFM bindings on
  [Maven Central](https://central.sonatype.com/artifact/org.libmpq/libmpq-java).

Autotools does not install the bindings. See each binding's README for usage
and installation, or the [developer guide](DEVELOPER.md#binding-development)
for local builds and tests. See the [release guide](RELEASING.md) for packaging.

## Documentation

The documentation includes manual pages for all available public API
functions, together with a helper for retrieving the compiler and linker flags
required to use libmpq.

See the [developer guide](DEVELOPER.md) for API integration and the
[release guide](RELEASING.md) for release workflows. For an
implementation-oriented overview of MPQ headers, tables,
encryption, sectors, and compression, see the [MPQ format guide](MPQ.md).

## Contributing

Bug reports, compatibility reports, patches, and testing results are welcome
in the [GitHub issue tracker](https://github.com/mbroemme/libmpq/issues).
Testing against a broad collection of MPQ archives is especially useful.

## Authors

The project was initiated by Maik Broemme. Current and past contributors
include:

* Maik Broemme
* Gleb Mazovetskiy
* Tilman Sauerbeck
* Forrest Voight
* Georg Lukas

libmpq also preserves attribution for the StormLib, ShadowFlare, PKWARE, and
other MPQ-related work on which parts of the implementation are based.

## Thanks

Thanks to the contributors whose earlier work helped make libmpq possible:

* Ladislav Zezula, creator of StormLib.
* Marko Friedemann, initial porter of StormLib to Linux.
* Tom Amigo, one of the first people to decrypt the MoPaQ archive format.
* ShadowFlare, creator of the ShadowFlare MPQ API.
* Justin Olbrantz (Quantam), creator of a client using the ShadowFlare MPQ API.

## Licensing

libmpq is licensed under the GNU Lesser General Public License, version 2.1
or later. See [COPYING.LESSER](COPYING.LESSER) for the library license and
[COPYING](COPYING) for the corresponding GNU GPL license text. The
relicensing history and approval record are available in
[RELICENSING.md](RELICENSING.md).

The official PNG and WebP logos are documented in
[branding/README.md](branding/README.md). Their artwork is licensed
separately under [CC-BY-4.0](branding/LICENSE); the libmpq source license
is unchanged.
