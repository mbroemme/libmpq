# libFuzzer targets

Fuzzers are opt-in, non-installed targets and are not part of `make check`.
Run the following commands from a disposable source copy.

## Build and run

Build with Clang and ASan/UBSan, then generate the runtime corpora:

```bash
sh autogen.sh
./configure --enable-fuzzing CC=clang \
  CFLAGS='-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined' \
  LDFLAGS='-fsanitize=address,undefined'
make -j"$(nproc)"
scripts/generate-fuzz-corpus.sh /tmp/libmpq-fuzz-corpus
```

Choose a target suffix and the input limit from the table below:

```bash
target=archive-open
max_len=1048576
fuzz/fuzz-${target} -max_total_time=60 -max_len=${max_len} \
  -rss_limit_mb=1024 -timeout=5 /tmp/libmpq-fuzz-corpus/${target}
```

Every target uses its suffix as the corpus directory name. See
[corpus management](corpus/README.md) for generated inputs and retained seeds.
The generated corpus includes compact valid codec streams, decoded-size
boundaries, embedded archive fixtures and retained error regressions.

## Targets and input contracts

Input limits below match CI. Framed lengths are little-endian; decoder
output allocations are capped at 64 KiB unless stated otherwise.

* Archive readers: `fuzz-archive-open`, `fuzz-mpqe-open` (1 MiB).
  Raw MPQ/MPQE bytes cover direct and embedded opening and authenticated
  MPQE chunk decoding.
* Encrypted archives: `fuzz-encrypted-archive` (1 MiB). Mutations of a
  valid encrypted archive cover hash and block tables and known-key reads.
* File API: `fuzz-file-read` (64 KiB). Name and index selectors target a
  generated valid archive; names are capped at 255 bytes.
* Writer API: `fuzz-writer-roundtrip` (64 KiB). Three selector bytes choose
  archive options, file storage and sector size before the payload. The
  target creates, reopens and verifies MPQ v1-v4, with or without MPQE.
* Updates: `fuzz-update-transaction` (256 B). Stateful operations.
* Attributes: `fuzz-attributes` (4 KiB). Two count and self selector bytes
  precede serialized attributes with at most 32 rows.
* Extended tables: `fuzz-ext-table` (1 MiB). Decoded HET/BET wire bytes
  bypass encryption and cover geometry, probing, records, flags, NameHash2
  and canonical entries.
* Patches: `fuzz-patch-apply` (8 KiB). A `uint16_t` base-length selector
  modulo `input_size - 1` precedes base and PTCH bytes for COPY/BSD0.
* Patch chains: `fuzz-patch-chain` (128 B). Public patch chains.
* Patch writer: `fuzz-patch-writer` (128 B). Bounded public creation,
  cancellation and independent materialized and stream verification.
* Custom source I/O: `fuzz-source-io` (64 B). Fixture-backed public MPQ,
  MPQE, stream and patch operations with bounded callback failures.
* Sector integration: `fuzz-sector-decode` (128 KiB). A mode and version
  byte and `uint16_t` output-size-minus-one precede sector data. PKWARE
  and multi-codec decoding use v1 and v2 semantics.
* Focused codecs: `fuzz-pkware-decode`, `fuzz-huffman-decode`,
  `fuzz-zlib-decode`, `fuzz-bzip2-decode`, `fuzz-lzma-decode` and
  `fuzz-sparse-decode` (128 KiB each). A `uint16_t` output-size-minus-one
  precedes codec data. LZMA uses MPQ multi-compression framing with v2
  semantics.
* ADPCM: `fuzz-wave-decode` (128 KiB). A mono/stereo selector and
  `uint16_t` output-size-minus-one precede WAVE codec data.

Archive-open member reads require both packed and unpacked sizes at most
64 KiB: even small stream reads may cache a whole single-unit member.
Patch members use public PTCH reads with a separate 64 KiB payload cap.
Patch-apply caps declared target and decoded-transform sizes at 64 KiB.
Patch-chain uses byte zero for version, layer count, member choice and
prefix selection. Byte one selects bounded edits, truncation and the
exact-identity stream API. Later bytes choose edits in the second half of
one stored patch member. The target uses at most two layers. Pristine cases
compare extraction with known fixture contents. Mutated cases permit
documented rejection and compare both public stream paths when they succeed.
The target uses temporary files in `TMPDIR`.
Patch-writer inputs select a version, transaction outcome and up to four
four-byte operations. Two base members and two new member names bound the
logical state. The target checks completed patches against retained input
bytes through materialized and selected-member streaming views. It checks
that the base archive remains unchanged after commit or abort. Both archive
files reside in a process-private directory and are removed after each input.
Encrypted additions and replacements exercise ordinary and KEY encryption.
Permanent seeds also cover empty compressed sectorized additions and an
unencrypted control.
Encrypted-archive extraction permits up to 1 MiB of output.

Source-I/O frames use eight selector bytes. Byte zero chooses a v1-v4 MPQ,
MPQE or embedded fixture. Byte one selects materialized reads, cloned
streams, patch composition, or streams that outlive their input archive.
Byte two chooses a callback fault class; bytes three and four select its
invocation or source region. The remaining bytes select a transient fault,
synthetic backed tail, and patch-source fault placement. Normal extraction
compares exact fixture contents, including encrypted text independently
confirmed with StormLib and a recorded SHA-256. It also checks independent
CRC32 values and public integrity results. Patch results are checked against
fixed logical bytes. Incomplete callback reads return a negative error as
required by the public callback contract. An operation error is attributed
only to a callback fault encountered during that operation. Stream reads
check returned prefixes, guards and position changes; invalid seeks, EOF,
zero-length reads and transient recovery are checked separately. EOF and
zero-length operations must succeed, and successful handle outputs must
replace their initial sentinel values.
`LIBMPQ_FUZZ_STATS=1` reports event counters, not distinct inputs. Selected
faults and actual fault events are separate; an unused fault may be cached
away or may target a source region that was not read.

The WAVE selector uses bit zero for mono or stereo and bit one for zero
output capacity. Other WAVE frames retain the little-endian
output-size-minus-one field. The writer selector uses bit six to request
Huffman or zlib with mono or stereo ADPCM on later sectors; its first
sector uses zlib. The writer checks the validated PCM extent and compares
every losslessly stored sector, the first sector, and all non-PCM bytes
after extraction. Other writer methods retain a complete byte-for-byte
comparison.

The update target starts with one member and performs at most two
transactions with four operations each. Each operation has four bytes:
kind, source name, destination name and payload selector. Kinds select
add, replace, remove, rename, identity change, timestamp change or
compaction. Each member contains at most seven data bytes. The target
reopens the archive after every commit or abort and checks known member
identities, contents and timestamps.

## CI

[The fuzz workflow](../.github/workflows/fuzz.yml) shares a bounded time budget
across all 20 targets, with the limits above, a 1024 MiB RSS limit and a
five-second input timeout. It runs ASan/UBSan with leak detection and uploads
failure artifacts. Reproduction, minimization and seed retention are documented
in the corpus guide; CI never adds inputs to the repository automatically.
