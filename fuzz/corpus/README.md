# Fuzz corpus management

Checked-in files are reviewed regression seeds. Generated runtime corpora
combine these seeds with deterministic baseline inputs and belong outside
the source tree, normally under `/tmp`.

| Retained seed | Purpose |
| --- | --- |
| `writer-roundtrip/pkware-short-runs.txt` | Short-run writer regression |

`scripts/generate-fuzz-corpus.sh` first copies this directory into the output,
preserving target subdirectories, then adds synthetic MPQ v1-v4 archives,
MPQ v3 and v4 patch archives, MPQE-wrapped MPQ v1-v4 archives, and framed
structural/codec inputs. Generated cases include malformed headers/offsets,
truncation, COPY/BSD0, SPARSE zero runs, clipped literals and oversized
lengths, malformed LZMA headers, and zero-rich SPARSE/combined-codec writer
inputs. Fixture contents, checksums and regeneration belong in
[tests/fixtures/README.md](../../tests/fixtures/README.md). Build/run commands
and input contracts are in [the fuzzing guide](../README.md).

Generated update frames cover add, replacement, rename, identity and
timestamp changes, compaction, commit and abort, including MPQE. The
target checks the resulting archive against an independent member model.

Generated patch-writer frames cover committed and aborted public patch
creation with replacement, addition and deletion operations. Encrypted
single-unit additions include cases with and without KEY adjustment.
Empty compressed sectorized additions cover both encryption modes and an
unencrypted control.
Generated patch-chain frames select MPQ v1-v4 fixtures, a two-layer v1
chain, COPY, added and deleted members, and missing names. They also select
public stream variants and mutate or truncate one layer. Pristine cases
must produce the known logical fixture contents; mutated cases may reject
malformed patch archives.

Generated source-I/O frames select MPQ v1-v4, MPQE and an embedded
archive. They cover normal member and stream reads, patch composition,
short or zero reads reported as errors, later failures and source regions.
The callback always fully populates the requested buffer on success.
Additional frames exercise per-operation fault attribution, a returned
prefix after a sector read fails, same-stream recovery, patch-source
recovery, independent handle isolation, invalid seeks and EOF. Successful
bytes are compared with fixed fixture contents; CRC32 and public integrity
checks have separate counters. The reported counts are events, not unique
corpus inputs or percentages of fault selections reached.

Generated WAVE inputs include compact mono and stereo predictors, bounded
capacities, truncated headers, historical control values, and invalid
shifts. Huffman inputs include the short valid tail, required-read
truncations, supported decoder types, repeated updates, and all 256 byte
values. Compound sector inputs are deterministic encoder output for
Huffman with mono and stereo ADPCM. Writer inputs include PCM16 RIFF
members with leading or trailing metadata and policy-dependent fallback.
The Huffman bitstreams reuse native regression vectors or deterministic
libmpq encoder output. All generated inputs are project-owned and require
no network data or game assets.

To retain a failure, reproduce it with the matching target, minimize it,
review its expected behavior, and save it under that target's corpus directory.
From the repository root, for a single crash input:

```bash
scripts/minimize-fuzz-crash.sh fuzz-archive-open crash-* \
  fuzz/corpus/archive-open/descriptive-name
```

Use a descriptive name and include the seed in `fuzz/Makefile.am`'s
`EXTRA_DIST` when committing it. CI minimizes crash, leak and timeout artifacts
under `minimized/`; if minimization cannot reproduce a failure, it retains the
original input there. Download and review artifacts before adding them.
CI never commits untrusted inputs automatically.
