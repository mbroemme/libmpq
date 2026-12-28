# Fuzz corpus management

Checked-in files are reviewed regression seeds. Generated runtime corpora
combine these seeds with deterministic baseline inputs and belong outside
the source tree, normally under `/tmp`.

Corpus filenames use `.bin` for generic binary frames, `.txt` for readable
ASCII payloads, `.mpq` and `.mpqe` for archive inputs, and `.w3x` for embedded
Warcraft archives. Markdown documentation uses `.md`. The existing
`writer-roundtrip/pkware-short-runs.txt` seed retains its name and bytes.

Corpus inputs must retain their exact bytes. Compare checked-in files with
the SHA-256 inventory below after a checkout or source distribution build.
Avoid automatic Git line-ending conversion for corpus files. Filename
extensions do not prevent such conversion. Update the documented checksum
when intentionally adding or changing a reviewed seed.

From the repository root, recalculate the checked-in input checksums and
compare them with the inventory. Where `sha256sum` is unavailable, use
`shasum -a 256` with the same paths.

```sh
sha256sum fuzz/corpus/*/*
```

## Checked-in seed inventory

| Corpus input | Purpose | SHA-256 |
| --- | --- | --- |
| `attributes/count-max.bin` | Format boundary | `d456c39aa840e363105f178f11374623cb4a950060d9a660f957f0101ea70e4d` |
| `bzip2-decode/extra-capacity-4096.bin` | Larger capacity | `ba4397dcf8947e45d0b52fbc33a54fdf6c00be451672df0cd31ef8215a7fa9bc` |
| `bzip2-decode/insufficient-capacity-4096.bin` | Capacity boundary | `acde81787f86d8768f840956872b71acc5a3a66fd556f3c304bc1c430b8a28c7` |
| `bzip2-decode/valid-bzip2-4096.bin` | Valid stream | `b8dd65fc24663d7007dd8eb9fb344abc063bffd8714d32e32aba81434ebf60fd` |
| `bzip2-decode/varied-1024.bin` | Valid stream | `dc07f8e8d26958a4317eb1e404ff52aed4aced4f439dc01d5365ca98102ef999` |
| `ext-table/bet-length-max.bin` | Format boundary | `6ce6fd1c32677e8b941881380eaef7f89ec986fd77006bfc338939e98e62e515` |
| `ext-table/bet-record-bit-mutation.bin` | Table mutation | `17656e089818e7465aa43036ff6a67cc7e706f4214e20f744d3b532d9e810894` |
| `ext-table/bet-truncated.bin` | Truncated input | `f0108c2a00c6cda5bd919d3523c3353d43cd34598723037b4e4794f8631a81ba` |
| `ext-table/het-hash-slot-mutation.bin` | Table mutation | `6deabfb1459602ee6bd4ab05829071c938bc1439ccaedee0c46a01e11c502f08` |
| `ext-table/het-length-max.bin` | Format boundary | `f1ad2276efbcd4b79fa3a32b08cc4406cb355138a312a46a437908e9bbba14b4` |
| `ext-table/het-truncated.bin` | Truncated input | `bfea3e23a6a26120b1e9188dfd96604419446d75b422508e1615798006b5cb58` |
| `ext-table/het-zero-entry-count.bin` | Format boundary | `03662c8368f6a2ccc1491c01ccee98c21e88d8e0b9e5b73b36598e3d72433906` |
| `file-read/index-max.bin` | Format boundary | `4447853d37cddbb1a43a0417efa55ed6929efbd26a954eb6b94ef1216e564fa1` |
| `file-read/name-listfile.bin` | Format boundary | `a2cc52075975ac2a38be5ec79733eec62ed2f1299043d51ceb5d19a27f5442ed` |
| `huffman-decode/invalid-end-16.bin` | Format boundary | `8a44616060b6cd3be5066743de153c0270dc22e91472e5d7f4f693aaaf4ef473` |
| `huffman-decode/valid-end-16.bin` | Valid stream | `ab523fa7e4bc7d1ba7b88f0752a3b9fab9b03dbfd47668b4748d2de9c87f935b` |
| `huffman-decode/valid-huffman-4096.bin` | Valid stream | `e980e22e3b2bdffafa99d7e258a18f3ff1f6dbe1fb1ea72fbf20fa7c44055b19` |
| `lzma-decode/extra-capacity-4096.bin` | Larger capacity | `33ef091d8d165d1df77621fad396b9cd4c75c915bc01b04d39261ef2f422c033` |
| `lzma-decode/insufficient-capacity-4096.bin` | Capacity boundary | `a9a28b8e57d2e2e610171ca098254b1b302c04f9ff08ff1bfb2a9405476c7132` |
| `lzma-decode/valid-lzma-4096.bin` | Valid stream | `cab8744dd126cfb92ad2fb3dc6dab7c08abe3082e8a5b681294743f75996d2ed` |
| `lzma-decode/varied-1024.bin` | Valid stream | `0c7955b9c8195b6546d740e4d1d9a46c90d2530b7f081b465b8ca0028f3f0ca3` |
| `mpqe-open/v1-truncated-512.mpqe` | Truncated input | `7bd0e32c6d3b608d95e4a92d086730f528c1f4552544718a9eadaa9f06347eed` |
| `mpqe-open/v2-truncated-64.mpqe` | Truncated input | `16f72e9b87ebc53a26c6bda07eb0492018be29ccbdc0130c3f4cf30b1da3a80c` |
| `patch-chain/v1-two-layer-added.bin` | Stateful operation | `8149a8dabfbcae50c4620b8a4985e25582022705495ac6d670ecf3948f8fb3a8` |
| `patch-chain/v2-prefix-added.bin` | Stateful operation | `b717ea9e9532f895e0d79cd76b2a48284f00eba37f5d4dd4ba8a89d3dd951612` |
| `patch-chain/v3-identity-deleted.bin` | Stateful operation | `b0c4864b552dc25ee904c5aecc4571ad9f1be0d59cdbf9f2c80450612457cf2a` |
| `patch-writer/v4-mixed-operations.bin` | Stateful operation | `b5b55dd158020777fc9e36266373850db22acff4df4f02c4991bacc84244a263` |
| `patch-writer/v4-mpqe-mixed-operations.bin` | Stateful operation | `cd8ba4181a3b9e71f7de0c23e00691a863021de4f4b311244e3c1f5ddfdcc630` |
| `pkware-decode/ascii-hello.bin` | Valid stream | `c76d288a2633d3ca953d221c1d686439711125542d23fc451fd02809e6cb1438` |
| `pkware-decode/insufficient-match-518.bin` | Capacity boundary | `ec9acf9a232bdeca17c66dd7e8ac1191f1dd84ac9fe1dbc40a1aa6cdeeb93b27` |
| `pkware-decode/valid-match-518.bin` | Valid stream | `4d0ce36d94236e1a8adc5f4750f8e4345d97092dcd68a6d0f0ab7bffbd9da5e1` |
| `pkware-decode/valid-zeros-4096.bin` | Valid stream | `ac2ec321521b8f960011c4ddada57c998ac9eea4238b1908e10ff1de6cae1e65` |
| `sector-decode/valid-bzip2-sector.bin` | Valid stream | `977258309eb52c0200fd179a66efbc102ca760bbadb1d90eb6dace2113209ac5` |
| `sector-decode/valid-lzma-sector.bin` | Valid stream | `576d256e2c5d33b879678ab2817aa89ab8fec55b3409fe867083240fda4a4147` |
| `sector-decode/valid-pkware-sector.bin` | Valid stream | `63dd06d2766431d5e68c2372cf68f77a9c860aec6b2775504194e074c36c97fa` |
| `sector-decode/valid-sparse-sector.bin` | Valid stream | `786d3a4e598657ac57445d9fbd0fc9b80b39dc2473438df39121afb811943e62` |
| `sector-decode/valid-zlib-sector.bin` | Valid stream | `c801962ed09d1233cfd278b681eed2e331525f96dbbe74e4a6ca9904e85c01a6` |
| `sparse-decode/insufficient-capacity-4096.bin` | Capacity boundary | `48511859a03d8c9fcdcbe53479c3b61753e3103d1512aec83771772238750d70` |
| `sparse-decode/valid-sparse-4096.bin` | Valid stream | `dc7140941b08d8bff7b5a7c92b256238084143caab92db7404ca92daa5419c27` |
| `update-transaction/v4-mpqe-abort-commit.bin` | Stateful operation | `c9cf27440af35e91090370517a00b2a2d4f0458ab7a941d04adb665f0b02041b` |
| `update-transaction/v4-mpqe-commit-abort.bin` | Stateful operation | `12fa68aa5f3d7f2e81270050a57c18b6b4f2d4ea276fcc4ec895165994b2e980` |
| `wave-decode/valid-mono-1024.bin` | Valid stream | `c3f51db032ea6c42e0d6d9e8936de4bc6c42f9066e7e06465aa5878f472a78a5` |
| `wave-decode/valid-stereo-1024.bin` | Valid stream | `814b434bad797a721f9a1cac408c1b3fc264602ae858fa7d90e4f9bf8c8fcf55` |
| `writer-roundtrip/pkware-short-runs.txt` | Short-run writer regression | `78b7dc1da1409ee4662a3196d9e01f597cb579d5c52582515a2dd502d6d177e9` |
| `writer-roundtrip/v4-mpqe-encrypted.bin` | Stateful operation | `ab502ff7a8eafb74c14ee5a25f89ef57b91abd079d89413b3cf568e5cd1ee79f` |
| `writer-roundtrip/v4-mpqe-wave-stereo.bin` | Stateful operation | `cbeb9321c5f67ac31fc0915e12a0cb82ed9a29ce2feb3b966d79d06e0f24b749` |
| `zlib-decode/dictionary-status-minimized.bin` | Dictionary error regression | `0a92ad7ac9620728e8bf557931ee63d73ecb59bb358da8417fc48aa390e2d8ca` |
| `zlib-decode/dictionary-status-original.bin` | Dictionary error regression | `053137568ef166f8334d62476f4af4bae77900e4dc26d48eabea01cf72b4f2ce` |
| `zlib-decode/extra-capacity-4096.bin` | Larger capacity | `e192b2ce0bc72e12111229eb372d618ce424d41ad589d46ce65c1a7544fd54e0` |
| `zlib-decode/insufficient-capacity-4096.bin` | Capacity boundary | `504e76a1ad9bb9224c0ddfbc328b3c7b4ae1a360f1e0b047f3829dcb9d5b02a0` |
| `zlib-decode/valid-zlib-4096.bin` | Valid stream | `d72eb67a024e5b2d6e6a065251390c0fd765d1fa50daa89aab1819449944aea5` |
| `zlib-decode/varied-1024.bin` | Valid stream | `5f6d1cde0934c31edd9a66df4b0a5329d8bb95841dff195d5627edd584270008` |

The binary codec seeds retain exact project-owned regression streams from
the accepted codec campaign. The two dictionary-status inputs retain the
original and minimized error cases. Generated archive seeds also include
real embedded base and patch fixtures and truncated v3 and v4 headers.
Each binary seed is distributed through `fuzz/Makefile.am`.

Varied Zlib, Bzip2 and LZMA seeds decode to the same 1,024-byte ramp.
The PKWARE literal seed decodes to `HELLO`. Retained table mutations cover
invalid BET records and HET hash slots. Patch and update frames add mixed
operations, identity selection, encryption and MPQE cases. Generated v3
archives with damaged HET and BET signatures exercise archive-context
rejection. The valid archive fixtures remain available alongside them.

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

The permanent corpus is a curated starting set, not a copy of the mutation
corpora. Distinct format boundaries and known regressions remain useful even
when a coverage-only minimizer does not retain them. Mutated inputs require
semantic review before becoming permanent seeds.

To retain a failure, reproduce it with the matching target, minimize it,
review its expected behavior, and save it under that target's corpus directory.
From the repository root, for a single crash input:

```bash
scripts/minimize-fuzz-crash.sh fuzz-archive-open crash-* \
  fuzz/corpus/archive-open/descriptive-name.bin
```

Use a descriptive name and include the seed in `fuzz/Makefile.am`'s
`EXTRA_DIST` when committing it. CI minimizes crash, leak and timeout artifacts
under `minimized/`; if minimization cannot reproduce a failure, it retains the
original input there. Download and review artifacts before adding them.
CI never commits untrusted inputs automatically.
