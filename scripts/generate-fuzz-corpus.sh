#!/usr/bin/env bash

# Copyright (c) 2026-2026 Maik Broemme <mbroemme@libmpq.org>
#
# This file is free software; you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation; either version 2.1 of the License, or
# (at your option) any later version.
#
# This file is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this file; if not, see <https://www.gnu.org/licenses/>.

set -euo pipefail

if (($# != 1)); then
	printf 'Usage: %s <output-directory>\n' "${0##*/}" >&2
	exit 2
fi

readonly project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
readonly output_root="$1"
readonly archive_output="${output_root}/archive-open"
readonly attributes_output="${output_root}/attributes"
readonly patch_output="${output_root}/patch-apply"
readonly patch_chain_output="${output_root}/patch-chain"
readonly patch_writer_output="${output_root}/patch-writer"
readonly source_io_output="${output_root}/source-io"
readonly mpqe_output="${output_root}/mpqe-open"
readonly encrypted_output="${output_root}/encrypted-archive"
readonly file_read_output="${output_root}/file-read"
readonly sector_output="${output_root}/sector-decode"
readonly ext_table_output="${output_root}/ext-table"
readonly writer_output="${output_root}/writer-roundtrip"
readonly update_output="${output_root}/update-transaction"
readonly pkware_output="${output_root}/pkware-decode"
readonly huffman_output="${output_root}/huffman-decode"
readonly zlib_output="${output_root}/zlib-decode"
readonly bzip2_output="${output_root}/bzip2-decode"
readonly lzma_output="${output_root}/lzma-decode"
readonly sparse_output="${output_root}/sparse-decode"
readonly wave_output="${output_root}/wave-decode"

if [[ -d "${project_root}/fuzz/corpus" ]]; then
	cp -a "${project_root}/fuzz/corpus/." "${output_root}/"
fi

mkdir -p \
	"${attributes_output}" \
	"${patch_output}" \
	"${patch_chain_output}" \
	"${patch_writer_output}" \
	"${source_io_output}" \
	"${archive_output}" \
	"${mpqe_output}" \
	"${encrypted_output}" \
	"${file_read_output}" \
	"${sector_output}" \
	"${ext_table_output}" \
	"${writer_output}" \
	"${update_output}" \
	"${pkware_output}" \
	"${huffman_output}" \
	"${zlib_output}" \
	"${bzip2_output}" \
	"${lzma_output}" \
	"${sparse_output}" \
	"${wave_output}"

cp "${project_root}/tests/fixtures/mpq-v1-features.mpq" "${archive_output}/fixture-v1.mpq"
cp "${project_root}/tests/fixtures/mpq-v2-features.mpq" "${archive_output}/fixture-v2.mpq"
cp "${project_root}/tests/fixtures/mpq-v3-features.mpq" "${archive_output}/fixture-v3.mpq"
cp "${project_root}/tests/fixtures/mpq-v3-features-patch.mpq" "${archive_output}/fixture-v3-patch.mpq"
cp "${project_root}/tests/fixtures/mpq-v4-features.mpq" "${archive_output}/fixture-v4.mpq"
cp "${project_root}/tests/fixtures/mpq-v4-features-patch.mpq" "${archive_output}/fixture-v4-patch.mpq"
cp "${project_root}/tests/fixtures/mpq-v1-features.w3x" \
	"${archive_output}/embedded-v1-fixture.w3x"
cp "${project_root}/tests/fixtures/mpq-v1-features-patch.w3x" \
	"${archive_output}/embedded-v1-patch.w3x"
cp "${project_root}/tests/fixtures/mpq-v3-features.mpq" \
	"${archive_output}/v3-invalid-het-signature.mpq"
printf '\xc8' | dd of="${archive_output}/v3-invalid-het-signature.mpq" \
	bs=1 seek=23088 conv=notrunc status=none
cp "${project_root}/tests/fixtures/mpq-v3-features.mpq" \
	"${archive_output}/v3-invalid-bet-signature.mpq"
printf '\xc2' | dd of="${archive_output}/v3-invalid-bet-signature.mpq" \
	bs=1 seek=23250 conv=notrunc status=none

# Already-decoded synthetic tables reach structural parsers without encryption.
{
	printf 'HET\x1a\x01\x00\x00\x00\x25\x00\x00\x00'
	printf '\x25\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x40\x00\x00\x00'
	printf '\x03\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x02\x00\x00\x00'
	printf '\x80\x81\x00\x08\x00'
} > "${ext_table_output}/het.bin"
{
	printf 'BET\x1a\x01\x00\x00\x00\x4c\x00\x00\x00'
	printf '\x4c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00'
	printf '\x00%.0s' {1..40}
	printf '\x38\x00\x00\x00\x00\x00\x00\x00\x38\x00\x00\x00'
	printf '\x00%.0s' {1..8}
} > "${ext_table_output}/bet.bin"

# Prefix each raw attributes payload with the bounded count/self selector bytes.
printf '\x00\x00\x64\x00\x00\x00\x00\x00\x00\x00' > "${attributes_output}/empty.bin"
printf '\x00\x00\x64\x00\x00\x00\x08\x00\x00\x00' > "${attributes_output}/omitted-self-bit.bin"
printf '\x01\x01\x64\x00\x00\x00\x01\x00\x00\x00\x78\x56\x34\x12\x00\x00\x00\x00' > "${attributes_output}/crc32.bin"

# Frame two bytes as a zero-length base, followed by an empty COPY patch.
{
	printf '\x00\x00PTCH\x44\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
	printf 'MD5_\x28\x00\x00\x00'
	printf '\xd4\x1d\x8c\xd9\x8f\x00\xb2\x04\xe9\x80\x09\x98\xec\xf8\x42\x7e'
	printf '\xd4\x1d\x8c\xd9\x8f\x00\xb2\x04\xe9\x80\x09\x98\xec\xf8\x42\x7e'
	printf 'XFRM\x0c\x00\x00\x00COPY'
} > "${patch_output}/empty-copy.bin"

# Frame the existing abc -> abd BSD0 regression with fixed plaintext MD5 values.
{
	printf '\x03\x00abcPTCH\x73\x00\x00\x00\x03\x00\x00\x00\x03\x00\x00\x00'
	printf 'MD5_\x28\x00\x00\x00'
	printf '\x90\x01\x50\x98\x3c\xd2\x4f\xb0\xd6\x96\x3f\x7d\x28\xe1\x7f\x72'
	printf '\x49\x11\xe5\x16\xe5\xaa\x21\xd3\x27\x51\x2e\x0c\x8b\x19\x76\x16'
	printf 'XFRM\x3b\x00\x00\x00BSD0BSDIFF40\x0c\x00\x00\x00\x00\x00\x00\x00'
	printf '\x03\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00'
	printf '\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01'
} > "${patch_output}/abc-bsd0.bin"
{
	printf '\x1c\x00\x00\x00\x00\x00\x00\x80\x00\x00\x00\x00'
	printf '\x00%.0s' {1..16}
} > "${patch_output}/valid-prefix-header.bin"
printf '\x00\x00PTCH' > "${patch_output}/truncated-ptch.bin"

# Select committed patch fixtures and expected logical member outcomes.
printf '\x00\x00' > "${patch_chain_output}/v1-overview.bin"
printf '\x01\x00' > "${patch_chain_output}/v2-overview.bin"
printf '\x02\x00' > "${patch_chain_output}/v3-overview.bin"
printf '\x03\x00' > "${patch_chain_output}/v4-overview.bin"
printf '\x04\x00' > "${patch_chain_output}/v1-two-layers.bin"
printf '\x08\x00' > "${patch_chain_output}/v4-copy.bin"
printf '\x10\x00' > "${patch_chain_output}/v1-added.bin"
printf '\x13\x00' > "${patch_chain_output}/v4-added.bin"
printf '\x12\x10' > "${patch_chain_output}/v3-encrypted-added-identity.bin"
printf '\x20\x00' > "${patch_chain_output}/v1-deleted.bin"
printf '\x24\x00' > "${patch_chain_output}/v1-two-layer-deleted.bin"
printf '\x30\x00' > "${patch_chain_output}/missing-member.bin"
printf '\x80\x00' > "${patch_chain_output}/explicit-root.bin"
printf '\x00\x80\x00' > "${patch_chain_output}/truncated-layer.bin"

# Version and operation selectors reach complete, aborted and mixed patches.
printf '\x00\x02\x00\x01\x00\x02\x01' > "${patch_writer_output}/v1-replace.bin"
printf '\x01\x00\x00\x00\x00\x01\x13' > "${patch_writer_output}/v2-add.bin"
printf '\x02\x02\x00\x02\x01\x00\x00' > "${patch_writer_output}/v3-delete.bin"
printf '\x03\x01\x00\x01\x00\x80\x00' > "${patch_writer_output}/v4-abort.bin"
printf '\x04\x04\x00\x01\x00\x03\x1e\x00\x01\x00\x02' > "${patch_writer_output}/mpqe-mixed.bin"
printf '\x19\x00\x0f\x01\x00\x80\x1f' > "${patch_writer_output}/v2-key-copy.bin"
printf '\x03\x02\x00\x01\x00\x21\x02\x00\x00\x1f\x01' > "${patch_writer_output}/v4-sectorized.bin"
printf '\x00\x00\x1f\x01\x00\x00\x00' > "${patch_writer_output}/v1-empty-result.bin"
printf '\x02\x00\x00\x00\x00\x05\x1c' > "${patch_writer_output}/v3-encrypted-add-key.bin"
printf '\x02\x00\x00\x00\x00\x05\x14' > "${patch_writer_output}/v3-encrypted-add.bin"
printf '\x96\x2e\x24\x00\x96\x2e\x21\x00\x01\x00\x6e\x21\xff\xff\xff' \
	> "${patch_writer_output}/empty-encrypted-key.bin"
printf '\x96\x2e\x24\x00\x96\x2e\x21\x00\x01\x00\x66\x21\xff\xff\xff' \
	> "${patch_writer_output}/empty-encrypted.bin"
printf '\x96\x2e\x24\x00\x96\x2e\x21\x00\x01\x00\x62\x21\xff\xff\xff' \
	> "${patch_writer_output}/empty-unencrypted.bin"

# Select version, operation, callback fault, call, region and source extent.
printf '\x00\x00\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v1-read.bin"
printf '\x01\x02\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v2-stream.bin"
printf '\x02\x04\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v3-scan.bin"
printf '\x03\x08\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v4-patch.bin"
printf '\x00\x08\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v1-patch.bin"
printf '\x01\x08\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v2-patch.bin"
printf '\x02\x08\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v3-patch.bin"
printf '\x04\x00\x00\x00\x00\x00\x00\x00' > "${source_io_output}/mpqe-v1.bin"
printf '\x05\x00\x00\x00\x00\x00\x00\x00' > "${source_io_output}/mpqe-v2.bin"
printf '\x06\x00\x00\x00\x00\x00\x00\x00' > "${source_io_output}/mpqe-v3.bin"
printf '\x07\x00\x00\x00\x00\x00\x00\x00' > "${source_io_output}/mpqe-v4.bin"
printf '\x08\x00\x00\x00\x00\x00\x00\x00' > "${source_io_output}/embedded-v1.bin"
printf '\x00\x00\x01\x00\x00\x00\x00\x00' > "${source_io_output}/short-read-error.bin"
printf '\x00\x00\x02\x00\x00\x00\x00\x00' > "${source_io_output}/zero-read-error.bin"
printf '\x00\x00\x03\x00\x00\x00\x00\x00' > "${source_io_output}/explicit-seek-error.bin"
printf '\x00\x00\x04\x04\x00\x00\x00\x00' > "${source_io_output}/late-read-error.bin"
printf '\x00\x00\x05\x00\x00\x00\x00\x00' > "${source_io_output}/region-error.bin"
printf '\x00\x08\x06\x00\x00\x00\x00\x01' > "${source_io_output}/patch-payload-error.bin"
printf '\x00\x00\x04\x02\x00\x01\x01\x00' > "${source_io_output}/transient-extended.bin"
printf '\x00\x10\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v1-zlib.bin"
printf '\x02\x20\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v3-encrypted.bin"
printf '\x01\x20\x04\x04\x00\x01\x00\x00' > "${source_io_output}/v2-encrypted-late-error.bin"
printf '\x03\x40\x00\x00\x00\x00\x00\x00' > "${source_io_output}/v4-orphan-streams.bin"
printf '\x00\x20\x00\x00\x00\x00\x00\x02' > "${source_io_output}/encrypted-stream-recovery.bin"
printf '\x05\x20\x00\x00\x00\x00\x00\x02' > "${source_io_output}/mpqe-stream-recovery.bin"
printf '\x00\x20\x00\x00\x00\x00\x00\x04' > "${source_io_output}/partial-sector-success.bin"
printf '\x00\x21\x03\x0c\x00\x01\x00\x04' > "${source_io_output}/partial-sector-error.bin"
printf '\x00\x22\x00\x00\x00\x00\x00\x00' > "${source_io_output}/encrypted-suffix.bin"
printf '\x02\x02\x00\x00\x00\x00\x00\x00' > "${source_io_output}/invalid-seek-eof.bin"
printf '\x00\x40\x03\x09\x00\x01\x00\x00' > "${source_io_output}/shared-stream-isolation.bin"
printf '\x00\x21\x03\x0b\x00\x01\x00\x04' > "${source_io_output}/transient-handle-isolation.bin"
printf '\x00\x08\x03\x03\x00\x01\x00\x01' > "${source_io_output}/patch-source-recovery.bin"
printf '\x03\x00\x02\x00\x00\x00\x00\x00' > "${source_io_output}/output-open-failure.bin"

write_v1_header()
{
	printf '\x4d\x50\x51\x1a\x20\x00\x00\x00\x20\x00\x00\x00\x00\x00\x03\x00\x20\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
}

write_v2_header()
{
	printf '\x4d\x50\x51\x1a\x2c\x00\x00\x00\x2c\x00\x00\x00\x01\x00\x03\x00\x2c\x00\x00\x00\x2c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
}

# Create a valid-sized v1 header with fuzzer-interesting empty table locations.
write_v1_empty_tables_header()
{
	printf '\x4d\x50\x51\x1a\x20\x00\x00\x00\x20\x00\x00\x00\x00\x00\x03\x00\x20\x00\x00\x00\x20\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00'
}

# Create a v1 header whose table fields test oversized and wrapped offsets.
write_v1_oversized_tables_header()
{
	printf '\x4d\x50\x51\x1a\x20\x00\x00\x00\xff\xff\xff\x7f\x00\x00\x03\x00\xff\xff\xff\xff\xfe\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f'
}

write_v1_header > "${archive_output}/minimal-v1-empty.mpq"
write_v2_header > "${archive_output}/minimal-v2-empty.mpq"
write_v1_empty_tables_header > "${archive_output}/v1-empty-tables.mpq"
write_v1_oversized_tables_header > "${archive_output}/v1-oversized-tables.mpq"

# Seed authenticated MPQE parsing with public synthetic v1/v2/v3/v4 streams.
cp "${project_root}/tests/fixtures/mpq-v1-features.mpqe" "${mpqe_output}/fixture-v1.mpqe"
cp "${project_root}/tests/fixtures/mpq-v2-features.mpqe" "${mpqe_output}/fixture-v2.mpqe"
cp "${project_root}/tests/fixtures/mpq-v3-features.mpqe" "${mpqe_output}/fixture-v3.mpqe"
cp "${project_root}/tests/fixtures/mpq-v4-features.mpqe" "${mpqe_output}/fixture-v4.mpqe"
printf '\x00' > "${mpqe_output}/truncated.mpqe"
dd if=/dev/zero bs=512 count=1 status=none > "${archive_output}/embedded-v1-header.bin"
write_v1_header >> "${archive_output}/embedded-v1-header.bin"
dd if="${project_root}/tests/fixtures/mpq-v1-features.mpq" \
	bs=1 count=31 status=none > "${archive_output}/truncated-v1-header.mpq"
dd if="${project_root}/tests/fixtures/mpq-v2-features.mpq" \
	bs=1 count=44 status=none > "${archive_output}/truncated-v2-header.mpq"
dd if="${project_root}/tests/fixtures/mpq-v3-features.mpq" \
	bs=1 count=68 status=none > "${archive_output}/truncated-v3-header.mpq"
dd if="${project_root}/tests/fixtures/mpq-v4-features.mpq" \
	bs=1 count=68 status=none > "${archive_output}/truncated-v4-header.mpq"

# Seed valid archive reader paths with known names, bad indexes, and long names.
printf '\x00\x00\x00\x00\x00' > "${file_read_output}/known-file-and-zero-index.bin"
printf '\x01../../not-a-member' > "${file_read_output}/mutated-path.bin"
printf '\x01dir\\entry.txt\xff\xff\xff\xff' > "${file_read_output}/separator-and-index.bin"
printf '%.0sA' {1..255} > "${file_read_output}/maximum-name.bin"

# Seed version, option, and sector-size selection for bounded archive creation.
printf '\x00\x00\x00hello writer' > "${writer_output}/v1-raw-512.bin"
printf '\x01\x0d\x02compressed encrypted writer payload' > "${writer_output}/v2-zlib-encrypted.bin"
printf '\x01\x20\x02lzma writer payload with repeated bytes LLLLLLLLLLLLLLLLL' > \
	"${writer_output}/v2-lzma.bin"
printf '\x00\x14\x03bzip2 single writer payload' > "${writer_output}/v1-bzip2-single.bin"
printf '\x02\x01\x02compressed v3 writer payload VVVVVVVVVVVVVVVVVVVVVVVVVVVV' > \
	"${writer_output}/v3-zlib.bin"
printf '\x06\x20\x02mpqe v3 lzma writer payload LLLLLLLLLLLLLLLLLLLLLLLLLLLL' > \
	"${writer_output}/v3-mpqe-lzma.bin"

# Each update frame selects a version, transaction count, and four-byte operations.
printf '\x00\x00\x03\x00\x01\x00\x01\x01\x00\x22' > \
	"${update_output}/v1-add-commit.bin"
printf '\x01\x00\x04\x01\x00\x00\x83\x05\x00\x00\x31\x06\x00\x00\x00' > \
	"${update_output}/v2-replace-timestamp-compact.bin"
printf '\x02\x00\x04\x03\x00\x01\x00\x04\x01\x00\x00\x06\x00\x00\x00' > \
	"${update_output}/v3-rename-identity-compact.bin"
printf '\x07\x01\x02\x02\x00\x00\x00\x05\x00\x00\x42\x03\x01\x01\x00\x33\x01\x00\x00\x00\x06\x00\x00\x00' > \
	"${update_output}/v4-mpqe-abort-then-commit.bin"

# Select encrypted seed header, hash/block table, and known-key mutation offsets.
printf '\x00' > "${encrypted_output}/unmodified-seed.bin"
printf '\x03\x00\x00\x00\xff\x10\x00\x00\x00\x80\x20\x00\x00\x00\x01' > \
	"${encrypted_output}/header-and-table-mutations.bin"
printf '\x04\xff\xff\xff\xff\xff\x40\x00\x00\x00\x7f\x80\x00\x00\x00\x55' > \
	"${encrypted_output}/wrapped-offset-mutations.bin"

printf '\x00\x00\x00' > "${sector_output}/multi-empty.bin"
printf '\x01\x00\x00' > "${sector_output}/pkware-empty.bin"
printf '\x00\xfd\xff\x03' > "${sector_output}/multi-zlib-empty-large.bin"
for mask in 01 02 08 10 20 22 30 40 80 03 04; do
	printf '%b' "\\x00\\x00\\x00\\x${mask}" > "${sector_output}/multi-mask-${mask}.bin"
done

# Frame focused decoder inputs as output-size-minus-one followed by codec data.
printf '\x3f\x00\x00\x00\x00\x40\x3d' > "${sparse_output}/64-zeros.bin"
printf '\x01\x00\x00\x00\x00\x02\xffAB' > "${sparse_output}/terminal-literal.bin"
printf '\x00\x00\xff\xff\xff\xff\x7f' > "${sparse_output}/oversized-length.bin"
printf '\x00\x3f\x00\x20\x00\x00\x00\x40\x3d' > "${sector_output}/sparse-64-zeros.bin"

# Preserve zero runs in writer seeds so SPARSE is exercised before mutation.
for selector in 05 06 07; do
	{
		printf '%b' "\\x01\\x${selector}\\x00"
		printf 'A\x00\x00\x00%.0s' {1..256}
	} > "${writer_output}/sparse-${selector}.bin"
done

# Seed the remaining focused codecs with bounded valid or truncated streams.
printf '\x00\x00\x00' > "${pkware_output}/empty.bin"
printf '\x00\x00\x00\x00\x00' > "${huffman_output}/empty.bin"
printf '\x00\x00\x78\x9c\x73\x04\x00\x00\x42\x00\x42' > "${zlib_output}/single-byte.bin"
printf '\x00\x00BZh' > "${bzip2_output}/truncated-header.bin"
printf '\x00\x00\x12\x00' > "${lzma_output}/truncated-header.bin"
printf '\x00\x00\x12\x01\x5d\x00\x00\x10\x00\x00\x00\x00\x00\x00' > \
	"${lzma_output}/unsupported-filter.bin"
printf '\x00\x00\x00\x00' > "${wave_output}/mono-empty.bin"
printf '\x01\x00\x00\x00' > "${wave_output}/stereo-empty.bin"

# Keep decoder headers and bounded output capacities independently mutable.
: > "${wave_output}/empty.bin"
printf '\x00' > "${wave_output}/single-byte.bin"
printf '\x00\x01\x00\x00\x04\x64' > "${wave_output}/mono-truncated-header.bin"
printf '\x01\x03\x00\x00\x04\x64\x00\xe8' > \
	"${wave_output}/stereo-truncated-header.bin"
printf '\x00\x01\x00\x00\x04\x64\x00' > "${wave_output}/mono-minimal.bin"
printf '\x01\x03\x00\x00\x04\x64\x00\xe8\x03' > \
	"${wave_output}/stereo-minimal.bin"
printf '\x02\x00\x00\x00\x04\x64\x00' > "${wave_output}/mono-zero-capacity.bin"
printf '\x00\x02\x00\x00\x04\x64\x00\x00' > \
	"${wave_output}/mono-odd-capacity.bin"
printf '\x00\x03\x00\x00\x04\x64\x00\x00' > "${wave_output}/mono-delta.bin"
printf '\x01\x07\x00\x00\x04\x64\x00\xe8\x03\x00\x00' > \
	"${wave_output}/stereo-asymmetric.bin"
printf '\x00\x07\x00\x00\x04\x9c\xff\x80\x00' > \
	"${wave_output}/mono-negative-repeat.bin"
printf '\x00\x0f\x00\x00\x04\x00\x00\x80\x81\x82\x83\xff\x00' > \
	"${wave_output}/mono-mixed-controls.bin"
printf '\x00\x07\x00\x00\x04\x00\x00\x81\x81\x81\x81\x81\x81\x00' > \
	"${wave_output}/mono-index-ceiling.bin"
printf '\x01\x0f\x00\x00\x04\x64\x00\xe8\x03\x81\x00\x82\x83\x41\x00' > \
	"${wave_output}/stereo-channel-compensation.bin"
printf '\x00\x0f\x00\x00\x00\xff\x7f\x77\x77\x77' > \
	"${wave_output}/mono-saturation.bin"
printf '\x00\x03\x00\x00\x20\x64\x00\x00' > "${wave_output}/invalid-shift.bin"

# The focused Huffman frame contains capacity-minus-one and a raw payload.
printf '\x0f\x00\x00\x98\x12\xe8\x3f\x4c' > \
	"${huffman_output}/short-tail.bin"
printf '\x07\x00\x00\x98\x12\xe8\x3f\x4c' > \
	"${huffman_output}/short-capacity.bin"
printf '\x13\x00\x00\x98\x12\xe8\x3f\x4c' > \
	"${huffman_output}/early-end.bin"
printf '\x0f\x00\x00\x98\x12\xe8' > "${huffman_output}/missing-symbol-bits.bin"
printf '\x0f\x00\x00\x98\x12\xe8\x3f' > \
	"${huffman_output}/short-tail-missing-bits.bin"
printf '\x03\x00\x00\x11\xe0\x02\x34' > \
	"${huffman_output}/truncated-escape-literal.bin"
printf '\x3f\x00\x00\x98\x12\xe8\x3f\xfc\xff\xff\xff\xff\xff\x4f' > \
	"${huffman_output}/repeated-adaptive.bin"

# These compact type-specific bitstreams decode one byte in the native tests.
printf '\x00\x00\x01\xde\x62\x04' > "${huffman_output}/type-1.bin"
printf '\x00\x00\x02\xc4\x72\x01' > "${huffman_output}/type-2.bin"
printf '\x00\x00\x03\x8c\xca\x01' > "${huffman_output}/type-3.bin"
printf '\x00\x00\x04\x2e\x53\xae\x00' > "${huffman_output}/type-4.bin"
printf '\x00\x00\x05\xcf\x30\x05\x5b' > "${huffman_output}/type-5.bin"
printf '\x00\x00\x06\x26\x53\xb6\x00' > "${huffman_output}/type-6.bin"
printf '\x00\x00\x07\xa5\x4c\x75\x0a' > "${huffman_output}/type-7.bin"
printf '\x00\x00\x08\xf9\x51\x05' > "${huffman_output}/type-8.bin"

# Sector inputs add a mode byte before the method-prefixed bitstream.
printf '\x00\x0f\x00\x01\x00\x98\x12\xe8\x3f\x4c' > \
	"${sector_output}/huffman-short-tail.bin"
printf '\x00\x3f\x00\x01\x00\x98\x12\xe8\x3f\xfc\xff\xff\xff\xff\xff\x4f' > \
	"${sector_output}/huffman-adaptive.bin"
printf '\x00\x11\x00\x40\x00\x04\x64\x00\x00\x00\x00\x00\x00\x00\x00\x00' > \
	"${sector_output}/mono-adpcm.bin"
printf '\x00\x13\x00\x80\x00\x04\x64\x00\xe8\x03\x00\x00\x00\x00\x00\x00\x00\x00' > \
	"${sector_output}/stereo-adpcm.bin"
printf '\x00\x03\x00raw!' > "${sector_output}/raw-equal-length.bin"

# Small PCM16 members cross a sector boundary and end in non-PCM metadata.
write_wave_member()
{
	local channels="$1"
	local preceding="$2"
	local extra_pcm="${3:-0}"

	if ((preceding)); then
		printf 'RIFF\xb4\x04\x00\x00WAVEJUNK\x00\x00\x00\x00'
	elif ((extra_pcm)); then
		printf 'RIFF\xbc\x04\x00\x00WAVE'
	else
		printf 'RIFF\xac\x04\x00\x00WAVE'
	fi
	printf 'fmt \x10\x00\x00\x00\x01\x00'
	if ((channels == 1)); then
		printf '\x01\x00\x22\x56\x00\x00\x44\xac\x00\x00\x02\x00'
	else
		printf '\x02\x00\x22\x56\x00\x00\x88\x58\x01\x00\x04\x00'
	fi
	if ((extra_pcm)); then
		printf '\x10\x00data\x10\x04\x00\x00'
	else
		printf '\x10\x00data\x00\x04\x00\x00'
	fi
	dd if=/dev/zero bs=1024 count=1 status=none
	if ((extra_pcm)); then
		dd if=/dev/zero bs=16 count=1 status=none
	fi
	printf 'JUNK\x80\x00\x00\x00'
	printf 'S%.0s' {1..128}
}

{ printf '\x00\x40\x00'; write_wave_member 1 0; } > \
	"${writer_output}/mono-huffman-trailing-metadata.bin"
{ printf '\x00\x48\x00'; write_wave_member 1 0; } > \
	"${writer_output}/mono-encrypted-trailing-metadata.bin"
{ printf '\x00\x40\x00'; write_wave_member 1 0 16; } > \
	"${writer_output}/mono-partial-pcm-fallback.bin"
{ printf '\x00\x41\x00'; write_wave_member 2 0; } > \
	"${writer_output}/stereo-huffman-trailing-metadata.bin"
{ printf '\x01\x40\x00'; write_wave_member 1 1; } > \
	"${writer_output}/mono-standard-leading-metadata.bin"
{ printf '\x09\x41\x00'; write_wave_member 2 1; } > \
	"${writer_output}/stereo-extended-leading-metadata.bin"

# Compound sectors retain the actual method byte before Huffman data.
{
	printf '\x00\xff\x01'
	printf '%b' \
		'\x41\x00\x41\x70\x07\xc2\xf6\xb0\x6e\xdb\x0c\xac' \
		'\x31\x5c\x48\x29\x87\xa7\xc3\x08\xfb\xf7\x26\x9c' \
		'\x32\x77\xcf\x26\x6d\xbb\xff\x57\xad\xaa\xaa\x7f' \
		'\x00\x00\x00\x80\xff\xff\xff\xff\xff\xff\xff\xff' \
		'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xbf\x09'
} > "${sector_output}/mono-huffman-adpcm.bin"
{
	printf '\x00\xff\x01'
	printf '%b' \
		'\x81\x00\x41\xf0\x3b\x10\xec\x07\x7d\xd5\x57\x7d' \
		'\x5d\xd7\x75\x06\x06\xeb\x18\x8e\x4d\x34\x63\x60' \
		'\x0a\x8f\xe3\xc3\x30\x3c\x85\xdc\xbb\xff\xff\xc3' \
		'\x59\xf6\x79\xee\x9d\xd9\xdd\xfb\xb6\x6d\xbb\x6d' \
		'\x43\x55\xad\xaa\xaa\xaa\xaa\xfe\xff\x01\x00\x00' \
		'\x00\x00\x00\xc0\xff\xff\xff\xff\xff\xff\xfb\x03'
} > "${sector_output}/stereo-huffman-adpcm.bin"

# A bounded encoded stream contains all byte values and repeated updates.
{
	printf '\xff\x01'
	printf '%b' \
		'\x00\x11\xe0\x02\x34\xe0\x09\x56\x41\x37\x48\x07' \
		'\x3f\x82\x4a\xe0\x0a\x68\xa1\x67\xb8\x1a\x76\x87' \
		'\xe9\xc1\x87\xa8\x22\x72\x89\x68\x82\xa7\xb0\x2a' \
		'\x74\x0b\xe9\xe2\x8f\x41\x65\xe0\x1a\xd0\xc6\x9e' \
		'\xe3\xd5\x71\xf7\x38\x7d\xf4\x41\x56\x21\x73\x91' \
		'\xd1\x48\x9e\xa4\x55\x52\x37\x29\x9d\xf8\x51\x52' \
		'\x29\x71\x95\xd0\x8a\x9e\xc5\xd5\x62\x77\x31\xbd' \
		'\xf0\x61\x54\x31\x72\x19\xd1\x0c\x9e\x86\x55\x43' \
		'\xb7\x21\xdd\xfc\xe3\xa0\x72\xe0\x3a\xa0\x9d\x7b' \
		'\x9e\xaf\x9e\x77\x9f\xa7\x9f\x7d\xa0\xab\xa0\x73' \
		'\xa1\xa3\xa1\x79\xa2\xad\xa2\x75\xa3\xa5\xa3\x7e' \
		'\xa4\xa9\xa4\x71\xa5\xa1\xa5\x7a\xa6\xae\xa6\x76' \
		'\xa7\xa6\xa7\x7c\xa8\xaa\xa8\x72\xa9\xa2\xa9\x78' \
		'\xaa\xac\xaa\x74\xab\xa4\x2b\x7f\xac\xa8\xac\x70' \
		'\xad\xa0\x2d\x7b\x2e\xaf\x2e\x77\x2f\xa7\x2f\x7d' \
		'\x30\xab\x30\x73\x31\xa3\x31\x79\x32\xad\x32\x75' \
		'\x33\xa5\x33\x7e\x34\xa9\x34\x71\x35\xa1\x35\x7a' \
		'\x36\xae\x36\x76\x37\xa6\x37\x7c\x38\xaa\x38\x72' \
		'\x39\xa2\x39\x78\x3a\xac\x3a\x74\x3b\xa4\xbb\xff' \
		'\x78\x50\x79\xe0\x7a\x40\x7b\xef\xf9\x7e\xf5\x7d' \
		'\xf7\xfb\xf4\x77\x1f\xf0\x55\xe0\x73\xc1\x47\x83' \
		'\xe7\x09\x6f\x15\x5e\x37\xbc\x74\xb8\x1f\xf1\x54' \
		'\xe2\x71\xc5\x43\x8b\xeb\x19\x77\x35\x6e\x77\xdc' \
		'\xf4\x38\x1f\x72\x55\xe4\x72\xc9\x45\x93\xe3\x29' \
		'\x67\x55\x4e\xb7\x9c\x74\xd9\x1f\x73\x54\xe6\x70' \
		'\xcd\x41\x9b\xed\x39\x7b\x75\x76\xf7\xec\xf4\x59' \
		'\x1f\xb4\x55\x68\x73\xd1\x46\xa3\xe5\x49\x6b\x95' \
		'\x56\x37\xad\x74\x9a\x1f\xb5\x54\x6a\x71\xd5\x42' \
		'\xab\xe9\x59\x73\xb5\x66\x77\xcd\xf4\x1a\x1f\x36' \
		'\x55\x6c\x72\xd9\x44\xb3\xe1\x69\x63\xd5\x46\xb7' \
		'\x8d\x74\xeb\x1f\x37\x54\x6e\x70\xdd\x40\xbb\xee' \
		'\x79\x7d\xf5\x7a\xf7\xf5\xf4\x6b\x1f\xd8\x55\xb0' \
		'\x73\x61\x47\xc3\xe6\x89\x6d\x15\x5b\x37\xb6\x74' \
		'\xac\x1f\xd9\x54\xb2\x71\x65\x43\xcb\xea\x99\x75' \
		'\x35\x6b\x77\xd6\xf4\x2c\x1f\x5a\x55\xb4\x72\x69' \
		'\x45\xd3\xe2\xa9\x65\x55\x4b\xb7\x96\x74\xcd\x1f' \
		'\x5b\x54\xb6\x70\x6d\x41\xdb\xec\xb9\x79\x75\x73' \
		'\xf7\xe6\xf4\x4d\x1f\x9c\x55\x38\x73\x71\x46\xe3' \
		'\xe4\xc9\x69\x95\x53\x37\xa7\x74\x8e\x1f\x9d\x54' \
		'\x3a\x71\x75\x42\xeb\xe8\xd9\x71\xb5\x63\x77\xc7' \
		'\xf4\x0e\x1f\x1e\x55\x3c\x72\x79\x44\xf3\xe0\xe9' \
		'\x61\xd5\x43\xb7\x87\x74\xff\x3f\x3e\xa8\x7c\xe0' \
		'\xfa\x80\xf6\xbf\xe7\xff\xab\xff\x77\xff\xd7\xcf' \
		'\xb5\x95\x75\x35\x55\x15\xf5\x74\xb4\x34\xd4\x54' \
		'\x94\x14\xb4\x74\x77\xb6\xb7\x36\x37\xd6\xd7\x56' \
		'\x57\x96\x97\x16\x17\xf6\xaf\x2a\x69\x2c\xec\xe2' \
		'\xe4\x60\x67\x63\x65\x61\x66\x62\x64\xa0\xa7\xa3' \
		'\xa5\xa1\xa6\xa2\xa4\x20\x27\x23\x25\x21\x26\x22' \
		'\x24\x60\x6b\x6c\xa1\x69\x69\xad\x2d\xad\xaa\x20' \
		'\x6d\xa2\xa3\x22\x23\x62\x6c\xa2\xa0\x62\x62\x71' \
		'\x7e\x76\x7a\x72\x7c\x74\x78\xb0\xbf\xb7\xbb\xb3' \
		'\xbd\xb5\xb9\xb1\xbe\xb6\xba\xb2\xbc\xb4\xb8\x30' \
		'\x3f\x37\x3b\x33\x3d\x35\x39\x31\x3e\x36\x3a\x32' \
		'\x3c\x34\x38\xf0\xff\xdf\xae\xac\xd6\xa8\x86\xd4' \
		'\xa2\xa0\xb2\x84\xc2\xd0\xba\xbc\xb8\x7f\x49\x61' \
		'\xb1\x01\x11\x81\xb9\x7f\xff\xd5\x94\xe4\xa4\xc4' \
		'\x84\x04\x24\x56\x84\x56\xa5\x05\x65\x94\x16\xc4' \
		'\x04\xa6\x06\x65\x46\x66\x25\x84\x05\x64\xc6\x84' \
		'\xe5\x67\xa7\x27\xc7\x47\x87\x07\xff\x8f\x8a\xfe' \
		'\x9b\x99\x1a\x16\x15\x97\x14\x1b\x11\xfc\x2f\x35' \
		'\x25\x24\x31\xf4\x5f\xd2\xdf\xc0\xa0\xc8\x84\x80' \
		'\x98\x7f\x11\x31\xe1\xff\xa3\xa3\xc2\x22\xc2\x83' \
		'\x83\x42\x42\xff\x06\x06\x05\xfc\x0b\xf8\x1f\x18' \
		'\x10\x1c\xf8\xf7\xef\xbf\xff\x01\xff\xfe\xfe\xfd' \
		'\xf7\xf7\xef\x5f\x3f\xde\x7f\x04'
} > "${huffman_output}/diverse-adaptive.bin"
