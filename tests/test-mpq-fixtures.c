/*
 *  test-mpq-fixtures.c -- libmpq regression tests.
 *
 *  Copyright (c) 2026-2026 Maik Broemme <mbroemme@libmpq.org>
 *
 *  This file is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU Lesser General Public License as published by
 *  the Free Software Foundation; either version 2.1 of the License, or
 *  (at your option) any later version.
 *
 *  This file is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public License
 *  along with this file; if not, see <https://www.gnu.org/licenses/>.
 */

/* Verify checked-in synthetic feature and patch archives and extracted payloads. */
#include "mpq-api.h"
#include "mpq-attributes.h"
#include "mpq-bit.h"
#include "mpq-block.h"
#include "mpq-crypto.h"
#include "mpq-endian.h"
#include "mpq-het.h"
#include "mpq-reader.h"
#include "mpq-signature.h"
#include "mpq-source.h"
#include "test-mpq-helper.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

/* Fixed source checksums independently calculated with Python zlib/hashlib. */
static const struct
{
    const char *name;
    uint32_t crc32;
    uint64_t filetime;
    uint8_t md5[16];
} fixture_attributes[] = {
    { "overview.txt",
      0xf71965bau,
      UINT64_C(132537600000000000),
      { 0xf5, 0xe5, 0x06, 0xc1, 0x64, 0x65, 0x86, 0xcd, 0x58, 0x76, 0x06, 0xb0, 0x62, 0x04, 0xf1,
        0xed } },
    { "implode.txt",
      0x2ce532adu,
      UINT64_C(132537600010000000),
      { 0xa0, 0x79, 0xd5, 0xed, 0x48, 0x9d, 0x59, 0xa9, 0xf4, 0x5c, 0x9f, 0x55, 0x8f, 0x1f, 0xd7,
        0xda } },
    { "huffman.txt",
      0x47235a97u,
      UINT64_C(132537600020000000),
      { 0xf6, 0x50, 0xc7, 0x98, 0x96, 0x89, 0xf9, 0x22, 0x71, 0xa3, 0x94, 0x3a, 0x3c, 0x25, 0xee,
        0xf7 } },
    { "zlib.txt",
      0xea5fc117u,
      UINT64_C(132537600030000000),
      { 0x3f, 0x05, 0x9e, 0xf6, 0x75, 0xa6, 0xfc, 0xe3, 0x9e, 0x54, 0x80, 0x6f, 0x26, 0xfe, 0x4c,
        0x72 } },
    { "pkware.txt",
      0x82285a55u,
      UINT64_C(132537600040000000),
      { 0x0a, 0x10, 0xc8, 0xf8, 0x6d, 0xf0, 0xd5, 0x2e, 0x36, 0x47, 0xe9, 0x09, 0x01, 0xfa, 0x90,
        0xd4 } },
    { "bzip2.txt",
      0x2be7a7e3u,
      UINT64_C(132537600050000000),
      { 0x78, 0x69, 0xaf, 0xe0, 0x13, 0x02, 0x71, 0xcd, 0x5b, 0x98, 0x11, 0x0d, 0x16, 0x84, 0x34,
        0x7e } },
    { "chain.txt",
      0x8372ab88u,
      UINT64_C(132537600060000000),
      { 0x79, 0xa4, 0x34, 0x56, 0x2e, 0xc2, 0xed, 0x83, 0xb8, 0x1e, 0xc2, 0x41, 0x0f, 0x67, 0x16,
        0xb0 } },
    { "encrypted-compress.txt",
      0xfbef4a69u,
      UINT64_C(132537600070000000),
      { 0x4b, 0xae, 0x0b, 0xc2, 0x36, 0xc5, 0x41, 0x7f, 0xff, 0xa3, 0x08, 0x7a, 0x95, 0xf2, 0xfb,
        0xc0 } },
    { "wave-mono.wav",
      0x59ffecd9u,
      UINT64_C(132537600080000000),
      { 0xe1, 0x8b, 0x97, 0xb6, 0xf3, 0x30, 0x2d, 0x25, 0xa3, 0x31, 0x87, 0x39, 0x89, 0xc0, 0x69,
        0x55 } },
    { "wave-stereo.wav",
      0x4d4cd05fu,
      UINT64_C(132537600090000000),
      { 0xfb, 0x82, 0x14, 0xa2, 0x6c, 0x59, 0x01, 0xda, 0xd6, 0xdd, 0x25, 0xf3, 0x69, 0xd2, 0xad,
        0xbc } },
    { "sparse.txt",
      0x44d36045u,
      UINT64_C(132537600100000000),
      { 0xe4, 0xb2, 0xc1, 0x4a, 0x6f, 0x59, 0xd0, 0x75, 0x2e, 0x0e, 0x59, 0xd2, 0xfe, 0x02, 0xb2,
        0xae } },
    { "sparse-zlib.txt",
      0x44d36045u,
      UINT64_C(132537600110000000),
      { 0xe4, 0xb2, 0xc1, 0x4a, 0x6f, 0x59, 0xd0, 0x75, 0x2e, 0x0e, 0x59, 0xd2, 0xfe, 0x02, 0xb2,
        0xae } },
    { "sparse-bzip2.txt",
      0x44d36045u,
      UINT64_C(132537600120000000),
      { 0xe4, 0xb2, 0xc1, 0x4a, 0x6f, 0x59, 0xd0, 0x75, 0x2e, 0x0e, 0x59, 0xd2, 0xfe, 0x02, 0xb2,
        0xae } },
    { "lzma.txt",
      0x458cb824u,
      UINT64_C(132537600130000000),
      { 0xd8, 0x47, 0x20, 0x00, 0x6b, 0x48, 0xd5, 0x23, 0x62, 0x09, 0x8d, 0x43, 0x60, 0x3f, 0x65,
        0x82 } },
};

/* The listfile names are the complete user-file corpus in insertion order. */
static const char *const fixture_names[] = {
    "overview.txt",     "implode.txt",     "huffman.txt", "zlib.txt",
    "pkware.txt",       "bzip2.txt",       "chain.txt",   "encrypted-compress.txt",
    "wave-mono.wav",    "wave-stereo.wav", "sparse.txt",  "sparse-zlib.txt",
    "sparse-bzip2.txt", "lzma.txt",
};

/* Verify the codec entries are stored with their intended serialized methods. */
static const uint8_t fixture_methods[] = {
    0, 0, 0x01, 0x02, 0x08, 0x10, 0x03, 0, 0x41, 0x81, 0x20, 0x22, 0x30, 0x12,
};

/* Load a serialized little-endian 32-bit sector-table offset. */
static uint32_t
load_le32(const uint8_t *data)
{
    return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

/* Confirm the fixture avoids raw fallback for every advertised codec entry. */
static int
test_fixture_storage(
    mpq_archive_s *archive, const uint8_t *archive_data, size_t archive_size, uint32_t number,
    size_t name_index
)
{
    libmpq__off_t offset;
    libmpq__off_t packed;
    libmpq__off_t unpacked;
    uint32_t flags;
    uint32_t compressed;
    uint32_t encrypted;
    uint32_t imploded;
    uint32_t blocks;
    uint8_t expected_method = fixture_methods[name_index];
    uint32_t method = UINT32_MAX;

    TEST_CHECK(libmpq__block_compression(archive, number, 0, &method) == 0);
    if (name_index != 8 && name_index != 9)
        TEST_CHECK(method == (name_index == 1 ? 0x08U : name_index == 7 ? 0x02U : expected_method));

    TEST_CHECK(libmpq__file_flags(archive, number, &flags) == 0);
    TEST_CHECK(flags == archive->mpq_entry[archive->mpq_map[number].entry_index].flags);
    compressed = flags & LIBMPQ_FILE_FLAG_COMPRESS;
    encrypted = flags & LIBMPQ_FILE_FLAG_ENCRYPTED;
    imploded = flags & LIBMPQ_FILE_FLAG_IMPLODE;
    TEST_CHECK(libmpq__file_size_packed(archive, number, &packed) == 0);
    TEST_CHECK(libmpq__file_size_unpacked(archive, number, &unpacked) == 0);

    if (name_index == 1) {
        TEST_CHECK(imploded != 0 && packed < unpacked);
        return 0;
    }
    if (name_index == 7) {
        TEST_CHECK(compressed != 0 && encrypted != 0 && packed < unpacked);
        return 0;
    }
    if (expected_method == 0) {
        TEST_CHECK(compressed == 0 && imploded == 0);
        return 0;
    }

    TEST_CHECK(compressed != 0 && encrypted == 0 && packed < unpacked);
    if (name_index == 8 || name_index == 9) {

        /* test-wave checks every lossless/ADPCM sector and decoded PCM sample. */
        TEST_CHECK(libmpq__file_blocks(archive, number, &blocks) == 0 && blocks > 1);
        return 0;
    }
    TEST_CHECK(libmpq__file_blocks(archive, number, &blocks) == 0 && blocks == 1);
    TEST_CHECK(libmpq__file_offset(archive, number, &offset) == 0 && offset >= 0);
    TEST_CHECK((uint64_t)offset <= archive_size && archive_size - (size_t)offset >= 13U);
    TEST_CHECK(load_le32(archive_data + offset) == 12U);
    TEST_CHECK(archive_data[(size_t)offset + 12U] == expected_method);
    return 0;
}

/* Pin checksum presence and table contents so skipped verification cannot pass. */
static int
test_fixture_checksums(mpq_archive_s *archive, const uint8_t *raw, size_t size, uint32_t version)
{
    uint32_t files;
    uint32_t number;
    uint32_t checked = 0;

    TEST_CHECK(libmpq__archive_files(archive, &files) == 0);
    for (number = 0; number < files; ++number) {
        const mpq_entry_s *entry = &archive->mpq_entry[archive->mpq_map[number].entry_index];
        uint32_t verification = UINT32_MAX;
        int eligible = entry->unpacked_size != 0 && (entry->flags & LIBMPQ_FLAG_SINGLE) == 0 &&
                       (entry->flags & (LIBMPQ_FLAG_COMPRESSED | LIBMPQ_FLAG_COMPRESS_PKZIP));

        TEST_CHECK(((entry->flags & LIBMPQ_FLAG_CRC) != 0) == !!eligible);
        if (eligible) {
            uint32_t blocks;
            uint32_t i;
            uint32_t *offsets = NULL;
            TEST_CHECK(libmpq__file_blocks(archive, number, &blocks) == 0);
            TEST_CHECK(test_archive_offsets(archive, number, &offsets) == 0);
            TEST_CHECK(offsets[0] == (blocks + 2U) * 4U);
            TEST_CHECK(offsets[blocks + 1U] == entry->packed_size);

            /* These fixed tables are too small to benefit from compression. */
            TEST_CHECK(offsets[blocks + 1U] - offsets[blocks] == blocks * 4U);
            TEST_CHECK(entry->offset <= size && entry->packed_size <= size - entry->offset);
            for (i = 0; i < blocks; ++i) {
                uint32_t checksum = load_le32(raw + entry->offset + offsets[blocks] + i * 4U);
                TEST_CHECK(checksum != 0 && checksum != UINT32_MAX);
            }
            free(offsets);
            ++checked;
        }
        TEST_CHECK(
            libmpq__file_verify(archive, number, LIBMPQ_VERIFY_SECTOR_CRC, &verification) == 0
        );
        TEST_CHECK(verification == 0);
    }
    TEST_CHECK(checked == (version == 1 ? 13U : 14U));
    return 0;
}

/* The listfile is generated identically for both archive format versions. */
static const char fixture_listfile_v1[] = "overview.txt\n"
                                          "implode.txt\n"
                                          "huffman.txt\n"
                                          "zlib.txt\n"
                                          "pkware.txt\n"
                                          "bzip2.txt\n"
                                          "chain.txt\n"
                                          "encrypted-compress.txt\n"
                                          "wave-mono.wav\n"
                                          "wave-stereo.wav\n"
                                          "sparse.txt\n"
                                          "sparse-zlib.txt\n"
                                          "sparse-bzip2.txt\n"
                                          "(signature)\n"
                                          "(attributes)\n";
static const char fixture_listfile_v2[] = "overview.txt\n"
                                          "implode.txt\n"
                                          "huffman.txt\n"
                                          "zlib.txt\n"
                                          "pkware.txt\n"
                                          "bzip2.txt\n"
                                          "chain.txt\n"
                                          "encrypted-compress.txt\n"
                                          "wave-mono.wav\n"
                                          "wave-stereo.wav\n"
                                          "sparse.txt\n"
                                          "sparse-zlib.txt\n"
                                          "sparse-bzip2.txt\n"
                                          "lzma.txt\n"
                                          "(signature)\n"
                                          "(attributes)\n";

/* Archive and extracted-file hashes are the single fixture source of truth. */
static const char *const fixture_archive_hashes[] = {
    "43bd0c32301f03647688eb84d21031826620cba1ce8617040362345f4e3ac3bc",
    "5b6c8a1a91fcc21bfe871a770da78724b8aaf247fa0077efedaf4d8cf0ba0ff0",
};

/*
 * Independently generated NGIS trailers for the deterministic raw archives.
 * Python hashlib.sha1 and pow(m, d, n) produced these test-only values.
 */
static const uint8_t fixture_v1_strong_trailer[260] = {
    0x4e, 0x47, 0x49, 0x53, 0x33, 0x7a, 0x69, 0x04, 0xca, 0x62, 0x0d, 0xec, 0x78, 0x84, 0x94, 0x68,
    0xbf, 0xf5, 0x1e, 0x78, 0xdc, 0xd6, 0xe7, 0x6b, 0x1e, 0x68, 0xc2, 0x7b, 0x08, 0x24, 0xc8, 0x5b,
    0xb0, 0xa3, 0x7e, 0xbf, 0x91, 0x41, 0x4c, 0xe9, 0xf0, 0x23, 0x8c, 0x3c, 0xa1, 0x4c, 0x1f, 0x3d,
    0x72, 0xa7, 0x1f, 0xb8, 0xb3, 0xa5, 0x37, 0xd7, 0x60, 0xfd, 0x4c, 0x6e, 0x86, 0x4f, 0x90, 0x14,
    0x2d, 0xcb, 0xdc, 0x56, 0x19, 0xca, 0xd6, 0x1a, 0xb2, 0x37, 0x76, 0x3a, 0x1c, 0x38, 0x14, 0xe9,
    0x88, 0x82, 0xda, 0x18, 0x9e, 0xf3, 0xd9, 0x6a, 0x85, 0x2a, 0x11, 0xec, 0xce, 0x9e, 0x51, 0x1e,
    0xbc, 0xf8, 0x5c, 0x37, 0x2a, 0xfe, 0x4a, 0x9f, 0x31, 0x40, 0x57, 0xa9, 0xd5, 0xc4, 0xf0, 0xc7,
    0xa6, 0xbe, 0x2a, 0x5d, 0x14, 0x0e, 0x40, 0x25, 0x20, 0xb8, 0x8c, 0x71, 0xf9, 0x68, 0x45, 0x2f,
    0x4e, 0x61, 0xc2, 0x64, 0x4a, 0xe9, 0x93, 0x73, 0xef, 0x00, 0xb6, 0xc4, 0xbb, 0x64, 0x43, 0x57,
    0xc6, 0x01, 0x4d, 0x5f, 0xaf, 0x6c, 0x39, 0xea, 0x98, 0xa8, 0xc4, 0xce, 0x28, 0x5d, 0xdd, 0xbf,
    0xcb, 0x9a, 0x77, 0xb3, 0xab, 0x25, 0x0d, 0xa0, 0xbc, 0x14, 0x72, 0x99, 0x6b, 0x69, 0x30, 0xfc,
    0x93, 0x96, 0x14, 0x32, 0xe3, 0x7c, 0xd5, 0x96, 0xe6, 0xec, 0x85, 0xb6, 0x5d, 0x6d, 0x1a, 0xdb,
    0x66, 0x48, 0xf6, 0x29, 0x2a, 0x57, 0x26, 0xdd, 0xb5, 0xc5, 0x91, 0x1c, 0x6e, 0xc1, 0xf2, 0x9e,
    0x57, 0x78, 0xd4, 0x0a, 0x50, 0x08, 0x82, 0x10, 0x94, 0x7e, 0x5a, 0x24, 0x45, 0x44, 0x03, 0x71,
    0x2b, 0xe3, 0xd3, 0x23, 0x67, 0x2c, 0x68, 0xfe, 0x63, 0xf6, 0xa9, 0x6c, 0xaa, 0x0f, 0x9d, 0xe2,
    0x9f, 0x73, 0x22, 0x56, 0xbb, 0xf1, 0x1a, 0xcb, 0xd6, 0xb5, 0xb8, 0x9f, 0x49, 0x27, 0x43, 0x50,
    0xf5, 0xfb, 0x79, 0x82
};
static const uint8_t fixture_v2_strong_trailer[260] = {
    0x4e, 0x47, 0x49, 0x53, 0x4a, 0x20, 0xb3, 0xb8, 0x7e, 0xe3, 0xbf, 0x37, 0x74, 0x14, 0x59, 0xab,
    0xa1, 0x68, 0x69, 0x3f, 0x25, 0x6b, 0x1b, 0xe1, 0x10, 0xd8, 0x91, 0x7c, 0x99, 0xa2, 0x02, 0x2b,
    0x43, 0x31, 0xed, 0x55, 0x6f, 0x43, 0xc7, 0x35, 0x16, 0x9b, 0xac, 0xf2, 0xf3, 0x9c, 0x97, 0xd4,
    0xf9, 0xe3, 0x48, 0x58, 0xc0, 0x39, 0x3c, 0x87, 0x66, 0xed, 0x85, 0x5c, 0xa6, 0xb6, 0x10, 0xe3,
    0x3b, 0xae, 0x1a, 0x7f, 0xeb, 0xf0, 0x62, 0xcf, 0xd9, 0x45, 0x7d, 0x89, 0x51, 0x6f, 0x50, 0xf0,
    0xc2, 0x24, 0xb6, 0x89, 0x24, 0xda, 0x2e, 0x5b, 0x48, 0xf7, 0x72, 0x7b, 0xfb, 0xec, 0xd0, 0xea,
    0xbe, 0x49, 0x29, 0x79, 0xae, 0xbb, 0x93, 0x0a, 0x56, 0x32, 0x11, 0xa2, 0xf5, 0x7d, 0x7a, 0xee,
    0xc8, 0x6c, 0x65, 0xb4, 0x14, 0xa4, 0x76, 0x0a, 0x9c, 0xe2, 0xe4, 0xa3, 0x32, 0x76, 0x7c, 0xc5,
    0x31, 0x4f, 0x96, 0xd2, 0xc3, 0xfd, 0x38, 0xad, 0x3c, 0xc7, 0xc3, 0x5e, 0xae, 0x1a, 0xea, 0x45,
    0x09, 0x08, 0xc2, 0xc4, 0x6a, 0x87, 0x7e, 0x49, 0x30, 0x57, 0xc5, 0x37, 0x96, 0xef, 0x3b, 0x99,
    0x5a, 0x85, 0xcf, 0x6f, 0x6e, 0x8c, 0x2f, 0x1e, 0x7b, 0x27, 0xdb, 0xb5, 0x22, 0xbb, 0x57, 0xdd,
    0x40, 0x01, 0xd8, 0x66, 0x6f, 0xb0, 0xcd, 0x66, 0xd6, 0xe3, 0x64, 0x8e, 0x61, 0x19, 0xf7, 0x2f,
    0xc5, 0x8f, 0x57, 0xf2, 0xf6, 0x21, 0x76, 0x92, 0xfe, 0xad, 0x8e, 0xb6, 0xe7, 0x5c, 0xe7, 0xd7,
    0x2a, 0x60, 0x88, 0x6e, 0x3e, 0x14, 0xa6, 0x61, 0xa2, 0xc7, 0xa6, 0x56, 0x26, 0xb4, 0x7b, 0x94,
    0x27, 0xe7, 0x46, 0x69, 0x80, 0x63, 0x1b, 0xab, 0xb1, 0x96, 0x56, 0x78, 0xa8, 0xdd, 0x3a, 0xeb,
    0x8d, 0xf9, 0xdb, 0x7a, 0xfe, 0x89, 0x90, 0x4b, 0xf6, 0x0a, 0x95, 0xbd, 0x8c, 0x16, 0x63, 0x38,
    0x1a, 0x09, 0x31, 0xad
};

static const char *const fixture_file_hashes[2][15] = {
    {
        "722f1acc2acd306abaed0466ffbbfd568e09f5e7da8d63eba86f19c1c2adde73",
        "1ad8d61488c18eb2e0e12cc4306c3d0348edd6c1777c09c87e217c26963b2141",
        "8168cb4d878fe1a16587e9a118c026b5f6be7fa660030811a442a9e7c2072ef7",
        "89e5241816f19dd4d5566667a065e1d026697276d068d0656a5ec596645e13d4",
        "006806ff106cfe33cd8b52e3a9d12232860b9bdeb34d0bcf4692eac7eb8f59e9",
        "c4e6c57d3e5ab628c085aca85a943434381032b7da8f39045c97797ffb399fe7",
        "167de694bb690e3d03311689fcbd5ff7e7357f3e8dcd2cef867f4c7f40b42ff9",
        "def68c91e0a61582507c1199e134b230d193f6cd9625e898d70431239d1426a8",
        "32475acd7b286a3c19b3ac65bc919478900c25d688b6e925d1278384e0ae5450",
        "9256f5652671f4a608804432074d59afa94b74475a8bb34b5df8cf37e3488d40",
        "e4249a848cb3ae3cd031a01dcafa0f6f378b2542963035db8440e680f9d84381",
        "e4249a848cb3ae3cd031a01dcafa0f6f378b2542963035db8440e680f9d84381",
        "e4249a848cb3ae3cd031a01dcafa0f6f378b2542963035db8440e680f9d84381",
        "1c1c534fce9fe0fdd104a0ee14321741e84b51a7d6ec499de93bf5672bbe784d",
        NULL,
    },
    {
        "722f1acc2acd306abaed0466ffbbfd568e09f5e7da8d63eba86f19c1c2adde73",
        "1ad8d61488c18eb2e0e12cc4306c3d0348edd6c1777c09c87e217c26963b2141",
        "8168cb4d878fe1a16587e9a118c026b5f6be7fa660030811a442a9e7c2072ef7",
        "89e5241816f19dd4d5566667a065e1d026697276d068d0656a5ec596645e13d4",
        "006806ff106cfe33cd8b52e3a9d12232860b9bdeb34d0bcf4692eac7eb8f59e9",
        "c4e6c57d3e5ab628c085aca85a943434381032b7da8f39045c97797ffb399fe7",
        "167de694bb690e3d03311689fcbd5ff7e7357f3e8dcd2cef867f4c7f40b42ff9",
        "def68c91e0a61582507c1199e134b230d193f6cd9625e898d70431239d1426a8",
        "32475acd7b286a3c19b3ac65bc919478900c25d688b6e925d1278384e0ae5450",
        "9256f5652671f4a608804432074d59afa94b74475a8bb34b5df8cf37e3488d40",
        "e4249a848cb3ae3cd031a01dcafa0f6f378b2542963035db8440e680f9d84381",
        "e4249a848cb3ae3cd031a01dcafa0f6f378b2542963035db8440e680f9d84381",
        "e4249a848cb3ae3cd031a01dcafa0f6f378b2542963035db8440e680f9d84381",
        "da99ea7c15a1e60401f49c86b7d541714437891c4fc4a12d1dcff6674775e976",
        "5062529fc4cf90c04e97cff8971286d6546edcb22a550766e21b2daa406f5850",
    },
};

/* Verify one archive's bytes, version, listfile, and extracted payloads. */
static int
test_fixture(const char *path, uint32_t expected_version, size_t fixture_index)
{
    mpq_archive_s *archive = NULL;
    uint8_t *archive_data = NULL;
    uint8_t *file_data = NULL;
    size_t archive_size;
    size_t file_size;
    char hash[65];
    uint32_t archive_version;
    uint32_t file_count;
    uint32_t number;
    uint64_t signature_extent;
    size_t i;
    size_t names_count = sizeof(fixture_names) / sizeof(fixture_names[0]) - (fixture_index == 0);
    const char *fixture_listfile = fixture_index == 0 ? fixture_listfile_v1 : fixture_listfile_v2;

    TEST_CHECK(test_read_path(path, &archive_data, &archive_size) == 0);
    TEST_CHECK(test_sha256(archive_data, archive_size, hash) == 0);
    TEST_CHECK(strcmp(hash, fixture_archive_hashes[fixture_index]) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__archive_version(archive, &archive_version) == 0);
    TEST_CHECK(archive_version == expected_version);
    TEST_CHECK(libmpq__archive_files(archive, &file_count) == 0);
    TEST_CHECK(file_count == names_count + 3);
    {
        const uint8_t *trailer =
            fixture_index == 0 ? fixture_v1_strong_trailer : fixture_v2_strong_trailer;
        uint32_t signatures = 0;
        uint32_t mismatches = UINT32_MAX;
        mpq_file_attributes_s attributes;
        TEST_CHECK(libmpq__archive_signatures(archive, &signatures) == 0);
        TEST_CHECK(signatures == (LIBMPQ_SIGNATURE_WEAK | LIBMPQ_SIGNATURE_STRONG));
        TEST_CHECK(
            libmpq__archive_verify(
                archive, LIBMPQ_SIGNATURE_WEAK, test_signature_public_key,
                sizeof(test_signature_public_key), &mismatches
            ) == 0
        );
        TEST_CHECK(mismatches == 0);
        TEST_CHECK(
            libmpq__archive_verify(
                archive, LIBMPQ_SIGNATURE_STRONG, test_strong_signature_public_key,
                sizeof(test_strong_signature_public_key), &mismatches
            ) == 0
        );
        TEST_CHECK(mismatches == 0);
        TEST_CHECK(libmpq__archive_signature_extent(archive, &signature_extent) == 0);
        TEST_CHECK(signature_extent <= archive_size);
        TEST_CHECK(archive_size - (size_t)signature_extent == sizeof(fixture_v1_strong_trailer));
        TEST_CHECK(
            memcmp(archive_data + signature_extent, trailer, sizeof(fixture_v1_strong_trailer)) == 0
        );
        TEST_CHECK(libmpq__file_number(archive, "(signature)", &number) == 0);
        TEST_CHECK(libmpq__file_flags(archive, number, &signatures) == 0);
        TEST_CHECK(signatures == LIBMPQ_FLAG_EXISTS);
        TEST_CHECK(test_archive_read(archive, number, &file_data, &file_size) == 0);
        TEST_CHECK(file_size == 72 && memcmp(file_data, "\0\0\0\0\0\0\0\0", 8) == 0);
        free(file_data);
        file_data = NULL;
        TEST_CHECK(libmpq__file_attributes(archive, number, &attributes) == 0);
        TEST_CHECK(attributes.crc32 == 0 && attributes.filetime == 0 && attributes.patch_bit == 0);
        for (i = 0; i < sizeof(attributes.md5); ++i)
            TEST_CHECK(attributes.md5[i] == 0);
    }
    TEST_CHECK(test_fixture_checksums(archive, archive_data, archive_size, expected_version) == 0);

    /* Verify the generated listfile and resolve every name it advertises. */
    TEST_CHECK(libmpq__file_number(archive, "(listfile)", &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &file_data, &file_size) == 0);
    TEST_CHECK(file_size == strlen(fixture_listfile));
    TEST_CHECK(memcmp(file_data, fixture_listfile, file_size) == 0);
    TEST_CHECK(test_sha256(file_data, file_size, hash) == 0);
    TEST_CHECK(strcmp(hash, fixture_file_hashes[fixture_index][names_count]) == 0);
    free(file_data);
    file_data = NULL;

    for (i = 0; i < names_count; ++i) {
        mpq_file_attributes_s attributes;
        TEST_CHECK(libmpq__file_number(archive, fixture_names[i], &number) == 0);
        TEST_CHECK(libmpq__file_attributes(archive, number, &attributes) == 0);
        TEST_CHECK(attributes.flags == (fixture_index == 0 ? 7u : 15u));
        TEST_CHECK(attributes.crc32 == fixture_attributes[i].crc32);
        TEST_CHECK(attributes.filetime == fixture_attributes[i].filetime);
        TEST_CHECK(memcmp(attributes.md5, fixture_attributes[i].md5, 16) == 0);
        TEST_CHECK(attributes.patch_bit == 0);
        if (strstr(fixture_names[i], ".wav") == NULL) {
            uint32_t verification = UINT32_MAX;
            TEST_CHECK(libmpq__file_verify(archive, number, LIBMPQ_VERIFY_ALL, &verification) == 0);
            TEST_CHECK(verification == 0);
        }
        TEST_CHECK(test_fixture_storage(archive, archive_data, archive_size, number, i) == 0);
        TEST_CHECK(test_archive_read(archive, number, &file_data, &file_size) == 0);
        if (i >= 10 && i <= 12) {
            uint8_t expected[TEST_SPARSE_FIXTURE_SIZE];
            test_sparse_payload(expected, sizeof(expected));
            TEST_CHECK(file_size == sizeof(expected));
            TEST_CHECK(memcmp(file_data, expected, sizeof(expected)) == 0);
        }
        TEST_CHECK(test_sha256(file_data, file_size, hash) == 0);
        TEST_CHECK(strcmp(hash, fixture_file_hashes[fixture_index][i]) == 0);
        free(file_data);
        file_data = NULL;
    }

    TEST_CHECK(libmpq__archive_close(archive) == 0);
    free(archive_data);
    return 0;
}

/*
 * Add independently generated external strong trailers after the public
 * writer has deterministically finalized each raw MPQ feature fixture.
 */
static int
append_strong_trailer(const char *path, const uint8_t trailer[LIBMPQ_STRONG_TRAILER_SIZE])
{
    FILE *file = fopen(path, "ab");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fwrite(trailer, 1, LIBMPQ_STRONG_TRAILER_SIZE, file) == LIBMPQ_STRONG_TRAILER_SIZE);
    TEST_CHECK(fclose(file) == 0);
    return 0;
}

/*
 * Refresh the canonical archives without decoding/re-encoding lossy samples.
 * Text comes from the canonical corpus; PCM is the original documented formula.
 * Private attribute serialization preserves this corpus's sector-CRC layout;
 * signing and MPQE finalization exercise the public writer APIs.
 */
static int
refresh_fixture(const char *path, uint32_t version, size_t fixture_index)
{
    static const uint8_t auth[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    mpq_archive_s *source = NULL;
    size_t count = sizeof(fixture_names) / sizeof(fixture_names[0]) - (fixture_index == 0);
    uint8_t *payloads[14] = { NULL };
    size_t sizes[14];
    mpq_file_options_s storage[14];
    char output[512];
    size_t i;
    unsigned encrypted;
    TEST_CHECK(libmpq__archive_open(&source, path, 0) == 0);
    for (i = 0; i < count; ++i) {
        uint32_t number;
        TEST_CHECK(libmpq__file_number(source, fixture_names[i], &number) == 0);
        TEST_CHECK(test_archive_read(source, number, &payloads[i], &sizes[i]) == 0);
        memset(&storage[i], 0, sizeof(storage[i]));
        TEST_CHECK(libmpq__file_flags(source, number, &storage[i].flags) == 0);
        storage[i].flags &= ~LIBMPQ_FLAG_EXISTS;
        storage[i].compression_first = i == 7 ? 2 : fixture_methods[i];
        storage[i].compression_next = storage[i].compression_first;
        if (i == 13)
            storage[i].compression_first = storage[i].compression_next = LIBMPQ_COMPRESSION_LZMA;
        if (i == 8 || i == 9) {
            size_t frame;
            size_t channels = i == 8 ? 1 : 2;
            storage[i].compression_first = LIBMPQ_COMPRESSION_ZLIB;
            for (frame = 0; frame < 7000; ++frame) {
                size_t channel;
                int32_t phase = (int32_t)((frame * 17) % 4096);
                int32_t base = phase < 2048 ? phase - 1024 : 3072 - phase;
                for (channel = 0; channel < channels; ++channel) {
                    uint16_t sample = (uint16_t)(base * 24 + (channel ? 1800 : 0));
                    size_t offset = 44 + (frame * channels + channel) * 2;
                    payloads[i][offset] = (uint8_t)sample;
                    payloads[i][offset + 1] = (uint8_t)(sample >> 8);
                }
            }
        }
    }
    TEST_CHECK(libmpq__archive_close(source) == 0);
    for (encrypted = 0; encrypted < 2; ++encrypted) {
        mpq_archive_s *writer = NULL;
        mpq_archive_create_options_s options = { version - 1, 32, 4096,
                                                 LIBMPQ_ARCHIVE_CREATE_COMPRESSION_EXTENDED,
                                                 fixture_index == 0 ? 7 : 15 };
        mpq_file_options_s list_storage = { LIBMPQ_FILE_FLAG_SINGLE, 0, 0, 0, 0 };
        mpq_file_options_s attribute_storage = { LIBMPQ_FILE_FLAG_COMPRESS |
                                                     LIBMPQ_FILE_FLAG_SECTOR_CRC,
                                                 LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_ZLIB,
                                                 0, 0 };
        const char *list = fixture_index == 0 ? fixture_listfile_v1 : fixture_listfile_v2;
        uint8_t *attributes = NULL;
        size_t attribute_size;
        TEST_CHECK(snprintf(output, sizeof(output), "%s%s", path, encrypted ? "e" : "") > 0);
        if (encrypted)
            TEST_CHECK(
                libmpq__archive_create_mpqe(&writer, output, auth, sizeof(auth) - 1, &options) == 0
            );
        else
            TEST_CHECK(libmpq__archive_create(&writer, output, &options) == 0);
        for (i = 0; i < count; ++i) {
            mpq_writer_s *file = NULL;
            TEST_CHECK(
                libmpq__writer_begin(
                    writer, fixture_names[i], (libmpq__off_t)sizes[i], &storage[i], &file
                ) == 0
            );
            TEST_CHECK(libmpq__writer_timestamp(file, fixture_attributes[i].filetime) == 0);
            TEST_CHECK(libmpq__writer_write(file, payloads[i], (libmpq__off_t)sizes[i]) == 0);
            TEST_CHECK(libmpq__writer_finish(file) == 0);
        }
        TEST_CHECK(
            libmpq__archive_sign(
                writer, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                sizeof(test_signature_private_key)
            ) == 0
        );
        TEST_CHECK(
            libmpq__archive_add_data(
                writer, LIBMPQ_LISTFILE_NAME, (const uint8_t *)list, (libmpq__off_t)strlen(list),
                &list_storage
            ) == 0
        );
        TEST_CHECK(
            libmpq__attributes_serialize(
                writer->write_attributes, writer->write_capacity, writer->write_next_block,
                options.attributes, &attributes, &attribute_size
            ) == 0
        );

        /*
         * Preserve the fixture's explicit checksummed attributes, not the default
         * generated storage. Its self row and the signature row remain zero.
         */
        writer->write_attributes_flags = 0;
        TEST_CHECK(
            libmpq__archive_add_data(
                writer, LIBMPQ_ATTRIBUTES_NAME, attributes, (libmpq__off_t)attribute_size,
                &attribute_storage
            ) == 0
        );
        free(attributes);
        TEST_CHECK(libmpq__archive_close(writer) == 0);
        if (!encrypted) {
            const uint8_t *trailer =
                fixture_index == 0 ? fixture_v1_strong_trailer : fixture_v2_strong_trailer;
            TEST_CHECK(append_strong_trailer(output, trailer) == 0);
        }
    }
    for (i = 0; i < count; ++i)
        free(payloads[i]);
    return 0;
}

/* Frame/encrypt only the payload, preserving the plaintext common envelope. */
static int
fixture_v3_store_table(
    uint8_t *output, const uint8_t *input, size_t size, int packed, uint32_t key,
    size_t *stored_size
)
{
    memcpy(output, input, 12);
    *stored_size = size;
    if (packed) {
        unsigned long length = (unsigned long)size - 13;
        output[12] = LIBMPQ_COMPRESSION_ZLIB;
        TEST_CHECK(
            compress2(output + 13, &length, input + 12, (unsigned long)size - 12, 9) == Z_OK
        );
        *stored_size = (size_t)length + 13;
        TEST_CHECK(*stored_size < size);
    } else {
        memcpy(output + 12, input + 12, size - 12);
    }
    TEST_CHECK(libmpq__crypto_encrypt_block(output + 12, (uint32_t)*stored_size - 12, key) == 0);
    return 0;
}

/*
 * Retain project-owned v2 payload bytes/positions, replacing only format tables.
 * This private recipe is not public v3 writing. Unused rows remain unused;
 * zero.bin is a BET-only tail. The existing corpus includes every native codec.
 */
static int
build_v3_fixture(const char *path, int mixed, int packed, int bad_index)
{
    mpq_archive_s *source = NULL;
    mpq_md5_s digest_context;
    uint8_t digest[LIBMPQ_MD5_SIZE];
    uint8_t encoded[LIBMPQ_RSA_SIZE];
    uint8_t signature[LIBMPQ_RSA_SIZE];
    uint8_t *original;
    size_t original_size;
    uint64_t extent;
    mpq_header_s header;
    mpq_header_ex_s ex = { 0 };
    mpq_header_v3_s v3;
    uint8_t het[162] = { 0 };
    uint8_t bet[4096] = { 0 };
    const char *names[33] = { 0 };
    uint8_t *wire;
    size_t position;
    size_t record_bytes;
    size_t hash_bytes;
    size_t bet_size;
    size_t stored_size;
    uint32_t signature_row = 0;
    FILE *file;
    char input[512];
    TEST_CHECK(snprintf(input, sizeof(input), "%s/mpq-v2-features.mpq", FIXTURE_DIR) > 0);
    TEST_CHECK(test_read_path(input, &original, &original_size) == 0);
    TEST_CHECK(libmpq__archive_open(&source, input, 0) == 0);
    TEST_CHECK(libmpq__archive_signature_extent(source, &extent) == 0);
    TEST_CHECK(extent >= 68 && (uint64_t)extent <= original_size);
    TEST_CHECK(source->mpq_header.block_table_count == 32);
    for (uint32_t i = 0; i < 17; i++) {
        uint32_t number;
        const char *name = i < 14    ? fixture_names[i]
                           : i == 14 ? "(listfile)"
                           : i == 15 ? "(attributes)"
                                     : "(signature)";
        TEST_CHECK(libmpq__file_number(source, name, &number) == 0);
        uint32_t row = source->mpq_entry[source->mpq_map[number].entry_index].classic_source_index;
        TEST_CHECK(row < 32 && names[row] == NULL);
        names[row] = name;
        if (i == 16)
            signature_row = row;
    }
    names[32] = "zero.bin";
    TEST_CHECK(libmpq__bit_bytes(33, 134, &record_bytes) == 0);
    TEST_CHECK(libmpq__bit_bytes(33, 58, &hash_bytes) == 0);
    bet_size = 88 + 33 * 4 + record_bytes + hash_bytes;
    TEST_CHECK(bet_size <= sizeof(bet));
    libmpq__store_le32(het, LIBMPQ_HET_SIGNATURE);
    libmpq__store_le32(het + 4, 1);
    libmpq__store_le32(het + 8, sizeof(het) - 12);
    libmpq__store_le32(het + 12, sizeof(het) - 12);
    libmpq__store_le32(het + 16, 33);
    libmpq__store_le32(het + 20, 67);
    libmpq__store_le32(het + 24, 64);
    libmpq__store_le32(het + 28, 6);
    libmpq__store_le32(het + 36, 6);
    libmpq__store_le32(het + 40, 51);
    libmpq__store_le32(bet, LIBMPQ_BET_SIGNATURE);
    libmpq__store_le32(bet + 4, 1);
    libmpq__store_le32(bet + 8, (uint32_t)bet_size - 12);
    libmpq__store_le32(bet + 12, (uint32_t)bet_size - 12);
    libmpq__store_le32(bet + 16, 33);
    libmpq__store_le32(bet + 24, 134);
    libmpq__store_le32(bet + 32, 64);
    libmpq__store_le32(bet + 36, 96);
    libmpq__store_le32(bet + 40, 128);
    libmpq__store_le32(bet + 44, 134);
    libmpq__store_le32(bet + 48, 64);
    libmpq__store_le32(bet + 52, 32);
    libmpq__store_le32(bet + 56, 32);
    libmpq__store_le32(bet + 60, 6);
    libmpq__store_le32(bet + 68, 58);
    libmpq__store_le32(bet + 72, 2);
    libmpq__store_le32(bet + 76, 56);
    libmpq__store_le32(bet + 80, (uint32_t)hash_bytes);
    libmpq__store_le32(bet + 84, 33);
    for (uint32_t i = 0; i < 33; i++) {
        const mpq_block_s zero = { (uint32_t)extent, 0, 0, LIBMPQ_FLAG_EXISTS };
        const mpq_block_s *block = i < 32 ? &source->mpq_block[i] : &zero;
        uint8_t *records = bet + 88 + 33 * 4;
        uint64_t base = (uint64_t)i * 134;
        libmpq__store_le32(bet + 88 + i * 4, block->flags);
        TEST_CHECK(libmpq__bit_set(records, record_bytes, base, 64, block->offset) == 0);
        TEST_CHECK(
            libmpq__bit_set(records, record_bytes, base + 64, 32, block->unpacked_size) == 0
        );
        TEST_CHECK(libmpq__bit_set(records, record_bytes, base + 96, 32, block->packed_size) == 0);
        TEST_CHECK(libmpq__bit_set(records, record_bytes, base + 128, 6, i) == 0);
        if (names[i] != NULL) {
            uint64_t hash;
            mpq_het_hash_s parts;
            TEST_CHECK(libmpq__het_hash_filename(names[i], &hash) == 0);
            TEST_CHECK(libmpq__het_hash_partition(hash, 64, 67, &parts) == 0);
            uint32_t slot = parts.initial_slot;
            while (het[44 + slot] != 0)
                slot = (slot + 1) % 67;
            het[44 + slot] = parts.name_hash1;
            TEST_CHECK(libmpq__bit_set(het + 111, 51, slot * 6, 6, i) == 0);
            TEST_CHECK(
                libmpq__bit_set(records + record_bytes, hash_bytes, i * 58, 56, parts.name_hash2) ==
                0
            );
            TEST_CHECK(libmpq__bit_set(records + record_bytes, hash_bytes, i * 58 + 56, 2, 3) == 0);
        }
    }
    if (bad_index) {
        uint32_t slot = 0;
        while (slot < 67 && het[44 + slot] != LIBMPQ_HET_SLOT_FREE)
            slot++;
        TEST_CHECK(slot < 67);
        het[44 + slot] = 0x80;
        TEST_CHECK(libmpq__bit_set(het + 111, 51, slot * 6, 6, 63) == 0);
    }
    wire = calloc(1, (size_t)extent + sizeof(het) + bet_size + 4096);
    TEST_CHECK(wire != NULL);
    memcpy(wire, original, (size_t)extent);
    free(original);
    position = (size_t)extent;
    v3.het_table_offset = position;
    TEST_CHECK(
        fixture_v3_store_table(
            wire + position, het, sizeof(het), packed, 0xc3af3770u, &stored_size
        ) == 0
    );
    position += stored_size;
    v3.bet_table_offset = position;
    TEST_CHECK(
        fixture_v3_store_table(wire + position, bet, bet_size, packed, 0xec83b3a3u, &stored_size) ==
        0
    );
    position += stored_size;
    header = source->mpq_header;
    header.version = LIBMPQ_ARCHIVE_VERSION_3;
    header.header_size = 68;
    header.hash_table_offset = header.block_table_offset = 0;
    if (mixed) {
        size_t bytes = header.hash_table_count * LIBMPQ_HASH_ENTRY_WIRE_SIZE;
        header.hash_table_offset = (uint32_t)position;
        TEST_CHECK(
            libmpq__hash_table_encode(
                source->mpq_hash, header.hash_table_count, wire + position, bytes
            ) == 0
        );
        TEST_CHECK(
            libmpq__crypto_encrypt_block(wire + position, (uint32_t)bytes, 0xc3af3770u) == 0
        );
        position += bytes;
        bytes = 32 * LIBMPQ_BLOCK_ENTRY_WIRE_SIZE;
        header.block_table_offset = (uint32_t)position;
        TEST_CHECK(libmpq__block_table_encode(source->mpq_block, 32, wire + position, bytes) == 0);
        TEST_CHECK(
            libmpq__crypto_encrypt_block(wire + position, (uint32_t)bytes, 0xec83b3a3u) == 0
        );
        position += bytes;
    } else {
        header.hash_table_count = header.block_table_count = 0;
    }
    v3.archive_size = position;
    header.archive_size = (uint32_t)position;
    TEST_CHECK(libmpq__header_encode(&header, wire, 32) == 0);
    TEST_CHECK(libmpq__header_ex_encode(&ex, wire + 32, 12) == 0);
    TEST_CHECK(libmpq__header_v3_encode(&v3, wire + 44, 24) == 0);
    size_t signature_offset = source->mpq_block[signature_row].offset;
    memset(wire + signature_offset, 0, LIBMPQ_SIGNATURE_SIZE);
    libmpq__md5_init(&digest_context);
    libmpq__md5_update(&digest_context, wire, position);
    libmpq__md5_final(&digest_context, digest);
    libmpq__rsa_md5_encode(digest, encoded);
    TEST_CHECK(libmpq__rsa_weak_operation(test_signature_private_key, encoded, signature) == 0);
    for (size_t i = 0; i < sizeof(signature); i++)
        wire[signature_offset + 8 + i] = signature[sizeof(signature) - 1 - i];
    file = fopen(path, "wb+");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fwrite(wire, 1, position, file) == position);
    TEST_CHECK(fclose(file) == 0);
    free(wire);
    TEST_CHECK(libmpq__archive_close(source) == 0);
    return 0;
}

/* Compare every decoded codec against the independent existing synthetic corpus. */
static int
test_v3_fixture(const char *path, int mixed)
{
    mpq_archive_s *reference = NULL;
    mpq_archive_s *archive = NULL;
    char input[512];
    uint32_t files;
    uint32_t mismatches;
    TEST_CHECK(build_v3_fixture(path, mixed, 0, 0) == 0);
    if (mixed) {
        uint8_t *committed;
        uint8_t *generated;
        size_t committed_size;
        size_t generated_size;
        char fixture_path[512];
        TEST_CHECK(
            snprintf(fixture_path, sizeof(fixture_path), "%s/mpq-v3-features.mpq", FIXTURE_DIR) > 0
        );
        TEST_CHECK(test_read_path(fixture_path, &committed, &committed_size) == 0);
        TEST_CHECK(test_read_path(path, &generated, &generated_size) == 0);
        TEST_CHECK(
            committed_size == generated_size && memcmp(committed, generated, committed_size) == 0
        );
        free(committed);
        free(generated);
    }
    TEST_CHECK(snprintf(input, sizeof(input), "%s/mpq-v2-features.mpq", FIXTURE_DIR) > 0);
    TEST_CHECK(libmpq__archive_open(&reference, input, 0) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__archive_files(archive, &files) == 0 && files == 18);
    TEST_CHECK(archive->entry_count == 33);
    TEST_CHECK(
        libmpq__archive_verify(
            archive, LIBMPQ_SIGNATURE_WEAK, test_signature_public_key,
            sizeof(test_signature_public_key), &mismatches
        ) == 0
    );
    TEST_CHECK(mismatches == 0);
    for (uint32_t i = 0; i < 18; i++) {
        const char *name = i < 14    ? fixture_names[i]
                           : i == 14 ? "(listfile)"
                           : i == 15 ? "(attributes)"
                           : i == 16 ? "(signature)"
                                     : "zero.bin";
        uint32_t number;
        uint32_t again;
        uint32_t row;
        uint8_t *actual;
        uint8_t *expected = NULL;
        size_t size;
        size_t expected_size = 0;
        mpq_stream_s *stream = NULL;
        libmpq__off_t transferred;
        libmpq__off_t position;
        TEST_CHECK(libmpq__file_number(archive, name, &number) == 0);
        TEST_CHECK(libmpq__file_number(archive, name, &again) == 0 && again == number);
        row = archive->mpq_map[number].entry_index;
        TEST_CHECK((archive->mpq_entry[row].source_mask & LIBMPQ_ENTRY_SOURCE_BET) != 0);
        if (i != 17 && mixed) {
            uint32_t h1;
            uint32_t h2;
            uint32_t h3;
            libmpq__file_hash(name, &h1, &h2, &h3);
            TEST_CHECK(libmpq__file_number_from_hash(archive, h1, h2, h3, &again) == 0);
            TEST_CHECK(again == number);
        }
        TEST_CHECK(test_archive_read(archive, number, &actual, &size) == 0);
        if (i < 16) {
            TEST_CHECK(libmpq__file_number(reference, name, &again) == 0);
            TEST_CHECK(test_archive_read(reference, again, &expected, &expected_size) == 0);
            TEST_CHECK(size == expected_size && memcmp(actual, expected, size) == 0);
        } else if (i == 17) {
            TEST_CHECK(size == 0 && archive->mpq_entry[row].source_mask == LIBMPQ_ENTRY_SOURCE_BET);
        }
        TEST_CHECK(libmpq__stream_open_name(archive, name, &stream) == 0);
        TEST_CHECK(libmpq__stream_size(stream, &position) == 0 && (uint64_t)position == size);
        for (size_t offset = 0; offset < size;) {
            uint8_t chunk[37];
            size_t count = size - offset < sizeof(chunk) ? size - offset : sizeof(chunk);
            memset(chunk, 0xa5, sizeof(chunk));
            TEST_CHECK(libmpq__stream_read(stream, chunk, count, &transferred) == 0);
            TEST_CHECK(
                (uint64_t)transferred == count && memcmp(chunk, actual + offset, count) == 0
            );
            offset += count;
        }
        TEST_CHECK(libmpq__stream_tell(stream, &position) == 0 && (uint64_t)position == size);
        TEST_CHECK(libmpq__stream_read(stream, NULL, 0, &transferred) == 0 && transferred == 0);
        for (uint32_t seek = 0; seek < 7 && size != 0; seek++) {
            uint8_t byte;
            size_t offset = ((size_t)seek * 997) % size;
            TEST_CHECK(libmpq__stream_seek(stream, (libmpq__off_t)offset, LIBMPQ_SEEK_SET) == 0);
            TEST_CHECK(
                libmpq__stream_read(stream, &byte, 1, &transferred) == 0 && transferred == 1
            );
            TEST_CHECK(byte == actual[offset]);
        }
        TEST_CHECK(libmpq__stream_close(stream) == 0);
        free(actual);
        free(expected);
    }
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(libmpq__archive_close(reference) == 0);
    TEST_CHECK(remove(path) == 0);
    return 0;
}

/* Reject an occupied HET slot whose packed index has no BET row. */
static int
test_v3_bad_slot(void)
{
    const char *path = "fixture-v3-bad-slot.mpq";
    mpq_archive_s *archive = NULL;
    int32_t result;

    TEST_CHECK(build_v3_fixture(path, 0, 1, 1) == 0);
    result = libmpq__archive_open(&archive, path, 0);
    TEST_CHECK(result == LIBMPQ_ERROR_FORMAT && archive == NULL);
    TEST_CHECK(remove(path) == 0);
    return 0;
}

typedef struct
{
    FILE *file;
    uint64_t corrupt_offset;
} patch_fixture_source_s;

/* Corrupt only the borrowed patch-info digest, never the fixture on disk. */
static int32_t
patch_fixture_read_at(void *context, libmpq__off_t offset, uint8_t *buffer, size_t size)
{
    patch_fixture_source_s *source = context;

    if (offset < 0 || (uint64_t)offset > LONG_MAX ||
        fseek(source->file, (long)offset, SEEK_SET) != 0)
        return LIBMPQ_ERROR_SEEK;
    if (fread(buffer, 1, size, source->file) != size)
        return LIBMPQ_ERROR_READ;
    if ((uint64_t)offset <= source->corrupt_offset &&
        source->corrupt_offset - (uint64_t)offset < size)
        buffer[source->corrupt_offset - (uint64_t)offset] ^= 1;
    return 0;
}

/* Validate digest failure through a borrowed source owned by the caller. */
static int
test_patch_fixture_integrity(FILE *file, const char *path, uint64_t member_offset)
{
    patch_fixture_source_s source = { file, member_offset + 12 };
    mpq_archive_s *archive = NULL;
    uint8_t payload[128];
    uint32_t number;
    libmpq__off_t size;
    libmpq__off_t transferred = -1;
    long source_size;

    TEST_CHECK(fseek(file, 0, SEEK_END) == 0);
    source_size = ftell(file);
    TEST_CHECK(source_size > 0);
    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, patch_fixture_read_at, source_size, 0, path) == 0
    );
    TEST_CHECK(libmpq__file_number(archive, "overview.txt", &number) == 0);
    TEST_CHECK(libmpq__patch_payload_size(archive, number, &size) == 0);
    TEST_CHECK(
        libmpq__patch_payload_read(archive, number, NULL, payload, sizeof(payload), &transferred) ==
        LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(transferred == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Exercise public PTCH access against committed BSD0 fixtures. */
static int
test_patch_fixture(uint32_t version)
{
    static const uint8_t expected[2][112] = {
        { 0x50, 0x54, 0x43, 0x48, 0x80, 0x00, 0x00, 0x00, 0x88, 0x01, 0x00, 0x00, 0x10, 0x00,
          0x00, 0x00, 0x4d, 0x44, 0x35, 0x5f, 0x28, 0x00, 0x00, 0x00, 0xf5, 0xe5, 0x06, 0xc1,
          0x64, 0x65, 0x86, 0xcd, 0x58, 0x76, 0x06, 0xb0, 0x62, 0x04, 0xf1, 0xed, 0xbd, 0x91,
          0x30, 0x57, 0x4d, 0x91, 0x3d, 0x6c, 0xce, 0xc4, 0x7d, 0x34, 0x1a, 0x29, 0xd0, 0x62,
          0x58, 0x46, 0x52, 0x4d, 0x36, 0x00, 0x00, 0x00, 0x42, 0x53, 0x44, 0x30, 0x00, 0x00,
          0x00, 0x00, 0x88, 0x42, 0x53, 0x44, 0x49, 0x46, 0x46, 0x34, 0x30, 0x0c, 0x06, 0x80,
          0x10, 0x06, 0x80, 0x10, 0x06, 0x80, 0x10, 0x0a, 0x88, 0xfc, 0xf9, 0x0b, 0xf0, 0x48,
          0xae, 0x07, 0xfa, 0x07, 0x00, 0x85, 0xff, 0xad, 0x06, 0xff, 0xf7, 0xea },
        { 0x50, 0x54, 0x43, 0x48, 0x82, 0x00, 0x00, 0x00, 0x88, 0x01, 0x00, 0x00, 0x12, 0x00,
          0x00, 0x00, 0x4d, 0x44, 0x35, 0x5f, 0x28, 0x00, 0x00, 0x00, 0xf5, 0xe5, 0x06, 0xc1,
          0x64, 0x65, 0x86, 0xcd, 0x58, 0x76, 0x06, 0xb0, 0x62, 0x04, 0xf1, 0xed, 0x78, 0xa9,
          0x01, 0xdf, 0x03, 0x75, 0x8f, 0xa6, 0x2e, 0x8d, 0x04, 0x71, 0x96, 0x8d, 0x79, 0x34,
          0x58, 0x46, 0x52, 0x4d, 0x38, 0x00, 0x00, 0x00, 0x42, 0x53, 0x44, 0x30, 0x00, 0x00,
          0x00, 0x00, 0x88, 0x42, 0x53, 0x44, 0x49, 0x46, 0x46, 0x34, 0x30, 0x0c, 0x06, 0x80,
          0x12, 0x06, 0x80, 0x12, 0x06, 0x80, 0x12, 0x0a, 0x82, 0x02, 0xfd, 0x09, 0x00, 0x8d,
          0x49, 0xfd, 0x09, 0xb9, 0x02, 0x12, 0xfc, 0xad, 0x07, 0xf2, 0x06, 0x43, 0x07, 0x98 }
    };
    char path[512];
    mpq_archive_s *archive = NULL;
    uint32_t number;
    uint32_t flags;
    libmpq__off_t size;
    libmpq__off_t target_size;
    libmpq__off_t member_offset;
    libmpq__off_t transferred = -1;
    uint8_t payload[112];
    size_t expected_size = version == 1 ? 110 : 112;

    TEST_CHECK(
        snprintf(path, sizeof(path), "%s/mpq-v%u-features-patch.mpq", FIXTURE_DIR, version) > 0
    );
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "overview.txt", &number) == 0);
    TEST_CHECK(libmpq__file_offset(archive, number, &member_offset) == 0);
    TEST_CHECK(libmpq__file_flags(archive, number, &flags) == 0);
    TEST_CHECK((flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0);
    TEST_CHECK(libmpq__patch_payload_size(archive, number, &size) == 0);
    TEST_CHECK((uint64_t)size == expected_size);
    TEST_CHECK(libmpq__file_size_unpacked(archive, number, &target_size) == 0);
    TEST_CHECK(target_size != size);
    TEST_CHECK(
        libmpq__patch_payload_read(archive, number, NULL, payload, size - 1, &transferred) ==
        LIBMPQ_ERROR_SIZE
    );
    TEST_CHECK(transferred == 0);
    TEST_CHECK(
        libmpq__patch_payload_read(
            archive, number, "overview.txt", payload, sizeof(payload), &transferred
        ) == 0
    );
    TEST_CHECK(transferred == size && memcmp(payload, expected[version - 1], expected_size) == 0);
    TEST_CHECK(memcmp(payload, "PTCH", 4) == 0);
    TEST_CHECK(
        libmpq__patch_payload_read(archive, number, NULL, NULL, size, &transferred) ==
        LIBMPQ_ERROR_SIZE
    );
    TEST_CHECK(transferred == 0);
    TEST_CHECK(libmpq__patch_payload_size(archive, number, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(
        libmpq__patch_payload_read(archive, number, NULL, payload, size, NULL) == LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(libmpq__patch_payload_size(archive, UINT32_MAX, &size) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(size == 0);
    TEST_CHECK(
        libmpq__patch_payload_read(
            archive, UINT32_MAX, NULL, payload, sizeof(payload), &transferred
        ) == LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(transferred == 0);
    TEST_CHECK(libmpq__file_number(archive, "patch-only.txt", &number) == 0);
    TEST_CHECK(libmpq__patch_payload_size(archive, number, &size) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(
        libmpq__patch_payload_read(archive, number, NULL, payload, sizeof(payload), &transferred) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(transferred == 0);
    TEST_CHECK(libmpq__file_number(archive, "pkware.txt", &number) == 0);
    TEST_CHECK(libmpq__file_flags(archive, number, &flags) == 0);
    TEST_CHECK((flags & LIBMPQ_FILE_FLAG_DELETE_MARKER) != 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);

    /* A digest mismatch must fail public reads without escaping decoded bytes. */
    {
        FILE *file = fopen(path, "rb");
        int result;
        int close_status;

        TEST_CHECK(file != NULL);
        result = test_patch_fixture_integrity(file, path, (uint64_t)member_offset);
        close_status = fclose(file);
        TEST_CHECK(result == 0 && close_status == 0);
    }
    return 0;
}

/* Validate the committed v3 patch through public metadata and decoded PTCH APIs. */
static int
test_v3_patch_fixture(void)
{
    const char *path = FIXTURE_DIR "/mpq-v3-features-patch.mpq";
    static const char *const names[] = { "overview.txt", "zlib.txt", "encrypted-compress.txt" };
    mpq_archive_s *archive = NULL;
    uint8_t *wire = NULL;
    size_t wire_size;
    libmpq__off_t overview_offset;
    uint32_t number;
    uint32_t flags;
    TEST_CHECK(test_read_path(path, &wire, &wire_size) == 0);
    TEST_CHECK(wire_size == 2652 && crc32(0, wire, (uInt)wire_size) == 0xfe4396f4u);
    TEST_CHECK(
        wire_size >= 68 && libmpq__load_le32(wire + 4) == 0x44 && libmpq__load_le16(wire + 12) == 2
    );
    TEST_CHECK(libmpq__load_le64(wire + 44) == wire_size);
    free(wire);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3 && archive->files == 7);
    TEST_CHECK(
        archive->mpq_het.header.entry_count == 7 && archive->mpq_bet.header.entry_count == 7
    );
    for (size_t i = 0; i < 3; i++) {
        uint8_t *payload;
        libmpq__off_t size;
        libmpq__off_t transferred;
        libmpq__off_t target;
        TEST_CHECK(libmpq__file_number(archive, names[i], &number) == 0);
        {
            uint32_t hashes[3];
            uint32_t classic;
            libmpq__file_hash(names[i], &hashes[0], &hashes[1], &hashes[2]);
            TEST_CHECK(
                libmpq__file_number_from_hash(archive, hashes[0], hashes[1], hashes[2], &classic) ==
                    0 &&
                classic == number
            );
        }
        TEST_CHECK(
            libmpq__file_flags(archive, number, &flags) == 0 &&
            (flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0
        );
        TEST_CHECK(
            libmpq__patch_payload_size(archive, number, &size) == 0 && size >= 68 && size <= 4096
        );
        TEST_CHECK(libmpq__file_size_unpacked(archive, number, &target) == 0 && target != size);
        payload = malloc((size_t)size);
        TEST_CHECK(payload != NULL);
        TEST_CHECK(
            libmpq__patch_payload_read(
                archive, number, names[i], payload, size - 1, &transferred
            ) == LIBMPQ_ERROR_SIZE &&
            transferred == 0
        );
        TEST_CHECK(
            libmpq__patch_payload_read(archive, number, names[i], payload, size, &transferred) ==
                0 &&
            transferred == size
        );
        TEST_CHECK(memcmp(payload, "PTCH", 4) == 0 && memcmp(payload + 64, "BSD0", 4) == 0);
        if (i == 0) {
            static const uint8_t expected[] = "Version three patch\n";
            TEST_CHECK(size > 68 && target == sizeof(expected) - 1);
            TEST_CHECK(libmpq__file_offset(archive, number, &overview_offset) == 0);
        }
        if (i == 2)
            TEST_CHECK(
                (flags &
                 (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY)) ==
                (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY)
            );
        if (i != 0) {
            libmpq__off_t packed;
            TEST_CHECK(
                libmpq__file_size_packed(archive, number, &packed) == 0 && packed < size + 28
            );
        }
        free(payload);
    }
    TEST_CHECK(libmpq__file_number(archive, "zero.bin", &number) == 0);
    TEST_CHECK(
        libmpq__file_flags(archive, number, &flags) == 0 &&
        (flags & LIBMPQ_FILE_FLAG_DELETE_MARKER) != 0
    );
    TEST_CHECK(libmpq__file_number(archive, "folder/reference.bin", &number) == 0);
    TEST_CHECK(
        libmpq__file_flags(archive, number, &flags) == 0 &&
        (flags & LIBMPQ_FILE_FLAG_PATCH_FILE) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    {
        FILE *file = fopen(path, "rb");
        int result;
        int close_status;
        TEST_CHECK(file != NULL);
        result = test_patch_fixture_integrity(file, path, (uint64_t)overview_offset);
        close_status = fclose(file);
        TEST_CHECK(result == 0 && close_status == 0);
    }
    return 0;
}

/* Generate the same small v4 feature set through the public plain/MPQE writers. */
static int
build_v4_fixture(const char *path, int mpqe)
{
    static const uint8_t auth[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    static const char *const names[] = { "overview.txt", "large.bin", "folder/sector.txt",
                                         "remove.txt", "empty.bin" };
    mpq_archive_create_options_s create = { LIBMPQ_ARCHIVE_VERSION_4, 16, 4096,
                                            LIBMPQ_ARCHIVE_CREATE_LISTFILE,
                                            LIBMPQ_ATTRIBUTE_CRC32 | LIBMPQ_ATTRIBUTE_MD5 |
                                                LIBMPQ_ATTRIBUTE_FILETIME };
    mpq_archive_s *writer = NULL;
    uint8_t large[16421];
    uint8_t sector[8192];
    const uint8_t *payloads[] = { (const uint8_t *)"Synthetic MPQ v4 overview.\n", large, sector,
                                  (const uint8_t *)"Delete this synthetic member.\n", NULL };
    const size_t sizes[] = { 27, sizeof(large), sizeof(sector), 30, 0 };
    for (size_t i = 0; i < sizeof(large); ++i)
        large[i] = (uint8_t)(i * 37 + 11);
    for (size_t i = 0; i < sizeof(sector); ++i)
        sector[i] = (uint8_t)('A' + i % 23);
    if (mpqe)
        TEST_CHECK(
            libmpq__archive_create_mpqe(&writer, path, auth, sizeof(auth) - 1, &create) == 0
        );
    else
        TEST_CHECK(libmpq__archive_create(&writer, path, &create) == 0);
    for (size_t i = 0; i < 5; ++i) {
        mpq_writer_s *file = NULL;
        mpq_file_options_s storage = { LIBMPQ_FILE_FLAG_SINGLE, 0, 0, 0, 0 };
        if (i == 1)
            storage.flags = LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY;
        if (i == 2) {
            storage.flags = LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED |
                            LIBMPQ_FILE_FLAG_SECTOR_CRC;
            storage.compression_first = storage.compression_next = LIBMPQ_COMPRESSION_ZLIB;
        }
        TEST_CHECK(
            libmpq__writer_begin(writer, names[i], (libmpq__off_t)sizes[i], &storage, &file) == 0
        );
        TEST_CHECK(
            libmpq__writer_timestamp(file, UINT64_C(132537600000000000) + i * 10000000) == 0
        );
        if (sizes[i] != 0)
            TEST_CHECK(libmpq__writer_write(file, payloads[i], (libmpq__off_t)sizes[i]) == 0);
        TEST_CHECK(libmpq__writer_finish(file) == 0);
    }
    TEST_CHECK(libmpq__archive_close(writer) == 0);
    return 0;
}

/* Reproduce committed v4 bytes before checking contents, metadata and raw integrity. */
static int
test_v4_fixture(const char *path, int mpqe)
{
    static const uint8_t auth[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    static const char *const names[] = { "overview.txt", "large.bin", "folder/sector.txt",
                                         "remove.txt", "empty.bin" };
    const size_t sizes[] = { 27, 16421, 8192, 30, 0 };
    mpq_archive_s *archive = NULL;
    uint32_t files;

    {
        char generated_path[512];
        uint8_t *committed = NULL;
        uint8_t *generated = NULL;
        size_t committed_size = 0;
        size_t generated_size = 0;
        int reproduced;

        TEST_CHECK(
            test_temp_path(
                generated_path, sizeof(generated_path), mpqe ? "v4-mpqe-recipe" : "v4-mpq-recipe"
            ) == 0
        );
        reproduced = build_v4_fixture(generated_path, mpqe) == 0 &&
                     test_read_path(path, &committed, &committed_size) == 0 &&
                     test_read_path(generated_path, &generated, &generated_size) == 0 &&
                     committed_size == generated_size &&
                     memcmp(committed, generated, committed_size) == 0;
        free(committed);
        free(generated);
        if (remove(generated_path) != 0)
            reproduced = 0;
        TEST_CHECK(reproduced);
    }
    if (mpqe)
        TEST_CHECK(libmpq__archive_open_mpqe(&archive, path, 0, auth, sizeof(auth) - 1) == 0);
    else
        TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_HET_SIGNATURE) == 0);
    TEST_CHECK(libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_BET_SIGNATURE) == 0);
    TEST_CHECK(archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4);
    TEST_CHECK(
        archive->mpq_header.header_size == 0xd0 && archive->mpq_header_v4.raw_chunk_size == 0x4000
    );
    TEST_CHECK(archive->mpq_het.header.entry_count == archive->mpq_bet.header.entry_count);
    TEST_CHECK(libmpq__archive_files(archive, &files) == 0 && files == 7);
    for (size_t i = 0; i < 5; ++i) {
        uint32_t number;
        uint32_t mismatch = UINT32_MAX;
        uint8_t *data = NULL;
        size_t size;
        mpq_file_attributes_s attributes;
        mpq_entry_s *entry;
        TEST_CHECK(libmpq__file_number(archive, names[i], &number) == 0);
        entry = &archive->mpq_entry[archive->mpq_map[number].entry_index];
        {
            uint32_t hashes[3];
            uint32_t classic;
            libmpq__file_hash(names[i], &hashes[0], &hashes[1], &hashes[2]);
            TEST_CHECK(
                libmpq__file_number_from_hash(archive, hashes[0], hashes[1], hashes[2], &classic) ==
                0
            );
            TEST_CHECK(classic == number);
        }

        TEST_CHECK(entry->source_mask == (LIBMPQ_ENTRY_SOURCE_CLASSIC | LIBMPQ_ENTRY_SOURCE_BET));
        TEST_CHECK(entry->classic_source_index == entry->bet_source_index);
        TEST_CHECK(libmpq__reader_offsets_acquire(archive, number, names[i]) == 0);
        TEST_CHECK(test_archive_read(archive, number, &data, &size) == 0 && size == sizes[i]);
        TEST_CHECK(
            libmpq__file_verify(archive, number, LIBMPQ_VERIFY_ALL, &mismatch) == 0 && mismatch == 0
        );
        TEST_CHECK(libmpq__file_attributes(archive, number, &attributes) == 0);
        TEST_CHECK(attributes.filetime == UINT64_C(132537600000000000) + i * 10000000);
        if (i == 0)
            TEST_CHECK(memcmp(data, "Synthetic MPQ v4 overview.\n", size) == 0);
        if (i == 3)
            TEST_CHECK(memcmp(data, "Delete this synthetic member.\n", size) == 0);
        for (size_t j = 0; j < size && (i == 1 || i == 2); ++j)
            TEST_CHECK(data[j] == (i == 1 ? (uint8_t)(j * 37 + 11) : (uint8_t)('A' + j % 23)));
        if (i == 1)
            TEST_CHECK(
                (entry->flags & (LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY)) ==
                (LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY)
            );
        if (i == 2)
            TEST_CHECK(
                (entry->flags & LIBMPQ_FILE_FLAG_SECTOR_CRC) != 0 && entry->packed_size < size
            );
        free(data);
        TEST_CHECK(libmpq__reader_offsets_release(archive, number) == 0);
    }
    if (mpqe) {
        uint8_t *plain = NULL;
        uint8_t *logical;
        size_t length;
        TEST_CHECK(test_read_path(FIXTURE_DIR "/mpq-v4-features.mpq", &plain, &length) == 0);
        logical = malloc(length);
        TEST_CHECK(logical != NULL);
        TEST_CHECK(libmpq__source_read_at(archive->source, 0, logical, length) == 0);
        TEST_CHECK(memcmp(plain, logical, length) == 0);
        free(logical);
        free(plain);
    }
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Transactions operate on a fixture copy and preserve its bytes on abort. */
static int
test_v4_fixture_update(void)
{
    const char *path = "fixture-v4-update.mpq";
    uint8_t *original = NULL;
    uint8_t *actual = NULL;
    size_t original_size;
    size_t actual_size;
    FILE *file;
    mpq_update_s *update = NULL;
    mpq_archive_s *archive = NULL;
    uint32_t number;
    uint32_t mismatch;
    TEST_CHECK(test_read_path(FIXTURE_DIR "/mpq-v4-features.mpq", &original, &original_size) == 0);
    file = fopen(path, "wb");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fwrite(original, 1, original_size, file) == original_size && fclose(file) == 0);
    TEST_CHECK(libmpq__update_begin(&update, path) == 0);
    TEST_CHECK(libmpq__update_remove(update, "large.bin") == 0);
    TEST_CHECK(libmpq__update_abort(update) == 0);
    TEST_CHECK(test_read_path(path, &actual, &actual_size) == 0);
    TEST_CHECK(actual_size == original_size && memcmp(actual, original, original_size) == 0);
    free(actual);
    free(original);
    TEST_CHECK(libmpq__update_begin(&update, path) == 0);
    TEST_CHECK(
        libmpq__update_replace_data(
            update, "overview.txt", (const uint8_t *)"updated\n", 8, NULL
        ) == 0
    );
    TEST_CHECK(
        libmpq__update_add_data(update, "added.txt", (const uint8_t *)"added\n", 6, NULL) == 0
    );
    TEST_CHECK(libmpq__update_remove(update, "remove.txt") == 0);
    TEST_CHECK(libmpq__update_rename(update, "empty.bin", "renamed.bin") == 0);
    TEST_CHECK(libmpq__update_commit(update) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(
        archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
        archive->mpq_header_v4.raw_chunk_size == 0x4000
    );
    TEST_CHECK(libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_HET_SIGNATURE) == 0);
    TEST_CHECK(libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_BET_SIGNATURE) == 0);
    TEST_CHECK(libmpq__file_number(archive, "large.bin", &number) == 0);
    TEST_CHECK(libmpq__reader_offsets_acquire(archive, number, "large.bin") == 0);
    TEST_CHECK(
        libmpq__file_verify(archive, number, LIBMPQ_VERIFY_ALL, &mismatch) == 0 && mismatch == 0
    );
    TEST_CHECK(libmpq__reader_offsets_release(archive, number) == 0);
    TEST_CHECK(libmpq__file_number(archive, "remove.txt", &number) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_number(archive, "renamed.bin", &number) == 0);
    TEST_CHECK(libmpq__file_number(archive, "overview.txt", &number) == 0);
    actual = NULL;
    TEST_CHECK(test_archive_read(archive, number, &actual, &actual_size) == 0);
    TEST_CHECK(actual_size == 8 && memcmp(actual, "updated\n", 8) == 0);
    free(actual);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(remove(path) == 0);
    return 0;
}

/* Check a prefixed archive and reject invalid high-block-table positions. */
static int
test_prefixed_v2_high_table(void)
{
    uint8_t prefixed[32769];
    uint8_t *extracted = NULL;
    mpq_archive_s *archive = NULL;
    size_t fixture_size;
    size_t extracted_size;
    char path[160];
    char hash[65];
    uint32_t number;
    uint64_t positions[4];
    FILE *file;
    long length = -1;
    int io_status = 0;

    file = fopen(FIXTURE_DIR "/mpq-v2-features.mpq", "rb");
    TEST_CHECK(file != NULL);
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
        (uint64_t)length > sizeof(prefixed) - 1 || fseek(file, 0, SEEK_SET) != 0)
        io_status = -1;
    if (io_status == 0 && fread(prefixed + 1, 1, (size_t)length, file) != (size_t)length)
        io_status = -1;
    if (fclose(file) != 0)
        io_status = -1;
    TEST_CHECK(io_status == 0);
    fixture_size = (size_t)length;
    TEST_CHECK(fixture_size >= LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE);
    prefixed[0] = 0;
    positions[0] = libmpq__load_le64(prefixed + 1 + LIBMPQ_HEADER_WIRE_SIZE);
    positions[1] = UINT64_MAX;
    positions[2] = (uint64_t)fixture_size - 1;
    positions[3] = LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE - 1;
    TEST_CHECK(test_temp_path(path, sizeof(path), "prefixed-v2-high-table") == 0);

    for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
        size_t written;
        int closed;

        libmpq__store_le64(prefixed + 1 + LIBMPQ_HEADER_WIRE_SIZE, positions[i]);
        file = fopen(path, "wb");
        TEST_CHECK(file != NULL);
        written = fwrite(prefixed, 1, fixture_size + 1, file);
        closed = fclose(file);
        TEST_CHECK(written == fixture_size + 1 && closed == 0);
        if (i != 0) {
            TEST_CHECK(libmpq__archive_open(&archive, path, 1) == LIBMPQ_ERROR_FORMAT);
            TEST_CHECK(archive == NULL);
            continue;
        }
        TEST_CHECK(libmpq__archive_open(&archive, path, 1) == 0);
        TEST_CHECK(libmpq__file_number(archive, "overview.txt", &number) == 0);
        TEST_CHECK(test_archive_read(archive, number, &extracted, &extracted_size) == 0);
        TEST_CHECK(test_sha256(extracted, extracted_size, hash) == 0);
        TEST_CHECK(strcmp(hash, fixture_file_hashes[1][0]) == 0);
        free(extracted);
        extracted = NULL;
        TEST_CHECK(libmpq__archive_close(archive) == 0);
        archive = NULL;
    }
    TEST_CHECK(remove(path) == 0);
    return 0;
}

/* Verify both deterministic fixture formats against the embedded manifest. */
int
main(int argc, char **argv)
{
    char path[512];
    size_t i;

    if (argc == 3 &&
        (strcmp(argv[1], "--v4-output") == 0 || strcmp(argv[1], "--v4-mpqe-output") == 0))
        return build_v4_fixture(argv[2], strcmp(argv[1], "--v4-mpqe-output") == 0);

    if (argc == 3 &&
        (strcmp(argv[1], "--v3-output") == 0 || strcmp(argv[1], "--v3-only-output") == 0 ||
         strcmp(argv[1], "--v3-packed-output") == 0)) {
        TEST_CHECK(
            build_v3_fixture(
                argv[2], strcmp(argv[1], "--v3-only-output") != 0,
                strcmp(argv[1], "--v3-packed-output") == 0, 0
            ) == 0
        );
        return 0;
    }

    for (i = 0; i < 2; ++i) {
        TEST_CHECK(
            snprintf(path, sizeof(path), "%s/mpq-v%zu-features.mpq", FIXTURE_DIR, i + 1) > 0
        );
        if (argc == 2 && strcmp(argv[1], "--refresh") == 0) {
            TEST_CHECK(refresh_fixture(path, (uint32_t)(i + 1), i) == 0);
            continue;
        }
        TEST_CHECK(test_fixture(path, (uint32_t)(i + 1), i) == 0);
        TEST_CHECK(test_patch_fixture((uint32_t)(i + 1)) == 0);
    }
    if (argc == 1) {
        TEST_CHECK(test_prefixed_v2_high_table() == 0);
        TEST_CHECK(test_v4_fixture(FIXTURE_DIR "/mpq-v4-features.mpq", 0) == 0);
        TEST_CHECK(test_v4_fixture(FIXTURE_DIR "/mpq-v4-features.mpqe", 1) == 0);
        TEST_CHECK(test_v4_fixture_update() == 0);
        TEST_CHECK(test_v3_patch_fixture() == 0);
        TEST_CHECK(test_v3_fixture("fixture-v3-mixed.mpq", 1) == 0);
        TEST_CHECK(test_v3_fixture("fixture-v3-bet.mpq", 0) == 0);
        TEST_CHECK(test_v3_bad_slot() == 0);
    }
    return 0;
}
