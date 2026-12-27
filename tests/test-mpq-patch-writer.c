/*
 *  test-mpq-patch-writer.c -- private patch writer round-trip regressions.
 *
 *  Copyright (c) 2003-2026 Maik Broemme <mbroemme@libmpq.org>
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

#include "mpq-api.h"
#include "mpq-attributes.h"
#include "mpq-crypto.h"
#include "mpq-endian.h"
#include "mpq-file.h"
#include "mpq-md5.h"
#include "mpq-patch-reader.h"
#include "mpq-patch-writer.h"
#include "mpq-reader.h"
#include "mpq-source.h"
#include "test-mpq-helper.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/resource.h>
#endif

static const uint8_t old_data[] = "old payload";
static const uint8_t new_data[] = "new complete replacement";
static const uint8_t removed_data[] = "remove this member";
static const uint8_t retained_data[] = "keep this member";
static const uint8_t mpqe_base_auth_code[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
static const uint8_t mpqe_patch_auth_code[] = "LIBMPQ-MPQE-PATCH-AUTH-CODE-00002";
static const uint64_t original_filetime = 132537600000000000ULL;
static const uint8_t patch_tag[4] = { 'P', 'T', 'C', 'H' };
static const uint8_t md5_tag[4] = { 'M', 'D', '5', '_' };
static const uint8_t transform_tag[4] = { 'X', 'F', 'R', 'M' };
static const uint8_t bsd0_tag[4] = { 'B', 'S', 'D', '0' };

/* Create a deterministic ordinary base with three independently named files. */
static int
create_base(const char *path, uint32_t version)
{
    mpq_archive_create_options_s options = { version, 16, 4096, LIBMPQ_ARCHIVE_CREATE_LISTFILE,
                                             LIBMPQ_ATTRIBUTE_CRC32 | LIBMPQ_ATTRIBUTE_FILETIME |
                                                 LIBMPQ_ATTRIBUTE_MD5 |
                                                 LIBMPQ_ATTRIBUTE_PATCH_BIT };
    mpq_file_options_s storage = { LIBMPQ_FILE_FLAG_SINGLE, 0, 0, 0, 0 };
    mpq_file_options_s marker = { LIBMPQ_FILE_FLAG_DELETE_MARKER, 0, 0, 0, 0 };
    mpq_archive_s *archive = NULL;

    TEST_CHECK(libmpq__archive_create(&archive, path, &options) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "not-a-patch.txt", NULL, 0, &marker) ==
        LIBMPQ_ERROR_FORMAT
    );
    storage.locale = 0x409;
    storage.platform = 1;
    TEST_CHECK(
        libmpq__archive_add_data(
            archive, "replace.txt", old_data, sizeof(old_data) - 1, &storage
        ) == 0
    );
    archive->write_attributes[0].filetime = original_filetime;
    storage.locale = 0;
    storage.platform = 0;
    TEST_CHECK(
        libmpq__archive_add_data(
            archive, "remove.txt", removed_data, sizeof(removed_data) - 1, &storage
        ) == 0
    );
    TEST_CHECK(
        libmpq__archive_add_data(
            archive, "keep.txt", retained_data, sizeof(retained_data) - 1, &storage
        ) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Read a named file and compare its complete logical contents. */
static int
check_file(mpq_archive_s *archive, const char *name, const uint8_t *expected, size_t size)
{
    uint32_t number;
    uint8_t *actual = NULL;
    size_t actual_size = 0;

    TEST_CHECK(libmpq__file_number(archive, name, &number) == 0);
    TEST_CHECK(libmpq__reader_offsets_acquire(archive, number, name) == 0);
    TEST_CHECK(test_archive_read(archive, number, &actual, &actual_size) == 0);
    TEST_CHECK(libmpq__reader_offsets_release(archive, number) == 0);
    TEST_CHECK(actual_size == size && memcmp(actual, expected, size) == 0);
    free(actual);
    return 0;
}

/* Confirm that the generated archive advertises patch semantics, not just bytes. */
static int
check_patch_archive(const char *path, uint8_t replace, uint8_t remove_member)
{
    mpq_archive_s *archive = NULL;
    mpq_file_attributes_s attributes;
    mpq_patch_info_s info;
    mpq_md5_s md5;
    uint8_t *stored = NULL;
    uint8_t digest[LIBMPQ_MD5_SIZE];
    size_t stored_size = 0;
    uint64_t offset;
    uint32_t number;
    uint32_t block;
    uint32_t flags;
    uint32_t attribute_flags;

    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__archive_attributes(archive, &attribute_flags) == 0);
    TEST_CHECK((attribute_flags & LIBMPQ_ATTRIBUTE_FILETIME) == 0);
    TEST_CHECK(libmpq__file_number(archive, "(patch_metadata)", &number) == LIBMPQ_ERROR_EXIST);
    if (replace) {
        TEST_CHECK(libmpq__file_number(archive, "replace.txt", &number) == 0);
        TEST_CHECK(
            archive->mpq_entry[archive->mpq_map[number].entry_index].source_mask ==
            LIBMPQ_ENTRY_SOURCE_CLASSIC
        );
        block = archive->mpq_entry[archive->mpq_map[number].entry_index].classic_source_index;
        TEST_CHECK(libmpq__file_flags(archive, number, &flags) == 0);
        TEST_CHECK((flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0);
        TEST_CHECK((flags & LIBMPQ_FILE_FLAG_DELETE_MARKER) == 0);
        TEST_CHECK(libmpq__file_attributes(archive, number, &attributes) == 0);
        TEST_CHECK((attributes.flags & LIBMPQ_ATTRIBUTE_PATCH_BIT) != 0);
        TEST_CHECK(attributes.patch_bit == 1);
        libmpq__md5_init(&md5);
        libmpq__md5_update(&md5, new_data, sizeof(new_data) - 1);
        libmpq__md5_final(&md5, digest);
        TEST_CHECK(memcmp(attributes.md5, digest, sizeof(digest)) == 0);
        stored_size = archive->mpq_block[block].packed_size;
        TEST_CHECK(stored_size >= LIBMPQ_PATCH_INFO_SIZE + 68);
        stored = malloc(stored_size);
        TEST_CHECK(stored != NULL);
        offset = (uint64_t)archive->archive_offset + archive->mpq_block[block].offset +
                 ((uint64_t)archive->mpq_block_ex[block].offset_high << 32);
        TEST_CHECK(libmpq__source_read_at(archive->source, offset, stored, stored_size) == 0);
        TEST_CHECK(libmpq__patch_info_parse(stored, stored_size, &info) == 0);
        TEST_CHECK(info.length == LIBMPQ_PATCH_INFO_SIZE);
        TEST_CHECK(stored_size == info.length + info.data_size);
        TEST_CHECK((attributes.flags & LIBMPQ_ATTRIBUTE_CRC32) != 0);
        TEST_CHECK(attributes.crc32 == (uint32_t)crc32(0, stored, stored_size));
        TEST_CHECK(memcmp(stored + info.length, "PTCH", 4) == 0);
        TEST_CHECK(memcmp(stored + info.length + 40, digest, sizeof(digest)) == 0);
        libmpq__md5_init(&md5);
        libmpq__md5_update(&md5, old_data, sizeof(old_data) - 1);
        libmpq__md5_final(&md5, digest);
        TEST_CHECK(memcmp(stored + info.length + 24, digest, sizeof(digest)) == 0);
        libmpq__md5_init(&md5);
        libmpq__md5_update(&md5, stored + info.length, info.data_size);
        libmpq__md5_final(&md5, digest);
        TEST_CHECK(memcmp(info.md5, digest, sizeof(digest)) == 0);
        TEST_CHECK(memcmp(info.md5, attributes.md5, sizeof(digest)) != 0);
        free(stored);
        stored = NULL;
    }
    if (remove_member) {
        TEST_CHECK(libmpq__file_number(archive, "remove.txt", &number) == 0);
        TEST_CHECK(
            archive->mpq_entry[archive->mpq_map[number].entry_index].source_mask ==
            LIBMPQ_ENTRY_SOURCE_CLASSIC
        );
        block = archive->mpq_entry[archive->mpq_map[number].entry_index].classic_source_index;
        TEST_CHECK(libmpq__file_flags(archive, number, &flags) == 0);
        TEST_CHECK((flags & LIBMPQ_FILE_FLAG_DELETE_MARKER) != 0);
        TEST_CHECK((flags & LIBMPQ_FILE_FLAG_PATCH_FILE) == 0);
        TEST_CHECK(archive->mpq_block[block].packed_size == 0);
        TEST_CHECK(archive->mpq_block[block].unpacked_size == 0);
        TEST_CHECK(libmpq__file_attributes(archive, number, &attributes) == 0);
        TEST_CHECK((attributes.flags & LIBMPQ_ATTRIBUTE_PATCH_BIT) != 0);
        TEST_CHECK(attributes.patch_bit == 0);
        TEST_CHECK(archive->attributes != NULL);
        TEST_CHECK(block < archive->attributes->patch_bits);
        TEST_CHECK(
            (archive->attributes->data[archive->attributes->offsets[3] + block / 8] &
             (0x80u >> (block % 8))) == 0
        );
    }
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* The on-disk block describes the result, while the patch prefix describes PTCH data. */
static int
test_patch_block_size(const char *path)
{
    mpq_archive_s *archive = NULL;
    mpq_patch_info_s info;
    uint8_t prefix[LIBMPQ_PATCH_INFO_SIZE];
    uint64_t offset;
    uint32_t number;
    uint32_t block;

    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "replace.txt", &number) == 0);
    TEST_CHECK(
        archive->mpq_entry[archive->mpq_map[number].entry_index].source_mask ==
        LIBMPQ_ENTRY_SOURCE_CLASSIC
    );
    block = archive->mpq_entry[archive->mpq_map[number].entry_index].classic_source_index;
    TEST_CHECK(archive->mpq_block[block].unpacked_size == sizeof(new_data) - 1);
    offset = (uint64_t)archive->archive_offset + archive->mpq_block[block].offset +
             ((uint64_t)archive->mpq_block_ex[block].offset_high << 32);
    TEST_CHECK(libmpq__source_read_at(archive->source, offset, prefix, sizeof(prefix)) == 0);
    TEST_CHECK(libmpq__patch_info_parse(prefix, sizeof(prefix), &info) == 0);
    TEST_CHECK(info.data_size >= 68);
    TEST_CHECK(info.data_size != archive->mpq_block[block].unpacked_size);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Exercise replacement, deletion, and both operations in one archive. */
static int
round_trip(uint32_t version, uint8_t replace, uint8_t remove_member)
{
    char base_path[1024];
    char patch_path[1024];
    const char *layers[] = { patch_path };
    mpq_patch_writer_s *writer = NULL;
    mpq_patch_view_s *view = NULL;
    mpq_archive_s *base = NULL;
    mpq_archive_s *result;
    mpq_stream_s *stream = NULL;
    mpq_file_attributes_s attributes;
    uint8_t streamed[sizeof(new_data)] = { 0 };
    libmpq__off_t transferred = 0;
    uint32_t number;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-writer-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-writer-output") == 0);
    TEST_CHECK(create_base(base_path, version) == 0);
    TEST_CHECK(libmpq__patch_writer_begin(&writer, base_path, patch_path) == 0);
    TEST_CHECK(writer != NULL);
    if (replace)
        TEST_CHECK(
            libmpq__patch_writer_replace(
                writer, "replace.txt", new_data, sizeof(new_data) - 1, NULL
            ) == 0
        );
    if (remove_member)
        TEST_CHECK(libmpq__patch_writer_remove(writer, "remove.txt") == 0);
    TEST_CHECK(libmpq__patch_writer_finish(writer) == 0);
    TEST_CHECK(check_patch_archive(patch_path, replace, remove_member) == 0);
    if (replace)
        TEST_CHECK(test_patch_block_size(patch_path) == 0);

    TEST_CHECK(libmpq__archive_open(&base, base_path, 0) == 0);
    TEST_CHECK(libmpq__file_number(base, "replace.txt", &number) == 0);
    TEST_CHECK(libmpq__file_attributes(base, number, &attributes) == 0);
    TEST_CHECK(attributes.patch_bit == 0);
    TEST_CHECK(attributes.filetime == original_filetime);
    TEST_CHECK(check_file(base, "replace.txt", old_data, sizeof(old_data) - 1) == 0);
    TEST_CHECK(check_file(base, "remove.txt", removed_data, sizeof(removed_data) - 1) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0);

    TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
    result = libmpq__patch_view_archive(view);
    TEST_CHECK(
        check_file(
            result, "replace.txt", replace ? new_data : old_data,
            replace ? sizeof(new_data) - 1 : sizeof(old_data) - 1
        ) == 0
    );
    TEST_CHECK(check_file(result, "keep.txt", retained_data, sizeof(retained_data) - 1) == 0);
    if (remove_member)
        TEST_CHECK(libmpq__file_number(result, "remove.txt", &number) == LIBMPQ_ERROR_EXIST);
    else
        TEST_CHECK(check_file(result, "remove.txt", removed_data, sizeof(removed_data) - 1) == 0);
    if (replace) {
        TEST_CHECK(libmpq__file_number(result, "replace.txt", &number) == 0);
        TEST_CHECK(libmpq__file_attributes(result, number, &attributes) == 0);
        TEST_CHECK((attributes.flags & LIBMPQ_ATTRIBUTE_PATCH_BIT) != 0);
        TEST_CHECK(attributes.patch_bit == 0);
        TEST_CHECK(attributes.filetime == original_filetime);
        TEST_CHECK(libmpq__stream_open_name(result, "replace.txt", &stream) == 0);
        TEST_CHECK(libmpq__stream_read(stream, streamed, sizeof(new_data) - 1, &transferred) == 0);
        TEST_CHECK(transferred == sizeof(new_data) - 1);
        TEST_CHECK(memcmp(streamed, new_data, sizeof(new_data) - 1) == 0);
        TEST_CHECK(libmpq__stream_close(stream) == 0);
    }
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* A plaintext name unlocks an encrypted base member during patch creation. */
static int
test_encrypted_base(void)
{
    char patch_path[1024];
    const char *layers[] = { patch_path };
    mpq_patch_writer_s *writer = NULL;
    mpq_patch_view_s *view = NULL;

    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-writer-encrypted") == 0);
    TEST_CHECK(
        libmpq__patch_writer_begin(&writer, FIXTURE_DIR "/mpq-v1-features.mpq", patch_path) == 0
    );
    TEST_CHECK(
        libmpq__patch_writer_replace(
            writer, "encrypted-compress.txt", new_data, sizeof(new_data) - 1, NULL
        ) == 0
    );
    TEST_CHECK(libmpq__patch_writer_finish(writer) == 0);
    TEST_CHECK(libmpq__patch_view_open(&view, FIXTURE_DIR "/mpq-v1-features.mpq", layers, 1) == 0);
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "encrypted-compress.txt", new_data,
            sizeof(new_data) - 1
        ) == 0
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    return 0;
}

/* Materializing a generated patch must not drop an unlisted base member. */
static int
test_unlisted_base_member(void)
{
    mpq_archive_create_options_s options = { LIBMPQ_ARCHIVE_VERSION_1, 8, 4096, 0, 0 };
    mpq_file_options_s storage = { LIBMPQ_FILE_FLAG_SINGLE, 0, 0, 0, 0 };
    char base_path[1024];
    char patch_path[1024];
    const char *layers[] = { patch_path };
    mpq_archive_s *base = NULL;
    mpq_patch_writer_s *writer = NULL;
    mpq_patch_view_s *view = NULL;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-writer-unlisted-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-writer-unlisted") == 0);
    TEST_CHECK(libmpq__archive_create(&base, base_path, &options) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(base, "replace.txt", old_data, sizeof(old_data) - 1, &storage) == 0
    );
    TEST_CHECK(
        libmpq__archive_add_data(
            base, "unlisted.txt", retained_data, sizeof(retained_data) - 1, &storage
        ) == 0
    );
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__patch_writer_begin(&writer, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_writer_replace(writer, "replace.txt", new_data, sizeof(new_data) - 1, NULL) ==
        0
    );
    TEST_CHECK(libmpq__patch_writer_finish(writer) == 0);
    TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "unlisted.txt", retained_data,
            sizeof(retained_data) - 1
        ) == 0
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* An aborted writer does not publish its partial patch archive. */
static int
test_abort(void)
{
    char base_path[1024];
    char patch_path[1024];
    mpq_patch_writer_s *writer = NULL;
    FILE *published;
    uint8_t unexpectedly_published;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-writer-abort-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-writer-abort") == 0);
    TEST_CHECK(create_base(base_path, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(libmpq__patch_writer_begin(&writer, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_writer_replace(writer, "missing.txt", new_data, sizeof(new_data) - 1, NULL) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        libmpq__patch_writer_replace(writer, "replace.txt", new_data, sizeof(new_data) - 1, NULL) ==
        0
    );
    TEST_CHECK(libmpq__patch_writer_abort(writer) == 0);
    published = fopen(patch_path, "rb");
    unexpectedly_published = published != NULL;
    if (published != NULL)
        (void)fclose(published);
    TEST_CHECK(unexpectedly_published == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* MPQE and embedded bases are not converted to ordinary patch outputs. */
static int
test_unsupported_base(void)
{
    char patch_path[1024];
    mpq_patch_writer_s *writer = NULL;

    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-writer-unsupported") == 0);
    TEST_CHECK(
        libmpq__patch_writer_begin(&writer, FIXTURE_DIR "/mpq-v1-features.mpqe", patch_path) != 0
    );
    TEST_CHECK(writer == NULL);
    TEST_CHECK(
        libmpq__patch_writer_begin(&writer, FIXTURE_DIR "/mpq-v1-features.w3x", patch_path) != 0
    );
    TEST_CHECK(writer == NULL);
    return 0;
}

/* Inspect the splice candidate's literal copies and middle-only diff block. */
static int
check_splice_layout(
    const uint8_t *encoded, size_t encoded_size, size_t raw_size, const uint8_t *before,
    const uint8_t *after
)
{
    const size_t prefix = 2048;
    const size_t middle = 96;
    const size_t suffix = 8192 - prefix - middle;
    size_t input = 4;
    size_t output = 0;
    uint8_t expanded[32 + 36 + 8193] = { 0 };
    const uint8_t *raw;
    const uint8_t *diff;
    const uint8_t *extra;

    TEST_CHECK(raw_size == sizeof(expanded));
    if (raw_size == encoded_size) {
        raw = encoded;
    } else {
        TEST_CHECK(encoded_size >= 4);
        while (input < encoded_size && output < raw_size) {
            uint8_t command = encoded[input++];
            size_t count = (command & 0x7fu) + 1;

            TEST_CHECK(count <= raw_size - output);
            if ((command & 0x80u) != 0) {
                TEST_CHECK(count <= encoded_size - input);
                memcpy(expanded + output, encoded + input, count);
                input += count;
            }
            output += count;
        }
        TEST_CHECK(input == encoded_size && output == raw_size);
        raw = expanded;
    }
    TEST_CHECK(memcmp(raw, "BSDIFF40", 8) == 0);
    TEST_CHECK(libmpq__load_le64(raw + 8) == 36);
    TEST_CHECK(libmpq__load_le64(raw + 16) == middle);
    TEST_CHECK(libmpq__load_le32(raw + 32) == 0);
    TEST_CHECK(libmpq__load_le32(raw + 36) == prefix);
    TEST_CHECK(libmpq__load_le32(raw + 40) == prefix);
    TEST_CHECK(libmpq__load_le32(raw + 44) == middle);
    TEST_CHECK(libmpq__load_le32(raw + 48) == 1);
    TEST_CHECK(libmpq__load_le32(raw + 52) == 0);
    TEST_CHECK(libmpq__load_le32(raw + 56) == 0);
    TEST_CHECK(libmpq__load_le32(raw + 60) == suffix);
    diff = raw + 32 + 36;
    extra = diff + middle;
    for (size_t i = 0; i < middle; i++)
        TEST_CHECK(diff[i] == (uint8_t)(after[prefix + i] - before[prefix + i]));
    TEST_CHECK(memcmp(extra, after, prefix) == 0);
    TEST_CHECK(extra[prefix] == after[prefix + middle]);
    TEST_CHECK(memcmp(extra + prefix + 1, after + prefix + middle + 1, suffix) == 0);
    return 0;
}

/* Inspect both transform choices and their distinct on-disk size/MD5 fields. */
static int
test_delta_selection(uint8_t kind, uint32_t version)
{
    const char *name = version == LIBMPQ_ARCHIVE_VERSION_3 ? "folder/delta.bin" : "delta.bin";
    mpq_archive_create_options_s options = {
        version, 8, 4096, version == LIBMPQ_ARCHIVE_VERSION_3 ? LIBMPQ_ARCHIVE_CREATE_LISTFILE : 0,
        0
    };
    mpq_file_options_s storage = { 0, 0, 0, 0, 0 };
    char base_path[1024];
    char patch_path[1024];
    const char *layers[] = { patch_path };
    mpq_archive_s *base = NULL;
    mpq_archive_s *patch = NULL;
    mpq_patch_writer_s *writer = NULL;
    mpq_patch_view_s *view = NULL;
    mpq_patch_info_s info;
    mpq_file_attributes_s attributes;
    mpq_md5_s md5;
    uint8_t before[8192];
    uint8_t after[8193];
    uint8_t *decoded = NULL;
    uint8_t *stored = NULL;
    uint8_t digest[LIBMPQ_MD5_SIZE];
    uint64_t offset;
    uint32_t number;
    uint32_t block;
    uint32_t flags;
    size_t decoded_size = 0;
    size_t stored_size;
    size_t after_size = kind == 5                ? 0
                        : kind == 4              ? sizeof(before) - 1
                        : kind == 0 || kind == 6 ? sizeof(before)
                                                 : sizeof(after);

    for (size_t i = 0; i < sizeof(before); i++) {
        before[i] = (uint8_t)((i * 97u + i / 11u) & 0xffu);
        after[i] = kind ? before[i] : (uint8_t)((i * 71u + i / 7u + 3u) & 0xffu);
    }
    if (kind == 1) {
        after[17] ^= 0x51u;
        after[4102] ^= 0x81u;
        after[8033] ^= 0x11u;
        after[8192] = 0x5au;
    } else if (kind == 2) {
        after[3072] = before[3072] ^ 0x5au;
        memcpy(after + 3073, before + 3072, sizeof(before) - 3072);
    } else if (kind == 3) {
        after[2048] ^= 0x31u;
        after[2096] ^= 0x72u;
        after[2143] ^= 0x14u;
        after[2144] = before[2143] ^ 0x3fu;
        memcpy(after + 2145, before + 2144, sizeof(before) - 2144);
    } else if (kind == 4) {
        after[19] ^= 0x37u;
    }
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-delta-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-delta-output") == 0);
    TEST_CHECK(libmpq__archive_create(&base, base_path, &options) == 0);
    TEST_CHECK(libmpq__archive_add_data(base, name, before, sizeof(before), &storage) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__patch_writer_begin(&writer, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_replace_data(writer, name, kind == 5 ? NULL : after, after_size, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_writer_finish(writer) == 0);
    TEST_CHECK(libmpq__archive_open(&patch, patch_path, 0) == 0);
    TEST_CHECK(libmpq__file_number(patch, name, &number) == 0);
    TEST_CHECK(
        patch->mpq_entry[patch->mpq_map[number].entry_index].source_mask ==
        (version >= LIBMPQ_ARCHIVE_VERSION_3 ? LIBMPQ_ENTRY_SOURCE_CLASSIC | LIBMPQ_ENTRY_SOURCE_BET
                                             : LIBMPQ_ENTRY_SOURCE_CLASSIC)
    );
    block = patch->mpq_entry[patch->mpq_map[number].entry_index].classic_source_index;
    TEST_CHECK(libmpq__file_flags(patch, number, &flags) == 0);
    TEST_CHECK((flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0);
    TEST_CHECK(patch->mpq_block[block].unpacked_size == after_size);
    TEST_CHECK(libmpq__file_attributes(patch, number, &attributes) == 0);
    TEST_CHECK(attributes.patch_bit == 1);
    libmpq__md5_init(&md5);
    libmpq__md5_update(&md5, after, after_size);
    libmpq__md5_final(&md5, digest);
    TEST_CHECK(memcmp(attributes.md5, digest, sizeof(digest)) == 0);
    stored_size = patch->mpq_block[block].packed_size;
    stored = malloc(stored_size);
    TEST_CHECK(stored != NULL);
    offset = (uint64_t)patch->archive_offset + patch->mpq_block[block].offset +
             ((uint64_t)patch->mpq_block_ex[block].offset_high << 32);
    TEST_CHECK(libmpq__source_read_at(patch->source, offset, stored, stored_size) == 0);
    TEST_CHECK(libmpq__patch_info_parse(stored, stored_size, &info) == 0);
    TEST_CHECK(info.data_size + info.length == stored_size);
    TEST_CHECK(libmpq__load_le32(stored + info.length + 8) == sizeof(before));
    TEST_CHECK(libmpq__load_le32(stored + info.length + 12) == after_size);
    TEST_CHECK(memcmp(stored + info.length + 40, digest, sizeof(digest)) == 0);
    libmpq__md5_init(&md5);
    libmpq__md5_update(&md5, before, sizeof(before));
    libmpq__md5_final(&md5, digest);
    TEST_CHECK(memcmp(stored + info.length + 24, digest, sizeof(digest)) == 0);
    libmpq__md5_init(&md5);
    libmpq__md5_update(&md5, stored + info.length, info.data_size);
    libmpq__md5_final(&md5, digest);
    TEST_CHECK(memcmp(info.md5, digest, sizeof(digest)) == 0);
    TEST_CHECK(libmpq__load_le32(stored + info.length + 60) == info.data_size - 68 + 12);
    if (kind == 6) {
        TEST_CHECK(memcmp(stored + info.length + 64, "COPY", 4) == 0);
        TEST_CHECK(info.data_size == 68 + after_size);
        TEST_CHECK(memcmp(stored + info.length + 68, after, after_size) == 0);
    } else {
        TEST_CHECK(memcmp(stored + info.length + 64, "BSD0", 4) == 0);
        if (kind != 0 && kind != 5)
            TEST_CHECK(info.data_size < 68 + after_size);
        if (kind == 0)
            TEST_CHECK(libmpq__load_le32(stored + info.length + 4) == info.data_size);
        else
            TEST_CHECK(libmpq__load_le32(stored + info.length + 4) > info.data_size);
        if (kind == 5)
            TEST_CHECK(libmpq__load_le32(stored + info.length + 4) == 68 + 32);

        /* Decode the stored PTCH bytes directly, without materializing a patch view. */
        TEST_CHECK(
            libmpq__patch_apply(
                before, sizeof(before), stored + info.length, info.data_size, &decoded,
                &decoded_size
            ) == 0
        );
        TEST_CHECK(decoded_size == after_size);
        TEST_CHECK(decoded != NULL);
        TEST_CHECK(memcmp(decoded, after, after_size) == 0);
        free(decoded);
    }
    free(stored);
    TEST_CHECK(libmpq__archive_close(patch) == 0);
    TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
    TEST_CHECK(check_file(libmpq__patch_view_archive(view), name, after, after_size) == 0);
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    if (version == LIBMPQ_ARCHIVE_VERSION_3 && after_size >= 6073) {
        char stage_path[1024];
        char next_path[1024];
        uint8_t final[sizeof(after)];
        mpq_file_options_s encrypted = { LIBMPQ_FILE_FLAG_ENCRYPTED |
                                             (kind ? LIBMPQ_FILE_FLAG_COMPRESS
                                                   : LIBMPQ_FILE_FLAG_SINGLE),
                                         LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_ZLIB, 0, 0 };
        const char *chain[] = { patch_path, next_path };

        TEST_CHECK(test_temp_path(stage_path, sizeof(stage_path), "patch-delta-stage") == 0);
        TEST_CHECK(test_temp_path(next_path, sizeof(next_path), "patch-delta-next") == 0);
        memcpy(final, after, after_size);
        final[37] ^= 0x25u;
        final[6072] ^= 0x71u;
        TEST_CHECK(libmpq__archive_create(&base, stage_path, &options) == 0);
        TEST_CHECK(
            libmpq__archive_add_data(base, name, after, (libmpq__off_t)after_size, &storage) == 0
        );
        TEST_CHECK(libmpq__archive_close(base) == 0);
        TEST_CHECK(libmpq__patch_writer_begin(&writer, stage_path, next_path) == 0);
        TEST_CHECK(
            libmpq__patch_writer_replace(
                writer, name, final, (libmpq__off_t)after_size, &encrypted
            ) == 0
        );
        TEST_CHECK(libmpq__patch_writer_finish(writer) == 0);
        TEST_CHECK(libmpq__archive_open(&patch, next_path, 0) == 0);
        TEST_CHECK(libmpq__file_number(patch, name, &number) == 0);
        {
            libmpq__off_t size;
            libmpq__off_t transferred;
            uint32_t seed_before = 0;
            uint32_t seed_after;
            if (!kind) {
                TEST_CHECK(libmpq__reader_offsets_acquire(patch, number, name) == 0);
                TEST_CHECK(libmpq__reader_get_block_seed(patch, number, 0, &seed_before) == 0);
            }
            TEST_CHECK(libmpq__patch_payload_size(patch, number, &size) == 0 && size >= 68);
            decoded = malloc((size_t)size);
            TEST_CHECK(decoded != NULL);
            TEST_CHECK(
                libmpq__patch_payload_read(patch, number, name, decoded, size, &transferred) == 0
            );
            TEST_CHECK(transferred == size && memcmp(decoded + 64, "BSD0", 4) == 0);
            libmpq__md5_init(&md5);
            libmpq__md5_update(&md5, decoded, (size_t)size);
            libmpq__md5_final(&md5, digest);
            for (size_t read = 0; read < 2; read++) {
                uint8_t repeated[16];
                TEST_CHECK(
                    libmpq__patch_payload_read(patch, number, name, decoded, size, &transferred) ==
                    0
                );
                libmpq__md5_init(&md5);
                libmpq__md5_update(&md5, decoded, (size_t)size);
                libmpq__md5_final(&md5, repeated);
                TEST_CHECK(transferred == size && memcmp(digest, repeated, sizeof(digest)) == 0);
            }
            if (!kind) {
                TEST_CHECK(libmpq__reader_get_block_seed(patch, number, 0, &seed_after) == 0);
                TEST_CHECK(seed_after == seed_before);
                TEST_CHECK(libmpq__reader_offsets_release(patch, number) == 0);
            }
            free(decoded);
        }
        TEST_CHECK(libmpq__archive_close(patch) == 0);
        TEST_CHECK(libmpq__patch_view_open(&view, base_path, chain, 2) == 0);
        TEST_CHECK(check_file(libmpq__patch_view_archive(view), name, final, after_size) == 0);
        TEST_CHECK(libmpq__patch_view_close(view) == 0);

        /* Reversing the chain cannot pass the preceding-content MD5 check. */
        chain[0] = next_path;
        chain[1] = patch_path;
        TEST_CHECK(libmpq__patch_view_open(&view, base_path, chain, 2) != 0);
        TEST_CHECK(view == NULL);
        TEST_CHECK(remove(next_path) == 0);
        TEST_CHECK(remove(stage_path) == 0);
    }
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* A changed member with no original bytes still uses BSD0. */
static int
test_empty_original_replacement(void)
{
    mpq_archive_create_options_s options = { LIBMPQ_ARCHIVE_VERSION_1, 8, 4096,
                                             LIBMPQ_ARCHIVE_CREATE_LISTFILE, 0 };
    char base_path[1024];
    char patch_path[1024];
    const char *layers[] = { patch_path };
    mpq_archive_s *base = NULL;
    mpq_patch_writer_s *writer = NULL;
    mpq_patch_view_s *view = NULL;
    static const uint8_t expected[] = "New content from an empty member";

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-empty-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-empty-output") == 0);
    TEST_CHECK(libmpq__archive_create(&base, base_path, &options) == 0);
    TEST_CHECK(libmpq__archive_add_data(base, "empty.txt", NULL, 0, NULL) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__patch_writer_begin(&writer, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_writer_replace(writer, "empty.txt", expected, sizeof(expected) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_writer_finish(writer) == 0);
    TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
    TEST_CHECK(
        check_file(libmpq__patch_view_archive(view), "empty.txt", expected, sizeof(expected) - 1) ==
        0
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Decode a splice with literal prefix/suffix copies and a middle-only diff. */
static int
test_splice_candidate(void)
{
    uint8_t before[8192];
    uint8_t after[8193];
    uint8_t *encoded = NULL;
    uint8_t *patch = NULL;
    uint8_t *decoded = NULL;
    size_t encoded_size = 0;
    size_t patch_stream_size = 0;
    size_t decoded_size = 0;
    mpq_md5_s md5;
    int status = 1;

#define SPLICE_CHECK(condition)                           \
    do {                                                  \
        if (!(condition)) {                               \
            test_failure(__FILE__, __LINE__, #condition); \
            goto done;                                    \
        }                                                 \
    } while (0)

    for (size_t i = 0; i < sizeof(before); i++) {
        before[i] = (uint8_t)((i * 97u + i / 11u) & 0xffu);
        after[i] = before[i];
    }
    after[2048] ^= 0x31u;
    after[2096] ^= 0x72u;
    after[2143] ^= 0x14u;
    after[2144] = before[2143] ^ 0x3fu;
    memcpy(after + 2145, before + 2144, sizeof(before) - 2144);
    SPLICE_CHECK(
        libmpq__patch_bsd0_encode(
            before, sizeof(before), after, sizeof(after), 1, &encoded, &encoded_size,
            &patch_stream_size
        ) == 0
    );
    SPLICE_CHECK(encoded != NULL);
    SPLICE_CHECK(check_splice_layout(encoded, encoded_size, patch_stream_size, before, after) == 0);
    patch = calloc(1, 68 + encoded_size);
    SPLICE_CHECK(patch != NULL);
    memcpy(patch, patch_tag, sizeof(patch_tag));
    libmpq__store_le32(patch + 4, (uint32_t)(68 + patch_stream_size));
    libmpq__store_le32(patch + 8, sizeof(before));
    libmpq__store_le32(patch + 12, sizeof(after));
    memcpy(patch + 16, md5_tag, sizeof(md5_tag));
    libmpq__store_le32(patch + 20, 40);
    libmpq__md5_init(&md5);
    libmpq__md5_update(&md5, before, sizeof(before));
    libmpq__md5_final(&md5, patch + 24);
    libmpq__md5_init(&md5);
    libmpq__md5_update(&md5, after, sizeof(after));
    libmpq__md5_final(&md5, patch + 40);
    memcpy(patch + 56, transform_tag, sizeof(transform_tag));
    libmpq__store_le32(patch + 60, (uint32_t)(encoded_size + 12));
    memcpy(patch + 64, bsd0_tag, sizeof(bsd0_tag));
    memcpy(patch + 68, encoded, encoded_size);
    SPLICE_CHECK(
        libmpq__patch_apply(
            before, sizeof(before), patch, 68 + encoded_size, &decoded, &decoded_size
        ) == 0
    );
    SPLICE_CHECK(decoded_size == sizeof(after));
    SPLICE_CHECK(memcmp(decoded, after, sizeof(after)) == 0);
    status = 0;

done:
    free(decoded);
    free(patch);
    free(encoded);
#undef SPLICE_CHECK
    return status;
}

/* Exercise public staging, option identity, publication, and patch application. */
static int
test_public_patch_data(void)
{
    char base_path[1024];
    char patch_path[1024];
    const char *layers[] = { patch_path };
    uint8_t replacement[10000];
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_SECTOR_CRC,
                                   LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_BZIP2, 0, 0 };
    mpq_patch_s *patch = NULL;
    mpq_patch_view_s *view = NULL;
    mpq_archive_s *base = NULL;
    uint32_t number;

    for (size_t i = 0; i < sizeof(replacement); i++)
        replacement[i] = (uint8_t)(i * 37u + i / 11u);
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-api-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-api-output") == 0);
    TEST_CHECK(create_base(base_path, LIBMPQ_ARCHIVE_VERSION_2) == 0);
    TEST_CHECK(libmpq__patch_begin(NULL, base_path, patch_path) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    TEST_CHECK(patch != NULL);
    TEST_CHECK(
        libmpq__patch_replace_data(
            patch, "replace.txt", replacement, sizeof(replacement), &options
        ) == LIBMPQ_ERROR_FORMAT
    );
    options.locale = 0x409;
    options.platform = 1;
    TEST_CHECK(
        libmpq__patch_replace_data(
            patch, "replace.txt", replacement, sizeof(replacement), &options
        ) == 0
    );
    TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == 0);
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    patch = NULL;
    TEST_CHECK(libmpq__patch_finish(patch) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_open(&base, patch_path, 0) == 0);
    TEST_CHECK(!libmpq__source_is_mpqe(base->source));
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__archive_open(&base, base_path, 0) == 0);
    TEST_CHECK(check_file(base, "replace.txt", old_data, sizeof(old_data) - 1) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "replace.txt", replacement, sizeof(replacement)
        ) == 0
    );
    TEST_CHECK(
        libmpq__file_number(libmpq__patch_view_archive(view), "remove.txt", &number) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "keep.txt", retained_data, sizeof(retained_data) - 1
        ) == 0
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Reopen a signed patch with the ordinary archive signature APIs. */
static int
check_patch_signatures(const char *path, uint32_t expected, uint8_t mpqe)
{
    mpq_archive_s *archive = NULL;
    uint32_t signatures;
    uint32_t mismatches;
    int32_t result;

    if (mpqe)
        result = libmpq__archive_open_mpqe(
            &archive, path, 0, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
        );
    else
        result = libmpq__archive_open(&archive, path, 0);
    TEST_CHECK(result == 0);
    TEST_CHECK(libmpq__archive_signatures(archive, &signatures) == 0);
    TEST_CHECK(signatures == expected);
    if ((expected & LIBMPQ_SIGNATURE_WEAK) != 0) {
        TEST_CHECK(
            libmpq__archive_verify(
                archive, LIBMPQ_SIGNATURE_WEAK, test_signature_public_key,
                sizeof(test_signature_public_key), &mismatches
            ) == 0
        );
        TEST_CHECK(mismatches == 0);
    }
    if ((expected & LIBMPQ_SIGNATURE_STRONG) != 0) {
        TEST_CHECK(
            libmpq__archive_verify(
                archive, LIBMPQ_SIGNATURE_STRONG, test_strong_signature_public_key,
                sizeof(test_strong_signature_public_key), &mismatches
            ) == 0
        );
        TEST_CHECK(mismatches == 0);
    }
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Signature verification is explicit; rebuilt chains must never inherit stale signatures. */
static int
test_v3_signed_chain(void)
{
    static const uint8_t final[] = "independent final signed-chain contents";
    char base_path[1024];
    char stage_path[1024];
    char first_path[1024];
    char second_path[1024];
    const char *layers[] = { first_path, second_path };
    uint8_t strong_private[512];
    mpq_archive_create_options_s create = { LIBMPQ_ARCHIVE_VERSION_3, 16, 4096,
                                            LIBMPQ_ARCHIVE_CREATE_LISTFILE, 0 };
    mpq_file_options_s storage = { LIBMPQ_FILE_FLAG_SINGLE, 0, 0, 0, 0 };
    mpq_archive_s *archive = NULL;
    mpq_patch_s *patch = NULL;
    mpq_patch_view_s *view = NULL;
    uint32_t signatures;
    uint32_t number;
    uint32_t classic;
    uint32_t hashes[3];
    uint32_t mismatches;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "signed-chain-base") == 0);
    TEST_CHECK(test_temp_path(stage_path, sizeof(stage_path), "signed-chain-stage") == 0);
    TEST_CHECK(test_temp_path(first_path, sizeof(first_path), "signed-chain-first") == 0);
    TEST_CHECK(test_temp_path(second_path, sizeof(second_path), "signed-chain-second") == 0);
    test_strong_signature_private_key(strong_private);
    for (uint32_t scenario = 0; scenario < 3; scenario++) {
        uint32_t base_signatures =
            scenario == 1 ? 0 : LIBMPQ_SIGNATURE_WEAK | LIBMPQ_SIGNATURE_STRONG;
        uint32_t patch_signatures =
            scenario == 0 ? 0 : LIBMPQ_SIGNATURE_WEAK | LIBMPQ_SIGNATURE_STRONG;
        for (size_t i = 0; i < 2; i++) {
            TEST_CHECK(libmpq__archive_create(&archive, i ? stage_path : base_path, &create) == 0);
            TEST_CHECK(
                libmpq__archive_add_data(
                    archive, "folder/reference.bin", i ? new_data : old_data,
                    (libmpq__off_t)(i ? sizeof(new_data) - 1 : sizeof(old_data) - 1), &storage
                ) == 0
            );
            TEST_CHECK(
                libmpq__archive_add_data(
                    archive, "keep.txt", retained_data, sizeof(retained_data) - 1, &storage
                ) == 0
            );
            if (i == 0 && base_signatures != 0) {
                TEST_CHECK(
                    libmpq__archive_sign(
                        archive, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                        sizeof(test_signature_private_key)
                    ) == 0
                );
                TEST_CHECK(
                    libmpq__archive_sign(
                        archive, LIBMPQ_SIGNATURE_STRONG, strong_private, sizeof(strong_private)
                    ) == 0
                );
            }
            TEST_CHECK(libmpq__archive_close(archive) == 0);
        }
        TEST_CHECK(check_patch_signatures(base_path, base_signatures, 0) == 0);
        for (size_t i = 0; i < 2; i++) {
            TEST_CHECK(libmpq__patch_begin(&patch, i ? stage_path : base_path, layers[i]) == 0);
            TEST_CHECK(
                libmpq__patch_replace_data(
                    patch, "folder/reference.bin", i ? final : new_data,
                    (libmpq__off_t)(i ? sizeof(final) - 1 : sizeof(new_data) - 1), NULL
                ) == 0
            );
            if (patch_signatures != 0) {
                TEST_CHECK(
                    libmpq__patch_sign(
                        patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                        sizeof(test_signature_private_key)
                    ) == 0
                );
                TEST_CHECK(
                    libmpq__patch_sign(
                        patch, LIBMPQ_SIGNATURE_STRONG, strong_private, sizeof(strong_private)
                    ) == 0
                );
            }
            TEST_CHECK(libmpq__patch_finish(patch) == 0);
            TEST_CHECK(check_patch_signatures(layers[i], patch_signatures, 0) == 0);
        }
        for (size_t count = 1; count <= 2; count++) {
            TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, count) == 0);
            archive = libmpq__patch_view_archive(view);
            TEST_CHECK(
                archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3 &&
                archive->mpq_header.header_size == 0x44
            );
            TEST_CHECK(
                check_file(
                    archive, "folder/reference.bin", count == 1 ? new_data : final,
                    count == 1 ? sizeof(new_data) - 1 : sizeof(final) - 1
                ) == 0
            );
            TEST_CHECK(
                check_file(archive, "keep.txt", retained_data, sizeof(retained_data) - 1) == 0
            );
            TEST_CHECK(libmpq__archive_signatures(archive, &signatures) == 0 && signatures == 0);
            TEST_CHECK(libmpq__file_number(archive, "(signature)", &number) == LIBMPQ_ERROR_EXIST);
            TEST_CHECK(libmpq__file_number(archive, "folder/reference.bin", &number) == 0);
            libmpq__file_hash("folder/reference.bin", &hashes[0], &hashes[1], &hashes[2]);
            TEST_CHECK(
                libmpq__file_number_from_hash(archive, hashes[0], hashes[1], hashes[2], &classic) ==
                    0 &&
                classic == number
            );
            TEST_CHECK(archive->files == 4);
            TEST_CHECK(libmpq__file_number(archive, "(attributes)", &number) == 0);
            TEST_CHECK(libmpq__patch_view_close(view) == 0);
        }
        if (scenario == 2) {
            FILE *file;
            uint64_t offset;
            int byte;
            TEST_CHECK(libmpq__archive_open(&archive, second_path, 0) == 0);
            TEST_CHECK(
                libmpq__archive_verify(archive, LIBMPQ_SIGNATURE_WEAK, NULL, 0, &mismatches) ==
                LIBMPQ_ERROR_FORMAT
            );
            TEST_CHECK(libmpq__file_number(archive, "(signature)", &number) == 0);
            offset = archive->mpq_entry[archive->mpq_map[number].entry_index].offset + 8;
            TEST_CHECK(libmpq__archive_close(archive) == 0);
            file = libmpq__file_open(second_path, "r+b");
            TEST_CHECK(file != NULL && libmpq__file_seek(file, offset, SEEK_SET) == 0);
            byte = fgetc(file);
            TEST_CHECK(byte != EOF && libmpq__file_seek(file, offset, SEEK_SET) == 0);
            TEST_CHECK(fputc(byte ^ 1, file) != EOF && fclose(file) == 0);
            TEST_CHECK(libmpq__archive_open(&archive, second_path, 0) == 0);
            TEST_CHECK(
                libmpq__archive_signatures(archive, &signatures) == 0 &&
                signatures == (LIBMPQ_SIGNATURE_WEAK | LIBMPQ_SIGNATURE_STRONG)
            );
            TEST_CHECK(
                libmpq__archive_verify(
                    archive, LIBMPQ_SIGNATURE_WEAK, test_signature_public_key,
                    sizeof(test_signature_public_key), &mismatches
                ) == 0 &&
                mismatches == LIBMPQ_SIGNATURE_WEAK
            );
            TEST_CHECK(
                libmpq__archive_verify(
                    archive, LIBMPQ_SIGNATURE_STRONG, test_strong_signature_public_key,
                    sizeof(test_strong_signature_public_key), &mismatches
                ) == 0 &&
                mismatches == LIBMPQ_SIGNATURE_STRONG
            );
            TEST_CHECK(libmpq__file_number(archive, "folder/reference.bin", &number) == 0);
            offset = archive->mpq_entry[archive->mpq_map[number].entry_index].offset + 12;
            TEST_CHECK(libmpq__archive_close(archive) == 0);

            /* Invalid input signatures are not implicitly verified by composition. */
            TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 2) == 0);
            TEST_CHECK(
                libmpq__archive_signatures(libmpq__patch_view_archive(view), &signatures) == 0 &&
                signatures == 0
            );
            TEST_CHECK(libmpq__patch_view_close(view) == 0);
            file = libmpq__file_open(second_path, "r+b");
            TEST_CHECK(file != NULL && libmpq__file_seek(file, offset, SEEK_SET) == 0);
            byte = fgetc(file);
            TEST_CHECK(byte != EOF && libmpq__file_seek(file, offset, SEEK_SET) == 0);
            TEST_CHECK(fputc(byte ^ 1, file) != EOF && fclose(file) == 0);
            TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 2) != 0 && view == NULL);
            TEST_CHECK(check_patch_signatures(base_path, base_signatures, 0) == 0);
        }
        TEST_CHECK(remove(second_path) == 0);
        TEST_CHECK(remove(first_path) == 0);
        TEST_CHECK(remove(stage_path) == 0);
        TEST_CHECK(remove(base_path) == 0);
    }
    memset(strong_private, 0, sizeof(strong_private));
    return 0;
}

/* Signing configuration remains staged until the patch archive closes. */
static int
test_public_patch_signing(uint32_t version)
{
    char base_path[1024];
    char patch_path[1024];
    const char *layers[] = { patch_path };
    uint8_t strong_private[512];
    uint8_t invalid_strong[512];
    uint8_t invalid_weak[sizeof(test_signature_private_key)];
    mpq_patch_s *patch = NULL;
    mpq_patch_view_s *view = NULL;
    uint32_t number;
    FILE *published;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-sign-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-sign-output") == 0);
    TEST_CHECK(create_base(base_path, version) == 0);
    test_strong_signature_private_key(strong_private);
    memcpy(invalid_weak, test_signature_private_key, sizeof(invalid_weak));
    invalid_weak[63] &= 0xfe;
    memcpy(invalid_strong, strong_private, sizeof(invalid_strong));
    invalid_strong[LIBMPQ_RSA_STRONG_SIZE - 1u] &= 0xfe;
    TEST_CHECK(
        libmpq__patch_sign(
            NULL, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
            sizeof(test_signature_private_key)
        ) == LIBMPQ_ERROR_EXIST
    );
    for (uint32_t types = LIBMPQ_SIGNATURE_WEAK;
         types <= (LIBMPQ_SIGNATURE_WEAK | LIBMPQ_SIGNATURE_STRONG); types++) {
        TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
        TEST_CHECK(
            libmpq__patch_sign(
                patch, 0, test_signature_private_key, sizeof(test_signature_private_key)
            ) == LIBMPQ_ERROR_FORMAT
        );
        TEST_CHECK(
            libmpq__patch_sign(
                patch, LIBMPQ_SIGNATURE_WEAK | LIBMPQ_SIGNATURE_STRONG, strong_private,
                sizeof(strong_private)
            ) == LIBMPQ_ERROR_FORMAT
        );
        TEST_CHECK(
            libmpq__patch_sign(
                patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                sizeof(test_signature_private_key) - 1
            ) == LIBMPQ_ERROR_FORMAT
        );
        TEST_CHECK(
            libmpq__patch_sign(
                patch, LIBMPQ_SIGNATURE_STRONG, strong_private, sizeof(strong_private) - 1
            ) == LIBMPQ_ERROR_FORMAT
        );
        TEST_CHECK(
            libmpq__patch_sign(patch, LIBMPQ_SIGNATURE_WEAK, invalid_weak, sizeof(invalid_weak)) ==
            LIBMPQ_ERROR_FORMAT
        );
        TEST_CHECK(
            libmpq__patch_sign(
                patch, LIBMPQ_SIGNATURE_STRONG, invalid_strong, sizeof(invalid_strong)
            ) == LIBMPQ_ERROR_FORMAT
        );
        if ((types & LIBMPQ_SIGNATURE_WEAK) != 0) {
            TEST_CHECK(
                libmpq__patch_sign(
                    patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                    sizeof(test_signature_private_key)
                ) == 0
            );
            TEST_CHECK(
                libmpq__patch_sign(
                    patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                    sizeof(test_signature_private_key)
                ) == LIBMPQ_ERROR_FORMAT
            );
        }
        if ((types & LIBMPQ_SIGNATURE_STRONG) != 0) {
            TEST_CHECK(
                libmpq__patch_sign(
                    patch, LIBMPQ_SIGNATURE_STRONG, strong_private, sizeof(strong_private)
                ) == 0
            );
            TEST_CHECK(
                libmpq__patch_sign(
                    patch, LIBMPQ_SIGNATURE_STRONG, strong_private, sizeof(strong_private)
                ) == LIBMPQ_ERROR_FORMAT
            );
        }
        TEST_CHECK(
            libmpq__patch_replace_data(
                patch, "replace.txt", new_data, sizeof(new_data) - 1, NULL
            ) == 0
        );
        TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == 0);
        TEST_CHECK(libmpq__patch_finish(patch) == 0);
        patch = NULL;
        TEST_CHECK(check_patch_signatures(patch_path, types, 0) == 0);
        {
            TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
            TEST_CHECK(
                check_file(
                    libmpq__patch_view_archive(view), "replace.txt", new_data, sizeof(new_data) - 1
                ) == 0
            );
            TEST_CHECK(
                libmpq__file_number(libmpq__patch_view_archive(view), "remove.txt", &number) ==
                LIBMPQ_ERROR_EXIST
            );
            TEST_CHECK(
                libmpq__file_number(libmpq__patch_view_archive(view), "(signature)", &number) ==
                LIBMPQ_ERROR_EXIST
            );
            TEST_CHECK(libmpq__patch_view_close(view) == 0);
            view = NULL;
        }
        TEST_CHECK(remove(patch_path) == 0);
    }

    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_sign(
            patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
            sizeof(test_signature_private_key)
        ) == 0
    );
    TEST_CHECK(libmpq__patch_abort(patch) == 0);
    patch = NULL;
    published = fopen(patch_path, "rb");
    if (published != NULL) {
        fclose(published);
        TEST_CHECK(0);
    }

    TEST_CHECK(
        libmpq__patch_begin_mpqe(
            &patch, base_path, patch_path, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
        ) == 0
    );
    TEST_CHECK(
        libmpq__patch_sign(
            patch, LIBMPQ_SIGNATURE_STRONG, strong_private, sizeof(strong_private)
        ) == LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(
        libmpq__patch_sign(
            patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
            sizeof(test_signature_private_key)
        ) == 0
    );
    TEST_CHECK(
        libmpq__patch_replace_data(patch, "replace.txt", new_data, sizeof(new_data) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    patch = NULL;
    TEST_CHECK(check_patch_signatures(patch_path, LIBMPQ_SIGNATURE_WEAK, 1) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    memset(strong_private, 0, sizeof(strong_private));
    return 0;
}

/* Path replacement shares data options; an aborted artifact never appears. */
static int
test_public_patch_path_abort(void)
{
    char base_path[1024];
    char patch_path[1024];
    char source_path[1024];
    const char *layers[] = { patch_path };
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED,
                                   LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_BZIP2, 0x409, 1 };
    mpq_patch_s *patch = NULL;
    mpq_patch_view_s *view = NULL;
    uint8_t replacement[10000];
    FILE *source;

    for (size_t i = 0; i < sizeof(replacement); i++)
        replacement[i] = (uint8_t)(i * 43u + i / 13u);
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-path-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-path-output") == 0);
    TEST_CHECK(test_temp_path(source_path, sizeof(source_path), "patch-path-source") == 0);
    TEST_CHECK(create_base(base_path, LIBMPQ_ARCHIVE_VERSION_2) == 0);
    source = fopen(source_path, "wb");
    TEST_CHECK(source != NULL);
    TEST_CHECK(fwrite(replacement, 1, sizeof(replacement), source) == sizeof(replacement));
    TEST_CHECK(fclose(source) == 0);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    options.locale = 0;
    TEST_CHECK(
        libmpq__patch_replace_path(patch, "replace.txt", source_path, &options) ==
        LIBMPQ_ERROR_FORMAT
    );
    options.locale = 0x409;
    TEST_CHECK(libmpq__patch_replace_path(patch, "replace.txt", source_path, &options) == 0);
    TEST_CHECK(libmpq__patch_abort(patch) == 0);
    patch = NULL;
    TEST_CHECK(libmpq__patch_abort(patch) == LIBMPQ_ERROR_EXIST);
    source = fopen(patch_path, "rb");
    TEST_CHECK(source == NULL);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    TEST_CHECK(libmpq__patch_replace_path(patch, "replace.txt", source_path, &options) == 0);
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    patch = NULL;
    TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "replace.txt", replacement, sizeof(replacement)
        ) == 0
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(remove(source_path) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Public storage options must survive normal MPQ decoding before PTCH parsing. */
static int
test_public_patch_storage_size(uint32_t version, uint32_t flags, int oversized)
{
    char base_path[1024];
    char patch_path[1024];
    char corrupt_path[1024];
    const char *layers[] = { patch_path };
    mpq_file_options_s options = { flags, 0, 0, 0x409, 1 };
    mpq_patch_s *patch = NULL;
    mpq_patch_view_s *view = NULL;
    mpq_archive_s *stored = NULL;
    mpq_archive_s *base_check = NULL;
    mpq_file_attributes_s attributes;
    mpq_patch_info_s info;
    uint8_t prefix[LIBMPQ_PATCH_INFO_SIZE];
    uint8_t body_tag[4];
    uint8_t replacement[10000];
    size_t replacement_size =
        oversized ? 9001
        : (flags & LIBMPQ_FILE_FLAG_SINGLE) != 0 || version >= LIBMPQ_ARCHIVE_VERSION_3
            ? 1024
            : sizeof(replacement);
    uint8_t *image = NULL;
    uint8_t *corrupt = NULL;
    size_t image_size = 0;
    uint64_t offset;
    uint32_t block;
    uint32_t number;
    uint32_t stored_flags;

    if ((flags & LIBMPQ_FILE_FLAG_COMPRESS) != 0) {
        options.compression_first = LIBMPQ_COMPRESSION_ZLIB;
        options.compression_next = LIBMPQ_COMPRESSION_BZIP2;
    }
    for (size_t i = 0; i < replacement_size; i++)
        replacement[i] = (uint8_t)(i * 19u + i / 31u);
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-storage-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-storage-output") == 0);
    TEST_CHECK(create_base(base_path, version) == 0);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_replace_data(patch, "replace.txt", replacement, replacement_size, &options) ==
        0
    );
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    TEST_CHECK(libmpq__archive_open(&stored, patch_path, 0) == 0);
    TEST_CHECK(libmpq__file_number(stored, "replace.txt", &number) == 0);
    TEST_CHECK(
        stored->mpq_entry[stored->mpq_map[number].entry_index].source_mask ==
        (version >= LIBMPQ_ARCHIVE_VERSION_3 ? LIBMPQ_ENTRY_SOURCE_CLASSIC | LIBMPQ_ENTRY_SOURCE_BET
                                             : LIBMPQ_ENTRY_SOURCE_CLASSIC)
    );
    block = stored->mpq_entry[stored->mpq_map[number].entry_index].classic_source_index;
    offset = (uint64_t)stored->archive_offset + stored->mpq_block[block].offset +
             ((uint64_t)stored->mpq_block_ex[block].offset_high << 32);
    TEST_CHECK(stored->mpq_block[block].unpacked_size == replacement_size);
    TEST_CHECK(stored->mpq_block[block].packed_size >= sizeof(prefix) + sizeof(body_tag));
    TEST_CHECK(offset <= stored->file_size);
    TEST_CHECK(stored->mpq_block[block].packed_size <= stored->file_size - offset);
    TEST_CHECK(libmpq__source_read_at(stored->source, offset, prefix, sizeof(prefix)) == 0);
    TEST_CHECK(libmpq__patch_info_parse(prefix, sizeof(prefix), &info) == 0);
    TEST_CHECK(info.length == sizeof(prefix));
    TEST_CHECK(
        libmpq__source_read_at(stored->source, offset + info.length, body_tag, sizeof(body_tag)) ==
        0
    );
    if ((flags & LIBMPQ_FILE_FLAG_ENCRYPTED) != 0)
        TEST_CHECK(memcmp(body_tag, "PTCH", sizeof(body_tag)) != 0);
    else if ((flags & LIBMPQ_FILE_FLAG_COMPRESS) == 0)
        TEST_CHECK(memcmp(body_tag, "PTCH", sizeof(body_tag)) == 0);
    if ((flags & LIBMPQ_FILE_FLAG_KEY) != 0) {
        uint8_t first[4];
        uint32_t key;

        /* Independent HashString("REPLACE.TXT", FILE_KEY) vector. */
        key = (0xe00d8f12u + (uint32_t)(offset - (uint64_t)stored->archive_offset)) ^
              (uint32_t)replacement_size;
        memcpy(first, body_tag, sizeof(first));
        if ((flags & LIBMPQ_FILE_FLAG_SINGLE) != 0) {
            TEST_CHECK(libmpq__crypto_decrypt_block(first, sizeof(first), key) == 0);
            TEST_CHECK(memcmp(first, "PTCH", sizeof(first)) == 0);
        } else {
            uint32_t sector = 512u << stored->mpq_header.block_size;
            uint32_t count = (info.data_size - 1) / sector + 1;
            TEST_CHECK(libmpq__crypto_decrypt_block(first, sizeof(first), key - 1) == 0);
            TEST_CHECK(
                libmpq__load_le32(first) ==
                (count + 1 + ((flags & LIBMPQ_FILE_FLAG_SECTOR_CRC) != 0)) * 4
            );
        }
    }
    if (version == LIBMPQ_ARCHIVE_VERSION_4) {
        uint32_t mismatches;
        TEST_CHECK(
            libmpq__file_verify(stored, number, LIBMPQ_VERIFY_RAW_MD5, &mismatches) == 0 &&
            mismatches == 0
        );
        TEST_CHECK(libmpq__reader_verify_ext_raw_md5(stored, LIBMPQ_HET_SIGNATURE) == 0);
        TEST_CHECK(libmpq__reader_verify_ext_raw_md5(stored, LIBMPQ_BET_SIGNATURE) == 0);
    }
    TEST_CHECK(libmpq__file_flags(stored, number, &stored_flags) == 0);
    TEST_CHECK((stored_flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0);
    TEST_CHECK(stored_flags == (flags | LIBMPQ_FLAG_EXISTS | LIBMPQ_FILE_FLAG_PATCH_FILE));
    TEST_CHECK(libmpq__archive_close(stored) == 0);
    TEST_CHECK(test_read_path(patch_path, &image, &image_size) == 0);
    TEST_CHECK(offset <= image_size && sizeof(prefix) + sizeof(body_tag) <= image_size - offset);
    corrupt = malloc(image_size);
    TEST_CHECK(corrupt != NULL);
    TEST_CHECK(test_temp_path(corrupt_path, sizeof(corrupt_path), "patch-storage-corrupt") == 0);
    for (uint32_t mode = 0; mode < 4; mode++) {
        FILE *file;

        memcpy(corrupt, image, image_size);
        if (mode == 0)
            libmpq__store_le32(corrupt + offset, UINT32_MAX);
        else if (mode == 1)
            libmpq__store_le32(corrupt + offset, LIBMPQ_PATCH_INFO_SIZE - 1);
        else if (mode == 2)
            libmpq__store_le32(corrupt + offset + 8, info.data_size + 1);
        else
            corrupt[offset + sizeof(prefix)] ^= 0x5au;
        file = fopen(corrupt_path, "wb");
        TEST_CHECK(file != NULL);
        TEST_CHECK(fwrite(corrupt, 1, image_size, file) == image_size);
        TEST_CHECK(fclose(file) == 0);
        layers[0] = corrupt_path;
        TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) != 0);
        TEST_CHECK(view == NULL);
    }
    TEST_CHECK(remove(corrupt_path) == 0);
    free(corrupt);
    free(image);
    layers[0] = patch_path;
    TEST_CHECK(libmpq__patch_view_open(&view, base_path, layers, 1) == 0);
    TEST_CHECK(libmpq__file_number(libmpq__patch_view_archive(view), "replace.txt", &number) == 0);
    TEST_CHECK(libmpq__file_attributes(libmpq__patch_view_archive(view), number, &attributes) == 0);
    TEST_CHECK(attributes.patch_bit == 0);
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "replace.txt", replacement, replacement_size
        ) == 0
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(libmpq__archive_open(&base_check, base_path, 0) == 0);
    TEST_CHECK(check_file(base_check, "replace.txt", old_data, sizeof(old_data) - 1) == 0);
    TEST_CHECK(libmpq__archive_close(base_check) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Original storage regressions retain their previous input sizes. */
static int
test_public_patch_storage(uint32_t version, uint32_t flags)
{
    return test_public_patch_storage_size(version, flags, 0);
}

/* Publish an authenticated patch while retaining ordinary patch entry semantics. */
static int
test_public_mpqe_patch(void)
{
    char base_path[1024];
    char patch_path[1024];
    char abort_path[1024];
    mpq_patch_s *patch = NULL;
    mpq_archive_s *stored = NULL;
    mpq_patch_view_s *view = NULL;
    uint8_t wrong_code[sizeof(mpqe_patch_auth_code) - 1];
    uint32_t number;
    uint32_t flags;
    mpq_patch_source_s base_source;
    mpq_patch_source_s patch_source;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-mpqe-api-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-mpqe-api-output") == 0);
    TEST_CHECK(test_temp_path(abort_path, sizeof(abort_path), "patch-mpqe-api-abort") == 0);
    TEST_CHECK(create_base(base_path, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(
        libmpq__patch_begin_mpqe(
            NULL, base_path, patch_path, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
        ) == LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        libmpq__patch_begin_mpqe(&patch, base_path, patch_path, NULL, 0) == LIBMPQ_ERROR_DECRYPT
    );
    TEST_CHECK(patch == NULL);
    TEST_CHECK(
        libmpq__patch_begin_mpqe(&patch, base_path, patch_path, mpqe_patch_auth_code, 31) ==
        LIBMPQ_ERROR_DECRYPT
    );
    TEST_CHECK(patch == NULL);
    TEST_CHECK(
        libmpq__patch_begin_mpqe(
            &patch, base_path, patch_path, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
        ) == 0
    );
    TEST_CHECK(
        libmpq__patch_replace_data(patch, "replace.txt", new_data, sizeof(new_data) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == 0);
    TEST_CHECK(libmpq__archive_open(&stored, patch_path, 0) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(stored == NULL);
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    patch = NULL;
    TEST_CHECK(libmpq__patch_finish(patch) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_open(&stored, patch_path, 0) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(stored == NULL);
    memcpy(wrong_code, mpqe_patch_auth_code, sizeof(wrong_code));
    wrong_code[0] ^= 1u;
    TEST_CHECK(
        libmpq__archive_open_mpqe(&stored, patch_path, 0, wrong_code, sizeof(wrong_code)) != 0
    );
    TEST_CHECK(stored == NULL);
    TEST_CHECK(
        libmpq__archive_open_mpqe(
            &stored, patch_path, 0, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
        ) == 0
    );
    TEST_CHECK(libmpq__file_number(stored, "replace.txt", &number) == 0);
    TEST_CHECK(libmpq__file_flags(stored, number, &flags) == 0);
    TEST_CHECK((flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0);
    TEST_CHECK(libmpq__file_number(stored, "remove.txt", &number) == 0);
    TEST_CHECK(libmpq__file_flags(stored, number, &flags) == 0);
    TEST_CHECK((flags & LIBMPQ_FILE_FLAG_DELETE_MARKER) != 0);
    TEST_CHECK(libmpq__archive_close(stored) == 0);

    base_source = (mpq_patch_source_s){ base_path, NULL, 0, NULL };
    patch_source = (mpq_patch_source_s){ patch_path, mpqe_patch_auth_code,
                                         sizeof(mpqe_patch_auth_code) - 1, NULL };
    TEST_CHECK(libmpq__patch_view_open_sources(&view, &base_source, &patch_source, 1) == 0);
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "replace.txt", new_data, sizeof(new_data) - 1
        ) == 0
    );
    TEST_CHECK(
        libmpq__file_number(libmpq__patch_view_archive(view), "remove.txt", &number) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "keep.txt", retained_data, sizeof(retained_data) - 1
        ) == 0
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    patch_source.auth_code = wrong_code;
    TEST_CHECK(libmpq__patch_view_open_sources(&view, &base_source, &patch_source, 1) != 0);
    TEST_CHECK(view == NULL);

    TEST_CHECK(
        libmpq__patch_begin_mpqe(
            &patch, base_path, abort_path, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
        ) == 0
    );
    TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == 0);
    TEST_CHECK(libmpq__patch_abort(patch) == 0);
    TEST_CHECK(libmpq__archive_open(&stored, abort_path, 0) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(stored == NULL);
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Chain a generated MPQE patch over an MPQE base before an ordinary MPQ patch. */
static int
test_public_mpqe_patch_chain(void)
{
    static const uint8_t first_text[] = "Patch layer one\n";
    static const uint8_t second_text[] = "Patch layer two\n";
    char patch_path[1024];
    mpq_patch_s *patch = NULL;
    mpq_patch_view_s *view = NULL;
    mpq_patch_source_s base = { FIXTURE_DIR "/mpq-v1-features.mpqe", mpqe_base_auth_code,
                                sizeof(mpqe_base_auth_code) - 1, NULL };
    mpq_patch_source_s layers[2];
    uint32_t number;

    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-mpqe-chain") == 0);
    TEST_CHECK(
        libmpq__patch_begin_mpqe(
            &patch, FIXTURE_DIR "/mpq-v1-features.mpq", patch_path, mpqe_patch_auth_code,
            sizeof(mpqe_patch_auth_code) - 1
        ) == 0
    );
    TEST_CHECK(
        libmpq__patch_replace_data(
            patch, "overview.txt", first_text, sizeof(first_text) - 1, NULL
        ) == 0
    );
    TEST_CHECK(libmpq__patch_remove(patch, "pkware.txt") == 0);
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    layers[0] = (mpq_patch_source_s){ patch_path, mpqe_patch_auth_code,
                                      sizeof(mpqe_patch_auth_code) - 1, NULL };
    layers[1] = (mpq_patch_source_s){ FIXTURE_DIR "/mpq-v1-features-patch.w3x", NULL, 0, NULL };
    TEST_CHECK(libmpq__patch_view_open_sources(&view, &base, layers, 2) == 0);
    TEST_CHECK(
        check_file(
            libmpq__patch_view_archive(view), "overview.txt", second_text, sizeof(second_text) - 1
        ) == 0
    );
    TEST_CHECK(
        libmpq__file_number(libmpq__patch_view_archive(view), "pkware.txt", &number) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        libmpq__file_number(libmpq__patch_view_archive(view), "bzip2.txt", &number) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    TEST_CHECK(remove(patch_path) == 0);
    return 0;
}

/* Write modified runtime-only headers with balanced stream ownership. */
static int
write_patch_base_image(const char *path, const uint8_t *image, size_t size)
{
    FILE *file = libmpq__file_open(path, "wb");
    int32_t result;
    int closed;

    if (file == NULL)
        return LIBMPQ_ERROR_OPEN;
    result = fwrite(image, 1, size, file) == size ? 0 : LIBMPQ_ERROR_WRITE;
    closed = fclose(file);
    return result != 0 ? result : (closed == 0 ? 0 : LIBMPQ_ERROR_CLOSE);
}

/* Remove classic tables and disable a distinct first row to separate public/BET indices. */
static int
make_patch_base_bet_only(const char *path)
{
    mpq_archive_s *base = NULL;
    mpq_bet_entry_s first;
    uint8_t *image = NULL;
    uint8_t *encoded = NULL;
    uint8_t *output;
    size_t size;
    size_t encoded_size;
    size_t offset;
    size_t end;

    TEST_CHECK(libmpq__archive_open(&base, path, 0) == 0);
    TEST_CHECK(test_read_path(path, &image, &size) == 0);
    TEST_CHECK(libmpq__bet_record_decode(&base->mpq_bet, 0, &first) == 0);
    for (uint32_t i = 1; i < base->mpq_bet.header.entry_count; i++) {
        mpq_bet_entry_s other;
        TEST_CHECK(libmpq__bet_record_decode(&base->mpq_bet, i, &other) == 0);
        TEST_CHECK(other.flag_index != first.flag_index);
    }
    libmpq__store_le32(
        base->bet_data + base->mpq_bet.header.flags.offset + first.flag_index * 4,
        first.flags & ~LIBMPQ_FLAG_EXISTS
    );
    TEST_CHECK(
        libmpq__ext_table_encode(
            base->bet_data, LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE + base->mpq_bet.header.table_size,
            true, &encoded, &encoded_size
        ) == 0
    );
    offset = (size_t)base->mpq_header_v3.bet_table_offset;
    TEST_CHECK(offset < size && encoded_size <= SIZE_MAX - offset);
    end = offset + encoded_size;
    output = malloc(end);
    TEST_CHECK(output != NULL);
    memcpy(output, image, offset);
    memcpy(output + offset, encoded, encoded_size);
    memset(output + 16, 0, 28);
    libmpq__store_le32(output + 8, (uint32_t)end);
    libmpq__store_le64(output + 44, end);
    if (base->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        mpq_md5_s md5;
        TEST_CHECK(
            libmpq__header_v4_full_decode(
                &base->mpq_header, &base->mpq_header_ex, &base->mpq_header_v3, &base->mpq_header_v4,
                output, end
            ) == 0
        );
        base->mpq_header_v4.hash_table_size = base->mpq_header_v4.block_table_size =
            base->mpq_header_v4.hi_block_table_size = 0;
        memset(base->mpq_header_v4.hash_table_md5, 0, 16);
        memset(base->mpq_header_v4.block_table_md5, 0, 16);
        memset(base->mpq_header_v4.hi_block_table_md5, 0, 16);
        base->mpq_header_v4.bet_table_size = encoded_size;
        libmpq__md5_init(&md5);
        libmpq__md5_update(&md5, encoded, encoded_size);
        libmpq__md5_final(&md5, base->mpq_header_v4.bet_table_md5);
        TEST_CHECK(
            libmpq__header_v4_full_encode(
                &base->mpq_header, &base->mpq_header_ex, &base->mpq_header_v3, &base->mpq_header_v4,
                output, end
            ) == 0
        );
        libmpq__md5_init(&md5);
        libmpq__md5_update(&md5, output, 192);
        libmpq__md5_final(&md5, output + 192);
    }
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(write_patch_base_image(path, output, end) == 0);
    free(output);
    free(encoded);
    free(image);
    return 0;
}

/* Keep a classic-only base, or a shared row followed by a BET-only tail. */
static int
make_patch_base_classic_layout(const char *path, uint8_t bet_tail)
{
    mpq_archive_s *base = NULL;
    uint8_t *image = NULL;
    size_t size;

    TEST_CHECK(test_read_path(path, &image, &size) == 0);
    if (bet_tail) {
        size_t hash_offset;
        size_t hash_bytes;
        size_t end;

        TEST_CHECK(libmpq__archive_open(&base, path, 0) == 0);
        hash_offset = base->mpq_header.hash_table_offset;
        hash_bytes = (size_t)base->mpq_header.hash_table_count * LIBMPQ_HASH_ENTRY_WIRE_SIZE;
        end = (size_t)base->mpq_header.block_table_offset + LIBMPQ_BLOCK_ENTRY_WIRE_SIZE;
        TEST_CHECK(end <= size && hash_offset <= size && hash_bytes <= size - hash_offset);
        for (uint32_t i = 0; i < base->mpq_header.hash_table_count; i++) {
            mpq_hash_s *hash = &base->mpq_hash[i];
            if (hash->block_table_index != LIBMPQ_HASH_FREE && hash->block_table_index >= 1)
                hash->block_table_index = LIBMPQ_HASH_DELETED;
        }
        TEST_CHECK(
            libmpq__hash_table_encode(
                base->mpq_hash, base->mpq_header.hash_table_count, image + hash_offset, hash_bytes
            ) == 0
        );
        TEST_CHECK(
            libmpq__crypto_encrypt_block(
                image + hash_offset, (uint32_t)hash_bytes,
                libmpq__crypto_hash_string("(hash table)", 0x300)
            ) == 0
        );
        TEST_CHECK(libmpq__archive_close(base) == 0);
        libmpq__store_le32(image + 28, 1);
        libmpq__store_le32(image + 8, (uint32_t)end);
        libmpq__store_le64(image + 44, end);
        size = end;
    } else {
        memset(image + 52, 0, 16);
    }
    TEST_CHECK(write_patch_base_image(path, image, size) == 0);
    free(image);
    return 0;
}

/* Invalid internal mappings fail the same lookup/translation used by the patch writer. */
static int
test_bet_patch_mapping_rejection(mpq_archive_s *base, const char *name, uint32_t number)
{
    uint32_t canonical = base->mpq_map[number].entry_index;
    mpq_entry_s saved = base->mpq_entry[canonical];
    mpq_entry_s *entries = base->mpq_entry;
    uint32_t translated;
    uint32_t found;

    base->bet_entry_indices[saved.bet_source_index] = base->entry_count;
    TEST_CHECK(libmpq__file_number(base, name, &found) == LIBMPQ_ERROR_FORMAT);
    base->bet_entry_indices[saved.bet_source_index] = canonical;
    base->mpq_entry[canonical].source_mask = LIBMPQ_ENTRY_SOURCE_NONE;
    TEST_CHECK(libmpq__file_number(base, name, &found) == LIBMPQ_ERROR_FORMAT);
    base->mpq_entry[canonical] = saved;
    base->mpq_entry[canonical].bet_source_index = UINT32_MAX;
    TEST_CHECK(libmpq__file_number(base, name, &found) == LIBMPQ_ERROR_FORMAT);
    base->mpq_entry[canonical] = saved;
    base->mpq_entry = NULL;
    TEST_CHECK(libmpq__file_number(base, name, &found) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(
        libmpq__entry_index_from_bet(base, saved.bet_source_index, &translated) ==
        LIBMPQ_ERROR_FORMAT
    );
    base->mpq_entry = entries;
    base->mpq_entry[canonical].file_number = base->files;
    TEST_CHECK(libmpq__file_number(base, name, &found) == LIBMPQ_ERROR_FORMAT);
    base->mpq_entry[canonical] = saved;
    TEST_CHECK(libmpq__reader_validate_file_number(base, base->files) == LIBMPQ_ERROR_EXIST);
    base->mpq_map[number].entry_index = base->entry_count;
    TEST_CHECK(libmpq__file_number(base, name, &found) == LIBMPQ_ERROR_FORMAT);
    base->mpq_map[number].entry_index = canonical;
    base->mpq_entry[canonical].unpacked_size = (uint64_t)UINT32_MAX + 1;
    TEST_CHECK(libmpq__reader_offsets_acquire(base, number, name) == LIBMPQ_ERROR_SIZE);
    base->mpq_entry[canonical] = saved;
    TEST_CHECK(libmpq__file_number(base, NULL, &found) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_number(base, name, &found) == 0 && found == number);
    return 0;
}

/* An unsupported on-disk version is rejected before a patch is staged. */
static int
test_v3_patch_unsupported_members(void)
{
    char base_path[1024];
    char patch_path[1024];
    mpq_archive_s *base = NULL;
    mpq_patch_s *patch = NULL;
    uint8_t *image = NULL;
    size_t size;
    size_t table_end;
    uint32_t number;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-v3-unsupported-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-v3-unsupported-output") == 0);
    TEST_CHECK(create_base(base_path, LIBMPQ_ARCHIVE_VERSION_3) == 0);
    TEST_CHECK(test_read_path(base_path, &image, &size) == 0);
    table_end = libmpq__load_le32(image + 16);
    TEST_CHECK(table_end < size && table_end > LIBMPQ_HEADER_V3_WIRE_SIZE);

    /* End at BET, removing classic tables rather than leaving trailing bytes. */
    memset(image + 16, 0, 28);
    libmpq__store_le32(image + 8, (uint32_t)table_end);
    libmpq__store_le64(image + 44, table_end);
    TEST_CHECK(write_patch_base_image(base_path, image, table_end) == 0);
    TEST_CHECK(libmpq__archive_open(&base, base_path, 0) == 0);
    TEST_CHECK(libmpq__file_number(base, "replace.txt", &number) == 0);
    TEST_CHECK(
        base->mpq_entry[base->mpq_map[number].entry_index].source_mask == LIBMPQ_ENTRY_SOURCE_BET
    );
    TEST_CHECK(check_file(base, "replace.txt", old_data, sizeof(old_data) - 1) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_replace_data(patch, "replace.txt", new_data, sizeof(new_data) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == 0);
    TEST_CHECK(libmpq__patch_abort(patch) == 0);
    TEST_CHECK(libmpq__archive_open(&base, patch_path, 0) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(base == NULL);

    /* Unsupported on-disk v4 is still rejected before any patch is staged. */
    libmpq__store_le16(image + 12, 3);
    TEST_CHECK(write_patch_base_image(base_path, image, table_end) == 0);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(patch == NULL);
    free(image);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Extended-table patch creation and materialization reuse mixed-table finalization. */
static int
test_extended_patch_source(
    uint32_t flags, uint8_t mpqe, uint8_t layout, uint32_t source_flags, uint32_t version
)
{
    uint8_t bet_only = layout == 1;
    static const char name[] = "folder/reference.bin";
    mpq_archive_create_options_s options = { version, 16, 4096, LIBMPQ_ARCHIVE_CREATE_LISTFILE,
                                             LIBMPQ_ATTRIBUTE_CRC32 | LIBMPQ_ATTRIBUTE_MD5 |
                                                 LIBMPQ_ATTRIBUTE_PATCH_BIT };
    mpq_file_options_s base_storage = { source_flags, 0, 0, 0, 0 };
    mpq_file_options_s remove_storage = { LIBMPQ_FILE_FLAG_SINGLE, 0, 0, 0, 0 };
    mpq_file_options_s storage = { flags, 0, 0, 0, 0 };
    mpq_archive_s *base = NULL;
    mpq_archive_s *archive = NULL;
    mpq_patch_s *patch = NULL;
    mpq_patch_view_s *view = NULL;
    mpq_file_attributes_s attributes;
    mpq_patch_info_s info;
    mpq_bet_entry_s bet;
    mpq_md5_s md5;
    char base_path[1024];
    char patch_path[1024];
    uint8_t header[LIBMPQ_HEADER_V3_WIRE_SIZE];
    uint8_t prefix[LIBMPQ_PATCH_INFO_SIZE];
    uint8_t payload[256];
    uint8_t digest[LIBMPQ_MD5_SIZE];
    uint32_t number;
    uint32_t classic_number;
    uint32_t canonical;
    uint32_t translated;
    uint32_t h1;
    uint32_t h2;
    uint32_t h3;
    uint32_t actual_flags;
    uint32_t count;
    uint64_t bet_index;
    uint64_t het_size;
    uint64_t bet_size;
    uint64_t payload_offset;
    libmpq__off_t size;
    libmpq__off_t transferred;
    int32_t result;

    if ((flags & LIBMPQ_FILE_FLAG_COMPRESS) != 0) {
        storage.compression_first = LIBMPQ_COMPRESSION_ZLIB;
        storage.compression_next = LIBMPQ_COMPRESSION_BZIP2;
    }
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "patch-v3-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "patch-v3-output") == 0);
    if (bet_only) {
        options.flags = 0;
        options.attributes = 0;
    }
    if (layout == 3)
        options.attributes = 0;
    TEST_CHECK(libmpq__archive_create(&base, base_path, &options) == 0);
    if (bet_only) {
        TEST_CHECK(libmpq__archive_add_data(base, "unused.bin", NULL, 0, NULL) == 0);
    }
    TEST_CHECK(
        libmpq__archive_add_data(base, name, old_data, sizeof(old_data) - 1, &base_storage) == 0
    );
    TEST_CHECK(
        libmpq__archive_add_data(
            base, "remove.txt", removed_data, sizeof(removed_data) - 1,
            bet_only ? &remove_storage : NULL
        ) == 0
    );
    TEST_CHECK(libmpq__archive_close(base) == 0);
    if (bet_only)
        TEST_CHECK(make_patch_base_bet_only(base_path) == 0);
    else if (layout >= 2)
        TEST_CHECK(make_patch_base_classic_layout(base_path, layout == 3) == 0);
    TEST_CHECK(libmpq__archive_open(&base, base_path, 0) == 0);
    TEST_CHECK(base->mpq_header.version == version);
    TEST_CHECK(libmpq__file_number(base, name, &number) == 0);
    if (bet_only) {
        const mpq_entry_s *entry = &base->mpq_entry[base->mpq_map[number].entry_index];
        TEST_CHECK(entry->source_mask == LIBMPQ_ENTRY_SOURCE_BET);
        TEST_CHECK(entry->classic_source_index == UINT32_MAX);
        TEST_CHECK(base->classic_entry_indices == NULL && base->mpq_block == NULL);
        TEST_CHECK(number != entry->bet_source_index);
        TEST_CHECK(test_bet_patch_mapping_rejection(base, name, number) == 0);
    } else {
        TEST_CHECK(
            (base->mpq_entry[base->mpq_map[number].entry_index].source_mask &
             LIBMPQ_ENTRY_SOURCE_CLASSIC) != 0
        );
        if (layout == 2) {
            TEST_CHECK(
                base->mpq_entry[base->mpq_map[number].entry_index].source_mask ==
                LIBMPQ_ENTRY_SOURCE_CLASSIC
            );
        } else if (layout == 3) {
            uint32_t removed;
            TEST_CHECK(
                base->mpq_entry[base->mpq_map[number].entry_index].source_mask ==
                (LIBMPQ_ENTRY_SOURCE_CLASSIC | LIBMPQ_ENTRY_SOURCE_BET)
            );
            TEST_CHECK(libmpq__file_number(base, "remove.txt", &removed) == 0);
            TEST_CHECK(
                base->mpq_entry[base->mpq_map[removed].entry_index].source_mask ==
                LIBMPQ_ENTRY_SOURCE_BET
            );
        }
    }
    {
        const mpq_entry_s *entry = &base->mpq_entry[base->mpq_map[number].entry_index];
        uint32_t index;
        if ((entry->source_mask & LIBMPQ_ENTRY_SOURCE_CLASSIC) != 0) {
            TEST_CHECK(
                libmpq__entry_index_from_classic(base, entry->classic_source_index, &index) == 0
            );
            TEST_CHECK(index == base->mpq_map[number].entry_index);
        }
        if ((entry->source_mask & LIBMPQ_ENTRY_SOURCE_BET) != 0) {
            TEST_CHECK(libmpq__entry_index_from_bet(base, entry->bet_source_index, &index) == 0);
            TEST_CHECK(index == base->mpq_map[number].entry_index);
        }
    }
    TEST_CHECK(libmpq__archive_close(base) == 0);
    result = mpqe ? libmpq__patch_begin_mpqe(
                        &patch, base_path, patch_path, mpqe_patch_auth_code,
                        sizeof(mpqe_patch_auth_code) - 1
                    )
                  : libmpq__patch_begin(&patch, base_path, patch_path);
    TEST_CHECK(result == 0);
    TEST_CHECK(
        libmpq__patch_replace_data(patch, NULL, new_data, sizeof(new_data) - 1, &storage) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(libmpq__patch_remove(patch, "missing.bin") == LIBMPQ_ERROR_EXIST);
    if (bet_only) {
        mpq_file_options_s invalid = storage;
        invalid.locale = 0x409;
        TEST_CHECK(
            libmpq__patch_replace_data(patch, name, new_data, sizeof(new_data) - 1, &invalid) ==
            LIBMPQ_ERROR_FORMAT
        );
    }
    if (version == LIBMPQ_ARCHIVE_VERSION_4 && !mpqe) {
        uint8_t key[512];
        test_strong_signature_private_key(key);
        TEST_CHECK(
            libmpq__patch_sign(
                patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                sizeof(test_signature_private_key)
            ) == LIBMPQ_ERROR_FORMAT
        );
        TEST_CHECK(libmpq__patch_sign(patch, LIBMPQ_SIGNATURE_STRONG, key, sizeof(key)) == 0);
    }
    TEST_CHECK(
        libmpq__patch_replace_data(patch, name, new_data, sizeof(new_data) - 1, &storage) == 0
    );
    TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == 0);
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    result =
        mpqe ? libmpq__archive_open_mpqe(
                   &archive, patch_path, 0, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
               )
             : libmpq__archive_open(&archive, patch_path, 0);
    TEST_CHECK(result == 0);
    TEST_CHECK(libmpq__source_read_at(archive->source, 0, header, sizeof(header)) == 0);
    TEST_CHECK(
        libmpq__load_le32(header + 4) == (version == LIBMPQ_ARCHIVE_VERSION_4 ? 0xd0u : 0x44u)
    );
    TEST_CHECK(libmpq__load_le16(header + 12) == version);
    TEST_CHECK(archive->mpq_header.version == version);
    TEST_CHECK(
        archive->mpq_header_v3.archive_size +
            (version == LIBMPQ_ARCHIVE_VERSION_4 && !mpqe ? 260 : 0) ==
        archive->file_size
    );
    if (version == LIBMPQ_ARCHIVE_VERSION_4 && !mpqe) {
        uint32_t mismatches;
        TEST_CHECK(
            libmpq__archive_verify(
                archive, LIBMPQ_SIGNATURE_STRONG, test_strong_signature_public_key,
                sizeof(test_strong_signature_public_key), &mismatches
            ) == 0 &&
            mismatches == 0
        );
    }
    TEST_CHECK(archive->het_data != NULL && archive->bet_data != NULL);
    TEST_CHECK(archive->mpq_het.header.entry_count == archive->mpq_bet.header.entry_count);
    TEST_CHECK(libmpq__reader_ext_table_sizes(archive, &het_size, &bet_size) == 0);
    {
        uint64_t het_raw = 0;
        uint64_t bet_raw = 0;
        if (version == LIBMPQ_ARCHIVE_VERSION_4) {
            uint32_t chunk = archive->mpq_header_v4.raw_chunk_size;
            het_raw = ((het_size - 1) / chunk + 1) * 16;
            bet_raw = ((bet_size - 1) / chunk + 1) * 16;
            TEST_CHECK(libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_HET_SIGNATURE) == 0);
            TEST_CHECK(libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_BET_SIGNATURE) == 0);
        }
        TEST_CHECK(
            archive->mpq_header_v3.het_table_offset + het_size + het_raw ==
            archive->mpq_header_v3.bet_table_offset
        );
        TEST_CHECK(
            archive->mpq_header_v3.bet_table_offset + bet_size + bet_raw ==
            archive->mpq_header.hash_table_offset
        );
    }
    TEST_CHECK(libmpq__archive_files(archive, &count) == 0 && count == 4);
    TEST_CHECK(libmpq__file_number(archive, name, &number) == 0);
    if (version == LIBMPQ_ARCHIVE_VERSION_4) {
        uint32_t mismatches;
        TEST_CHECK(archive->mpq_header_v4.raw_chunk_size == 0x4000);
        TEST_CHECK(
            libmpq__file_verify(archive, number, LIBMPQ_VERIFY_RAW_MD5, &mismatches) == 0 &&
            mismatches == 0
        );
    }
    canonical = archive->mpq_map[number].entry_index;
    payload_offset = archive->mpq_entry[canonical].offset;
    TEST_CHECK(
        archive->mpq_entry[canonical].source_mask ==
        (LIBMPQ_ENTRY_SOURCE_CLASSIC | LIBMPQ_ENTRY_SOURCE_BET)
    );
    libmpq__file_hash(name, &h1, &h2, &h3);
    TEST_CHECK(libmpq__file_number_from_hash(archive, h1, h2, h3, &classic_number) == 0);
    TEST_CHECK(classic_number == number);
    TEST_CHECK(
        libmpq__het_lookup(
            &archive->mpq_het, name, archive->mpq_bet.header.entry_count, libmpq__bet_match,
            &archive->mpq_bet, &bet_index
        ) == 0
    );
    TEST_CHECK(libmpq__entry_index_from_bet(archive, bet_index, &translated) == 0);
    TEST_CHECK(translated == canonical);
    TEST_CHECK(
        libmpq__entry_index_from_classic(
            archive, archive->mpq_entry[canonical].classic_source_index, &translated
        ) == 0
    );
    TEST_CHECK(translated == canonical);
    TEST_CHECK(libmpq__bet_record_decode(&archive->mpq_bet, bet_index, &bet) == 0);
    TEST_CHECK(bet.offset == archive->mpq_entry[canonical].offset);
    TEST_CHECK(bet.packed_size == archive->mpq_entry[canonical].packed_size);
    TEST_CHECK(bet.unpacked_size == sizeof(new_data) - 1);
    TEST_CHECK(libmpq__file_flags(archive, number, &actual_flags) == 0);
    TEST_CHECK(bet.flags == actual_flags);
    TEST_CHECK((actual_flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0);
    TEST_CHECK((actual_flags & flags) == flags);
    TEST_CHECK(libmpq__patch_payload_size(archive, number, &size) == 0);
    TEST_CHECK(size >= 68 && (uint64_t)size <= sizeof(payload));
    TEST_CHECK(
        libmpq__patch_payload_read(archive, number, name, payload, sizeof(payload), &transferred) ==
        0
    );
    TEST_CHECK(transferred == size && memcmp(payload, "PTCH", 4) == 0);
    TEST_CHECK(memcmp(payload + 64, "BSD0", 4) == 0);
    libmpq__md5_init(&md5);
    libmpq__md5_update(&md5, old_data, sizeof(old_data) - 1);
    libmpq__md5_final(&md5, digest);
    TEST_CHECK(memcmp(payload + 24, digest, sizeof(digest)) == 0);
    TEST_CHECK(
        libmpq__source_read_at(
            archive->source, archive->mpq_entry[canonical].offset, prefix, sizeof(prefix)
        ) == 0
    );
    TEST_CHECK(libmpq__patch_info_parse(prefix, sizeof(prefix), &info) == 0);
    TEST_CHECK(info.data_size == size);
    libmpq__md5_init(&md5);
    libmpq__md5_update(&md5, payload, (size_t)size);
    libmpq__md5_final(&md5, digest);
    TEST_CHECK(memcmp(info.md5, digest, sizeof(digest)) == 0);
    TEST_CHECK(libmpq__file_attributes(archive, number, &attributes) == 0);
    TEST_CHECK(attributes.patch_bit == 1);
    if ((flags & LIBMPQ_FILE_FLAG_ENCRYPTED) != 0) {
        TEST_CHECK(
            libmpq__patch_payload_read(
                archive, number, "wrong-name.bin", payload, sizeof(payload), &transferred
            ) != 0
        );
        TEST_CHECK(transferred == 0);
    }
    TEST_CHECK(libmpq__file_number(archive, "remove.txt", &number) == 0);
    TEST_CHECK(libmpq__file_flags(archive, number, &actual_flags) == 0);
    TEST_CHECK((actual_flags & LIBMPQ_FILE_FLAG_DELETE_MARKER) != 0);
    TEST_CHECK(libmpq__file_attributes(archive, number, &attributes) == 0);
    TEST_CHECK(attributes.patch_bit == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    {
        mpq_patch_source_s base_source = { base_path, NULL, 0, NULL };
        mpq_patch_source_s layer = { patch_path, mpqe ? mpqe_patch_auth_code : NULL,
                                     mpqe ? sizeof(mpqe_patch_auth_code) - 1 : 0, NULL };

        TEST_CHECK(libmpq__patch_view_open_sources(&view, &base_source, &layer, 1) == 0);
        archive = libmpq__patch_view_archive(view);
        TEST_CHECK(archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3);
        TEST_CHECK(archive->mpq_header.header_size == LIBMPQ_HEADER_V3_WIRE_SIZE);
        TEST_CHECK(archive->het_data != NULL && archive->bet_data != NULL);
        TEST_CHECK(check_file(archive, name, new_data, sizeof(new_data) - 1) == 0);
        TEST_CHECK(libmpq__file_number(archive, name, &number) == 0);
        TEST_CHECK(libmpq__file_flags(archive, number, &actual_flags) == 0);
        TEST_CHECK((actual_flags & LIBMPQ_FILE_FLAG_PATCH_FILE) == 0);
        libmpq__file_hash(name, &h1, &h2, &h3);
        TEST_CHECK(libmpq__file_number_from_hash(archive, h1, h2, h3, &classic_number) == 0);
        TEST_CHECK(classic_number == number);
        TEST_CHECK(libmpq__file_number(archive, "remove.txt", &number) == LIBMPQ_ERROR_EXIST);
        TEST_CHECK(libmpq__patch_view_close(view) == 0);
        view = NULL;
        archive = NULL;
        if (bet_only && !mpqe) {
            uint8_t *image = NULL;
            size_t image_size;

            TEST_CHECK(test_read_path(patch_path, &image, &image_size) == 0);
            TEST_CHECK(
                payload_offset < image_size && sizeof(prefix) <= image_size - payload_offset
            );
            image[payload_offset + 12] ^= 1;
            TEST_CHECK(write_patch_base_image(patch_path, image, image_size) == 0);
            free(image);
            TEST_CHECK(libmpq__archive_open(&archive, patch_path, 0) == 0);
            TEST_CHECK(libmpq__file_number(archive, name, &number) == 0);
            TEST_CHECK(
                libmpq__patch_payload_size(archive, number, &size) == 0 && size >= 68 &&
                (uint64_t)size <= sizeof(payload)
            );
            TEST_CHECK(
                libmpq__patch_payload_read(
                    archive, number, name, payload, sizeof(payload), &transferred
                ) == LIBMPQ_ERROR_FORMAT
            );
            TEST_CHECK(transferred == 0);
            TEST_CHECK(libmpq__archive_close(archive) == 0);
        }
    }
    TEST_CHECK(remove(patch_path) == 0);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Retain the mixed classic/BET tests from v3 patch creation. */
static int
test_v3_patch_creation(uint32_t flags, uint8_t mpqe)
{
    return test_extended_patch_source(
        flags, mpqe, 0, LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY,
        LIBMPQ_ARCHIVE_VERSION_3
    );
}

/* Preserve v3 provenance-layout regressions alongside public v4 creation. */
static int
test_v3_patch_source(uint32_t flags, uint8_t mpqe, uint8_t layout, uint32_t source_flags)
{
    return test_extended_patch_source(flags, mpqe, layout, source_flags, LIBMPQ_ARCHIVE_VERSION_3);
}

/* Reproduce independently known intermediate contents through the ordinary writer. */
static int
test_chain_source(const char *path, uint32_t version, unsigned stage, uint8_t data[8192])
{
    mpq_archive_create_options_s options = { version, 8, 512, LIBMPQ_ARCHIVE_CREATE_LISTFILE, 0 };
    mpq_archive_s *archive = NULL;
    for (size_t i = 0; i < 8192; ++i)
        data[i] = (uint8_t)((i * 97u + i / 11u) & 0xffu);
    if (stage > 0)
        data[17] ^= 0x51;
    if (stage > 1)
        data[4102] ^= 0x81;
    TEST_CHECK(libmpq__archive_create(&archive, path, &options) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "folder/reference.bin", data, 8192, NULL) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "stay", (const uint8_t *)"stable", 6, NULL) == 0);
    if (!stage)
        TEST_CHECK(libmpq__archive_add_data(archive, "remove", NULL, 0, NULL) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Apply public-writer encrypted v4 deltas in order, including mixed versions and MPQE. */
static int
test_public_v4_chain(uint32_t base_version, uint32_t first_version, int mpqe)
{
    char paths[4][512];
    uint8_t expected[8192];
    uint8_t payload[8192 + 256];
    mpq_patch_source_s base;
    mpq_patch_source_s layers[2];
    mpq_patch_view_s *view = NULL;
    mpq_archive_s *archive = NULL;
    mpq_patch_s *patch = NULL;
    uint32_t number;
    libmpq__off_t transferred;
    libmpq__off_t size;
    static const char *tags[] = { "v4-chain-base", "v4-chain-mirror", "v4-chain-first",
                                  "v4-chain-second" };
    for (unsigned i = 0; i < 4; ++i)
        TEST_CHECK(test_temp_path(paths[i], sizeof(paths[i]), tags[i]) == 0);
    TEST_CHECK(test_chain_source(paths[0], base_version, 0, expected) == 0);
    for (unsigned i = 0; i < 2; ++i) {
        uint32_t version = i == 0 ? first_version : LIBMPQ_ARCHIVE_VERSION_4;
        mpq_file_options_s storage = { LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED,
                                       LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_ZLIB, 0, 0 };
        uint32_t mismatch;
        storage.flags |= LIBMPQ_FILE_FLAG_KEY;
        TEST_CHECK(test_chain_source(paths[1], version, i, expected) == 0);
        TEST_CHECK(
            (mpqe && i == 0 ? libmpq__patch_begin_mpqe(
                                  &patch, paths[1], paths[2 + i], mpqe_patch_auth_code,
                                  sizeof(mpqe_patch_auth_code) - 1
                              )
                            : libmpq__patch_begin(&patch, paths[1], paths[2 + i])) == 0
        );
        expected[i == 0 ? 17 : 4102] ^= i == 0 ? 0x51 : 0x81;
        TEST_CHECK(
            libmpq__patch_replace_data(
                patch, "folder/reference.bin", expected, sizeof(expected), &storage
            ) == 0
        );
        if (!i)
            TEST_CHECK(libmpq__patch_remove(patch, "remove") == 0);
        TEST_CHECK(libmpq__patch_finish(patch) == 0);
        TEST_CHECK(
            (mpqe && i == 0 ? libmpq__archive_open_mpqe(
                                  &archive, paths[2 + i], 0, mpqe_patch_auth_code,
                                  sizeof(mpqe_patch_auth_code) - 1
                              )
                            : libmpq__archive_open(&archive, paths[2 + i], 0)) == 0
        );
        TEST_CHECK(archive->mpq_header.version == version);
        TEST_CHECK(libmpq__file_number(archive, "folder/reference.bin", &number) == 0);
        TEST_CHECK(
            libmpq__file_verify(archive, number, LIBMPQ_VERIFY_RAW_MD5, &mismatch) == 0 &&
            mismatch == 0
        );
        TEST_CHECK(
            libmpq__patch_payload_size(archive, number, &size) == 0 && size >= 0 &&
            (uint64_t)size <= sizeof(payload)
        );
        TEST_CHECK(
            libmpq__patch_payload_read(
                archive, number, "folder/reference.bin", payload, sizeof(payload), &transferred
            ) == 0 &&
            transferred == size
        );
        TEST_CHECK(memcmp(payload, "PTCH", 4) == 0 && memcmp(payload + 64, "BSD0", 4) == 0);
        TEST_CHECK(libmpq__archive_close(archive) == 0);
        layers[i] =
            (mpq_patch_source_s){ paths[2 + i], mpqe && i == 0 ? mpqe_patch_auth_code : NULL,
                                  mpqe && i == 0 ? sizeof(mpqe_patch_auth_code) - 1 : 0, NULL };
    }
    base = (mpq_patch_source_s){ paths[0], NULL, 0, NULL };
    TEST_CHECK(libmpq__patch_view_open_sources(&view, &base, layers, 1) == 0);
    archive = libmpq__patch_view_archive(view);
    expected[4102] ^= 0x81;
    TEST_CHECK(check_file(archive, "folder/reference.bin", expected, sizeof(expected)) == 0);
    expected[4102] ^= 0x81;
    TEST_CHECK(archive->files == 4 && archive->mpq_bet.header.entry_count == 4);
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    view = NULL;

    {
        int32_t status = libmpq__patch_view_open_sources(&view, &base, layers, 2);
        if (status != 0)
            fprintf(
                stderr, "public chain base %u, patch %u: %d\n", base_version, first_version, status
            );
        TEST_CHECK(status == 0);
    }
    archive = libmpq__patch_view_archive(view);
    TEST_CHECK(archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3);
    TEST_CHECK(check_file(archive, "folder/reference.bin", expected, sizeof(expected)) == 0);
    TEST_CHECK(check_file(archive, "stay", (const uint8_t *)"stable", 6) == 0);
    TEST_CHECK(libmpq__file_number(archive, "remove", &number) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_view_close(view) == 0);
    for (unsigned i = 0; i < 4; ++i)
        TEST_CHECK(remove(paths[i]) == 0);
    return 0;
}

/* Independent hashlib vectors and a fixed basename seed inspect final stored ranges. */
static int
test_added_wire(mpq_archive_s *archive)
{
    static const uint8_t raw_md5[32] = { 0x61, 0xca, 0xbd, 0x0a, 0x62, 0xac, 0x6f, 0xe0,
                                         0x77, 0xfc, 0x62, 0xae, 0xb4, 0x13, 0x3c, 0x80,
                                         0xa1, 0xfd, 0xbf, 0xe8, 0x39, 0x38, 0x86, 0x4b,
                                         0x86, 0x0b, 0x1e, 0xe3, 0xc8, 0xbd, 0x50, 0x3d };
    uint32_t number;
    uint8_t observed[32];
    uint8_t offsets[28];
    const mpq_entry_s *entry;
    uint32_t key;

    TEST_CHECK(libmpq__file_number(archive, "from-path.bin", &number) == 0);
    entry = &archive->mpq_entry[archive->mpq_map[number].entry_index];
    TEST_CHECK(entry->offset <= UINT32_MAX && entry->unpacked_size == 17003);
    TEST_CHECK(
        libmpq__source_read_at(
            archive->source, archive->archive_offset + entry->offset, offsets, sizeof(offsets)
        ) == 0
    );
    key = (0x4bf79918u + (uint32_t)entry->offset) ^ (uint32_t)entry->unpacked_size;
    TEST_CHECK(libmpq__crypto_decrypt_block(offsets, sizeof(offsets), key - 1) == 0);
    TEST_CHECK(libmpq__load_le32(offsets) == sizeof(offsets));
    if (archive->mpq_header.version != LIBMPQ_ARCHIVE_VERSION_4)
        return 0;
    TEST_CHECK(libmpq__file_number(archive, "added/data.bin", &number) == 0);
    entry = &archive->mpq_entry[archive->mpq_map[number].entry_index];
    TEST_CHECK(entry->packed_size == 17003);
    TEST_CHECK(
        libmpq__source_read_at(
            archive->source, archive->archive_offset + entry->offset + entry->packed_size, observed,
            sizeof(observed)
        ) == 0
    );
    TEST_CHECK(memcmp(observed, raw_md5, sizeof(observed)) == 0);
    for (uint32_t i = 0; i < archive->entry_count; i++) {
        const mpq_entry_s *left = &archive->mpq_entry[i];
        uint64_t end;
        if ((left->flags & LIBMPQ_FLAG_EXISTS) == 0 || left->packed_size == 0)
            continue;
        end = left->offset + left->packed_size + ((left->packed_size - 1) / 0x4000 + 1) * 16;
        TEST_CHECK(end <= archive->mpq_header_v3.het_table_offset);
        for (uint32_t j = 0; j < archive->entry_count; j++) {
            const mpq_entry_s *right = &archive->mpq_entry[j];
            if (i != j && (right->flags & LIBMPQ_FLAG_EXISTS) != 0 && right->packed_size != 0)
                TEST_CHECK(right->offset < left->offset || end <= right->offset);
        }
    }
    return 0;
}

/* Additions use ordinary storage across all physical archive versions/transports. */
static int
test_public_additions(uint32_t version, uint8_t mpqe, uint8_t mixed)
{
    char base_path[1024];
    char patch_path[1024];
    char source_path[1024];
    mpq_patch_s *patch = NULL;
    mpq_archive_s *base = NULL;
    mpq_archive_s *physical = NULL;
    mpq_archive_s *result = NULL;
    mpq_file_options_s secure = { LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED |
                                      LIBMPQ_FILE_FLAG_SECTOR_CRC | LIBMPQ_FILE_FLAG_KEY,
                                  LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_ZLIB, 0, 0 };
    mpq_file_options_s single = secure;
    mpq_file_options_s invalid = { LIBMPQ_FILE_FLAG_PATCH_FILE, 0, 0, 0, 0 };
    uint8_t data[17003];
    uint8_t *original = NULL;
    uint8_t *unchanged = NULL;
    size_t original_size;
    size_t unchanged_size;
    uint32_t number;
    uint32_t flags;
    uint32_t mismatches;
    libmpq__off_t size;
    FILE *source;

    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (uint8_t)(i * 37 + i / 101);
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "add-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "add-patch") == 0);
    TEST_CHECK(test_temp_path(source_path, sizeof(source_path), "add-source") == 0);
    TEST_CHECK(create_base(base_path, version) == 0);
    TEST_CHECK(test_read_path(base_path, &original, &original_size) == 0);
    source = fopen(source_path, "wb");
    TEST_CHECK(source != NULL && fwrite(data, 1, sizeof(data), source) == sizeof(data));
    TEST_CHECK(fclose(source) == 0);
    TEST_CHECK(
        (mpqe ? libmpq__patch_begin_mpqe(
                    &patch, base_path, patch_path, mpqe_patch_auth_code,
                    sizeof(mpqe_patch_auth_code) - 1
                )
              : libmpq__patch_begin(&patch, base_path, patch_path)) == 0
    );
    TEST_CHECK(libmpq__patch_add_data(NULL, "new", data, 1, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_data(patch, "", data, 1, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_data(patch, NULL, data, 1, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_path(patch, "", source_path, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_path(patch, NULL, source_path, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_data(patch, "bad\nname", data, 1, NULL) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__patch_add_data(patch, "new", NULL, 1, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_data(patch, "new", data, -1, NULL) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__patch_add_data(patch, "replace.txt", data, 1, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_data(patch, "bad", data, 1, &invalid) == LIBMPQ_ERROR_FORMAT);
    invalid.flags = LIBMPQ_FILE_FLAG_DELETE_MARKER;
    TEST_CHECK(libmpq__patch_add_data(patch, "bad", data, 1, &invalid) == LIBMPQ_ERROR_FORMAT);
    invalid.flags = LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE;
    TEST_CHECK(libmpq__patch_add_data(patch, "bad", data, 1, &invalid) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__patch_add_path(patch, "new", NULL, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_path(patch, "new", "", NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_data(patch, "added/data.bin", data, sizeof(data), NULL) == 0);
    TEST_CHECK(
        libmpq__patch_add_data(patch, "ADDED/DATA.BIN", data, 1, NULL) == LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        libmpq__patch_add_path(patch, "added/data.bin", "missing", NULL) == LIBMPQ_ERROR_EXIST
    );
    if (version >= LIBMPQ_ARCHIVE_VERSION_3)
        TEST_CHECK(
            libmpq__patch_add_data(patch, "added\\data.bin", data, 1, NULL) == LIBMPQ_ERROR_FORMAT
        );
    invalid = (mpq_file_options_s){ 0, 0, 0, 1033, 1 };
    TEST_CHECK(
        libmpq__patch_add_data(patch, "added/data.bin", data, 1, &invalid) == LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(
        libmpq__patch_replace_data(patch, "added/data.bin", data, 1, NULL) == LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(libmpq__patch_remove(patch, "added/data.bin") == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_add_path(patch, "from-path.bin", source_path, &secure) == 0);
    TEST_CHECK(libmpq__patch_add_data(patch, "empty.bin", NULL, 0, NULL) == 0);
    single.flags |= LIBMPQ_FILE_FLAG_SINGLE;
    single.flags &= ~LIBMPQ_FILE_FLAG_SECTOR_CRC;
    TEST_CHECK(libmpq__patch_add_data(patch, "single.bin", data, 307, &single) == 0);
    TEST_CHECK(libmpq__patch_add_data(patch, "oversized.bin", data, sizeof(data), &single) == 0);
    TEST_CHECK(libmpq__patch_add_path(patch, "oversized-path.bin", source_path, &single) == 0);
    invalid = (mpq_file_options_s){ LIBMPQ_FILE_FLAG_SINGLE, 0, 0, 1033, 1 };
    TEST_CHECK(
        libmpq__patch_add_data(patch, "localized.txt", new_data, sizeof(new_data) - 1, &invalid) ==
        0
    );
    if (mixed) {
        TEST_CHECK(
            libmpq__patch_replace_data(
                patch, "replace.txt", new_data, sizeof(new_data) - 1, NULL
            ) == 0
        );
        TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == 0);
        TEST_CHECK(
            libmpq__patch_add_data(patch, "remove.txt", data, 1, NULL) == LIBMPQ_ERROR_EXIST
        );
    }
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    TEST_CHECK(
        (mpqe ? libmpq__archive_open_mpqe(
                    &physical, patch_path, 0, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
                )
              : libmpq__archive_open(&physical, patch_path, 0)) == 0
    );
    TEST_CHECK(physical->mpq_header.version == version);
    {
        uint32_t hashes[3];
        uint32_t found = 0;
        libmpq__file_hash("localized.txt", &hashes[0], &hashes[1], &hashes[2]);
        for (uint32_t i = 0; i < physical->mpq_header.hash_table_count; i++) {
            const mpq_hash_s *hash = &physical->mpq_hash[i];
            if (hash->block_table_index < LIBMPQ_HASH_DELETED && hash->hash_a == hashes[1] &&
                hash->hash_b == hashes[2]) {
                TEST_CHECK(hash->locale == 1033 && hash->platform == 1);
                found++;
            }
        }
        TEST_CHECK(found == 1);
    }
    TEST_CHECK(test_added_wire(physical) == 0);
    TEST_CHECK(check_file(physical, "added/data.bin", data, sizeof(data)) == 0);
    TEST_CHECK(check_file(physical, "from-path.bin", data, sizeof(data)) == 0);
    TEST_CHECK(check_file(physical, "single.bin", data, 307) == 0);
    TEST_CHECK(check_file(physical, "oversized.bin", data, sizeof(data)) == 0);
    TEST_CHECK(check_file(physical, "oversized-path.bin", data, sizeof(data)) == 0);
    TEST_CHECK(libmpq__file_number(physical, "oversized.bin", &number) == 0);
    TEST_CHECK(libmpq__file_flags(physical, number, &flags) == 0);
    TEST_CHECK((flags & LIBMPQ_FILE_FLAG_SINGLE) != 0);
    TEST_CHECK((flags & LIBMPQ_FILE_FLAG_SECTOR_CRC) == 0);
    TEST_CHECK(libmpq__file_blocks(physical, number, &flags) == 0 && flags == 1);
    TEST_CHECK(libmpq__file_size_unpacked(physical, number, &size) == 0 && size == sizeof(data));

    TEST_CHECK(libmpq__file_number(physical, "added/data.bin", &number) == 0);
    TEST_CHECK(libmpq__file_size_packed(physical, number, &size) == 0 && size == sizeof(data));
    TEST_CHECK(
        libmpq__file_flags(physical, number, &flags) == 0 &&
        (flags & (LIBMPQ_FILE_FLAG_PATCH_FILE | LIBMPQ_FILE_FLAG_DELETE_MARKER)) == 0
    );
    TEST_CHECK(
        libmpq__file_verify(physical, number, LIBMPQ_VERIFY_ALL, &mismatches) == 0 &&
        mismatches == 0
    );
    if (version == LIBMPQ_ARCHIVE_VERSION_4) {
        TEST_CHECK(physical->mpq_header_v4.raw_chunk_size == 0x4000);
        TEST_CHECK(libmpq__reader_verify_ext_raw_md5(physical, LIBMPQ_HET_SIGNATURE) == 0);
        TEST_CHECK(libmpq__reader_verify_ext_raw_md5(physical, LIBMPQ_BET_SIGNATURE) == 0);
        TEST_CHECK(libmpq__file_number(physical, "from-path.bin", &number) == 0);
        TEST_CHECK(
            libmpq__file_verify(physical, number, LIBMPQ_VERIFY_RAW_MD5, &mismatches) == 0 &&
            mismatches == 0
        );
    }
    TEST_CHECK(libmpq__archive_open(&base, base_path, 0) == 0);
    TEST_CHECK(libmpq__archive_open_patch(&result, base, &physical, NULL, 1) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0 && libmpq__archive_close(physical) == 0);
    TEST_CHECK(check_file(result, "added/data.bin", data, sizeof(data)) == 0);
    TEST_CHECK(check_file(result, "from-path.bin", data, sizeof(data)) == 0);
    TEST_CHECK(check_file(result, "single.bin", data, 307) == 0);
    TEST_CHECK(check_file(result, "oversized.bin", data, sizeof(data)) == 0);
    TEST_CHECK(check_file(result, "oversized-path.bin", data, sizeof(data)) == 0);
    TEST_CHECK(libmpq__file_number(result, "empty.bin", &number) == 0);
    TEST_CHECK(libmpq__file_size_unpacked(result, number, &size) == 0 && size == 0);
    TEST_CHECK(
        check_file(
            result, "replace.txt", mixed ? new_data : old_data,
            mixed ? sizeof(new_data) - 1 : sizeof(old_data) - 1
        ) == 0
    );
    if (mixed)
        TEST_CHECK(libmpq__file_number(result, "remove.txt", &number) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_close(result) == 0);
    TEST_CHECK(test_read_path(base_path, &unchanged, &unchanged_size) == 0);
    TEST_CHECK(unchanged_size == original_size && memcmp(original, unchanged, original_size) == 0);
    free(original);
    free(unchanged);
    TEST_CHECK(remove(base_path) == 0 && remove(patch_path) == 0 && remove(source_path) == 0);
    return 0;
}

/* Ambiguous locale identities must not be treated as ordinary absence. */
static int
test_add_ambiguous_identity(uint32_t version)
{
    char base_path[1024];
    char patch_path[1024];
    mpq_archive_create_options_s options = { version, 8, 4096, LIBMPQ_ARCHIVE_CREATE_LISTFILE, 0 };
    mpq_file_options_s storage = { 0, 0, 0, 0, 0 };
    mpq_archive_s *writer = NULL;
    mpq_patch_s *patch = NULL;
    uint8_t *before = NULL;
    uint8_t *after = NULL;
    size_t before_size;
    size_t after_size;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "add-ambiguous") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "add-ambiguous-patch") == 0);
    TEST_CHECK(libmpq__archive_create(&writer, base_path, &options) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(writer, "same.txt", old_data, sizeof(old_data) - 1, &storage) == 0
    );
    {
        uint32_t first = UINT32_MAX;
        uint32_t slot;
        for (uint32_t i = 0; i < writer->mpq_header.hash_table_count; i++)
            if (writer->mpq_hash[i].block_table_index < LIBMPQ_HASH_DELETED) {
                first = i;
                break;
            }
        TEST_CHECK(first != UINT32_MAX);
        slot = (first + 1) % writer->mpq_header.hash_table_count;
        while (writer->mpq_hash[slot].block_table_index != LIBMPQ_HASH_FREE)
            slot = (slot + 1) % writer->mpq_header.hash_table_count;
        writer->mpq_hash[slot] = writer->mpq_hash[first];
        writer->mpq_hash[slot].locale = 1033;
        writer->mpq_hash[slot].platform = 1;
    }
    TEST_CHECK(libmpq__archive_close(writer) == 0);
    TEST_CHECK(test_read_path(base_path, &before, &before_size) == 0);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_add_data(patch, "same.txt", new_data, sizeof(new_data) - 1, NULL) ==
        LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(
        libmpq__patch_add_data(patch, "valid.txt", new_data, sizeof(new_data) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_abort(patch) == 0);
    TEST_CHECK(test_read_path(base_path, &after, &after_size) == 0);
    TEST_CHECK(before_size == after_size && memcmp(before, after, before_size) == 0);
    free(before);
    free(after);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

/* Public additions compose with namespace inference and ordered replacement layers. */
static int
test_added_prefix_layers(uint32_t version)
{
    char base_path[1024];
    char replace_path[1024];
    char add_path[1024];
    mpq_patch_s *writer = NULL;
    mpq_archive_s *base = NULL;
    mpq_archive_s *layers[2] = { NULL, NULL };
    mpq_archive_s *result = NULL;
    const char *prefixes[2] = { "", "Base" };

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "add-prefix-base") == 0);
    TEST_CHECK(test_temp_path(replace_path, sizeof(replace_path), "add-prefix-replace") == 0);
    TEST_CHECK(test_temp_path(add_path, sizeof(add_path), "add-prefix-layer") == 0);
    TEST_CHECK(create_base(base_path, version) == 0);
    TEST_CHECK(libmpq__patch_begin(&writer, base_path, replace_path) == 0);
    TEST_CHECK(
        libmpq__patch_replace_data(writer, "replace.txt", new_data, sizeof(new_data) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_finish(writer) == 0);
    TEST_CHECK(libmpq__patch_begin(&writer, base_path, add_path) == 0);
    TEST_CHECK(
        libmpq__patch_add_data(writer, "Base\\later.txt", old_data, sizeof(old_data) - 1, NULL) == 0
    );
    TEST_CHECK(
        libmpq__patch_add_data(
            writer, "Base\\(patch_metadata)", new_data, sizeof(new_data) - 1, NULL
        ) == 0
    );
    TEST_CHECK(libmpq__patch_finish(writer) == 0);
    TEST_CHECK(libmpq__archive_open(&base, base_path, 0) == 0);
    TEST_CHECK(libmpq__archive_open(&layers[0], replace_path, 0) == 0);
    TEST_CHECK(libmpq__archive_open(&layers[1], add_path, 0) == 0);
    for (unsigned i = 0; i < 2; i++) {
        prefixes[1] = i == 0 ? "Base" : NULL;
        TEST_CHECK(libmpq__archive_open_patch(&result, base, layers, prefixes, 2) == 0);
        TEST_CHECK(check_file(result, "later.txt", old_data, sizeof(old_data) - 1) == 0);
        TEST_CHECK(check_file(result, "replace.txt", new_data, sizeof(new_data) - 1) == 0);
        TEST_CHECK(libmpq__archive_close(result) == 0);
    }
    prefixes[1] = "Other";
    TEST_CHECK(
        libmpq__archive_open_patch(&result, base, layers, prefixes, 2) == LIBMPQ_ERROR_FORMAT &&
        result == NULL
    );
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__archive_close(layers[0]) == 0);
    TEST_CHECK(libmpq__archive_close(layers[1]) == 0);
    TEST_CHECK(remove(base_path) == 0 && remove(replace_path) == 0 && remove(add_path) == 0);
    return 0;
}

/* HET hashes only 264 bytes; differing suffixes cannot prove distinct identities. */
static int
test_add_hash_publication(uint32_t version)
{
    char base_path[1024];
    char patch_path[1024];
    char first[267];
    char collision[267];
    mpq_archive_create_options_s options = { version, 8, 4096, LIBMPQ_ARCHIVE_CREATE_LISTFILE, 0 };
    mpq_archive_s *archive = NULL;
    mpq_patch_s *patch = NULL;
    uint8_t *before = NULL;
    uint8_t *after = NULL;
    size_t before_size;
    size_t after_size;

    memset(first, 'a', 264);
    memcpy(first + 264, "-a", 3);
    memcpy(collision, first, sizeof(first));
    collision[265] = 'b';
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "add-hash-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "add-publication") == 0);
    TEST_CHECK(libmpq__archive_create(&archive, base_path, &options) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, first, old_data, sizeof(old_data) - 1, NULL) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(test_read_path(base_path, &before, &before_size) == 0);
    TEST_CHECK(libmpq__patch_begin(&patch, base_path, patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_add_data(patch, collision, new_data, sizeof(new_data) - 1, NULL) ==
        LIBMPQ_ERROR_FORMAT
    );
    first[0] = collision[0] = 'b';
    TEST_CHECK(libmpq__patch_add_data(patch, first, new_data, sizeof(new_data) - 1, NULL) == 0);
    TEST_CHECK(
        libmpq__patch_add_data(patch, collision, new_data, sizeof(new_data) - 1, NULL) ==
        LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(test_mkdir(patch_path) == 0);
    TEST_CHECK(libmpq__patch_finish(patch) == LIBMPQ_ERROR_WRITE);
    TEST_CHECK(test_rmdir(patch_path) == 0);
    TEST_CHECK(test_read_path(base_path, &after, &after_size) == 0);
    TEST_CHECK(before_size == after_size && memcmp(before, after, before_size) == 0);
    free(before);
    free(after);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}

#ifndef _WIN32

/* A partial output failure remains terminal after the OS limit is restored. */
static int
test_add_terminal_error(uint32_t version, uint8_t mpqe)
{
    struct rlimit saved;
    struct rlimit limited;
    void (*handler)(int);
    mpq_patch_s *patch = NULL;
    char base_path[1024];
    char patch_path[1024];
    uint8_t data[32768] = { 1 };
    int32_t status;
    uint8_t *before = NULL;
    uint8_t *after = NULL;
    size_t before_size;
    size_t after_size;

    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "add-failure-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "add-failure-output") == 0);
    TEST_CHECK(create_base(base_path, version) == 0);
    TEST_CHECK(test_read_path(base_path, &before, &before_size) == 0);
    TEST_CHECK(
        (mpqe ? libmpq__patch_begin_mpqe(
                    &patch, base_path, patch_path, mpqe_patch_auth_code,
                    sizeof(mpqe_patch_auth_code) - 1
                )
              : libmpq__patch_begin(&patch, base_path, patch_path)) == 0
    );
    TEST_CHECK(getrlimit(RLIMIT_FSIZE, &saved) == 0);
    limited = saved;
    if (limited.rlim_cur > 512)
        limited.rlim_cur = 512;
    handler = signal(SIGXFSZ, SIG_IGN);
    TEST_CHECK(handler != SIG_ERR && setrlimit(RLIMIT_FSIZE, &limited) == 0);
    status = libmpq__patch_add_data(patch, "partial.bin", data, sizeof(data), NULL);
    TEST_CHECK(setrlimit(RLIMIT_FSIZE, &saved) == 0);
    TEST_CHECK(signal(SIGXFSZ, handler) != SIG_ERR);
    TEST_CHECK(status == LIBMPQ_ERROR_WRITE);
    {
        uint32_t size = UINT32_MAX;
        TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, &size) == status && size == 0);
        size = UINT32_MAX;
        TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, &size) == status && size == 0);
    }
    TEST_CHECK(libmpq__patch_add_data(patch, "later.bin", data, 1, NULL) == status);
    TEST_CHECK(libmpq__patch_remove(patch, "remove.txt") == status);
    TEST_CHECK(libmpq__patch_replace_data(patch, "replace.txt", data, 1, NULL) == status);
    TEST_CHECK(libmpq__patch_finish(patch) == status);
    {
        FILE *published = fopen(patch_path, "rb");
        if (published != NULL) {
            fclose(published);
            TEST_CHECK(0);
        }
    }
    TEST_CHECK(test_read_path(base_path, &after, &after_size) == 0);
    TEST_CHECK(before_size == after_size && memcmp(before, after, before_size) == 0);
    free(before);
    free(after);
    TEST_CHECK(remove(base_path) == 0);
    return 0;
}
#endif

/* Patch policy delegates to the same lock, with zero-raw weak signing on MPQE too. */
static int
test_patch_raw_policy(uint32_t chunk, uint8_t mpqe)
{
    char base_path[1024];
    char patch_path[1024];
    mpq_patch_s *patch = NULL;
    mpq_archive_s *archive = NULL;
    uint32_t size;
    uint32_t number;
    uint32_t mismatch;
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "raw-patch-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "raw-patch-policy") == 0);
    TEST_CHECK(create_base(base_path, LIBMPQ_ARCHIVE_VERSION_4) == 0);
    TEST_CHECK(
        (mpqe ? libmpq__patch_begin_mpqe(
                    &patch, base_path, patch_path, mpqe_patch_auth_code,
                    sizeof(mpqe_patch_auth_code) - 1
                )
              : libmpq__patch_begin(&patch, base_path, patch_path)) == 0
    );
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, &size) == 0 && size == 0x4000);
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_raw_chunk_size_set(patch, 1) == 0);
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, &size) == 0 && size == 1);
    TEST_CHECK(libmpq__patch_raw_chunk_size_set(patch, chunk) == 0);
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, &size) == 0 && size == chunk);
    TEST_CHECK(
        libmpq__patch_add_data(patch, "replace.txt", old_data, sizeof(old_data) - 1, NULL) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(libmpq__patch_sign(patch, LIBMPQ_SIGNATURE_WEAK, NULL, 0) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__patch_raw_chunk_size_set(patch, chunk) == 0);
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, &size) == 0 && size == chunk);
    if (chunk == 0) {
        TEST_CHECK(
            libmpq__patch_sign(
                patch, LIBMPQ_SIGNATURE_WEAK, test_signature_private_key,
                sizeof(test_signature_private_key)
            ) == 0
        );
        TEST_CHECK(libmpq__patch_raw_chunk_size_set(patch, 17) == LIBMPQ_ERROR_NOT_INITIALIZED);
    }
    TEST_CHECK(libmpq__patch_add_data(patch, "new.txt", new_data, sizeof(new_data) - 1, NULL) == 0);
    TEST_CHECK(
        libmpq__patch_replace_data(patch, "replace.txt", new_data, sizeof(new_data) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_raw_chunk_size_set(patch, 17) == LIBMPQ_ERROR_NOT_INITIALIZED);
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(patch, &size) == 0 && size == chunk);
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    TEST_CHECK(
        (mpqe ? libmpq__archive_open_mpqe(
                    &archive, patch_path, 0, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
                )
              : libmpq__archive_open(&archive, patch_path, 0)) == 0
    );
    TEST_CHECK(libmpq__archive_raw_chunk_size_get(archive, &size) == 0 && size == chunk);
    TEST_CHECK(
        libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_HET_SIGNATURE) ==
        (chunk == 0 ? LIBMPQ_ERROR_EXIST : 0)
    );
    TEST_CHECK(
        libmpq__reader_verify_ext_raw_md5(archive, LIBMPQ_BET_SIGNATURE) ==
        (chunk == 0 ? LIBMPQ_ERROR_EXIST : 0)
    );
    TEST_CHECK(check_file(archive, "new.txt", new_data, sizeof(new_data) - 1) == 0);
    TEST_CHECK(libmpq__file_number(archive, "new.txt", &number) == 0);
    TEST_CHECK(
        libmpq__file_verify(archive, number, LIBMPQ_VERIFY_ALL, &mismatch) == 0 && mismatch == 0
    );
    if (chunk == 0)
        TEST_CHECK(
            libmpq__archive_verify(
                archive, LIBMPQ_SIGNATURE_WEAK, test_signature_public_key,
                sizeof(test_signature_public_key), &mismatch
            ) == 0 &&
            mismatch == 0
        );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(remove(base_path) == 0 && remove(patch_path) == 0);
    return 0;
}

/* Compare encrypted additions through both public composition contracts. */
static int
test_encrypted_addition_case(
    uint32_t version, uint8_t mpqe, uint8_t key, uint8_t single, uint8_t compressed, uint8_t empty,
    uint8_t localized
)
{
    char base_path[1024];
    char patch_path[1024];
    uint8_t expected[8192];
    uint8_t actual[8192];
    const char *name = "encrypted-added.bin";
    mpq_file_options_s storage = { LIBMPQ_FILE_FLAG_ENCRYPTED, 0, 0, 0, 0 };
    mpq_patch_s *writer = NULL;
    mpq_archive_s *base = NULL;
    mpq_archive_s *patch = NULL;
    mpq_archive_s *view = NULL;
    mpq_stream_s *stream = NULL;
    libmpq__off_t size;
    libmpq__off_t transferred = -1;
    uint32_t number;
    uint32_t mismatches = UINT32_MAX;

    memset(expected, 'A', sizeof(expected));
    size = empty ? 0 : single ? (compressed ? 1024 : 5) : sizeof(expected);
    if (key)
        storage.flags |= LIBMPQ_FILE_FLAG_KEY;
    if (single)
        storage.flags |= LIBMPQ_FILE_FLAG_SINGLE;
    if (compressed) {
        storage.flags |= LIBMPQ_FILE_FLAG_COMPRESS;
        storage.compression_first = LIBMPQ_COMPRESSION_ZLIB;
        storage.compression_next = LIBMPQ_COMPRESSION_ZLIB;
    }
    if (localized) {
        storage.locale = 0x409;
        storage.platform = 1;
    }
    TEST_CHECK(test_temp_path(base_path, sizeof(base_path), "encrypted-add-base") == 0);
    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "encrypted-add-patch") == 0);
    TEST_CHECK(create_base(base_path, version) == 0);
    TEST_CHECK(
        (mpqe ? libmpq__patch_begin_mpqe(
                    &writer, base_path, patch_path, mpqe_patch_auth_code,
                    sizeof(mpqe_patch_auth_code) - 1
                )
              : libmpq__patch_begin(&writer, base_path, patch_path)) == 0
    );
    TEST_CHECK(libmpq__patch_add_data(writer, name, expected, size, &storage) == 0);
    TEST_CHECK(libmpq__patch_finish(writer) == 0);
    TEST_CHECK(libmpq__archive_open(&base, base_path, 0) == 0);
    TEST_CHECK(
        (mpqe ? libmpq__archive_open_mpqe(
                    &patch, patch_path, 0, mpqe_patch_auth_code, sizeof(mpqe_patch_auth_code) - 1
                )
              : libmpq__archive_open(&patch, patch_path, 0)) == 0
    );
    TEST_CHECK(libmpq__archive_open_patch(&view, base, &patch, NULL, 1) == 0);
    TEST_CHECK(
        (localized ? libmpq__file_number_from_identity(
                         view, name, storage.locale, storage.platform, &number
                     )
                   : libmpq__file_number(view, name, &number)) == 0
    );
    TEST_CHECK(libmpq__file_size_unpacked(view, number, &transferred) == 0 && transferred == size);
    transferred = -1;
    TEST_CHECK(
        libmpq__file_read(view, number, actual, sizeof(actual), &transferred) == 0 &&
        transferred == size && memcmp(actual, expected, (size_t)size) == 0
    );
    TEST_CHECK(
        libmpq__file_verify(
            view, number, LIBMPQ_VERIFY_FILE_CRC32 | LIBMPQ_VERIFY_FILE_MD5, &mismatches
        ) == 0 &&
        mismatches == 0
    );
    TEST_CHECK(
        libmpq__stream_open_patch_identity(
            base, &patch, NULL, 1, name, storage.locale, storage.platform, &stream
        ) == 0
    );
    TEST_CHECK(libmpq__stream_size(stream, &transferred) == 0 && transferred == size);
    transferred = -1;
    TEST_CHECK(
        libmpq__stream_read(stream, actual, sizeof(actual), &transferred) == 0 &&
        transferred == size && memcmp(actual, expected, (size_t)size) == 0
    );
    TEST_CHECK(libmpq__stream_close(stream) == 0);
    TEST_CHECK(libmpq__archive_close(view) == 0);
    TEST_CHECK(libmpq__archive_close(patch) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(remove(patch_path) == 0 && remove(base_path) == 0);
    return 0;
}

int
main(void)
{
    uint32_t encrypted_cases = 0;

    for (uint32_t version = LIBMPQ_ARCHIVE_VERSION_1; version <= LIBMPQ_ARCHIVE_VERSION_4;
         version++)
        for (uint8_t mpqe = 0; mpqe < 2; mpqe++)
            for (uint8_t key = 0; key < 2; key++)
                for (uint8_t single = 0; single < 2; single++)
                    for (uint8_t compressed = 0; compressed < 2; compressed++)
                        for (uint8_t empty = 0; empty < 2; empty++)
                            for (uint8_t localized = 0; localized < 2; localized++) {
                                TEST_CHECK(
                                    test_encrypted_addition_case(
                                        version, mpqe, key, single, compressed, empty, localized
                                    ) == 0
                                );
                                encrypted_cases++;
                            }
    TEST_CHECK(encrypted_cases == 256);
    for (uint32_t version = 0; version < 4; version++) {
        TEST_CHECK(test_public_patch_storage_size(version, LIBMPQ_FILE_FLAG_SINGLE, 1) == 0);
        TEST_CHECK(
            test_public_patch_storage_size(
                version,
                LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY, 1
            ) == 0
        );
    }
    const uint32_t sizes[] = { 0, 1, 17, 0x4000, UINT32_MAX };
    uint32_t size = UINT32_MAX;
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(NULL, &size) == LIBMPQ_ERROR_EXIST && size == 0);
    TEST_CHECK(libmpq__patch_raw_chunk_size_get(NULL, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__patch_raw_chunk_size_set(NULL, 17) == LIBMPQ_ERROR_EXIST);
    for (uint8_t mpqe = 0; mpqe < 2; mpqe++)
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
            TEST_CHECK(test_patch_raw_policy(sizes[i], mpqe) == 0);
    for (uint32_t version = LIBMPQ_ARCHIVE_VERSION_1; version <= LIBMPQ_ARCHIVE_VERSION_4;
         version++) {
        for (uint8_t mpqe = 0; mpqe < 2; mpqe++)
            for (uint8_t mixed = 0; mixed < 2; mixed++)
                TEST_CHECK(test_public_additions(version, mpqe, mixed) == 0);
        TEST_CHECK(test_add_ambiguous_identity(version) == 0);
        TEST_CHECK(test_added_prefix_layers(version) == 0);
        if (version >= LIBMPQ_ARCHIVE_VERSION_3)
            TEST_CHECK(test_add_hash_publication(version) == 0);
#ifndef _WIN32
        TEST_CHECK(test_add_terminal_error(version, 0) == 0);
        TEST_CHECK(test_add_terminal_error(version, 1) == 0);
#endif
    }
    TEST_CHECK(round_trip(LIBMPQ_ARCHIVE_VERSION_1, 1, 0) == 0);
    TEST_CHECK(round_trip(LIBMPQ_ARCHIVE_VERSION_1, 0, 1) == 0);
    TEST_CHECK(round_trip(LIBMPQ_ARCHIVE_VERSION_1, 1, 1) == 0);
    TEST_CHECK(round_trip(LIBMPQ_ARCHIVE_VERSION_2, 1, 1) == 0);
    TEST_CHECK(test_encrypted_base() == 0);
    TEST_CHECK(test_unlisted_base_member() == 0);
    TEST_CHECK(test_delta_selection(1, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(test_delta_selection(2, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(test_splice_candidate() == 0);
    TEST_CHECK(test_delta_selection(0, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(test_delta_selection(4, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(test_delta_selection(5, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(test_delta_selection(6, LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(test_empty_original_replacement() == 0);
    TEST_CHECK(test_delta_selection(1, LIBMPQ_ARCHIVE_VERSION_3) == 0);
    TEST_CHECK(test_delta_selection(0, LIBMPQ_ARCHIVE_VERSION_3) == 0);
    TEST_CHECK(test_public_patch_data() == 0);
    TEST_CHECK(test_public_patch_signing(LIBMPQ_ARCHIVE_VERSION_1) == 0);
    TEST_CHECK(test_public_patch_signing(LIBMPQ_ARCHIVE_VERSION_3) == 0);
    TEST_CHECK(test_v3_patch_creation(LIBMPQ_FILE_FLAG_SINGLE, 0) == 0);
    TEST_CHECK(
        test_v3_patch_creation(LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED, 0) == 0
    );
    TEST_CHECK(
        test_v3_patch_creation(LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED, 0) == 0
    );
    TEST_CHECK(
        test_v3_patch_creation(LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED, 1) == 0
    );
    TEST_CHECK(test_delta_selection(0, LIBMPQ_ARCHIVE_VERSION_4) == 0);
    TEST_CHECK(test_delta_selection(1, LIBMPQ_ARCHIVE_VERSION_4) == 0);
    TEST_CHECK(
        test_extended_patch_source(
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY, 0, 0,
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY,
            LIBMPQ_ARCHIVE_VERSION_4
        ) == 0
    );
    TEST_CHECK(
        test_extended_patch_source(
            LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY, 1, 0,
            LIBMPQ_FILE_FLAG_SINGLE, LIBMPQ_ARCHIVE_VERSION_4
        ) == 0
    );
    TEST_CHECK(
        test_extended_patch_source(
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED, 0, 1,
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY,
            LIBMPQ_ARCHIVE_VERSION_4
        ) == 0
    );
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_4, LIBMPQ_ARCHIVE_VERSION_4, 0) == 0);
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_4, LIBMPQ_ARCHIVE_VERSION_4, 1) == 0);
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_3, LIBMPQ_ARCHIVE_VERSION_4, 0) == 0);
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_4, LIBMPQ_ARCHIVE_VERSION_3, 0) == 0);
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_4, LIBMPQ_ARCHIVE_VERSION_1, 0) == 0);
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_4, LIBMPQ_ARCHIVE_VERSION_2, 1) == 0);
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_1, LIBMPQ_ARCHIVE_VERSION_4, 0) == 0);
    TEST_CHECK(test_public_v4_chain(LIBMPQ_ARCHIVE_VERSION_2, LIBMPQ_ARCHIVE_VERSION_4, 0) == 0);
    TEST_CHECK(test_v3_patch_unsupported_members() == 0);
    TEST_CHECK(test_v3_patch_source(LIBMPQ_FILE_FLAG_SINGLE, 0, 2, LIBMPQ_FILE_FLAG_SINGLE) == 0);
    TEST_CHECK(
        test_v3_patch_source(
            LIBMPQ_FILE_FLAG_SINGLE, 0, 3,
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY
        ) == 0
    );
    TEST_CHECK(test_v3_patch_source(LIBMPQ_FILE_FLAG_SINGLE, 0, 1, LIBMPQ_FILE_FLAG_SINGLE) == 0);
    TEST_CHECK(
        test_v3_patch_source(
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED, 0, 1,
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED
        ) == 0
    );
    TEST_CHECK(
        test_v3_patch_source(
            LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED, 0, 1,
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY
        ) == 0
    );
    TEST_CHECK(
        test_v3_patch_source(
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED, 1, 1,
            LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY
        ) == 0
    );
    TEST_CHECK(test_public_mpqe_patch() == 0);
    TEST_CHECK(test_public_mpqe_patch_chain() == 0);
    TEST_CHECK(test_v3_signed_chain() == 0);
    TEST_CHECK(test_public_patch_path_abort() == 0);
    TEST_CHECK(test_public_patch_storage(LIBMPQ_ARCHIVE_VERSION_2, 0) == 0);
    TEST_CHECK(test_public_patch_storage(LIBMPQ_ARCHIVE_VERSION_2, LIBMPQ_FILE_FLAG_COMPRESS) == 0);
    TEST_CHECK(
        test_public_patch_storage(LIBMPQ_ARCHIVE_VERSION_2, LIBMPQ_FILE_FLAG_ENCRYPTED) == 0
    );
    TEST_CHECK(
        test_public_patch_storage(
            LIBMPQ_ARCHIVE_VERSION_2, LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED
        ) == 0
    );
    for (uint32_t version = LIBMPQ_ARCHIVE_VERSION_1; version <= LIBMPQ_ARCHIVE_VERSION_4;
         ++version) {
        TEST_CHECK(
            test_public_patch_storage(
                version, LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY
            ) == 0
        );
        TEST_CHECK(
            test_public_patch_storage(
                version, LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED |
                             LIBMPQ_FILE_FLAG_SECTOR_CRC | LIBMPQ_FILE_FLAG_KEY
            ) == 0
        );
    }
    TEST_CHECK(test_abort() == 0);
    TEST_CHECK(test_unsupported_base() == 0);
    return 0;
}
