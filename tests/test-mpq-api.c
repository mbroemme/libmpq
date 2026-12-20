/*
 *  test-mpq-api.c -- libmpq regression tests.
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

/* Exercise the complete public archive, file, lookup, and block API. */
#include "test-mpq-helper.h"

#include <libmpq/mpq.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
    const uint8_t *data;
    size_t size;
    unsigned reads;
    int32_t failure;
    uint8_t out_of_range;
} memory_source_s;

static memory_source_s null_source;

static int32_t
memory_read_at(void *context, libmpq__off_t offset, uint8_t *buffer, size_t size)
{
    memory_source_s *source = context;

    if (source == NULL || offset < 0 || (uint64_t)offset > source->size ||
        size > source->size - (size_t)offset) {
        if (source != NULL)
            source->out_of_range = 1;
        return LIBMPQ_ERROR_READ;
    }
    ++source->reads;
    if (source->failure != 0)
        return source->failure;
    memcpy(buffer, source->data + (size_t)offset, size);
    return 0;
}

static int32_t
null_context_read_at(void *context, libmpq__off_t offset, uint8_t *buffer, size_t size)
{
    (void)context;
    return memory_read_at(&null_source, offset, buffer, size);
}

static int
test_custom_io(const char *path)
{
    uint8_t prefix[512] = { 'n', 'o', 't', '-', 'h', 'm', '3', 'w' };
    memory_source_s source = { 0 };
    mpq_archive_s *archive = NULL;
    mpq_archive_s *clone = NULL;
    mpq_stream_s *stream = NULL;
    mpq_stream_s *second_stream = NULL;
    mpq_stream_s *identity_stream = NULL;
    uint8_t *embedded = NULL;
    uint8_t *raw = NULL;
    uint8_t output[16];
    libmpq__off_t transferred = 0;
    libmpq__off_t file_size = 0;
    uint32_t files;
    uint32_t number;
    uint32_t version;

    TEST_CHECK(test_read_path(path, &raw, &source.size) == 0);
    source.data = raw;
#if SIZE_MAX > INT64_MAX
    TEST_CHECK(source.size <= INT64_MAX);
#endif
    TEST_CHECK(
        libmpq__archive_open_io(NULL, &source, memory_read_at, source.size, 0, NULL) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, NULL, source.size, 0, NULL) == LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(archive == NULL);
    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, -1, 0, NULL) == LIBMPQ_ERROR_SIZE
    );
    TEST_CHECK(archive == NULL);
    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, source.size, -2, NULL) ==
        LIBMPQ_ERROR_SEEK
    );
    TEST_CHECK(archive == NULL);
    TEST_CHECK(
        libmpq__archive_open_io(
            &archive, &source, memory_read_at, (libmpq__off_t)source.size,
            (libmpq__off_t)source.size + 1, NULL
        ) == LIBMPQ_ERROR_SEEK
    );
    TEST_CHECK(archive == NULL);

    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, source.size, 0, NULL) == 0
    );
    TEST_CHECK(source.reads != 0);
    TEST_CHECK(libmpq__archive_version(archive, &version) == 0 && version == 1);
    TEST_CHECK(libmpq__archive_files(archive, &files) == 0 && files == 6);
    TEST_CHECK(libmpq__file_number(archive, "payload", &number) == 0);
    TEST_CHECK(libmpq__file_size_unpacked(archive, number, &file_size) == 0 && file_size == 10);
    TEST_CHECK(libmpq__file_read(archive, number, output, 10, &transferred) == 0);
    TEST_CHECK(transferred == 10 && memcmp(output, "public API", 10) == 0);
    TEST_CHECK(libmpq__block_read(archive, number, 0, output, 10, &transferred) == 0);
    TEST_CHECK(transferred == 10 && memcmp(output, "public API", 10) == 0);
    memset(output, 0xa5, sizeof(output));
    transferred = 73;
    TEST_CHECK(
        libmpq__block_read(archive, files, 0, output, sizeof(output), &transferred) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        libmpq__block_read(archive, UINT32_MAX, 0, output, sizeof(output), &transferred) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(
        libmpq__block_read(archive, number, 1, output, sizeof(output), &transferred) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(transferred == 73);
    for (size_t i = 0; i < sizeof(output); ++i)
        TEST_CHECK(output[i] == 0xa5);
    TEST_CHECK(libmpq__stream_open(archive, number, &stream) == 0);
    TEST_CHECK(libmpq__stream_open_name(archive, "payload", &second_stream) == 0);
    TEST_CHECK(libmpq__stream_open_name_identity(archive, "payload", 0, 0, &identity_stream) == 0);
    TEST_CHECK(libmpq__archive_clone(&clone, archive) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(source.out_of_range == 0);
    TEST_CHECK(libmpq__stream_read(stream, output, 3, &transferred) == 0);
    TEST_CHECK(transferred == 3 && memcmp(output, "pub", 3) == 0);
    TEST_CHECK(libmpq__stream_seek(stream, -1, LIBMPQ_SEEK_CUR) == 0);
    TEST_CHECK(libmpq__stream_tell(stream, &transferred) == 0 && transferred == 2);
    TEST_CHECK(libmpq__stream_read(stream, output, 16, &transferred) == 0);
    TEST_CHECK(transferred == 8 && memcmp(output, "blic API", 8) == 0);
    TEST_CHECK(libmpq__stream_read(stream, output, 1, &transferred) == 0 && transferred == 0);
    TEST_CHECK(libmpq__stream_seek(stream, 1, LIBMPQ_SEEK_END) == LIBMPQ_ERROR_SEEK);
    TEST_CHECK(libmpq__stream_close(stream) == 0);
    stream = NULL;
    TEST_CHECK(libmpq__stream_read(second_stream, output, 1, &transferred) == 0);
    TEST_CHECK(transferred == 1 && output[0] == 'p');
    TEST_CHECK(libmpq__stream_read(identity_stream, output, 10, &transferred) == 0);
    TEST_CHECK(transferred == 10 && memcmp(output, "public API", 10) == 0);
    TEST_CHECK(libmpq__stream_close(identity_stream) == 0);
    TEST_CHECK(libmpq__stream_close(second_stream) == 0);
    second_stream = NULL;
    TEST_CHECK(libmpq__file_number(clone, "payload", &number) == 0);
    TEST_CHECK(libmpq__archive_close(clone) == 0);
    clone = NULL;

    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, source.size, 0, NULL) == 0
    );
    TEST_CHECK(libmpq__archive_clone(&clone, archive) == 0);
    TEST_CHECK(libmpq__archive_close(clone) == 0);
    clone = NULL;
    TEST_CHECK(libmpq__file_number(archive, "payload", &number) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;

    embedded = malloc(sizeof(prefix) + source.size);
    TEST_CHECK(embedded != NULL);
    memcpy(embedded, prefix, sizeof(prefix));
    memcpy(embedded + sizeof(prefix), source.data, source.size);
    source.data = embedded;
    source.size += sizeof(prefix);
    source.reads = 0;
    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, source.size, -1, NULL) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(
        libmpq__archive_open_io(
            &archive, &source, memory_read_at, source.size, (libmpq__off_t)sizeof(prefix), NULL
        ) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;

    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, source.size, -1, NULL) == 0
    );
    source.failure = LIBMPQ_ERROR_READ;
    identity_stream = (mpq_stream_s *)&source;
    TEST_CHECK(
        libmpq__stream_open_name_identity(archive, "payload", 0, 0, &identity_stream) ==
        LIBMPQ_ERROR_READ
    );
    TEST_CHECK(identity_stream == NULL);
    source.failure = 0;
    TEST_CHECK(libmpq__file_number_from_identity(archive, "payload", 0, 0, &number) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;

    source.failure = LIBMPQ_ERROR_READ;
    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, source.size, -1, NULL) ==
        LIBMPQ_ERROR_READ
    );
    TEST_CHECK(archive == NULL);
    source.failure = 1;
    TEST_CHECK(
        libmpq__archive_open_io(&archive, &source, memory_read_at, source.size, -1, NULL) ==
        LIBMPQ_ERROR_READ
    );
    TEST_CHECK(archive == NULL);
    source.failure = 0;

    null_source = source;
    TEST_CHECK(
        libmpq__archive_open_io(&archive, NULL, null_context_read_at, source.size, -1, NULL) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(source.out_of_range == 0);
    free(embedded);
    free(raw);
    return 0;
}

/* Verify every documented error code has a stable diagnostic. */
static int
test_error_strings(void)
{
    int32_t code;

    TEST_CHECK(libmpq__strerror(0) != NULL);
    for (code = LIBMPQ_ERROR_OPEN; code >= LIBMPQ_ERROR_UNPACK; --code)
        TEST_CHECK(libmpq__strerror(code) != NULL);
    TEST_CHECK(libmpq__strerror(1) == NULL);
    TEST_CHECK(libmpq__strerror(LIBMPQ_ERROR_UNPACK - 1) == NULL);
    TEST_CHECK(libmpq__strerror(INT32_MIN) == NULL);
    TEST_CHECK(libmpq__strerror(INT32_MAX) == NULL);
    return 0;
}

/* Exercise creation validation before creating any filesystem state. */
static int
test_create_errors(void)
{
    mpq_archive_s *archive = NULL;
    mpq_archive_create_options_s options = { LIBMPQ_ARCHIVE_VERSION_1, 8, 4096, 0, 0 };
    char path[128];

    TEST_CHECK(test_temp_path(path, sizeof(path), "invalid") == 0);
    TEST_CHECK(libmpq__archive_create(NULL, path, &options) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_create(&archive, NULL, &options) == LIBMPQ_ERROR_EXIST);
    options.version = LIBMPQ_ARCHIVE_VERSION_4 + 1;
    TEST_CHECK(libmpq__archive_create(&archive, path, &options) == LIBMPQ_ERROR_FORMAT);
    options.version = LIBMPQ_ARCHIVE_VERSION_1;
    options.sector_size = 1000;
    TEST_CHECK(libmpq__archive_create(&archive, path, &options) == LIBMPQ_ERROR_FORMAT);
    options.sector_size = 4096;
    options.max_files = UINT32_MAX;
    TEST_CHECK(libmpq__archive_create(&archive, path, &options) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__archive_create(&archive, path, NULL) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    remove(path);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(
        libmpq__archive_open(&archive, "libmpq-test-no-such-file.mpq", 0) == LIBMPQ_ERROR_EXIST
    );
    return 0;
}

/* Reject malformed header fields before they can overflow shifts or allocations. */
static int
test_malformed_headers(void)
{
    char path[128];
    uint8_t header[32] = { 'M',  'P', 'Q', 0x1A, 0x20, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 3, 0,
                           0x20, 0,   0,   0,    0x20, 0, 0, 0, 0,    0, 0, 0, 0, 0, 0, 0 };
    FILE *stream;
    mpq_archive_s *archive = NULL;

    TEST_CHECK(test_temp_path(path, sizeof(path), "malformed-header") == 0);
    stream = fopen(path, "wb");
    TEST_CHECK(stream != NULL);
    TEST_CHECK(fwrite(header, 1, sizeof(header), stream) == sizeof(header));
    TEST_CHECK(fclose(stream) == 0);

    header[14] = 23;
    stream = fopen(path, "wb");
    TEST_CHECK(stream != NULL);
    TEST_CHECK(fwrite(header, 1, sizeof(header), stream) == sizeof(header));
    TEST_CHECK(fclose(stream) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(archive == NULL);

    header[14] = 3;
    memset(header + 24, 0xFF, sizeof(uint32_t));
    stream = fopen(path, "wb");
    TEST_CHECK(stream != NULL);
    TEST_CHECK(fwrite(header, 1, sizeof(header), stream) == sizeof(header));
    TEST_CHECK(fclose(stream) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(archive == NULL);
    remove(path);

    return 0;
}

/* Exercise writer argument validation while an archive is still writable. */
static int
test_writer_errors(mpq_archive_s *archive)
{
    const uint8_t bytes[] = "writer";
    mpq_writer_s *writer = NULL;
    mpq_file_options_s invalid = { LIBMPQ_FILE_FLAG_IMPLODE | LIBMPQ_FILE_FLAG_COMPRESS, 0, 0, 0,
                                   0 };

    TEST_CHECK(libmpq__writer_begin(NULL, "null", 0, NULL, &writer) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__writer_begin(archive, NULL, 0, NULL, &writer) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__writer_begin(archive, "", 0, NULL, &writer) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__writer_begin(archive, "negative", -1, NULL, &writer) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(
        libmpq__writer_begin(archive, "invalid-flags", 0, &invalid, &writer) == LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(libmpq__writer_begin(archive, "null-output", 0, NULL, NULL) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__writer_write(NULL, bytes, sizeof(bytes) - 1) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__writer_write(NULL, NULL, 0) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__writer_finish(NULL) == LIBMPQ_ERROR_EXIST);

    TEST_CHECK(libmpq__writer_begin(archive, "active", 2, NULL, &writer) == 0);
    TEST_CHECK(libmpq__writer_begin(archive, "second", 0, NULL, &writer) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__writer_write(writer, bytes, 3) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__writer_write(writer, NULL, 1) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__writer_write(writer, bytes, 2) == 0);
    TEST_CHECK(libmpq__writer_finish(writer) == 0);

    TEST_CHECK(libmpq__writer_begin(archive, "incomplete", 4, NULL, &writer) == 0);
    TEST_CHECK(libmpq__writer_write(writer, bytes, 2) == 0);
    TEST_CHECK(libmpq__writer_finish(writer) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__writer_begin(archive, "oversized", 2, NULL, &writer) == 0);
    TEST_CHECK(libmpq__writer_write(writer, bytes, 3) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__writer_finish(writer) == LIBMPQ_ERROR_SIZE);
    return 0;
}

/* Missing pointers leave caller outputs untouched in either archive mode. */
static int
test_metadata_nulls(mpq_archive_s *archive)
{
    libmpq__off_t offset = -1;
    uint32_t value = UINT32_MAX;
    uint32_t hashes[3];

    TEST_CHECK(libmpq__archive_offset(NULL, &offset) == LIBMPQ_ERROR_EXIST && offset == -1);
    TEST_CHECK(libmpq__archive_offset(archive, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_offset(NULL, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_version(NULL, &value) == LIBMPQ_ERROR_EXIST && value == UINT32_MAX);
    TEST_CHECK(libmpq__archive_version(archive, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_version(NULL, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_files(NULL, &value) == LIBMPQ_ERROR_EXIST && value == UINT32_MAX);
    TEST_CHECK(libmpq__archive_files(archive, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_files(NULL, NULL) == LIBMPQ_ERROR_EXIST);

    libmpq__file_hash("payload", &hashes[0], &hashes[1], &hashes[2]);
    TEST_CHECK(
        libmpq__file_number_from_hash(NULL, hashes[0], hashes[1], hashes[2], &value) ==
            LIBMPQ_ERROR_EXIST &&
        value == UINT32_MAX
    );
    TEST_CHECK(
        libmpq__file_number_from_hash(archive, hashes[0], hashes[1], hashes[2], NULL) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(libmpq__file_number_from_hash(NULL, 0, 0, 0, NULL) == LIBMPQ_ERROR_EXIST);
    return 0;
}

/* Exercise the owned result using only installed public declarations. */
static int
test_public_patch(void)
{
    mpq_archive_s *base = NULL;
    mpq_archive_s *patch = NULL;
    mpq_archive_s *result = NULL;
    mpq_archive_s *clone = NULL;
    mpq_stream_s *stream = NULL;
    libmpq__off_t transferred;
    uint32_t version;
    uint32_t number;
    uint8_t output[64];
    const char *root = "";
    const char expected[] = "Version four patch\n";

    TEST_CHECK(libmpq__archive_open(&base, FIXTURE_DIR "/mpq-v4-features.mpq", 0) == 0);
    TEST_CHECK(libmpq__archive_open_patch(&result, base, NULL, NULL, 0) == 0);
    TEST_CHECK(libmpq__archive_version(result, &version) == 0 && version == 4);
    TEST_CHECK(libmpq__archive_close(result) == 0);
    TEST_CHECK(libmpq__archive_open(&patch, FIXTURE_DIR "/mpq-v4-features-patch.mpq", 0) == 0);
    TEST_CHECK(libmpq__archive_open_patch(&result, base, &patch, &root, 1) == 0);
    TEST_CHECK(libmpq__archive_close(patch) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0);
    TEST_CHECK(libmpq__archive_version(result, &version) == 0 && version == 3);
    TEST_CHECK(libmpq__file_number(result, "remove.txt", &number) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_clone(&clone, result) == 0);
    TEST_CHECK(libmpq__stream_open_name(result, "overview.txt", &stream) == 0);
    TEST_CHECK(libmpq__archive_close(result) == 0);
    TEST_CHECK(libmpq__archive_close(clone) == 0);
    TEST_CHECK(libmpq__stream_read(stream, output, sizeof(output), &transferred) == 0);
    TEST_CHECK(
        transferred == sizeof(expected) - 1 && memcmp(output, expected, sizeof(expected) - 1) == 0
    );
    TEST_CHECK(libmpq__stream_close(stream) == 0);
    TEST_CHECK(libmpq__archive_open_patch(NULL, NULL, NULL, NULL, 0) == LIBMPQ_ERROR_EXIST);
    return 0;
}

/* Ordinary patch additions are reachable through installed public declarations. */
static int
test_public_patch_add(void)
{
    char patch_path[128];
    char source_path[128];
    mpq_patch_s *patch = NULL;
    mpq_archive_s *base = NULL;
    mpq_archive_s *layer = NULL;
    mpq_archive_s *result = NULL;
    uint8_t *data = NULL;
    size_t size;
    uint32_t number;
    FILE *source;
    static const uint8_t expected[] = "ordinary patch addition";

    TEST_CHECK(test_temp_path(patch_path, sizeof(patch_path), "api-add-patch") == 0);
    TEST_CHECK(test_temp_path(source_path, sizeof(source_path), "api-add-source") == 0);
    source = fopen(source_path, "wb");
    TEST_CHECK(
        source != NULL && fwrite(expected, 1, sizeof(expected) - 1, source) == sizeof(expected) - 1
    );
    TEST_CHECK(fclose(source) == 0);
    TEST_CHECK(libmpq__patch_begin(&patch, FIXTURE_DIR "/mpq-v4-features.mpq", patch_path) == 0);
    TEST_CHECK(
        libmpq__patch_add_data(patch, "added.txt", expected, sizeof(expected) - 1, NULL) == 0
    );
    TEST_CHECK(libmpq__patch_add_path(patch, "path.txt", source_path, NULL) == 0);
    TEST_CHECK(libmpq__patch_finish(patch) == 0);
    TEST_CHECK(libmpq__archive_open(&base, FIXTURE_DIR "/mpq-v4-features.mpq", 0) == 0);
    TEST_CHECK(libmpq__archive_open(&layer, patch_path, 0) == 0);
    TEST_CHECK(libmpq__archive_open_patch(&result, base, &layer, NULL, 1) == 0);
    TEST_CHECK(libmpq__archive_close(base) == 0 && libmpq__archive_close(layer) == 0);
    TEST_CHECK(libmpq__file_number(result, "added.txt", &number) == 0);
    TEST_CHECK(test_archive_read(result, number, &data, &size) == 0);
    TEST_CHECK(size == sizeof(expected) - 1 && memcmp(data, expected, size) == 0);
    free(data);
    TEST_CHECK(libmpq__file_number(result, "path.txt", &number) == 0);
    TEST_CHECK(test_archive_read(result, number, &data, &size) == 0);
    TEST_CHECK(size == sizeof(expected) - 1 && memcmp(data, expected, size) == 0);
    free(data);
    TEST_CHECK(libmpq__archive_close(result) == 0);
    TEST_CHECK(remove(patch_path) == 0 && remove(source_path) == 0);
    return 0;
}

/* Exercise metadata, lookups, streaming, convenience writers, and blocks. */
int
main(void)
{
    char archive_path[128];
    char source_path[128];
    const uint8_t payload[] = "public API";
    const uint8_t streamed[] = "streamed";
    const uint8_t source[] = "archive_add_path";
    uint8_t *repetitive;
    uint8_t output[sizeof(payload)];
    uint8_t stream_output[17];
    mpq_archive_s *archive = NULL;
    mpq_archive_s *clone = NULL;
    mpq_stream_s *stream = NULL;
    mpq_writer_s *writer = NULL;
    mpq_file_options_s compressed = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_ZLIB,
                                      LIBMPQ_COMPRESSION_ZLIB, 0, 0 };
    libmpq__off_t packed;
    libmpq__off_t unpacked;
    libmpq__off_t offset;
    libmpq__off_t transferred;
    uint32_t number;
    uint32_t files;
    uint32_t blocks;
    uint32_t flag;
    uint32_t hash1;
    uint32_t hash2;
    uint32_t hash3;
    FILE *source_file;
    size_t i;

    {
        mpq_file_identity_s identity;
        mpq_file_identity_s zero = { 0 };
        mpq_stream_s *stream = (mpq_stream_s *)&identity;
        uint32_t number = UINT32_MAX;
        TEST_CHECK(sizeof(identity) == 16 && offsetof(mpq_file_identity_s, flags) == 4);
        TEST_CHECK(
            offsetof(mpq_file_identity_s, locale) == 8 &&
            offsetof(mpq_file_identity_s, platform) == 10
        );
        TEST_CHECK(offsetof(mpq_file_identity_s, reserved) == 12);
        memset(&identity, 0xff, sizeof(identity));
        TEST_CHECK(libmpq__file_identity(NULL, "x", 0, &identity) == LIBMPQ_ERROR_EXIST);
        TEST_CHECK(memcmp(&identity, &zero, sizeof(zero)) == 0);
        TEST_CHECK(libmpq__file_identity(NULL, NULL, 0, NULL) == LIBMPQ_ERROR_EXIST);
        TEST_CHECK(
            libmpq__file_number_from_identity(NULL, "x", 0, 0, &number) == LIBMPQ_ERROR_EXIST &&
            number == 0
        );
        TEST_CHECK(
            libmpq__stream_open_name_identity(NULL, "x", 0, 0, &stream) == LIBMPQ_ERROR_EXIST &&
            stream == NULL
        );
    }
    TEST_CHECK(test_public_patch() == 0);
    TEST_CHECK(test_public_patch_add() == 0);
    {
        uint32_t raw = 123;
        TEST_CHECK(
            libmpq__archive_raw_chunk_size_get(NULL, &raw) == LIBMPQ_ERROR_EXIST && raw == 0
        );
        TEST_CHECK(libmpq__archive_raw_chunk_size_get(NULL, NULL) == LIBMPQ_ERROR_EXIST);
        TEST_CHECK(libmpq__archive_raw_chunk_size_set(NULL, 0) == LIBMPQ_ERROR_EXIST);
        TEST_CHECK(libmpq__patch_raw_chunk_size_set(NULL, 0) == LIBMPQ_ERROR_EXIST);
    }
    TEST_CHECK(libmpq__version() != NULL && *libmpq__version() != '\0');
    TEST_CHECK(test_error_strings() == 0);
    TEST_CHECK(test_create_errors() == 0);
    TEST_CHECK(test_malformed_headers() == 0);
    TEST_CHECK(libmpq__archive_clone(NULL, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_close(NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(test_temp_path(archive_path, sizeof(archive_path), "api") == 0);
    TEST_CHECK(test_temp_path(source_path, sizeof(source_path), "source") == 0);
    source_file = fopen(source_path, "wb");
    TEST_CHECK(source_file != NULL);
    TEST_CHECK(fwrite(source, 1, sizeof(source) - 1, source_file) == sizeof(source) - 1);
    TEST_CHECK(fclose(source_file) == 0);

    TEST_CHECK(test_add_archive(&archive, archive_path, LIBMPQ_ARCHIVE_VERSION_1, 0) == 0);
    TEST_CHECK(test_writer_errors(archive) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "payload", payload, sizeof(payload) - 1, NULL) == 0
    );
    TEST_CHECK(
        libmpq__archive_add_data(archive, "payload", payload, sizeof(payload) - 1, NULL) ==
        LIBMPQ_ERROR_EXIST
    );
    repetitive = malloc(5000);
    TEST_CHECK(repetitive != NULL);
    for (i = 0; i < 5000; ++i)
        repetitive[i] = (uint8_t)('A' + (i % 3));
    TEST_CHECK(libmpq__archive_add_data(archive, "compressed", repetitive, 5000, &compressed) == 0);
    free(repetitive);
    TEST_CHECK(libmpq__archive_add_data(archive, "empty", NULL, 0, NULL) == 0);
    TEST_CHECK(libmpq__archive_add_path(archive, "path", source_path, NULL) == 0);
    TEST_CHECK(
        libmpq__archive_add_path(archive, "missing", "libmpq-no-such-source", NULL) ==
        LIBMPQ_ERROR_OPEN
    );
    TEST_CHECK(libmpq__writer_begin(archive, "streamed", sizeof(streamed) - 1, NULL, &writer) == 0);
    TEST_CHECK(libmpq__writer_write(writer, streamed, 3) == 0);
    TEST_CHECK(libmpq__writer_write(writer, streamed + 3, sizeof(streamed) - 4) == 0);
    TEST_CHECK(libmpq__writer_finish(writer) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "negative", NULL, -1, NULL) == LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(test_metadata_nulls(archive) == 0);
    TEST_CHECK(libmpq__archive_offset(archive, &offset) == 0 && offset == 0);
    TEST_CHECK(libmpq__archive_version(archive, &flag) == 0 && flag == 1);
    TEST_CHECK(libmpq__archive_files(archive, &files) == 0 && files == 6);
    libmpq__file_hash("payload", &hash1, &hash2, &hash3);
    number = UINT32_MAX;
    TEST_CHECK(
        libmpq__file_number_from_hash(archive, hash1, hash2, hash3, &number) ==
            LIBMPQ_ERROR_FORMAT &&
        number == UINT32_MAX
    );
    TEST_CHECK(libmpq__archive_clone(&clone, archive) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;

    TEST_CHECK(test_custom_io(archive_path) == 0);

    TEST_CHECK(libmpq__archive_open(&archive, archive_path, -2) == LIBMPQ_ERROR_SEEK);
    TEST_CHECK(libmpq__archive_open(&archive, archive_path, 0) == 0);
    TEST_CHECK(test_metadata_nulls(archive) == 0);
    TEST_CHECK(libmpq__archive_version(archive, &flag) == 0 && flag == 1);
    TEST_CHECK(libmpq__archive_offset(archive, &offset) == 0 && offset == 0);
    TEST_CHECK(libmpq__archive_files(archive, &files) == 0 && files == 6);
    unpacked = 0;
    TEST_CHECK(libmpq__archive_size_unpacked(archive, &unpacked) == 0 && unpacked > 0);
    packed = 0;
    TEST_CHECK(libmpq__archive_size_packed(archive, &packed) == 0 && packed > 0);
    TEST_CHECK(libmpq__file_number(archive, "payload", &number) == 0);
    libmpq__file_hash("payload", &hash1, &hash2, &hash3);
    flag = UINT32_MAX;
    TEST_CHECK(
        libmpq__file_number_from_hash(archive, hash1, hash2, hash3, &flag) == 0 && flag == number
    );
    flag = UINT32_MAX;
    TEST_CHECK(
        libmpq__file_number_from_hash(archive, 0, 0, 0, &flag) == LIBMPQ_ERROR_EXIST &&
        flag == UINT32_MAX
    );
    TEST_CHECK(libmpq__file_size_unpacked(archive, number, &unpacked) == 0 && unpacked == 10);
    TEST_CHECK(libmpq__file_size_packed(archive, number, &packed) == 0 && packed == unpacked);
    TEST_CHECK(libmpq__file_size_unpacked(archive, number, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_size_packed(archive, number, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_blocks(archive, number, &blocks) == 0 && blocks == 1);
    TEST_CHECK(libmpq__file_flags(archive, number, &flag) == 0);
    TEST_CHECK(flag == UINT32_C(0x80000000));
    TEST_CHECK(libmpq__file_offset(archive, number, &offset) == 0 && offset > 0);
    TEST_CHECK(libmpq__file_offset(archive, number, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_read(archive, number, output, sizeof(output), &transferred) == 0);
    TEST_CHECK(transferred == sizeof(payload) - 1 && memcmp(output, payload, transferred) == 0);
    TEST_CHECK(libmpq__file_read(archive, number, output, 1, NULL) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(
        libmpq__file_read(archive, files, output, sizeof(output), NULL) == LIBMPQ_ERROR_EXIST
    );

    TEST_CHECK(libmpq__file_number(archive, "missing", &number) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__stream_open_name(archive, "empty", &stream) == 0);
    TEST_CHECK(libmpq__stream_size(stream, &unpacked) == 0 && unpacked == 0);
    TEST_CHECK(libmpq__stream_read(stream, NULL, 0, &transferred) == 0 && transferred == 0);
    TEST_CHECK(libmpq__stream_seek(stream, 0, LIBMPQ_SEEK_END) == 0);
    TEST_CHECK(libmpq__stream_close(stream) == 0);
    stream = NULL;
    libmpq__file_hash("missing", &hash1, &hash2, &hash3);
    TEST_CHECK(
        libmpq__file_number_from_hash(archive, hash1, hash2, hash3, &number) == LIBMPQ_ERROR_EXIST
    );
    packed = 123;
    unpacked = 456;
    offset = 789;
    TEST_CHECK(libmpq__file_size_packed(archive, files, &packed) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_size_unpacked(archive, files, &unpacked) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_offset(archive, files, &offset) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(packed == 123 && unpacked == 456 && offset == 789);
    TEST_CHECK(libmpq__file_blocks(archive, files, &blocks) == LIBMPQ_ERROR_EXIST);
    flag = UINT32_MAX;
    TEST_CHECK(libmpq__file_flags(archive, files, &flag) == LIBMPQ_ERROR_EXIST && flag == 0);
    flag = UINT32_MAX;
    TEST_CHECK(libmpq__file_flags(NULL, number, &flag) == LIBMPQ_ERROR_EXIST && flag == 0);
    TEST_CHECK(libmpq__file_flags(archive, number, NULL) == LIBMPQ_ERROR_EXIST);
    TEST_CHECK(libmpq__file_number(archive, "compressed", &number) == 0);
    TEST_CHECK(
        libmpq__file_flags(archive, number, &flag) == 0 && (flag & LIBMPQ_FILE_FLAG_COMPRESS) != 0
    );
    TEST_CHECK(libmpq__file_blocks(archive, number, &blocks) == 0 && blocks == 2);
    TEST_CHECK(libmpq__stream_open_name(archive, "compressed", &stream) == 0);
    for (i = 0; i < 5000;) {
        libmpq__off_t requested = (libmpq__off_t)(5000 - i);

        if (requested > (libmpq__off_t)sizeof(stream_output))
            requested = (libmpq__off_t)sizeof(stream_output);
        TEST_CHECK(libmpq__stream_read(stream, stream_output, requested, &transferred) == 0);
        TEST_CHECK(transferred == requested);
        {
            size_t j;

            for (j = 0; j < (size_t)transferred; ++j)
                TEST_CHECK(stream_output[j] == (uint8_t)('A' + ((i + j) % 3)));
        }
        i += (size_t)transferred;
    }
    TEST_CHECK(libmpq__stream_read(stream, stream_output, 1, &transferred) == 0);
    TEST_CHECK(transferred == 0);
    TEST_CHECK(libmpq__stream_tell(stream, &offset) == 0 && offset == 5000);
    TEST_CHECK(libmpq__stream_seek(stream, 0, 3) == LIBMPQ_ERROR_SEEK);
    TEST_CHECK(libmpq__stream_tell(stream, &offset) == 0 && offset == 5000);
    TEST_CHECK(libmpq__stream_seek(stream, 1, LIBMPQ_SEEK_END) == LIBMPQ_ERROR_SEEK);
    TEST_CHECK(libmpq__stream_seek(stream, -1, LIBMPQ_SEEK_SET) == LIBMPQ_ERROR_SEEK);
    TEST_CHECK(libmpq__stream_tell(stream, &offset) == 0 && offset == 5000);
    TEST_CHECK(libmpq__stream_seek(stream, 4095, LIBMPQ_SEEK_SET) == 0);
    TEST_CHECK(libmpq__stream_read(stream, stream_output, 2, &transferred) == 0);
    TEST_CHECK(transferred == 2 && stream_output[0] == 'A' && stream_output[1] == 'B');
    TEST_CHECK(libmpq__stream_seek(stream, 1, LIBMPQ_SEEK_CUR) == 0);
    TEST_CHECK(libmpq__stream_tell(stream, &offset) == 0 && offset == 4098);
    TEST_CHECK(libmpq__stream_seek(stream, -1, LIBMPQ_SEEK_END) == 0);
    TEST_CHECK(libmpq__stream_tell(stream, &offset) == 0 && offset == 4999);
    TEST_CHECK(libmpq__stream_seek(stream, INT64_MAX, LIBMPQ_SEEK_CUR) == LIBMPQ_ERROR_SEEK);
    TEST_CHECK(libmpq__stream_tell(stream, &offset) == 0 && offset == 4999);
    TEST_CHECK(libmpq__stream_close(stream) == 0);
    stream = NULL;
    TEST_CHECK(libmpq__block_size_unpacked(archive, number, 0, &unpacked) == 0 && unpacked == 4096);
    TEST_CHECK(libmpq__block_size_unpacked(archive, number, 0, NULL) == LIBMPQ_ERROR_EXIST);
    unpacked = 123;
    TEST_CHECK(
        libmpq__block_size_unpacked(archive, number, blocks, &unpacked) == LIBMPQ_ERROR_EXIST &&
        unpacked == 123
    );
    TEST_CHECK(libmpq__block_read(archive, number, 0, output, 1, NULL) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(
        libmpq__block_read(archive, number, blocks, output, sizeof(output), NULL) ==
        LIBMPQ_ERROR_EXIST
    );
    TEST_CHECK(libmpq__block_size_unpacked(archive, files, 0, &unpacked) == LIBMPQ_ERROR_EXIST);

    TEST_CHECK(libmpq__archive_clone(&clone, archive) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(libmpq__file_number(clone, "payload", &number) == 0);
    TEST_CHECK(libmpq__archive_close(clone) == 0);
    clone = NULL;
    remove(source_path);
    remove(archive_path);
    return 0;
}
