/*
 *  test-mpq-lzma.c -- libmpq regression tests.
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

/* Exercise MPQ v2+ LZMA creation, readback, and version validation. */
#include "mpq-compression.h"
#include "mpq-endian.h"
#include "test-mpq-helper.h"

#include <lzma.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Fixed StormLib-style MPQ framing with a raw LZMA1 stream without an EOPM. */
static const uint8_t stormlib_no_eopm_packed[] = {
    0x12U, 0,     0x5dU, 0,     0,     0x10U, 0,     52,    0,     0,     0,     0,     0,
    0,     0,     0x00U, 0x29U, 0x9dU, 0x09U, 0xe7U, 0x55U, 0xdfU, 0xddU, 0xfeU, 0x18U, 0x33U,
    0x86U, 0x62U, 0xdfU, 0xb4U, 0x74U, 0x6eU, 0x30U, 0x8fU, 0x58U, 0x21U, 0x49U, 0xdcU, 0xbdU,
    0xbfU, 0xbcU, 0x8bU, 0x90U, 0x76U, 0x90U, 0x5dU, 0x65U, 0x1bU, 0x1aU, 0x4cU, 0x05U, 0x86U,
    0x41U, 0x48U, 0x32U, 0x5fU, 0x92U, 0x14U, 0x77U, 0x8aU, 0x3dU, 0xf8U, 0xa2U, 0x63U, 0x34U,
    0xcbU, 0x7dU, 0xe1U, 0x6bU, 0x37U, 0x26U, 0xbfU, 0xffU, 0xdeU, 0x9cU, 0x60U
};
static const uint8_t stormlib_no_eopm_expected[] =
    "StormLib-compatible no-EOPM LZMA regression vector.\n";

typedef struct
{
    const uint8_t *input;
    size_t input_size;
    size_t input_position;
    size_t input_chunk;
    size_t fail_after;
    size_t zero_after;
    int invalid_count;
    uint8_t *output;
    size_t output_position;
    size_t output_capacity;
    int fail_output;
} lzma_incremental_test_s;

static int32_t
lzma_incremental_read(void *context, uint8_t *buffer, size_t capacity, size_t *transferred)
{
    lzma_incremental_test_s *test = context;
    size_t size = test->input_size - test->input_position;
    *transferred = 0;
    if (test->fail_after != 0 && test->input_position >= test->fail_after)
        return LIBMPQ_ERROR_READ;
    if (test->zero_after != 0 && test->input_position >= test->zero_after)
        return 0;
    if (test->invalid_count) {
        *transferred = capacity + 1;
        return 0;
    }
    if (size > capacity)
        size = capacity;
    if (size > test->input_chunk)
        size = test->input_chunk;
    memcpy(buffer, test->input + test->input_position, size);
    test->input_position += size;
    *transferred = size;
    return 0;
}

static int32_t
lzma_incremental_write(void *context, const uint8_t *buffer, size_t size)
{
    lzma_incremental_test_s *test = context;
    if (test->fail_output)
        return LIBMPQ_ERROR_WRITE;
    if (size > test->output_capacity - test->output_position)
        return LIBMPQ_ERROR_SIZE;
    memcpy(test->output + test->output_position, buffer, size);
    test->output_position += size;
    return 0;
}

static int32_t
lzma_incremental_decode(
    lzma_incremental_test_s *test, uint32_t version, uint64_t input_size, uint64_t output_capacity,
    size_t output_chunk, uint64_t *consumed, uint64_t *produced
)
{
    test->input_position = 0;
    test->output_position = 0;
    return libmpq__compression_decode_incremental(
        LIBMPQ_COMPRESSION_LZMA_METHOD, version, input_size, output_capacity, output_chunk, 0, 0,
        lzma_incremental_read, test, lzma_incremental_write, test, consumed, produced
    );
}

/* Preserve markerless output while checking bounds and failure cleanup. */
static int
test_incremental_lzma(void)
{
    static const size_t chunks[] = { 1, 3, 4096 };
    uint8_t packed[sizeof(stormlib_no_eopm_packed)];
    uint8_t output[sizeof(stormlib_no_eopm_expected) + 1];
    lzma_incremental_test_s test = { 0 };
    uint64_t consumed;
    uint64_t produced;
    int32_t status;
    size_t i;

    memcpy(packed, stormlib_no_eopm_packed, sizeof(packed));
    test.input = packed + 1;
    test.input_size = sizeof(packed) - 1;
    test.output = output + 1;
    test.output_capacity = sizeof(stormlib_no_eopm_expected) - 1;
    for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
        test.input_chunk = chunks[i];
        memset(output, 0xa5, sizeof(output));
        status = lzma_incremental_decode(
            &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size, test.output_capacity, chunks[i],
            &consumed, &produced
        );
        TEST_CHECK(status == 0 && consumed == test.input_size);
        TEST_CHECK(produced == test.output_capacity && test.output_position == produced);
        TEST_CHECK(memcmp(output + 1, stormlib_no_eopm_expected, produced) == 0);
        TEST_CHECK(output[0] == 0xa5 && output[produced + 1] == 0xa5);
    }
    test.input_position = 0;
    test.output_position = 0;
    TEST_CHECK(
        libmpq__compression_decode_incremental(
            LIBMPQ_COMPRESSION_LZMA_METHOD, LIBMPQ_ARCHIVE_VERSION_2, test.input_size,
            test.output_capacity, 7, 1, 1, lzma_incremental_read, &test, lzma_incremental_write,
            &test, &consumed, &produced
        ) == 0
    );
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_1, test.input_size, test.output_capacity, 7, &consumed,
        &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_UNPACK);
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size - 8, test.output_capacity, 7, &consumed,
        &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_UNPACK && consumed == 0 && produced == 0);
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size, test.output_capacity - 1, 7, &consumed,
        &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_UNPACK && consumed == 0 && produced == 0);
    test.input_chunk = 1;
    test.fail_after = 1;
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size, test.output_capacity, 7, &consumed,
        &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_READ && consumed == 0 && produced == 0);
    test.fail_after = 0;
    test.zero_after = 1;
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size, test.output_capacity, 7, &consumed,
        &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_READ && consumed == 0 && produced == 0);
    test.zero_after = 0;
    test.invalid_count = 1;
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size, test.output_capacity, 7, &consumed,
        &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_READ && consumed == 0 && produced == 0);
    test.invalid_count = 0;
    test.fail_output = 1;
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size, test.output_capacity, 7, &consumed,
        &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_WRITE && consumed == 0 && produced == 0);
    test.fail_output = 0;
    packed[4] = 0xff;
    packed[5] = 0xff;
    packed[6] = 0xff;
    status = lzma_incremental_decode(
        &test, LIBMPQ_ARCHIVE_VERSION_2, test.input_size, UINT64_MAX, 7, &consumed, &produced
    );
    TEST_CHECK(status == LIBMPQ_ERROR_UNPACK && consumed == 0 && produced == 0);
    return 0;
}

/* Decode raw LZMA1 streams with an end marker at several output sizes. */
static int
test_incremental_lzma_encoded(size_t plain_size)
{
    lzma_options_lzma options;
    lzma_filter filters[2] = { { LZMA_FILTER_LZMA1, &options }, { LZMA_VLI_UNKNOWN, NULL } };
    lzma_incremental_test_s test = { 0 };
    uint8_t *plain = malloc(plain_size + 1);
    uint8_t *packed = malloc(plain_size + 2048);
    uint8_t *output = malloc(plain_size + 2);
    uint8_t *complete = malloc(plain_size + 2);
    size_t encoded = 0;
    size_t packed_size;
    uint64_t consumed;
    uint64_t produced;
    size_t i;
    uint32_t random_state = 0x87654321U;
    int test_failed = 1;

    TEST_CHECK_CLEAN(plain != NULL && packed != NULL && output != NULL && complete != NULL);
    for (i = 0; i < plain_size; i++) {
        random_state ^= random_state << 13;
        random_state ^= random_state >> 17;
        random_state ^= random_state << 5;
        plain[i] = plain_size == 16384 ? (uint8_t)(random_state >> 16) : (uint8_t)(i % 23);
    }
    memset(&options, 0, sizeof(options));
    TEST_CHECK_CLEAN(lzma_lzma_preset(&options, 6) == 0);
    options.dict_size = 1U << 20;
    options.lc = 3;
    options.lp = 0;
    options.pb = 2;
    packed[0] = LIBMPQ_LZMA_USE_FILTER;
    TEST_CHECK_CLEAN(lzma_properties_encode(&filters[0], packed + 1) == LZMA_OK);
    libmpq__store_le64(packed + 6, plain_size);
    TEST_CHECK_CLEAN(
        lzma_raw_buffer_encode(
            filters, NULL, plain, plain_size, packed + LIBMPQ_LZMA_HEADER_SIZE, &encoded,
            plain_size + 2048 - LIBMPQ_LZMA_HEADER_SIZE
        ) == LZMA_OK
    );
    packed_size = LIBMPQ_LZMA_HEADER_SIZE + encoded;
    TEST_CHECK_CLEAN(packed_size + 1 <= plain_size + 2048);
    if (plain_size == 16384)
        TEST_CHECK_CLEAN(packed_size > 4096);
    test.input = packed;
    test.input_size = packed_size;
    test.input_chunk = 3;
    test.output = output + 1;
    test.output_capacity = plain_size;
    memset(output, 0xa5, plain_size + 2);
    TEST_CHECK_CLEAN(
        lzma_incremental_decode(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, plain_size, 7, &consumed, &produced
        ) == 0
    );
    TEST_CHECK_CLEAN(consumed == packed_size && produced == plain_size);
    TEST_CHECK_CLEAN(memcmp(output + 1, plain, plain_size) == 0);
    TEST_CHECK_CLEAN(output[0] == 0xa5 && output[plain_size + 1] == 0xa5);
    if (plain_size != 0) {
        memmove(packed + 1, packed, packed_size);
        packed[0] = LIBMPQ_COMPRESSION_LZMA_METHOD;
        TEST_CHECK_CLEAN(
            libmpq__compression_decompress_multi(
                packed, (uint32_t)packed_size + 1, complete + 1, (uint32_t)plain_size,
                LIBMPQ_ARCHIVE_VERSION_2
            ) == (int64_t)plain_size
        );
        TEST_CHECK_CLEAN(memcmp(output + 1, complete + 1, plain_size) == 0);
        TEST_CHECK_CLEAN(
            libmpq__compression_decompress_multi(
                packed, (uint32_t)packed_size + 1, complete + 1, (uint32_t)plain_size + 1,
                LIBMPQ_ARCHIVE_VERSION_2
            ) == LIBMPQ_ERROR_UNPACK
        );
        memmove(packed, packed + 1, packed_size);
    }
    TEST_CHECK_CLEAN(
        lzma_incremental_decode(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, UINT64_MAX, 4096, &consumed, &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    packed[packed_size] = 0xa5;
    test.input_size = packed_size + 1;
    TEST_CHECK_CLEAN(
        lzma_incremental_decode(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size + 1, plain_size, 7, &consumed, &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    test_failed = 0;
cleanup:
    free(plain);
    free(packed);
    free(output);
    free(complete);
    return test_failed;
}

/* Locate the serialized LZMA method, framing prefix, and advisory size. */
static size_t
find_lzma_method(const uint8_t *data, size_t size, uint64_t expected_size)
{
    size_t i;

    for (i = 0; i + 15 <= size; ++i) {
        uint64_t size_field = 0;
        size_t j;

        for (j = 0; j < 8; ++j)
            size_field |= (uint64_t)data[i + 7 + j] << (j * 8U);
        if (data[i] == 0x12U && data[i + 1] == 0 && data[i + 2] == 0x5dU &&
            size_field == expected_size) {
            return i;
        }
    }
    return size;
}

/* Verify the LZMA member in the shared MPQ v2 feature fixture. */
static int
test_feature_fixture(void)
{
    char path[256];
    mpq_archive_s *archive = NULL;
    static const char line[] = "This text uses the exclusive MPQ LZMA compression method.\n";
    uint8_t *stored = NULL;
    uint8_t *output = NULL;
    size_t stored_size;
    size_t output_size;
    size_t i;
    uint32_t number;

    TEST_CHECK(snprintf(path, sizeof(path), "%s/mpq-v2-features.mpq", FIXTURE_DIR) > 0);
    TEST_CHECK(test_read_path(path, &stored, &stored_size) == 0);
    TEST_CHECK(find_lzma_method(stored, stored_size, (sizeof(line) - 1U) * 32U) != stored_size);
    free(stored);
    stored = NULL;
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__archive_version(archive, &number) == 0 && number == 2);
    TEST_CHECK(libmpq__file_number(archive, "lzma.txt", &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == (sizeof(line) - 1U) * 32U);
    for (i = 0; i < 32U; ++i)
        TEST_CHECK(memcmp(output + i * (sizeof(line) - 1U), line, sizeof(line) - 1U) == 0);
    free(output);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Create a v2 LZMA member, confirm its serialized method, and read it back. */
static int
test_v2_lzma_round_trip(const char *path)
{
    mpq_archive_s *archive = NULL;
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_LZMA,
                                   LIBMPQ_COMPRESSION_LZMA, 0, 0 };
    uint8_t payload[20000];
    uint8_t *stored = NULL;
    uint8_t *output = NULL;
    size_t stored_size;
    size_t output_size;
    uint32_t number;

    memset(payload, 'L', sizeof(payload));
    TEST_CHECK(test_add_archive(&archive, path, LIBMPQ_ARCHIVE_VERSION_2, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "lzma.txt", payload, sizeof(payload), &options) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(test_read_path(path, &stored, &stored_size) == 0);
    TEST_CHECK(find_lzma_method(stored, stored_size, 4096) != stored_size);
    free(stored);
    stored = NULL;
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "lzma.txt", &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == sizeof(payload) && memcmp(output, payload, sizeof(payload)) == 0);
    free(output);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Tiny sectors cannot recover the fixed 15-byte MPQ LZMA framing overhead. */
static int
test_lzma_raw_fallback(const char *path)
{
    mpq_archive_s *archive = NULL;
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_LZMA,
                                   LIBMPQ_COMPRESSION_LZMA, 0, 0 };
    uint8_t payload[15] = { 0 };
    uint8_t *stored = NULL;
    size_t stored_size;

    TEST_CHECK(test_add_archive(&archive, path, LIBMPQ_ARCHIVE_VERSION_2, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "tiny.txt", payload, sizeof(payload), &options) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(test_read_path(path, &stored, &stored_size) == 0);
    TEST_CHECK(find_lzma_method(stored, stored_size, sizeof(payload)) == stored_size);
    free(stored);
    return 0;
}

/* Exercise malformed framing and confirm that the embedded size is advisory. */
static int
test_lzma_framing_validation(const char *path)
{
    mpq_archive_s *archive = NULL;
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_LZMA,
                                   LIBMPQ_COMPRESSION_LZMA, 0, 0 };
    uint8_t payload[4096];
    uint8_t *stored = NULL;
    uint8_t *output = NULL;
    size_t stored_size;
    size_t output_size;
    size_t offset;
    libmpq__off_t transferred = 0;
    uint32_t number;
    FILE *file;

    memset(payload, 'F', sizeof(payload));
    TEST_CHECK(test_add_archive(&archive, path, LIBMPQ_ARCHIVE_VERSION_2, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "framing.txt", payload, sizeof(payload), &options) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(test_read_path(path, &stored, &stored_size) == 0);
    offset = find_lzma_method(stored, stored_size, sizeof(payload));
    TEST_CHECK(offset != stored_size);

    memset(stored + offset + 7, 0, 8);
    file = fopen(path, "wb");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fwrite(stored, 1, stored_size, file) == stored_size);
    TEST_CHECK(fclose(file) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "framing.txt", &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == sizeof(payload) && memcmp(output, payload, sizeof(payload)) == 0);
    free(output);
    output = NULL;
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;

    stored[offset + 1] = 1;
    file = fopen(path, "wb");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fwrite(stored, 1, stored_size, file) == stored_size);
    TEST_CHECK(fclose(file) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "framing.txt", &number) == 0);
    TEST_CHECK(
        libmpq__file_read(archive, number, payload, sizeof(payload), &transferred) ==
        LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    free(stored);
    return 0;
}

/* Verify a fixed StormLib-style no-EOPM LZMA1 vector. */
static int
test_stormlib_no_eopm(void)
{
    uint8_t packed[sizeof(stormlib_no_eopm_packed)];
    uint8_t output[sizeof(stormlib_no_eopm_expected) - 1U];

    TEST_CHECK(
        libmpq__compression_decompress_multi(
            (uint8_t *)stormlib_no_eopm_packed, sizeof(stormlib_no_eopm_packed), output,
            sizeof(output), LIBMPQ_ARCHIVE_VERSION_2
        ) == (int32_t)sizeof(output)
    );
    TEST_CHECK(memcmp(output, stormlib_no_eopm_expected, sizeof(output)) == 0);

    memcpy(packed, stormlib_no_eopm_packed, sizeof(packed));
    packed[3] = 0;
    packed[4] = 0;
    packed[5] = 0;
    packed[6] = 4;
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            packed, sizeof(packed), output, sizeof(output), LIBMPQ_ARCHIVE_VERSION_2
        ) == (int32_t)sizeof(output)
    );
    TEST_CHECK(memcmp(output, stormlib_no_eopm_expected, sizeof(output)) == 0);
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            packed, sizeof(packed), output, sizeof(output) - 1U, LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            packed, sizeof(packed) - 10U, output, sizeof(output), LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    packed[6] = 8;
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            packed, sizeof(packed), output, sizeof(output), LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    return 0;
}

/* A 64 MiB dictionary needs a little more than 64 MiB of decoder memory. */
static int
test_lzma_dictionary_boundary(const char *path)
{
    static const char line[] = "This text uses the exclusive MPQ LZMA compression method.\n";
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_LZMA,
                                   LIBMPQ_COMPRESSION_LZMA, 0, 0 };
    mpq_archive_s *archive = NULL;
    mpq_stream_s *stream = NULL;
    uint8_t *stored = NULL;
    uint8_t *output = NULL;
    uint8_t payload[(sizeof(line) - 1U) * 32U];
    size_t stored_size;
    size_t output_size;
    size_t offset;
    size_t i;
    libmpq__off_t transferred = 0;
    uint32_t number;
    FILE *file;

    for (i = 0; i < 32U; ++i)
        memcpy(payload + i * (sizeof(line) - 1U), line, sizeof(line) - 1U);
    TEST_CHECK(test_add_archive(&archive, path, LIBMPQ_ARCHIVE_VERSION_2, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "lzma.txt", payload, sizeof(payload), &options) == 0
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(test_read_path(path, &stored, &stored_size) == 0);
    offset = find_lzma_method(stored, stored_size, (sizeof(line) - 1U) * 32U);
    TEST_CHECK(offset != stored_size);
    stored[offset + 3] = 0;
    stored[offset + 4] = 0;
    stored[offset + 5] = 0;
    stored[offset + 6] = 4;
    file = fopen(path, "wb");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fwrite(stored, 1, stored_size, file) == stored_size);
    TEST_CHECK(fclose(file) == 0);

    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "lzma.txt", &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == (sizeof(line) - 1U) * 32U);
    for (i = 0; i < 32U; ++i)
        TEST_CHECK(memcmp(output + i * (sizeof(line) - 1U), line, sizeof(line) - 1U) == 0);
    free(output);
    output = NULL;
    TEST_CHECK(libmpq__stream_open_name(archive, "lzma.txt", &stream) == 0);
    output = malloc(output_size);
    TEST_CHECK(output != NULL);
    TEST_CHECK(libmpq__stream_read(stream, output, output_size, &transferred) == 0);
    TEST_CHECK(transferred == (libmpq__off_t)output_size);
    for (i = 0; i < 32U; ++i)
        TEST_CHECK(memcmp(output + i * (sizeof(line) - 1U), line, sizeof(line) - 1U) == 0);
    TEST_CHECK(libmpq__stream_close(stream) == 0);
    stream = NULL;
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    free(output);
    output = NULL;

    stored[offset + 6] = 8;
    file = fopen(path, "wb");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fwrite(stored, 1, stored_size, file) == stored_size);
    TEST_CHECK(fclose(file) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "lzma.txt", &number) == 0);
    output = malloc((sizeof(line) - 1U) * 32U);
    TEST_CHECK(output != NULL);
    TEST_CHECK(
        libmpq__file_read(archive, number, output, (sizeof(line) - 1U) * 32U, &transferred) ==
        LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(libmpq__stream_open(archive, number, &stream) == 0);
    TEST_CHECK(
        libmpq__stream_read(stream, output, (sizeof(line) - 1U) * 32U, &transferred) ==
        LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(libmpq__stream_close(stream) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    free(output);
    free(stored);
    return 0;
}

/* MPQ v1 retains 0x12 as a legacy bzip2-plus-zlib chain, never LZMA. */
static int
test_v1_lzma_rejected(void)
{
    uint8_t output[sizeof(stormlib_no_eopm_expected) - 1U];

    TEST_CHECK(
        libmpq__compression_decompress_multi(
            (uint8_t *)stormlib_no_eopm_packed, sizeof(stormlib_no_eopm_packed), output,
            sizeof(output), LIBMPQ_ARCHIVE_VERSION_1
        ) == LIBMPQ_ERROR_UNPACK
    );
    return 0;
}

/* Reject truncated headers, invalid properties, and truncated raw LZMA data. */
static int
test_malformed_lzma(void)
{
    uint8_t output[64];
    uint8_t truncated_header[] = { 0x12U, 0 };
    uint8_t header_only[] = { 0x12U, 0, 0x5dU, 0, 0, 0x10U, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    uint8_t invalid_properties[] = { 0x12U, 0, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0,
                                     0,     0, 0,     0,     0,     0,     0 };
    uint8_t oversized_decoder[] = { 0x12U, 0, 0x5dU, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0xffU };
    uint8_t truncated_stream[] = { 0x12U, 0, 0x5dU, 0, 0, 0x10U, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xffU };

    TEST_CHECK(
        libmpq__compression_decompress_multi(
            truncated_header, sizeof(truncated_header), output, sizeof(output),
            LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            header_only, sizeof(header_only), output, sizeof(output), LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            invalid_properties, sizeof(invalid_properties), output, sizeof(output),
            LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            oversized_decoder, sizeof(oversized_decoder), output, sizeof(output),
            LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            truncated_stream, sizeof(truncated_stream), output, sizeof(output),
            LIBMPQ_ARCHIVE_VERSION_2
        ) == LIBMPQ_ERROR_UNPACK
    );
    return 0;
}

/* Reject selector combinations that would serialize an ambiguous v2 method byte. */
static int
test_selector_validation(const char *path)
{
    mpq_archive_s *archive = NULL;
    uint8_t payload[128] = { 0 };
    mpq_file_options_s lzma = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_LZMA,
                                LIBMPQ_COMPRESSION_LZMA, 0, 0 };
    mpq_file_options_s ambiguous = {
        LIBMPQ_FILE_FLAG_COMPRESS,
        LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_BZIP2,
        LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_BZIP2, 0, 0
    };

    TEST_CHECK(test_add_archive(&archive, path, LIBMPQ_ARCHIVE_VERSION_1, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "v1-lzma", payload, sizeof(payload), &lzma) ==
        LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    archive = NULL;
    TEST_CHECK(test_add_archive(&archive, path, LIBMPQ_ARCHIVE_VERSION_2, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "ambiguous", payload, sizeof(payload), &ambiguous) ==
        LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

int
main(void)
{
    char path[128];

    TEST_CHECK(test_temp_path(path, sizeof(path), "lzma") == 0);
    TEST_CHECK(test_feature_fixture() == 0);
    TEST_CHECK(test_v2_lzma_round_trip(path) == 0);
    remove(path);
    TEST_CHECK(test_lzma_raw_fallback(path) == 0);
    remove(path);
    TEST_CHECK(test_lzma_framing_validation(path) == 0);
    remove(path);
    TEST_CHECK(test_stormlib_no_eopm() == 0);
    TEST_CHECK(test_incremental_lzma() == 0);
    TEST_CHECK(test_incremental_lzma_encoded(0) == 0);
    TEST_CHECK(test_incremental_lzma_encoded(31) == 0);
    TEST_CHECK(test_incremental_lzma_encoded(65536) == 0);
    TEST_CHECK(test_incremental_lzma_encoded(16384) == 0);
    TEST_CHECK(test_lzma_dictionary_boundary(path) == 0);
    remove(path);
    TEST_CHECK(test_v1_lzma_rejected() == 0);
    TEST_CHECK(test_malformed_lzma() == 0);
    TEST_CHECK(test_selector_validation(path) == 0);
    remove(path);
    return 0;
}
