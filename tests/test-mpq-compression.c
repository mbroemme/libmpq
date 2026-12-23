/*
 *  test-mpq-compression.c -- libmpq regression tests.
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

#ifndef _WIN32
#define _XOPEN_SOURCE 700
#endif

/* Exercise raw, zlib, bzip2, and invalid compression paths. */
#include "mpq-block.h"
#include "mpq-compression.h"
#include "mpq-file.h"
#include "mpq-huffman.h"
#include "mpq-pkware.h"
#include "mpq-sparse.h"
#include "mpq-wave.h"
#include "test-mpq-helper.h"

#include <bzlib.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/resource.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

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
    size_t output_capacity;
    size_t output_position;
    int fail_output;
    size_t max_input_request;
    size_t max_output_chunk;
} incremental_test_s;

static int32_t
incremental_test_read(void *context, uint8_t *buffer, size_t capacity, size_t *transferred)
{
    incremental_test_s *test = context;
    size_t size = test->input_size - test->input_position;
    *transferred = 0;
    if (capacity > test->max_input_request)
        test->max_input_request = capacity;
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
incremental_test_write(void *context, const uint8_t *buffer, size_t size)
{
    incremental_test_s *test = context;
    if (size > test->max_output_chunk)
        test->max_output_chunk = size;
    if (test->fail_output)
        return LIBMPQ_ERROR_WRITE;
    if (size > test->output_capacity - test->output_position)
        return LIBMPQ_ERROR_SIZE;
    memcpy(test->output + test->output_position, buffer, size);
    test->output_position += size;
    return 0;
}

static int32_t
incremental_test_decode(
    incremental_test_s *test, uint32_t method, uint64_t input_size, uint64_t output_capacity,
    size_t output_chunk, int exact_input, int exact_output, uint64_t *consumed, uint64_t *produced
)
{
    test->input_position = 0;
    test->output_position = 0;
    test->max_input_request = 0;
    test->max_output_chunk = 0;
    return libmpq__compression_decode_incremental(
        method, LIBMPQ_ARCHIVE_VERSION_2, input_size, output_capacity, output_chunk, exact_input,
        exact_output, incremental_test_read, test, incremental_test_write, test, consumed, produced
    );
}

static int32_t
incremental_test_decode_multi(
    incremental_test_s *test, uint32_t version, uint64_t input_size, uint64_t output_capacity,
    size_t output_chunk, int exact_input, int exact_output, uint64_t *consumed, uint64_t *produced
)
{
    test->input_position = 0;
    test->output_position = 0;
    test->max_input_request = 0;
    test->max_output_chunk = 0;
    return libmpq__compression_decode_incremental_multi(
        version, input_size, output_capacity, output_chunk, exact_input, exact_output,
        incremental_test_read, test, incremental_test_write, test, consumed, produced
    );
}

/* Build a real chain in the reverse of the decoder's table order. */
static int
test_compound_chain(uint8_t mask, uint32_t version)
{
    static const uint8_t order[] = { LIBMPQ_COMPRESSION_SPARSE,      LIBMPQ_COMPRESSION_WAVE_MONO,
                                     LIBMPQ_COMPRESSION_WAVE_STEREO, LIBMPQ_COMPRESSION_HUFFMAN,
                                     LIBMPQ_COMPRESSION_ZLIB,        LIBMPQ_COMPRESSION_PKZIP,
                                     LIBMPQ_COMPRESSION_BZIP2 };
    uint8_t current[16384] = { 0 };
    uint8_t next[16384];
    uint8_t packed[16385];
    uint8_t complete[8194];
    uint8_t decoded[8194];
    incremental_test_s test = { 0 };
    uint64_t consumed = 1;
    uint64_t produced = 1;
    size_t size = 8192;
    size_t i;
    int64_t result;

    for (i = 0; i < sizeof(order); i++) {
        uint8_t *allocated = NULL;
        uint32_t allocated_size = 0;
        if (!(mask & order[i]))
            continue;
        if (order[i] == LIBMPQ_COMPRESSION_SPARSE) {
            result = libmpq__sparse_compress(current, (uint32_t)size, next, sizeof(next));
        } else if (order[i] == LIBMPQ_COMPRESSION_WAVE_MONO ||
                   order[i] == LIBMPQ_COMPRESSION_WAVE_STEREO) {
            TEST_CHECK(
                libmpq__wave_compress(
                    current, (uint32_t)size, &allocated, &allocated_size,
                    order[i] == LIBMPQ_COMPRESSION_WAVE_MONO ? 1 : 2
                ) == 0
            );
            TEST_CHECK(allocated_size <= sizeof(next));
            memcpy(next, allocated, allocated_size);
            free(allocated);
            result = allocated_size;
        } else if (order[i] == LIBMPQ_COMPRESSION_HUFFMAN) {
            struct huffman_tree_s *tree = calloc(1, sizeof(*tree));
            struct huffman_output_stream_s stream = { 0 };
            TEST_CHECK(tree != NULL);
            stream.out_buf = next;
            stream.capacity = sizeof(next);
            result = libmpq__huffman_encode(tree, &stream, current, (uint32_t)size);
            free(tree);
        } else if (order[i] == LIBMPQ_COMPRESSION_ZLIB) {
            unsigned long capacity = sizeof(next);
            TEST_CHECK(compress2(next, &capacity, current, size, Z_BEST_COMPRESSION) == Z_OK);
            result = (int64_t)capacity;
        } else if (order[i] == LIBMPQ_COMPRESSION_PKZIP) {
            TEST_CHECK(
                libmpq__pkzip_compress(current, (uint32_t)size, &allocated, &allocated_size) == 0
            );
            TEST_CHECK(allocated_size <= sizeof(next));
            memcpy(next, allocated, allocated_size);
            free(allocated);
            result = allocated_size;
        } else {
            unsigned int capacity = sizeof(next);
            TEST_CHECK(
                BZ2_bzBuffToBuffCompress(
                    (char *)next, &capacity, (char *)current, (unsigned int)size, 9, 0, 30
                ) == BZ_OK
            );
            result = capacity;
        }
        TEST_CHECK(result > 0 && (uint64_t)result <= sizeof(next));
        size = (size_t)result;
        memcpy(current, next, size);
    }
    TEST_CHECK(size + 1 <= sizeof(packed));
    packed[0] = mask;
    memcpy(packed + 1, current, size);
    memset(complete, 0xa5, sizeof(complete));
    result = libmpq__compression_decompress_multi(
        packed, (uint32_t)size + 1, complete + 1, 8192, version
    );
    TEST_CHECK(result == 8192);
    test.input = packed;
    test.input_size = size + 1;
    test.input_chunk = 1;
    test.output = decoded + 1;
    test.output_capacity = 8192;
    memset(decoded, 0xa5, sizeof(decoded));
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, version, size + 1, 8192, 1, 1, 1, &consumed, &produced
        ) == 0
    );
    TEST_CHECK(produced == 8192 && consumed <= size + 1);
    TEST_CHECK(memcmp(decoded + 1, complete + 1, 8192) == 0);
    TEST_CHECK(decoded[0] == 0xa5 && decoded[8193] == 0xa5);
    test.input_chunk = 4096;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, version, size + 1, UINT64_MAX, 4096, 0, 0, &consumed, &produced
        ) == 0
    );
    TEST_CHECK(produced == 8192 && test.output_position == 8192);
    TEST_CHECK(test.max_input_request <= 4096 && test.max_output_chunk <= 4096);
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, version, size + 1, 8191, 4096, 0, 0, &consumed, &produced
        ) < 0
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    return 0;
}

/* Compare every lossless mask chain with the existing buffer dispatcher. */
static int
test_incremental_compound(void)
{
    static const uint8_t methods[] = { LIBMPQ_COMPRESSION_HUFFMAN, LIBMPQ_COMPRESSION_ZLIB,
                                       LIBMPQ_COMPRESSION_PKZIP, LIBMPQ_COMPRESSION_BZIP2,
                                       LIBMPQ_COMPRESSION_SPARSE };
    uint32_t version;
    uint32_t selection;

    for (version = LIBMPQ_ARCHIVE_VERSION_1; version <= LIBMPQ_ARCHIVE_VERSION_2; version++) {
        for (selection = 1; selection < 1u << 5; selection++) {
            uint8_t mask = 0;
            unsigned bits = 0;
            size_t i;
            for (i = 0; i < sizeof(methods); i++) {
                if (selection & (1u << i)) {
                    mask |= methods[i];
                    bits++;
                }
            }
            if (bits < 2 || (version >= LIBMPQ_ARCHIVE_VERSION_2 && mask == 0x12u))
                continue;
            TEST_CHECK(test_compound_chain(mask, version) == 0);
        }
        for (selection = 1; selection < 1u << 4; selection++) {
            static const uint8_t outer[] = { LIBMPQ_COMPRESSION_HUFFMAN, LIBMPQ_COMPRESSION_ZLIB,
                                             LIBMPQ_COMPRESSION_PKZIP, LIBMPQ_COMPRESSION_BZIP2 };
            uint8_t outer_mask = 0;
            size_t i;
            for (i = 0; i < sizeof(outer); i++) {
                if (selection & (1u << i))
                    outer_mask |= outer[i];
            }
            for (i = 0; i < 2; i++) {
                uint8_t wave =
                    i == 0 ? LIBMPQ_COMPRESSION_WAVE_MONO : LIBMPQ_COMPRESSION_WAVE_STEREO;
                uint8_t mask = outer_mask | wave;
                if (!libmpq__compression_allowed(version, mask, LIBMPQ_COMPRESSION_POLICY_EXTENDED))
                    continue;
                TEST_CHECK(test_compound_chain(mask, version) == 0);
            }
        }
    }
    return 0;
}

/* Compare policy-selected ADPCM and LZMA streams across both decoders. */
static int
test_incremental_compound_policy(void)
{
    static const uint32_t masks[] = { LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_WAVE_MONO,
                                      LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_WAVE_STEREO,
                                      LIBMPQ_COMPRESSION_LZMA };
    uint8_t input[8192];
    uint8_t complete[8194];
    uint8_t decoded[8194];
    size_t i;

    memset(input, 0x55, sizeof(input));
    for (i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        uint8_t *packed = NULL;
        uint8_t emitted = 0;
        size_t packed_size = 0;
        incremental_test_s test = { 0 };
        uint32_t version = i == 2 ? LIBMPQ_ARCHIVE_VERSION_2 : LIBMPQ_ARCHIVE_VERSION_1;
        uint64_t consumed = 0;
        uint64_t produced = 0;
        int64_t result;

        TEST_CHECK(
            libmpq__compression_encode_sector(
                input, sizeof(input), masks[i], version, LIBMPQ_COMPRESSION_POLICY_EXTENDED,
                &packed, &packed_size, &emitted
            ) == 0
        );
        TEST_CHECK(packed != NULL && packed_size > 1);
        TEST_CHECK(emitted == (i == 2 ? LIBMPQ_COMPRESSION_LZMA_METHOD : masks[i]));
        result = libmpq__compression_decompress_multi(
            packed, (uint32_t)packed_size, complete + 1, sizeof(input), version
        );
        TEST_CHECK(result == (int64_t)sizeof(input));
        test.input = packed;
        test.input_size = packed_size;
        test.input_chunk = 17;
        test.output = decoded + 1;
        test.output_capacity = sizeof(input);
        memset(decoded, 0xa5, sizeof(decoded));
        TEST_CHECK(
            incremental_test_decode_multi(
                &test, version, packed_size, sizeof(input), 13, 1, 1, &consumed, &produced
            ) == 0
        );
        TEST_CHECK(produced == sizeof(input) && consumed <= packed_size);
        TEST_CHECK(memcmp(decoded + 1, complete + 1, sizeof(input)) == 0);
        TEST_CHECK(decoded[0] == 0xa5 && decoded[sizeof(input) + 1] == 0xa5);
        free(packed);
    }
    return 0;
}

/* Check mask errors, source failures, final output and temporary storage. */
static int
test_incremental_compound_failures(void)
{
    uint8_t plain[8192] = { 0 };
    uint8_t sparse[128];
    uint8_t packed[256];
    uint8_t output[8194];
    unsigned long zlib_size = sizeof(packed) - 1;
    int64_t sparse_size;
    incremental_test_s test = { 0 };
    uint64_t consumed = 7;
    uint64_t produced = 7;
    size_t packed_size;

    sparse_size = libmpq__sparse_compress(plain, sizeof(plain), sparse, sizeof(sparse));
    TEST_CHECK(sparse_size > 0);
    packed[0] = LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_SPARSE;
    TEST_CHECK(
        compress2(packed + 1, &zlib_size, sparse, (unsigned long)sparse_size, Z_BEST_COMPRESSION) ==
        Z_OK
    );
    packed_size = (size_t)zlib_size + 1;
    test.input = packed;
    test.input_size = packed_size;
    test.input_chunk = 1;
    test.output = output + 1;
    test.output_capacity = sizeof(plain);
    memset(output, 0xa5, sizeof(output));
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == 0
    );
    TEST_CHECK(produced == sizeof(plain) && consumed == packed_size);
    TEST_CHECK(memcmp(output + 1, plain, sizeof(plain)) == 0);
    TEST_CHECK(output[0] == 0xa5 && output[sizeof(output) - 1] == 0xa5);
    packed[packed_size] = 0xfe;
    test.input_size = packed_size + 1;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size + 1, sizeof(plain), 1, 0, 1, &consumed,
            &produced
        ) == 0
    );
    TEST_CHECK(produced == sizeof(plain) && consumed == packed_size);
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size + 1, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    test.input_size = packed_size;
    test.fail_after = 1;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == LIBMPQ_ERROR_READ
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    test.fail_after = 0;
    test.zero_after = 1;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == LIBMPQ_ERROR_READ
    );
    test.zero_after = 0;
    test.fail_output = 1;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == LIBMPQ_ERROR_WRITE
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    test.fail_output = 0;
    packed[0] = 0;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    packed[0] = 4;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    packed[0] = LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_SPARSE;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size - 1, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) < 0
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    sparse[0] = 0xff;
    zlib_size = sizeof(packed) - 1;
    TEST_CHECK(
        compress2(packed + 1, &zlib_size, sparse, (unsigned long)sparse_size, Z_BEST_COMPRESSION) ==
        Z_OK
    );
    packed_size = (size_t)zlib_size + 1;
    test.input_size = packed_size;
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    sparse[0] = 0;
    zlib_size = sizeof(packed) - 1;
    TEST_CHECK(
        compress2(packed + 1, &zlib_size, sparse, (unsigned long)sparse_size, Z_BEST_COMPRESSION) ==
        Z_OK
    );
    packed_size = (size_t)zlib_size + 1;
    test.input_size = packed_size;
#ifndef _WIN32
    {
        char path[128];
        char *absolute;
        const char *previous = getenv("TMPDIR");
        char *saved = previous != NULL ? libmpq__string_duplicate(previous) : NULL;

        TEST_CHECK(previous == NULL || saved != NULL);
        TEST_CHECK(test_temp_path(path, sizeof(path), "compression-spool") == 0);
        absolute = libmpq__file_absolute_path(path);
        TEST_CHECK(absolute != NULL);
        TEST_CHECK(setenv("TMPDIR", absolute, 1) == 0);
        TEST_CHECK(
            incremental_test_decode_multi(
                &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
                &produced
            ) < 0
        );
        TEST_CHECK(consumed == 0 && produced == 0);
        packed[0] = LIBMPQ_COMPRESSION_ZLIB;
        TEST_CHECK(
            incremental_test_decode_multi(
                &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 0, &consumed,
                &produced
            ) == 0
        );
        TEST_CHECK(produced == (uint64_t)sparse_size);
        packed[0] = LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_SPARSE;
        if (saved != NULL)
            TEST_CHECK(setenv("TMPDIR", saved, 1) == 0);
        else
            TEST_CHECK(unsetenv("TMPDIR") == 0);
        free(absolute);
        free(saved);
    }
    {
        struct rlimit original;
        struct rlimit limited;
        void (*handler)(int);
        int32_t status;

        TEST_CHECK(getrlimit(RLIMIT_FSIZE, &original) == 0);
        limited = original;
        limited.rlim_cur = 0;
        handler = signal(SIGXFSZ, SIG_IGN);
        TEST_CHECK(handler != SIG_ERR);
        TEST_CHECK(setrlimit(RLIMIT_FSIZE, &limited) == 0);
        status = incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_2, packed_size, sizeof(plain), 1, 1, 1, &consumed,
            &produced
        );
        TEST_CHECK(setrlimit(RLIMIT_FSIZE, &original) == 0);
        TEST_CHECK(signal(SIGXFSZ, handler) != SIG_ERR);
        TEST_CHECK(status == LIBMPQ_ERROR_WRITE || status == LIBMPQ_ERROR_CLOSE);
        TEST_CHECK(consumed == 0 && produced == 0);
    }
#endif
    return 0;
}

/* Cross the fixed input buffer in a two-stage compressed stream. */
static int
test_incremental_compound_large(void)
{
    uint8_t plain[12288];
    uint8_t zlib_data[13000];
    uint8_t packed[14000];
    uint8_t complete[12290];
    uint8_t decoded[12290];
    unsigned long zlib_size = sizeof(zlib_data);
    unsigned int bzip_size = sizeof(packed) - 1;
    incremental_test_s test = { 0 };
    uint32_t random_state = 0x12345678U;
    uint64_t consumed = 0;
    uint64_t produced = 0;
    size_t i;

    for (i = 0; i < sizeof(plain) / 2; i++) {
        random_state ^= random_state << 13;
        random_state ^= random_state >> 17;
        random_state ^= random_state << 5;
        plain[i] = (uint8_t)(random_state >> 16);
    }
    memcpy(plain + sizeof(plain) / 2, plain, sizeof(plain) / 2);
    TEST_CHECK(compress2(zlib_data, &zlib_size, plain, sizeof(plain), Z_BEST_COMPRESSION) == Z_OK);
    TEST_CHECK(zlib_size > 4096 && zlib_size < sizeof(plain));
    packed[0] = LIBMPQ_COMPRESSION_BZIP2 | LIBMPQ_COMPRESSION_ZLIB;
    TEST_CHECK(
        BZ2_bzBuffToBuffCompress(
            (char *)packed + 1, &bzip_size, (char *)zlib_data, (unsigned int)zlib_size, 9, 0, 30
        ) == BZ_OK
    );
    TEST_CHECK(bzip_size > 4096 && bzip_size < sizeof(plain));
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            packed, bzip_size + 1, complete + 1, sizeof(plain), LIBMPQ_ARCHIVE_VERSION_1
        ) == (int64_t)sizeof(plain)
    );
    memset(decoded, 0xa5, sizeof(decoded));
    test.input = packed;
    test.input_size = bzip_size + 1;
    test.input_chunk = 4096;
    test.output = decoded + 1;
    test.output_capacity = sizeof(plain);
    TEST_CHECK(
        incremental_test_decode_multi(
            &test, LIBMPQ_ARCHIVE_VERSION_1, bzip_size + 1, sizeof(plain), 4096, 1, 1, &consumed,
            &produced
        ) == 0
    );
    TEST_CHECK(consumed == bzip_size + 1 && produced == sizeof(plain));
    TEST_CHECK(memcmp(decoded + 1, complete + 1, sizeof(plain)) == 0);
    TEST_CHECK(decoded[0] == 0xa5 && decoded[sizeof(decoded) - 1] == 0xa5);
    return 0;
}

/* Compare chunked framed codecs with their complete-buffer decoders. */
static int
test_incremental_framed(uint32_t method, size_t plain_size)
{
    static const size_t chunks[] = { 1, 3, 4096 };
    incremental_test_s test = { 0 };
    uint8_t *plain = malloc(plain_size + 1);
    uint8_t *packed = malloc(plain_size + 2048);
    uint8_t *complete = malloc(plain_size + 2);
    uint8_t *decoded = malloc(plain_size + 2);
    unsigned int bzip_size = (unsigned int)(plain_size + 2048);
    unsigned long zlib_size = plain_size + 2048;
    size_t packed_size;
    uint64_t consumed;
    uint64_t produced;
    int32_t status;
    size_t i;
    uint32_t random_state = 0x12345678U;
    int test_failed = 1;

    TEST_CHECK_CLEAN(plain != NULL && packed != NULL && complete != NULL && decoded != NULL);
    for (i = 0; i < plain_size; i++) {
        random_state ^= random_state << 13;
        random_state ^= random_state >> 17;
        random_state ^= random_state << 5;
        plain[i] = plain_size == 16384 ? (uint8_t)(random_state >> 16) : (uint8_t)(i % 31);
    }
    if (method == LIBMPQ_COMPRESSION_ZLIB) {
        TEST_CHECK_CLEAN(
            compress2(packed, &zlib_size, plain, plain_size, Z_BEST_COMPRESSION) == Z_OK
        );
        packed_size = zlib_size;
        if (plain_size != 0)
            TEST_CHECK_CLEAN(
                libmpq__compression_decompress_zlib(
                    packed, (uint32_t)packed_size, complete + 1, (uint32_t)plain_size
                ) == (int64_t)plain_size
            );
    } else {
        TEST_CHECK_CLEAN(
            BZ2_bzBuffToBuffCompress(
                (char *)packed, &bzip_size, (char *)plain, (unsigned int)plain_size, 9, 0, 30
            ) == BZ_OK
        );
        packed_size = bzip_size;
        if (plain_size != 0)
            TEST_CHECK_CLEAN(
                libmpq__compression_decompress_bzip2(
                    packed, (uint32_t)packed_size, complete + 1, (uint32_t)plain_size
                ) == (int64_t)plain_size
            );
    }
    if (plain_size != 0)
        TEST_CHECK_CLEAN(memcmp(complete + 1, plain, plain_size) == 0);
    if (plain_size == 16384)
        TEST_CHECK_CLEAN(packed_size > 4096);
    test.input = packed;
    test.input_size = packed_size;
    test.output = decoded + 1;
    test.output_capacity = plain_size;
    memset(decoded, 0xa5, plain_size + 2);
    for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
        test.input_chunk = chunks[i];
        status = incremental_test_decode(
            &test, method, packed_size, plain_size, chunks[i], 1, 1, &consumed, &produced
        );
        TEST_CHECK_CLEAN(status == 0 && consumed == packed_size && produced == plain_size);
        TEST_CHECK_CLEAN(test.output_position == plain_size);
        TEST_CHECK_CLEAN(test.max_input_request <= 4096 && test.max_output_chunk <= chunks[i]);
        TEST_CHECK_CLEAN(memcmp(decoded + 1, plain, plain_size) == 0);
        TEST_CHECK_CLEAN(decoded[0] == 0xa5 && decoded[plain_size + 1] == 0xa5);
    }
    test.input_chunk = 7;
    test.output_capacity = plain_size + 1;
    status = incremental_test_decode(
        &test, method, packed_size, plain_size, 7, 0, 0, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == 0 && consumed == packed_size && produced == plain_size);
    if (plain_size != 0) {
        int64_t complete_result =
            method == LIBMPQ_COMPRESSION_ZLIB
                ? libmpq__compression_decompress_zlib(
                      packed, (uint32_t)packed_size, complete + 1, (uint32_t)plain_size + 1
                  )
                : libmpq__compression_decompress_bzip2(
                      packed, (uint32_t)packed_size, complete + 1, (uint32_t)plain_size + 1
                  );
        TEST_CHECK_CLEAN(complete_result == (int64_t)produced);
        TEST_CHECK_CLEAN(memcmp(complete + 1, decoded + 1, plain_size) == 0);
    }
    status = incremental_test_decode(
        &test, method, packed_size, plain_size + 1, 7, 0, 0, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == 0 && produced == plain_size);
    status = incremental_test_decode(
        &test, method, packed_size, plain_size + 1, 7, 0, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_UNPACK && consumed == 0 && produced == 0);
    status = incremental_test_decode(
        &test, method, packed_size, UINT64_MAX, 7, 0, 0, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == 0 && produced == plain_size);
    if (plain_size != 0) {
        status = incremental_test_decode(
            &test, method, packed_size, plain_size - 1, 7, 0, 0, &consumed, &produced
        );
        TEST_CHECK_CLEAN(
            status == (method == LIBMPQ_COMPRESSION_BZIP2 ? LIBMPQ_ERROR_SIZE : LIBMPQ_ERROR_UNPACK)
        );
        TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    }
    status = incremental_test_decode(
        &test, method, packed_size - 1, plain_size, 7, 0, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_UNPACK && consumed == 0 && produced == 0);
    packed[packed_size] = 0xa5;
    test.input_size = packed_size + 1;
    status = incremental_test_decode(
        &test, method, packed_size + 1, plain_size, 7, 1, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_UNPACK);
    status = incremental_test_decode(
        &test, method, packed_size + 1, plain_size, 7, 0, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == 0 && consumed == packed_size && produced == plain_size);
    test.input_chunk = 4096;
    status = incremental_test_decode(
        &test, method, packed_size + 1, plain_size, 7, 0, 0, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == 0 && consumed == packed_size && produced == plain_size);
    TEST_CHECK_CLEAN(test.input_position > consumed);
    test.input_size = packed_size;
    packed[0] ^= 0xff;
    status = incremental_test_decode(
        &test, method, packed_size, plain_size, 7, 0, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_UNPACK && consumed == 0 && produced == 0);
    packed[0] ^= 0xff;
    test.fail_after = 1;
    test.input_chunk = 1;
    status = incremental_test_decode(
        &test, method, packed_size, plain_size, 7, 0, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_READ && consumed == 0 && produced == 0);
    test.fail_after = 0;
    test.zero_after = 1;
    status = incremental_test_decode(
        &test, method, packed_size, plain_size, 7, 0, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_READ && consumed == 0 && produced == 0);
    test.zero_after = 0;
    test.invalid_count = 1;
    status = incremental_test_decode(
        &test, method, packed_size, plain_size, 7, 0, 1, &consumed, &produced
    );
    TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_READ && consumed == 0 && produced == 0);
    test.invalid_count = 0;
    test.fail_output = 1;
    status = incremental_test_decode(
        &test, method, packed_size, plain_size, 7, 0, 1, &consumed, &produced
    );
    if (plain_size != 0)
        TEST_CHECK_CLEAN(status == LIBMPQ_ERROR_WRITE && consumed == 0 && produced == 0);
    TEST_CHECK_CLEAN(decoded[0] == 0xa5 && decoded[plain_size + 1] == 0xa5);
    test.fail_output = 0;
    test_failed = 0;
cleanup:
    free(plain);
    free(packed);
    free(complete);
    free(decoded);
    return test_failed;
}

/* Compare callback decoding with the existing native buffer decoders. */
static int
test_incremental_native_case(
    uint32_t method, const uint8_t *packed, size_t packed_size, size_t capacity
)
{
    static const size_t chunks[] = { 1, 3, 4096 };
    incremental_test_s test = { 0 };
    uint8_t *expected = malloc(capacity + 2);
    uint8_t *decoded = malloc(capacity + 2);
    uint8_t *trailing = NULL;
    int64_t result;
    uint64_t consumed = 1;
    uint64_t produced = 1;
    size_t i;
    int test_failed = 1;

    TEST_CHECK_CLEAN(expected != NULL && decoded != NULL);
    if (method == LIBMPQ_COMPRESSION_PKZIP)
        result = libmpq__compression_decompress_pkzip(
            (uint8_t *)packed, (uint32_t)packed_size, expected + 1, (uint32_t)capacity
        );
    else if (method == LIBMPQ_COMPRESSION_HUFFMAN)
        result = libmpq__compression_decompress_huffman(
            (uint8_t *)packed, (uint32_t)packed_size, expected + 1, (uint32_t)capacity
        );
    else if (method == LIBMPQ_COMPRESSION_SPARSE)
        result = libmpq__compression_decompress_sparse(
            (uint8_t *)packed, (uint32_t)packed_size, expected + 1, (uint32_t)capacity
        );
    else if (method == LIBMPQ_COMPRESSION_WAVE_MONO)
        result = libmpq__compression_decompress_wave_mono(
            (uint8_t *)packed, (uint32_t)packed_size, expected + 1, (uint32_t)capacity
        );
    else
        result = libmpq__compression_decompress_wave_stereo(
            (uint8_t *)packed, (uint32_t)packed_size, expected + 1, (uint32_t)capacity
        );
    TEST_CHECK_CLEAN(result > 0 && (uint64_t)result <= capacity);
    test.input = packed;
    test.input_size = packed_size;
    test.output = decoded + 1;
    test.output_capacity = capacity;
    for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
        int32_t status;
        memset(decoded, 0xa5, capacity + 2);
        test.input_chunk = chunks[i];
        status = incremental_test_decode(
            &test, method, packed_size, (uint64_t)result, chunks[i], 0, 1, &consumed, &produced
        );
        TEST_CHECK_CLEAN(status == 0 && produced == (uint64_t)result);
        TEST_CHECK_CLEAN(consumed <= packed_size && test.output_position == (size_t)result);
        TEST_CHECK_CLEAN(test.max_input_request <= 4096 && test.max_output_chunk <= chunks[i]);
        TEST_CHECK_CLEAN(memcmp(decoded + 1, expected + 1, (size_t)result) == 0);
        TEST_CHECK_CLEAN(decoded[0] == 0xa5 && decoded[capacity + 1] == 0xa5);
    }
    test.input_chunk = 1;
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result, 7, 1, 1, &consumed, &produced
        ) == 0
    );
    TEST_CHECK_CLEAN(consumed == packed_size && produced == (uint64_t)result);
    if (method == LIBMPQ_COMPRESSION_HUFFMAN) {
        trailing = malloc(packed_size + 1);
        TEST_CHECK_CLEAN(trailing != NULL);
        memcpy(trailing, packed, packed_size);
        trailing[packed_size] = 0x82;
        test.input = trailing;
        test.input_size = packed_size + 1;
        TEST_CHECK_CLEAN(
            incremental_test_decode(
                &test, method, packed_size + 1, (uint64_t)result, 7, 1, 1, &consumed, &produced
            ) == LIBMPQ_ERROR_UNPACK
        );
        TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
        test.input = packed;
        test.input_size = packed_size;
        free(trailing);
        trailing = NULL;
    }
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result + 1, 7, 0, 0, &consumed, &produced
        ) == 0
    );
    TEST_CHECK_CLEAN(produced == (uint64_t)result);
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, UINT64_MAX, 7, 0, 0, &consumed, &produced
        ) == 0
    );
    TEST_CHECK_CLEAN(produced == (uint64_t)result);
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result + 1, 7, 0, 1, &consumed, &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result - 1, 7, 0, 0, &consumed, &produced
        ) < 0
    );
    TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    test.fail_after = 1;
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result, 7, 0, 1, &consumed, &produced
        ) == LIBMPQ_ERROR_READ
    );
    test.fail_after = 0;
    test.zero_after = 1;
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result, 7, 0, 1, &consumed, &produced
        ) == LIBMPQ_ERROR_READ
    );
    test.zero_after = 0;
    test.invalid_count = 1;
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result, 7, 0, 1, &consumed, &produced
        ) == LIBMPQ_ERROR_READ
    );
    test.invalid_count = 0;
    test.fail_output = 1;
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size, (uint64_t)result, 7, 0, 1, &consumed, &produced
        ) == LIBMPQ_ERROR_WRITE
    );
    TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    test.fail_output = 0;
    TEST_CHECK_CLEAN(
        incremental_test_decode(&test, method, 0, (uint64_t)result, 7, 0, 1, &consumed, &produced) <
        0
    );
    TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    TEST_CHECK_CLEAN(
        incremental_test_decode(
            &test, method, packed_size / 2, (uint64_t)result, 7, 0, 1, &consumed, &produced
        ) < 0
    );
    TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    TEST_CHECK_CLEAN(
        incremental_test_decode(&test, method, 1, (uint64_t)result, 7, 0, 1, &consumed, &produced) <
        0
    );
    TEST_CHECK_CLEAN(consumed == 0 && produced == 0);
    TEST_CHECK_CLEAN(decoded[0] == 0xa5 && decoded[capacity + 1] == 0xa5);
    test_failed = 0;
cleanup:
    free(trailing);
    free(expected);
    free(decoded);
    return test_failed;
}

/* Exercise each native decoder with a packed stream spanning several reads. */
static int
test_incremental_native(void)
{
    static const uint8_t short_huffman[] = { 0x00, 0x98, 0x12, 0xe8, 0x3f, 0x4c };
    uint8_t long_match[] = { 0x00, 0x06, 0xb4, 0x02, 0xf8, 0x07, 0x02, 0xf8, 0x07, 0x02, 0xf8,
                             0x07, 0x02, 0xf8, 0x07, 0x02, 0xf8, 0x07, 0x02, 0xf8, 0x07, 0x02,
                             0xf8, 0x07, 0x02, 0xb4, 0x07, 0x02, 0xfc, 0x07, 0x02, 0xfe, 0x01 };
    uint8_t input[16384];
    uint8_t packed[32768];
    struct huffman_tree_s *tree;
    struct huffman_output_stream_s stream;
    uint8_t *allocated = NULL;
    uint32_t allocated_size = 0;
    uint32_t random_state = 0x12345678u;
    int64_t size;
    size_t i;

    for (i = 0; i < sizeof(input); i++) {
        random_state ^= random_state << 13;
        random_state ^= random_state >> 17;
        random_state ^= random_state << 5;
        input[i] = (uint8_t)(random_state >> 16);
    }
    TEST_CHECK(libmpq__pkzip_compress(input, 8192, &allocated, &allocated_size) == 0);
    TEST_CHECK(allocated_size > 4096);
    TEST_CHECK(
        test_incremental_native_case(LIBMPQ_COMPRESSION_PKZIP, allocated, allocated_size, 8192) == 0
    );
    free(allocated);
    for (i = 0; i < 2; i++) {
        uint8_t output[4615];
        incremental_test_s test = { 0 };
        uint64_t consumed = 0;
        uint64_t produced = 0;
        size_t expected = 4613 - i;
        long_match[28] = i == 0 ? 0xfc : 0xfa;
        memset(output, 0xa5, sizeof(output));
        test.input = long_match;
        test.input_size = sizeof(long_match);
        test.input_chunk = 1;
        test.output = output + 1;
        test.output_capacity = expected;
        TEST_CHECK(
            incremental_test_decode(
                &test, LIBMPQ_COMPRESSION_PKZIP, sizeof(long_match), expected, 1, 0, 1, &consumed,
                &produced
            ) == 0
        );
        TEST_CHECK(produced == expected && test.output_position == expected);
        for (size_t j = 1; j <= expected; j++)
            TEST_CHECK(output[j] == 'Z');
        TEST_CHECK(output[0] == 0xa5 && output[expected + 1] == 0xa5);
    }

    tree = calloc(1, sizeof(*tree));
    TEST_CHECK(tree != NULL);
    stream.out_buf = packed;
    stream.capacity = sizeof(packed);
    size = libmpq__huffman_encode(tree, &stream, input, 8192);
    free(tree);
    TEST_CHECK(size > 4096);
    TEST_CHECK(
        test_incremental_native_case(LIBMPQ_COMPRESSION_HUFFMAN, packed, (size_t)size, 8192) == 0
    );
    TEST_CHECK(
        test_incremental_native_case(
            LIBMPQ_COMPRESSION_HUFFMAN, short_huffman, sizeof(short_huffman), 16
        ) == 0
    );
    {
        uint8_t output = 0xa5;
        uint64_t consumed = 1;
        uint64_t produced = 1;
        incremental_test_s test = { 0 };
        test.input = short_huffman;
        test.input_size = sizeof(short_huffman);
        test.input_chunk = 1;
        test.output = &output;
        TEST_CHECK(
            incremental_test_decode(
                &test, LIBMPQ_COMPRESSION_HUFFMAN, sizeof(short_huffman), 0, 1, 0, 0, &consumed,
                &produced
            ) == LIBMPQ_ERROR_UNPACK
        );
        TEST_CHECK(consumed == 0 && produced == 0 && output == 0xa5);
    }

    size = libmpq__sparse_compress(input, 8192, packed, sizeof(packed));
    TEST_CHECK(size > 4096);
    TEST_CHECK(
        test_incremental_native_case(LIBMPQ_COMPRESSION_SPARSE, packed, (size_t)size, 8192) == 0
    );

    TEST_CHECK(libmpq__wave_compress(input, sizeof(input), &allocated, &allocated_size, 1) == 0);
    TEST_CHECK(allocated_size > 4096);
    TEST_CHECK(
        test_incremental_native_case(
            LIBMPQ_COMPRESSION_WAVE_MONO, allocated, allocated_size, sizeof(input)
        ) == 0
    );
    free(allocated);
    TEST_CHECK(libmpq__wave_compress(input, sizeof(input), &allocated, &allocated_size, 2) == 0);
    TEST_CHECK(
        test_incremental_native_case(
            LIBMPQ_COMPRESSION_WAVE_STEREO, allocated, allocated_size, sizeof(input)
        ) == 0
    );
    free(allocated);
    return 0;
}

/* A zero-capacity stream still needs a complete Huffman end symbol. */
static int
test_incremental_huffman_empty(void)
{
    static const uint8_t empty[] = { 0x00, 0x04, 0x00, 0x00 };
    static const uint8_t missing_end[] = { 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t invalid_type[] = { 0xff, 0x04, 0x00, 0x00 };
    static const uint8_t with_output[] = { 0x00, 0x98, 0x12, 0xe8, 0x3f, 0x4c };
    uint8_t padded[sizeof(empty) + 1];
    uint8_t guarded[3] = { 0xa5, 0xa5, 0xa5 };
    incremental_test_s test = { 0 };
    uint64_t consumed;
    uint64_t produced;
    int exact_input;
    int exact_output;

    test.input = empty;
    test.input_size = sizeof(empty);
    test.input_chunk = 1;
    test.output = guarded + 1;
    test.output_capacity = 0;
    for (exact_input = 0; exact_input <= 1; exact_input++) {
        for (exact_output = 0; exact_output <= 1; exact_output++) {
            consumed = produced = 1;
            TEST_CHECK(
                incremental_test_decode(
                    &test, LIBMPQ_COMPRESSION_HUFFMAN, sizeof(empty), 0, 1, exact_input,
                    exact_output, &consumed, &produced
                ) == 0
            );
            TEST_CHECK(consumed == sizeof(empty) && produced == 0);
            TEST_CHECK(test.output_position == 0 && guarded[1] == 0xa5);
        }
    }
    memcpy(padded, empty, sizeof(empty));
    padded[sizeof(empty)] = 0x82;
    test.input = padded;
    test.input_size = sizeof(padded);
    TEST_CHECK(
        incremental_test_decode(
            &test, LIBMPQ_COMPRESSION_HUFFMAN, sizeof(padded), 0, 1, 0, 1, &consumed, &produced
        ) == 0
    );
    TEST_CHECK(consumed == sizeof(empty) && produced == 0);
    TEST_CHECK(
        incremental_test_decode(
            &test, LIBMPQ_COMPRESSION_HUFFMAN, sizeof(padded), 0, 1, 1, 1, &consumed, &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(consumed == 0 && produced == 0);

    test.input = missing_end;
    test.input_size = sizeof(missing_end);
    TEST_CHECK(
        incremental_test_decode(
            &test, LIBMPQ_COMPRESSION_HUFFMAN, sizeof(missing_end), 0, 1, 0, 0, &consumed, &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    test.input = invalid_type;
    test.input_size = sizeof(invalid_type);
    TEST_CHECK(
        incremental_test_decode(
            &test, LIBMPQ_COMPRESSION_HUFFMAN, sizeof(invalid_type), 0, 1, 0, 0, &consumed,
            &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    test.input = with_output;
    test.input_size = sizeof(with_output);
    TEST_CHECK(
        incremental_test_decode(
            &test, LIBMPQ_COMPRESSION_HUFFMAN, sizeof(with_output), 0, 1, 0, 0, &consumed, &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    test.input = empty;
    test.input_size = 0;
    TEST_CHECK(
        incremental_test_decode(
            &test, LIBMPQ_COMPRESSION_HUFFMAN, 0, 0, 1, 0, 0, &consumed, &produced
        ) < 0
    );
    TEST_CHECK(consumed == 0 && produced == 0);
    TEST_CHECK(guarded[0] == 0xa5 && guarded[1] == 0xa5 && guarded[2] == 0xa5);
    return 0;
}

/* A preset dictionary request is an error, never a decoded byte count. */
static int
test_zlib_status_and_capacity(void)
{
    uint8_t invalid[] = { 0x78, 0x3f, 0x00, 0x42, 0xff, 0x42 };
    uint8_t masked[sizeof(invalid) + 1];
    uint8_t input[64];
    uint8_t output[sizeof(input) + 2];
    uint8_t packed[128];
    unsigned long packed_size = sizeof(packed) - 1;
    incremental_test_s incremental = { 0 };
    uint64_t consumed = 1;
    uint64_t produced = 1;

    incremental.input = invalid;
    incremental.input_size = sizeof(invalid);
    incremental.input_chunk = 2;
    incremental.output = output + 1;
    incremental.output_capacity = sizeof(input);
    TEST_CHECK(
        incremental_test_decode(
            &incremental, LIBMPQ_COMPRESSION_ZLIB, sizeof(invalid), sizeof(input), 3, 0, 0,
            &consumed, &produced
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(consumed == 0 && produced == 0);

    masked[0] = LIBMPQ_COMPRESSION_ZLIB;
    memcpy(masked + 1, invalid, sizeof(invalid));
    memset(output, 0xa5, sizeof(output));
    TEST_CHECK(
        libmpq__compression_decompress_zlib(invalid, sizeof(invalid), output + 1, 1) ==
        LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(output[0] == 0xa5 && output[2] == 0xa5);
    TEST_CHECK(
        libmpq__compression_decompress_zlib(invalid, sizeof(invalid), output + 1, 16) ==
        LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_multi(
            masked, sizeof(masked), output + 1, 16, LIBMPQ_ARCHIVE_VERSION_1
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_table(
            masked, sizeof(masked), output + 1, 16, LIBMPQ_ARCHIVE_VERSION_1
        ) == LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(
        libmpq__compression_decompress_block(
            masked, sizeof(masked), output + 1, 16, LIBMPQ_FLAG_COMPRESS_MULTI,
            LIBMPQ_ARCHIVE_VERSION_1
        ) == LIBMPQ_ERROR_UNPACK
    );

    memset(input, 'Z', sizeof(input));
    TEST_CHECK(
        compress2(packed + 1, &packed_size, input, sizeof(input), Z_BEST_COMPRESSION) == Z_OK
    );
    TEST_CHECK(packed_size + 1 < sizeof(input));
    packed[0] = LIBMPQ_COMPRESSION_ZLIB;
    TEST_CHECK(
        libmpq__compression_decompress_zlib(
            packed + 1, (uint32_t)packed_size, output + 1, sizeof(input)
        ) == sizeof(input)
    );
    TEST_CHECK(memcmp(output + 1, input, sizeof(input)) == 0);
    TEST_CHECK(
        libmpq__compression_decompress_zlib(
            packed + 1, (uint32_t)packed_size, output + 1, sizeof(input) + 1
        ) == sizeof(input)
    );
    TEST_CHECK(output[0] == 0xa5 && output[sizeof(input) + 1] == 0xa5);
    TEST_CHECK(
        libmpq__compression_decompress_table(
            packed, (uint32_t)packed_size + 1, output + 1, sizeof(input), LIBMPQ_ARCHIVE_VERSION_1
        ) == sizeof(input)
    );
    TEST_CHECK(
        libmpq__compression_decompress_block(
            packed, (uint32_t)packed_size + 1, output + 1, sizeof(input),
            LIBMPQ_FLAG_COMPRESS_MULTI, LIBMPQ_ARCHIVE_VERSION_1
        ) == sizeof(input)
    );
    TEST_CHECK(memcmp(output + 1, input, sizeof(input)) == 0);
    return 0;
}

/* Check the common decoded-length range without requesting large buffers. */
static int
test_block_result_range(void)
{
    static const uint32_t lengths[] = {
        0, 1, INT32_MAX - 1u, INT32_MAX, (uint32_t)INT32_MAX + 1u, UINT32_MAX - 1u, UINT32_MAX
    };
    int64_t (*decode)(uint8_t *, uint32_t, uint8_t *, uint32_t, uint32_t, uint32_t) =
        libmpq__compression_decompress_block;
    uint8_t input = 0x53;
    uint8_t output = 0xa5;
    size_t i;

    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        TEST_CHECK(libmpq__compression_checked_result(lengths[i], lengths[i]) == lengths[i]);
        if (lengths[i] != 0)
            TEST_CHECK(
                libmpq__compression_checked_result(lengths[i], lengths[i] - 1u) ==
                LIBMPQ_ERROR_UNPACK
            );
    }
    TEST_CHECK(libmpq__compression_checked_result(0, 1) == 0);
    TEST_CHECK(
        libmpq__compression_checked_result((int64_t)UINT32_MAX + 1, UINT32_MAX) ==
        LIBMPQ_ERROR_UNPACK
    );
    TEST_CHECK(libmpq__compression_checked_result(LIBMPQ_ERROR_UNPACK, 0) == LIBMPQ_ERROR_UNPACK);
    TEST_CHECK(libmpq__compression_checked_result(LIBMPQ_ERROR_SIZE, 0) == LIBMPQ_ERROR_SIZE);
    TEST_CHECK(libmpq__compression_checked_result(LIBMPQ_ERROR_MALLOC, 0) == LIBMPQ_ERROR_MALLOC);
    TEST_CHECK(
        decode(&input, 1, &output, 1, LIBMPQ_FLAG_COMPRESS_NONE, LIBMPQ_ARCHIVE_VERSION_1) == 1
    );
    TEST_CHECK(input == 0x53);
    TEST_CHECK(output == 0x53);
    return 0;
}

/* A PKWARE stage must report excess decoded output through each dispatcher. */
static int
test_pkware_output_capacity(void)
{
    uint8_t input[64];
    uint8_t output[sizeof(input) + 2];
    uint8_t masked[128];
    uint8_t *packed = NULL;
    uint32_t packed_size = 0;
    int64_t result;

    memset(input, 'Z', sizeof(input));
    TEST_CHECK(libmpq__pkzip_compress(input, sizeof(input), &packed, &packed_size) == 0);
    TEST_CHECK(packed_size + 1 < sizeof(input));
    masked[0] = LIBMPQ_COMPRESSION_PKZIP;
    memcpy(masked + 1, packed, packed_size);
    memset(output, 0xa5, sizeof(output));
    result = libmpq__compression_decompress_pkzip(packed, packed_size, output, sizeof(input) - 1);
    TEST_CHECK(result == LIBMPQ_ERROR_UNPACK && output[sizeof(input) - 1] == 0xa5);
    result = libmpq__compression_decompress_block(
        packed, packed_size, output, sizeof(input) - 1, LIBMPQ_FLAG_COMPRESS_PKZIP,
        LIBMPQ_ARCHIVE_VERSION_1
    );
    TEST_CHECK(result == LIBMPQ_ERROR_UNPACK && output[sizeof(input) - 1] == 0xa5);
    result = libmpq__compression_decompress_block(
        masked, packed_size + 1, output, sizeof(input) - 1, LIBMPQ_FLAG_COMPRESS_MULTI,
        LIBMPQ_ARCHIVE_VERSION_1
    );
    TEST_CHECK(result == LIBMPQ_ERROR_UNPACK && output[sizeof(input) - 1] == 0xa5);
    result = libmpq__compression_decompress_pkzip(packed, packed_size, output, sizeof(input));
    TEST_CHECK(result == sizeof(input) && memcmp(output, input, sizeof(input)) == 0);
    result = libmpq__compression_decompress_pkzip(packed, packed_size, output, sizeof(input) + 1);
    TEST_CHECK(result == sizeof(input) && memcmp(output, input, sizeof(input)) == 0);
    TEST_CHECK(output[sizeof(input) + 1] == 0xa5);
    free(packed);
    return 0;
}

/* Enumerate policies independently of the production encoder's validation. */
static int
test_policies(void)
{
    uint32_t version;
    uint32_t mask;
    libmpq_compression_policy_t policy;

    TEST_CHECK(sizeof(libmpq_compression_policy_t) == sizeof(int32_t));
    TEST_CHECK(libmpq__archive_compression_allowed(1, 0, INT32_MIN) == 0);
    TEST_CHECK(libmpq__archive_compression_allowed(1, 0, INT32_MAX) == 0);

    for (version = 0; version <= LIBMPQ_ARCHIVE_VERSION_4; ++version) {
        for (policy = 0; policy <= 1; ++policy) {
            for (mask = 0; mask < 512; ++mask) {
                int expected = (mask & ~0xfbU) == 0 && (mask & 0xc0U) != 0xc0U &&
                               !((mask & 0x20U) && (mask & 0xc0U));
                if (version >= LIBMPQ_ARCHIVE_VERSION_2) {
                    expected = expected && (mask & 0x12U) != 0x12U;
                    if (policy == LIBMPQ_COMPRESSION_POLICY_STANDARD)
                        expected = mask == 0 || mask == 0x02 || mask == 0x08 || mask == 0x10 ||
                                   mask == 0x20 || mask == 0x22 || mask == 0x30 || mask == 0x41 ||
                                   mask == 0x81;
                    if (mask == LIBMPQ_COMPRESSION_LZMA)
                        expected = 1;
                }
                TEST_CHECK(libmpq__archive_compression_allowed(version, mask, policy) == expected);
            }
        }
    }
    TEST_CHECK(libmpq__archive_compression_allowed(4, 0, 0) == 0);
    TEST_CHECK(libmpq__archive_compression_allowed(UINT32_MAX, 0, 0) == 0);
    TEST_CHECK(libmpq__archive_compression_allowed(1, UINT32_MAX, 0) == 0);
    TEST_CHECK(libmpq__archive_compression_allowed(1, 0, -1) == 0);
    TEST_CHECK(libmpq__archive_compression_allowed(1, 0, 2) == 0);
    return 0;
}

/* Writer flags select policy; normal readers reopen both policies identically. */
static int
test_policy_writer(uint32_t version, libmpq_compression_policy_t policy, uint32_t storage_flags)
{
    static const uint32_t masks[] = { 0x01, 0x02,  0x08, 0x10, 0x03, 0x0a, 0x12,
                                      0x13, 0x100, 0x20, 0x22, 0x30, 0x21, 0x28,
                                      0x32, 0x60,  0xa0, 0x61, 0xa1, 0x04, 0x120 };
    mpq_archive_s *archive = NULL;
    mpq_archive_create_options_s create = { version, 32, 4096, 0, 0 };
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, 0, 0, 0, 0 };
    uint8_t input[8192];
    uint8_t *output = NULL;
    size_t size;
    size_t i;
    uint32_t number;
    libmpq__off_t packed_size;
    char path[128];
    char name[32];
    int32_t result;

    if (policy == LIBMPQ_COMPRESSION_POLICY_EXTENDED)
        create.flags = LIBMPQ_ARCHIVE_CREATE_COMPRESSION_EXTENDED;
    if (storage_flags & LIBMPQ_FILE_FLAG_SINGLE)
        create.sector_size = 16384;
    options.flags |= storage_flags;
    test_sparse_payload(input, sizeof(input));
    TEST_CHECK(test_temp_path(path, sizeof(path), "compression-policy") == 0);
    TEST_CHECK(libmpq__archive_create(&archive, path, &create) == 0);
    for (i = 0; i < sizeof(masks) / sizeof(masks[0]); ++i) {
        TEST_CHECK(snprintf(name, sizeof(name), "method-%u", masks[i]) > 0);
        options.compression_first = masks[i];
        options.compression_next = LIBMPQ_COMPRESSION_ZLIB;
        if (!libmpq__archive_compression_allowed(version, masks[i], policy) ||
            ((storage_flags & LIBMPQ_FILE_FLAG_SINGLE) && (masks[i] & 0xc0u))) {
            TEST_CHECK(
                libmpq__archive_add_data(archive, name, input, sizeof(input), &options) ==
                LIBMPQ_ERROR_FORMAT
            );
            options.compression_first = LIBMPQ_COMPRESSION_ZLIB;
            options.compression_next = masks[i];
            TEST_CHECK(
                libmpq__archive_add_data(archive, name, input, sizeof(input), &options) ==
                LIBMPQ_ERROR_FORMAT
            );
        } else {
            options.compression_next = masks[i];
            TEST_CHECK(
                libmpq__archive_add_data(archive, name, input, sizeof(input), &options) == 0
            );
        }
    }
    result = libmpq__archive_close(archive);
    archive = NULL;
    TEST_CHECK(result == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    for (i = 0; i < sizeof(masks) / sizeof(masks[0]); ++i) {
        mpq_stream_s *stream = NULL;
        libmpq__off_t transferred;
        if (!libmpq__archive_compression_allowed(version, masks[i], policy) ||
            ((storage_flags & LIBMPQ_FILE_FLAG_SINGLE) && (masks[i] & 0xc0u)))
            continue;
        TEST_CHECK(snprintf(name, sizeof(name), "method-%u", masks[i]) > 0);
        TEST_CHECK(libmpq__file_number(archive, name, &number) == 0);
        TEST_CHECK(libmpq__file_size_packed(archive, number, &packed_size) == 0);
        TEST_CHECK(packed_size < (libmpq__off_t)sizeof(input));
        TEST_CHECK(libmpq__stream_open_name(archive, name, &stream) == 0);
        output = malloc(sizeof(input));
        TEST_CHECK(output != NULL);
        result = libmpq__stream_read(stream, output, sizeof(input), &transferred);
        if (result != 0)
            fprintf(
                stderr, "codec read: version=%u policy=%d flags=%x mask=%x error=%d\n", version,
                policy, storage_flags, masks[i], result
            );
        TEST_CHECK(result == 0);
        size = (size_t)transferred;
        TEST_CHECK(size == sizeof(input) && memcmp(output, input, size) == 0);
        TEST_CHECK(libmpq__stream_close(stream) == 0);
        if (version == LIBMPQ_ARCHIVE_VERSION_4) {
            uint32_t mismatches = UINT32_MAX;
            TEST_CHECK(
                libmpq__file_verify(archive, number, LIBMPQ_VERIFY_RAW_MD5, &mismatches) == 0
            );
            TEST_CHECK(mismatches == 0);
        }
        free(output);
        output = NULL;
    }
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    remove(path);
    return 0;
}

/* Compare v2/v3/v4 codec output and fallback at sector-size boundaries. */
static int
test_modern_sector_semantics(void)
{
    static const uint32_t masks[] = { 0,    0x01, 0x02, 0x08, 0x10,  0x20, 0x22,
                                      0x30, 0x03, 0x0a, 0x12, 0x100, 0x41, 0x81 };
    static const size_t lengths[] = { 0, 1, 31, 511, 512, 513, 4096 };
    uint8_t input[4096];
    uint8_t decoded[4096];
    unsigned int pattern;
    size_t m;
    size_t n;
    libmpq_compression_policy_t policy;
    for (pattern = 0; pattern < 2; ++pattern) {
        uint32_t state = 1;
        for (n = 0; n < sizeof(input); ++n) {
            state = state * 1664525u + 1013904223u;
            input[n] = pattern == 0 ? 0 : (uint8_t)(state >> 24);
        }
        for (policy = LIBMPQ_COMPRESSION_POLICY_STANDARD;
             policy <= LIBMPQ_COMPRESSION_POLICY_EXTENDED; ++policy) {
            for (m = 0; m < sizeof(masks) / sizeof(masks[0]); ++m) {
                int allowed =
                    libmpq__compression_allowed(LIBMPQ_ARCHIVE_VERSION_2, masks[m], policy);
                TEST_CHECK(
                    allowed ==
                    libmpq__compression_allowed(LIBMPQ_ARCHIVE_VERSION_3, masks[m], policy)
                );
                TEST_CHECK(
                    allowed ==
                    libmpq__compression_allowed(LIBMPQ_ARCHIVE_VERSION_4, masks[m], policy)
                );
                for (n = 0; n < sizeof(lengths) / sizeof(lengths[0]); ++n) {
                    uint8_t *packed[3] = { NULL, NULL, NULL };
                    uint8_t emitted[3] = { 0, 0, 0 };
                    size_t sizes[3] = { 0, 0, 0 };
                    unsigned int v;
                    for (v = 0; v < 3; ++v) {
                        uint32_t version = LIBMPQ_ARCHIVE_VERSION_2 + v;
                        int32_t result = libmpq__compression_encode_sector(
                            input, lengths[n], masks[m], version, policy, &packed[v], &sizes[v],
                            &emitted[v]
                        );
                        TEST_CHECK(result == (allowed ? 0 : LIBMPQ_ERROR_FORMAT));
                        if (!allowed)
                            continue;
                        if (masks[m] == LIBMPQ_COMPRESSION_LZMA && emitted[v] != 0)
                            TEST_CHECK(emitted[v] == 0x12);
                        else
                            TEST_CHECK(libmpq__compression_allowed(version, emitted[v], policy));
                        if (emitted[v] == 0) {
                            TEST_CHECK(sizes[v] == lengths[n]);
                            TEST_CHECK(memcmp(packed[v], input, lengths[n]) == 0);
                        } else {
                            TEST_CHECK(sizes[v] < lengths[n] && packed[v][0] == emitted[v]);
                            TEST_CHECK(
                                libmpq__compression_decompress_multi(
                                    packed[v], (uint32_t)sizes[v], decoded, (uint32_t)lengths[n],
                                    version
                                ) == (int32_t)lengths[n]
                            );
                            if ((masks[m] & 0xc0u) == 0)
                                TEST_CHECK(memcmp(decoded, input, lengths[n]) == 0);
                        }
                    }
                    if (allowed) {
                        TEST_CHECK(emitted[0] == emitted[1] && sizes[0] == sizes[1]);
                        TEST_CHECK(memcmp(packed[0], packed[1], sizes[0]) == 0);
                        TEST_CHECK(emitted[0] == emitted[2] && sizes[0] == sizes[2]);
                        TEST_CHECK(memcmp(packed[0], packed[2], sizes[0]) == 0);
                    }
                    free(packed[0]);
                    free(packed[1]);
                    free(packed[2]);
                }
            }
        }
    }
    return 0;
}

/* Create one compressed entry and verify its complete round trip. */
static int
test_round_trip(
    const char *path, const char *name, const uint8_t *payload, size_t size, uint32_t compression
)
{
    mpq_archive_s *archive = NULL;
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, compression, compression, 0, 0 };
    uint8_t *output = NULL;
    size_t output_size;
    uint32_t number;

    TEST_CHECK(test_add_archive(&archive, path, 0, 0) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, name, payload, size, &options) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, name, &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == size && memcmp(output, payload, size) == 0);
    free(output);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}

/* Check the actual Huffman stage, including its raw fallback. */
static int
test_huffman_stage(size_t size, uint8_t value, uint8_t expected_mask, size_t expected_size)
{
    uint8_t input[4096];
    uint8_t decoded[4096];
    uint8_t *packed = NULL;
    size_t packed_size = 0;
    uint8_t emitted = 0;
    size_t i;

    TEST_CHECK(size <= sizeof(input));
    for (i = 0; i < size; i++) {
        if (value == 0xff)
            input[i] = (uint8_t)i;
        else if (value == 0xfe)
            input[i] = (i & 1u) ? 0x55 : 0xaa;
        else if (value == 0xfd)
            input[i] = (uint8_t)"JUNK..."[i % 7u];
        else
            input[i] = value;
    }
    TEST_CHECK(
        libmpq__compression_encode_sector(
            input, size, LIBMPQ_COMPRESSION_HUFFMAN, LIBMPQ_ARCHIVE_VERSION_1,
            LIBMPQ_COMPRESSION_POLICY_STANDARD, &packed, &packed_size, &emitted
        ) == 0
    );
    TEST_CHECK(emitted == expected_mask && packed_size == expected_size);
    if (emitted == 0)
        TEST_CHECK(memcmp(packed, input, size) == 0);
    else {
        TEST_CHECK(packed[0] == LIBMPQ_COMPRESSION_HUFFMAN);
        TEST_CHECK(
            libmpq__compression_decompress_multi(
                packed, (uint32_t)packed_size, decoded, (uint32_t)size, LIBMPQ_ARCHIVE_VERSION_1
            ) == (int32_t)size
        );
        TEST_CHECK(memcmp(decoded, input, size) == 0);
    }
    free(packed);
    return 0;
}

/* Accepted public writer options must store and read real Huffman sectors. */
static int
test_huffman_archive(uint32_t version, libmpq_compression_policy_t policy, size_t size, int varied)
{
    char path[128];
    uint8_t input[8192];
    uint8_t *output = NULL;
    size_t output_size;
    uint32_t number;
    uint32_t blocks;
    uint32_t block;
    uint32_t method;
    libmpq__off_t unpacked;
    libmpq__off_t packed;
    libmpq__off_t offset;
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    mpq_archive_s *archive = NULL;
    mpq_archive_create_options_s create = { version, 16, 4096, 0, 0 };
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_HUFFMAN,
                                   LIBMPQ_COMPRESSION_HUFFMAN, 0, 0 };
    size_t i;

    TEST_CHECK(size <= sizeof(input));
    TEST_CHECK(test_temp_path(path, sizeof(path), "huffman-tail") == 0);
    for (i = 0; i < size; i++)
        input[i] = varied ? (uint8_t)i : 0x53;
    if (policy == LIBMPQ_COMPRESSION_POLICY_EXTENDED)
        create.flags = LIBMPQ_ARCHIVE_CREATE_COMPRESSION_EXTENDED;
    TEST_CHECK(libmpq__archive_create(&archive, path, &create) == 0);
    if (version >= LIBMPQ_ARCHIVE_VERSION_2 && policy == LIBMPQ_COMPRESSION_POLICY_STANDARD) {
        TEST_CHECK(
            libmpq__archive_add_data(archive, "short.bin", input, size, &options) ==
            LIBMPQ_ERROR_FORMAT
        );
        TEST_CHECK(libmpq__archive_close(archive) == 0);
        remove(path);
        return 0;
    }
    TEST_CHECK(libmpq__archive_add_data(archive, "short.bin", input, size, &options) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "short.bin", &number) == 0);
    TEST_CHECK(
        libmpq__file_size_unpacked(archive, number, &unpacked) == 0 &&
        unpacked == (libmpq__off_t)size
    );
    TEST_CHECK(
        libmpq__file_blocks(archive, number, &blocks) == 0 && blocks == (size + 4095u) / 4096u
    );
    if (size == 16) {
        static const uint8_t stored[] = { 0x01, 0x00, 0x98, 0x12, 0xe8, 0x3f, 0x4c };
        TEST_CHECK(libmpq__file_offset(archive, number, &offset) == 0);
        TEST_CHECK(test_read_path(path, &raw, &raw_size) == 0);
        TEST_CHECK(offset >= 0 && (uint64_t)offset + 15u <= raw_size);
        TEST_CHECK(raw[offset] == 8 && raw[offset + 4] == 15);
        TEST_CHECK(memcmp(raw + offset + 8, stored, sizeof(stored)) == 0);
        free(raw);
    }
    for (block = 0; block < blocks; block++) {
        TEST_CHECK(libmpq__block_compression(archive, number, block, &method) == 0);
        TEST_CHECK(method == (varied ? 0u : LIBMPQ_COMPRESSION_HUFFMAN));
        TEST_CHECK(libmpq__block_size_packed(archive, number, block, &packed) == 0);
        if (size == 16)
            TEST_CHECK(packed == 7);
    }
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == size && memcmp(output, input, size) == 0);
    free(output);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    remove(path);
    return 0;
}

/* A complete archive sector must contain a valid Huffman end marker. */
static int
test_huffman_archive_end_marker(void)
{
    static const uint8_t stored[] = { 0x01, 0x00, 0x98, 0x12, 0xe8, 0x3f, 0x4c };
    char path[128];
    uint8_t input[16];
    uint8_t output[17];
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    libmpq__off_t offset;
    libmpq__off_t transferred = 0;
    uint32_t number;
    FILE *file;
    mpq_archive_s *archive = NULL;
    mpq_archive_create_options_s create = { LIBMPQ_ARCHIVE_VERSION_1, 16, 4096, 0, 0 };
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_HUFFMAN,
                                   LIBMPQ_COMPRESSION_HUFFMAN, 0, 0 };

    memset(input, 0x53, sizeof(input));
    TEST_CHECK(test_temp_path(path, sizeof(path), "huffman-end") == 0);
    TEST_CHECK(libmpq__archive_create(&archive, path, &create) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "short.bin", input, sizeof(input), &options) == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "short.bin", &number) == 0);
    TEST_CHECK(libmpq__file_offset(archive, number, &offset) == 0);
    TEST_CHECK(test_read_path(path, &raw, &raw_size) == 0);
    TEST_CHECK(offset >= 0 && (uint64_t)offset + 15u <= raw_size);
    TEST_CHECK(memcmp(raw + offset + 8, stored, sizeof(stored)) == 0);
    free(raw);
    TEST_CHECK(libmpq__archive_close(archive) == 0);

    file = fopen(path, "r+b");
    TEST_CHECK(file != NULL);
    TEST_CHECK(fseek(file, (long)(offset + 14), SEEK_SET) == 0);
    TEST_CHECK(fputc(0xcc, file) == 0xcc);
    TEST_CHECK(fclose(file) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "short.bin", &number) == 0);
    memset(output, 0xa5, sizeof(output));
    TEST_CHECK(libmpq__file_read(archive, number, output, 16, &transferred) == LIBMPQ_ERROR_UNPACK);
    TEST_CHECK(transferred == 0);
    TEST_CHECK(output[16] == 0xa5);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    remove(path);
    return 0;
}

/* Pure size checks cover unallocatable boundaries without claiming giant buffers. */
static int
test_candidate_bounds(void)
{
    const size_t sizes[] = {
        0,       1, 7, 4097, 9001, 16777216, INT32_MAX, (size_t)UINT32_MAX / 2, (size_t)UINT32_MAX,
        SIZE_MAX
    };
    const uint32_t masks[] = { LIBMPQ_COMPRESSION_SPARSE, LIBMPQ_COMPRESSION_HUFFMAN,
                               LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_BZIP2,
                               LIBMPQ_COMPRESSION_PKZIP };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        for (size_t j = 0; j < sizeof(masks) / sizeof(masks[0]); j++) {
            uint64_t n = sizes[i];
            uint64_t wanted = n;
            int32_t status = 0;
            if (n > UINT32_MAX)
                status = LIBMPQ_ERROR_SIZE;
            else if (masks[j] == LIBMPQ_COMPRESSION_SPARSE) {
                if (n < 7)
                    status = LIBMPQ_ERROR_UNPACK;
                else
                    wanted = n - 2;
            } else if (masks[j] == LIBMPQ_COMPRESSION_HUFFMAN) {
                wanted = 2 * n + 64;
                if (wanted > SIZE_MAX || wanted > UINT32_MAX)
                    status = LIBMPQ_ERROR_SIZE;
            } else {
                wanted = n + n / 100 + 1024;
                if (wanted > SIZE_MAX || ((masks[j] == LIBMPQ_COMPRESSION_ZLIB ||
                                           masks[j] == LIBMPQ_COMPRESSION_BZIP2) &&
                                          wanted > UINT32_MAX))
                    status = LIBMPQ_ERROR_SIZE;
            }
            size_t actual = 123;
            TEST_CHECK(libmpq__compression_candidate_size(sizes[i], masks[j], &actual) == status);
            TEST_CHECK(actual == (status == 0 ? (size_t)wanted : 0));
        }
    }
    size_t actual;
    TEST_CHECK(libmpq__compression_candidate_size(1, 0, &actual) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(
        libmpq__compression_candidate_size(1, LIBMPQ_COMPRESSION_ZLIB, NULL) == LIBMPQ_ERROR_FORMAT
    );
    uint32_t bound = (UINT32_MAX - 64u) / 2;
    TEST_CHECK(
        libmpq__compression_candidate_size(bound, LIBMPQ_COMPRESSION_HUFFMAN, &actual) == 0 &&
        actual == (size_t)bound * 2 + 64
    );
    TEST_CHECK(
        libmpq__compression_candidate_size(
            (size_t)bound + 1, LIBMPQ_COMPRESSION_HUFFMAN, &actual
        ) == LIBMPQ_ERROR_SIZE
    );
    return 0;
}

/* Exercise allowed compression selections and rejected codec masks. */
int
main(void)
{
    char path[128];
    uint8_t data[20000];
    mpq_archive_s *archive = NULL;
    mpq_file_options_s invalid = { LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE, 0, 0, 0,
                                   0 };

    TEST_CHECK(test_temp_path(path, sizeof(path), "compression") == 0);
    TEST_CHECK(test_candidate_bounds() == 0);
    TEST_CHECK(test_block_result_range() == 0);
    TEST_CHECK(test_zlib_status_and_capacity() == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_ZLIB, 0) == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_ZLIB, 31) == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_ZLIB, 65536) == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_ZLIB, 16384) == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_BZIP2, 0) == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_BZIP2, 31) == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_BZIP2, 65536) == 0);
    TEST_CHECK(test_incremental_framed(LIBMPQ_COMPRESSION_BZIP2, 16384) == 0);
    TEST_CHECK(test_incremental_native() == 0);
    TEST_CHECK(test_incremental_huffman_empty() == 0);
    TEST_CHECK(test_incremental_compound() == 0);
    TEST_CHECK(test_incremental_compound_policy() == 0);
    TEST_CHECK(test_incremental_compound_failures() == 0);
    TEST_CHECK(test_incremental_compound_large() == 0);
    TEST_CHECK(test_pkware_output_capacity() == 0);
    TEST_CHECK(test_policies() == 0);
    TEST_CHECK(test_modern_sector_semantics() == 0);
    TEST_CHECK(test_huffman_stage(16, 0x53, LIBMPQ_COMPRESSION_HUFFMAN, 7) == 0);
    TEST_CHECK(test_huffman_stage(4096, 0x53, LIBMPQ_COMPRESSION_HUFFMAN, 517) == 0);
    TEST_CHECK(test_huffman_stage(764, 0x00, LIBMPQ_COMPRESSION_HUFFMAN, 98) == 0);
    TEST_CHECK(test_huffman_stage(4096, 0xfe, LIBMPQ_COMPRESSION_HUFFMAN, 776) == 0);
    TEST_CHECK(test_huffman_stage(4096, 0xfd, LIBMPQ_COMPRESSION_HUFFMAN, 1186) == 0);
    TEST_CHECK(test_huffman_stage(4096, 0xff, 0, 4096) == 0);
    TEST_CHECK(test_huffman_archive_end_marker() == 0);
    for (uint32_t version = LIBMPQ_ARCHIVE_VERSION_1; version <= LIBMPQ_ARCHIVE_VERSION_4;
         version++) {
        TEST_CHECK(test_huffman_archive(version, LIBMPQ_COMPRESSION_POLICY_STANDARD, 16, 0) == 0);
        TEST_CHECK(test_huffman_archive(version, LIBMPQ_COMPRESSION_POLICY_EXTENDED, 16, 0) == 0);
    }
    TEST_CHECK(
        test_huffman_archive(
            LIBMPQ_ARCHIVE_VERSION_1, LIBMPQ_COMPRESSION_POLICY_STANDARD, 4096, 0
        ) == 0
    );
    TEST_CHECK(
        test_huffman_archive(
            LIBMPQ_ARCHIVE_VERSION_1, LIBMPQ_COMPRESSION_POLICY_STANDARD, 4096 + 764, 0
        ) == 0
    );
    TEST_CHECK(
        test_huffman_archive(
            LIBMPQ_ARCHIVE_VERSION_1, LIBMPQ_COMPRESSION_POLICY_STANDARD, 8192, 0
        ) == 0
    );
    TEST_CHECK(
        test_huffman_archive(
            LIBMPQ_ARCHIVE_VERSION_1, LIBMPQ_COMPRESSION_POLICY_STANDARD, 4096, 1
        ) == 0
    );
    TEST_CHECK(
        test_policy_writer(LIBMPQ_ARCHIVE_VERSION_1, LIBMPQ_COMPRESSION_POLICY_STANDARD, 0) == 0
    );
    TEST_CHECK(
        test_policy_writer(LIBMPQ_ARCHIVE_VERSION_1, LIBMPQ_COMPRESSION_POLICY_EXTENDED, 0) == 0
    );
    TEST_CHECK(
        test_policy_writer(LIBMPQ_ARCHIVE_VERSION_2, LIBMPQ_COMPRESSION_POLICY_STANDARD, 0) == 0
    );
    TEST_CHECK(
        test_policy_writer(LIBMPQ_ARCHIVE_VERSION_2, LIBMPQ_COMPRESSION_POLICY_EXTENDED, 0) == 0
    );
    TEST_CHECK(
        test_policy_writer(LIBMPQ_ARCHIVE_VERSION_3, LIBMPQ_COMPRESSION_POLICY_STANDARD, 0) == 0
    );
    TEST_CHECK(
        test_policy_writer(LIBMPQ_ARCHIVE_VERSION_3, LIBMPQ_COMPRESSION_POLICY_EXTENDED, 0) == 0
    );
    for (uint32_t version = LIBMPQ_ARCHIVE_VERSION_1; version <= LIBMPQ_ARCHIVE_VERSION_4;
         ++version) {
        for (libmpq_compression_policy_t policy = LIBMPQ_COMPRESSION_POLICY_STANDARD;
             policy <= LIBMPQ_COMPRESSION_POLICY_EXTENDED; ++policy) {
            TEST_CHECK(test_policy_writer(version, policy, LIBMPQ_FILE_FLAG_ENCRYPTED) == 0);
            TEST_CHECK(
                test_policy_writer(
                    version, policy, LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY
                ) == 0
            );
            TEST_CHECK(test_policy_writer(version, policy, LIBMPQ_FILE_FLAG_SINGLE) == 0);
            TEST_CHECK(
                test_policy_writer(
                    version, policy, LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_ENCRYPTED
                ) == 0
            );
        }
    }
    memset(data, 'C', sizeof(data));
    TEST_CHECK(test_round_trip(path, "zlib", data, sizeof(data), LIBMPQ_COMPRESSION_ZLIB) == 0);
    remove(path);
    TEST_CHECK(test_round_trip(path, "bzip2", data, sizeof(data), LIBMPQ_COMPRESSION_BZIP2) == 0);
    remove(path);
    TEST_CHECK(test_add_archive(&archive, path, 0, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "invalid", data, sizeof(data), &invalid) ==
        LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    remove(path);
    return 0;
}
