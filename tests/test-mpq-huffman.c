/*
 *  test-mpq-huffman.c -- libmpq regression tests.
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

/* Exercise extraction of the checked-in adaptive-Huffman fixture payload. */
#include "test-mpq-helper.h"

#include "../src/mpq-huffman.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Decode a fully backed payload with sentinels around the requested output. */
static int
test_decode_vector_with_tree(
    const char *name, const uint8_t *input, size_t input_size, uint32_t capacity,
    int32_t expected_result, const uint8_t *expected, size_t expected_size,
    struct huffman_tree_s *tree
)
{
    struct huffman_input_stream_s stream = { 0 };
    int64_t (*decode)(
        struct huffman_tree_s *, struct huffman_input_stream_s *, uint8_t *, uint32_t
    ) = libmpq__huffman_decode;
    uint8_t output[32];
    int64_t result;
    size_t i;

    TEST_CHECK(input_size >= 4 && capacity <= sizeof(output) - 4);
    TEST_CHECK(expected_size <= capacity);
    memset(output, 0xa5, sizeof(output));
    stream.bit_buf = (uint32_t)input[0] | ((uint32_t)input[1] << 8) | ((uint32_t)input[2] << 16) |
                     ((uint32_t)input[3] << 24);
    stream.bits = 32;
    stream.in_buf = input + 4;
    stream.in_end = input + input_size;
    libmpq__huffman_tree_init(tree, LIBMPQ_HUFF_DECOMPRESS);
    result = decode(tree, &stream, output + 2, capacity);
    if (result != expected_result || memcmp(output + 2, expected, expected_size) != 0) {
        fprintf(stderr, "Huffman vector failed: %s (result %" PRId64 ")\n", name, result);
        return 1;
    }
    for (i = 0; i < sizeof(output); i++) {
        if ((i < 2 || i >= 2 + expected_size) && output[i] != 0xa5) {
            fprintf(stderr, "Huffman vector overwrote sentinel: %s\n", name);
            return 1;
        }
    }
    return 0;
}

/* Run each direct vector with independent stack and heap tree storage. */
static int
test_decode_vector(
    const char *name, const uint8_t *input, size_t input_size, uint32_t capacity,
    int32_t expected_result, const uint8_t *expected, size_t expected_size
)
{
    struct huffman_tree_s stack_tree;
    struct huffman_tree_s *heap_tree;
    int result;

    TEST_CHECK(
        test_decode_vector_with_tree(
            name, input, input_size, capacity, expected_result, expected, expected_size, &stack_tree
        ) == 0
    );
    heap_tree = calloc(1, sizeof(*heap_tree));
    TEST_CHECK(heap_tree != NULL);
    result = test_decode_vector_with_tree(
        name, input, input_size, capacity, expected_result, expected, expected_size, heap_tree
    );
    free(heap_tree);
    return result;
}

/* Preserve valid short tails and reject missing required symbol bits. */
static int
test_short_tails(void)
{
    static const uint8_t valid[] = { 0x00, 0x98, 0x12, 0xe8, 0x3f, 0x4c };
    static const uint8_t invalid_end[] = { 0x00, 0x98, 0x12, 0xe8, 0x3f, 0xcc };
    static const uint8_t one_symbol_padded[] = { 0x00, 0x98, 0x32, 0xff };
    static const uint8_t empty[] = { 0x00, 0x04, 0x00, 0x00 };
    static const uint8_t short_escape[] = { 0x00, 0x11, 0xe0, 0x02, 0x34 };
    static const uint8_t first_bytes[] = { 0x00, 0x01, 0x02 };
    static const uint8_t type_two[] = { 0x02, 0x44, 0x22, 0x91, 0x58, 0x2e };
    static const uint8_t type_three[] = { 0x03, 0x0c, 0x06, 0x83, 0x51, 0x39 };
    static const uint8_t reference[][5] = {
        { 0x01, 0xde, 0x62, 0x04 },       { 0x02, 0xc4, 0x72, 0x01 },
        { 0x03, 0x8c, 0xca, 0x01 },       { 0x04, 0x2e, 0x53, 0xae, 0x00 },
        { 0x05, 0xcf, 0x30, 0x05, 0x5b }, { 0x06, 0x26, 0x53, 0xb6, 0x00 },
        { 0x07, 0xa5, 0x4c, 0x75, 0x0a }, { 0x08, 0xf9, 0x51, 0x05 }
    };
    uint8_t repeated[16];
    size_t i;

    memset(repeated, 0x53, sizeof(repeated));
    TEST_CHECK(test_decode_vector("zero capacity", valid, sizeof(valid), 0, 0, repeated, 0) == 0);
    TEST_CHECK(
        test_decode_vector(
            "excess output", valid, sizeof(valid), 8, LIBMPQ_ERROR_UNPACK, repeated, 8
        ) == 0
    );
    TEST_CHECK(
        test_decode_vector("exact capacity", valid, sizeof(valid), 16, 16, repeated, 16) == 0
    );
    TEST_CHECK(
        test_decode_vector("early end symbol", valid, sizeof(valid), 20, 16, repeated, 16) == 0
    );
    TEST_CHECK(
        test_decode_vector("missing end symbol", valid, 5, 12, LIBMPQ_ERROR_UNPACK, repeated, 12) ==
        0
    );
    TEST_CHECK(
        test_decode_vector(
            "invalid end symbol", invalid_end, sizeof(invalid_end), 16, LIBMPQ_ERROR_UNPACK,
            repeated, 16
        ) == 0
    );
    TEST_CHECK(
        test_decode_vector(
            "unused padding", one_symbol_padded, sizeof(one_symbol_padded), 2, 1, repeated, 1
        ) == 0
    );
    TEST_CHECK(test_decode_vector("empty stream", empty, sizeof(empty), 1, 0, repeated, 0) == 0);
    TEST_CHECK(
        test_decode_vector("missing symbol bits", valid, 4, 16, LIBMPQ_ERROR_UNPACK, repeated, 7) ==
        0
    );
    TEST_CHECK(
        test_decode_vector(
            "short tail missing bits", valid, 5, 16, LIBMPQ_ERROR_UNPACK, repeated, 12
        ) == 0
    );
    TEST_CHECK(
        test_decode_vector(
            "truncated escape literal", short_escape, sizeof(short_escape), 4, LIBMPQ_ERROR_UNPACK,
            first_bytes, sizeof(first_bytes)
        ) == 0
    );
    TEST_CHECK(test_decode_vector("type two", type_two, sizeof(type_two), 4, 4, repeated, 4) == 0);
    TEST_CHECK(
        test_decode_vector("type three", type_three, sizeof(type_three), 4, 4, repeated, 4) == 0
    );
    for (i = 1; i <= 8; i++) {
        size_t length = i == 4 || i == 5 || i == 6 || i == 7 ? 5 : 4;
        TEST_CHECK(
            test_decode_vector(
                "StormLib Huffman type", reference[i - 1], length, 1, 1, repeated, 1
            ) == 0
        );
    }
    return 0;
}

/* Verify bit lookahead and refill never read beyond a truncated stream tail. */
static int
test_truncated_input(void)
{
    const uint8_t tail[] = { 0 };
    struct huffman_input_stream_s input = { .in_buf = tail,
                                            .in_end = tail + sizeof(tail),
                                            .bits = 6 };
    struct huffman_input_stream_s truncated = { .in_buf = tail, .in_end = tail };
    struct huffman_input_stream_s invalid_type = {
        .in_buf = tail, .in_end = tail, .bit_buf = 9, .bits = 32
    };
    struct huffman_tree_s tree;
    uint8_t output;

    TEST_CHECK(libmpq__huffman_peek_seven_bits(&input) == 0);
    TEST_CHECK(input.in_buf == input.in_end && input.bits == 14 && input.failed == 0);
    input.bits = 0;
    TEST_CHECK(libmpq__huffman_read_bit(&input) == 0 && input.failed != 0);

    libmpq__huffman_tree_init(&tree, LIBMPQ_HUFF_DECOMPRESS);
    TEST_CHECK(libmpq__huffman_decode(&tree, &truncated, &output, 1) == LIBMPQ_ERROR_UNPACK);
    libmpq__huffman_tree_init(&tree, LIBMPQ_HUFF_DECOMPRESS);
    TEST_CHECK(libmpq__huffman_decode(&tree, &invalid_type, &output, 1) == LIBMPQ_ERROR_UNPACK);
    return 0;
}

/* Reject an invalid fixed-pool cursor before indexing the node array. */
static int
test_invalid_pool_cursor(void)
{
    struct huffman_tree_s tree;

    libmpq__huffman_tree_init(&tree, LIBMPQ_HUFF_DECOMPRESS);
    tree.items = UINT32_MAX;
    TEST_CHECK(libmpq__huffman_acquire_item(&tree) == NULL);
    return 0;
}

/* Preserve the deterministic encoded stream with either tree allocation. */
static int
test_encode_allocations(void)
{
    static const uint8_t expected[] = { 0x00, 0x98, 0x12, 0xe8, 0x3f, 0x4c };
    struct huffman_tree_s stack_tree;
    struct huffman_tree_s *heap_tree;
    struct huffman_output_stream_s stream;
    uint8_t input[16];
    uint8_t stack_output[32];
    uint8_t heap_output[32];
    int32_t stack_result;
    int32_t heap_result;

    memset(input, 0x53, sizeof(input));
    stream.out_buf = stack_output;
    stream.capacity = sizeof(stack_output);
    stack_result = libmpq__huffman_encode(&stack_tree, &stream, input, sizeof(input));
    heap_tree = calloc(1, sizeof(*heap_tree));
    TEST_CHECK(heap_tree != NULL);
    stream.out_buf = heap_output;
    heap_result = libmpq__huffman_encode(heap_tree, &stream, input, sizeof(input));
    free(heap_tree);
    TEST_CHECK(stack_result == (int32_t)sizeof(expected));
    TEST_CHECK(heap_result == stack_result);
    TEST_CHECK(memcmp(stack_output, expected, sizeof(expected)) == 0);
    TEST_CHECK(memcmp(heap_output, expected, sizeof(expected)) == 0);
    return 0;
}

/* Refuse malformed streams that exhaust the fixed adaptive-tree node pool. */
static int
test_exhausted_item_pool(void)
{
    struct huffman_tree_s tree;

    libmpq__huffman_tree_init(&tree, LIBMPQ_HUFF_DECOMPRESS);
    tree.items = sizeof(tree.node_pool) / sizeof(tree.node_pool[0]);
    TEST_CHECK(libmpq__huffman_acquire_item(&tree) == NULL);
    return 0;
}

/* Resolve and hash the Huffman-compressed fixture entry. */
int
main(void)
{
    char path[512];
    mpq_archive_s *archive = NULL;
    uint8_t *data = NULL;
    size_t size;
    char hash[65];
    uint32_t number;

    TEST_CHECK(test_truncated_input() == 0);
    TEST_CHECK(test_short_tails() == 0);
    TEST_CHECK(test_encode_allocations() == 0);
    TEST_CHECK(test_invalid_pool_cursor() == 0);
    TEST_CHECK(test_exhausted_item_pool() == 0);
    TEST_CHECK(snprintf(path, sizeof(path), "%s/mpq-v1-features.mpq", FIXTURE_DIR) > 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "huffman.txt", &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &data, &size) == 0);
    TEST_CHECK(test_sha256(data, size, hash) == 0);
    TEST_CHECK(
        strcmp(hash, "8168cb4d878fe1a16587e9a118c026b5f6be7fa660030811a442a9e7c2072ef7") == 0
    );
    free(data);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    return 0;
}
