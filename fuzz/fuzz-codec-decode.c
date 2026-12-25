/*
 *  fuzz-codec-decode.c -- Focused bounded decoder target for one MPQ codec.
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

#include "mpq-compression.h"

#include <libmpq/mpq.h>

#include <stdint.h>
#include <stdlib.h>

#define LIBMPQ_FUZZ_CODEC_FRAME_SIZE 2U
#define LIBMPQ_FUZZ_CODEC_MAX_OUTPUT 65536U

#ifndef LIBMPQ_FUZZ_CODEC
#error "LIBMPQ_FUZZ_CODEC must select one focused decoder"
#endif

/* Decode one codec-specific framed payload with a bounded output allocation. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint32_t output_size;
    uint8_t *output;
    int64_t result;

    if (size < LIBMPQ_FUZZ_CODEC_FRAME_SIZE || size - LIBMPQ_FUZZ_CODEC_FRAME_SIZE > UINT32_MAX) {
        return 0;
    }

    output_size = 1U + (uint32_t)data[0] + ((uint32_t)data[1] << 8);
    if (output_size > LIBMPQ_FUZZ_CODEC_MAX_OUTPUT) {
        return 0;
    }

    output = malloc((size_t)output_size + 2U);
    if (output == NULL) {
        return 0;
    }

    output[0] = 0xa5;
    output[output_size + 1U] = 0xa5;

#if LIBMPQ_FUZZ_CODEC == LIBMPQ_COMPRESSION_PKZIP
    result = libmpq__compression_decompress_pkzip(
        (uint8_t *)(data + LIBMPQ_FUZZ_CODEC_FRAME_SIZE),
        (uint32_t)(size - LIBMPQ_FUZZ_CODEC_FRAME_SIZE), output + 1, output_size
    );
#elif LIBMPQ_FUZZ_CODEC == LIBMPQ_COMPRESSION_HUFFMAN
    result = libmpq__compression_decompress_huffman(
        (uint8_t *)(data + LIBMPQ_FUZZ_CODEC_FRAME_SIZE),
        (uint32_t)(size - LIBMPQ_FUZZ_CODEC_FRAME_SIZE), output + 1, output_size
    );
#elif LIBMPQ_FUZZ_CODEC == LIBMPQ_COMPRESSION_ZLIB
    result = libmpq__compression_decompress_zlib(
        (uint8_t *)(data + LIBMPQ_FUZZ_CODEC_FRAME_SIZE),
        (uint32_t)(size - LIBMPQ_FUZZ_CODEC_FRAME_SIZE), output + 1, output_size
    );
#elif LIBMPQ_FUZZ_CODEC == LIBMPQ_COMPRESSION_BZIP2
    result = libmpq__compression_decompress_bzip2(
        (uint8_t *)(data + LIBMPQ_FUZZ_CODEC_FRAME_SIZE),
        (uint32_t)(size - LIBMPQ_FUZZ_CODEC_FRAME_SIZE), output + 1, output_size
    );
#elif LIBMPQ_FUZZ_CODEC == LIBMPQ_COMPRESSION_SPARSE
    result = libmpq__compression_decompress_sparse(
        (uint8_t *)(data + LIBMPQ_FUZZ_CODEC_FRAME_SIZE),
        (uint32_t)(size - LIBMPQ_FUZZ_CODEC_FRAME_SIZE), output + 1, output_size
    );
#elif LIBMPQ_FUZZ_CODEC == LIBMPQ_COMPRESSION_LZMA
    result = libmpq__compression_decompress_multi(
        (uint8_t *)(data + LIBMPQ_FUZZ_CODEC_FRAME_SIZE),
        (uint32_t)(size - LIBMPQ_FUZZ_CODEC_FRAME_SIZE), output + 1, output_size,
        LIBMPQ_ARCHIVE_VERSION_2
    );
#else
#error "Unsupported focused codec"
#endif

    if (output[0] != 0xa5 || output[output_size + 1U] != 0xa5 ||
        (result >= 0 && (uint64_t)result > output_size))
        abort();
    free(output);
    return 0;
}
