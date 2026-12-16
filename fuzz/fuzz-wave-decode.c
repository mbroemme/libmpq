/*
 *  fuzz-wave-decode.c -- Focused bounded target for MPQ ADPCM WAVE decoding.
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

#include <stdint.h>
#include <stdlib.h>

#define LIBMPQ_FUZZ_WAVE_FRAME_SIZE 3U
#define LIBMPQ_FUZZ_WAVE_MAX_OUTPUT 65536U

/* Decode a mono or stereo framed ADPCM payload with a bounded output buffer. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint32_t output_size;
    uint8_t *output;
    int64_t result;

    if (size < LIBMPQ_FUZZ_WAVE_FRAME_SIZE || size - LIBMPQ_FUZZ_WAVE_FRAME_SIZE > UINT32_MAX) {
        return 0;
    }

    output_size = (data[0] & 2U) != 0U ? 0U : 1U + (uint32_t)data[1] + ((uint32_t)data[2] << 8);
    if (output_size > LIBMPQ_FUZZ_WAVE_MAX_OUTPUT) {
        return 0;
    }

    output = malloc((size_t)output_size + 2U);
    if (output == NULL) {
        return 0;
    }

    output[0] = 0xa5;
    output[output_size + 1U] = 0xa5;
    if ((data[0] & 1U) == 0U) {
        result = libmpq__compression_decompress_wave_mono(
            (uint8_t *)(data + LIBMPQ_FUZZ_WAVE_FRAME_SIZE),
            (uint32_t)(size - LIBMPQ_FUZZ_WAVE_FRAME_SIZE), output + 1, output_size
        );
    } else {
        result = libmpq__compression_decompress_wave_stereo(
            (uint8_t *)(data + LIBMPQ_FUZZ_WAVE_FRAME_SIZE),
            (uint32_t)(size - LIBMPQ_FUZZ_WAVE_FRAME_SIZE), output + 1, output_size
        );
    }

    if (output[0] != 0xa5 || output[output_size + 1U] != 0xa5 ||
        (result >= 0 && ((uint64_t)result > output_size || (result & 1) != 0)))
        abort();
    free(output);
    return 0;
}
