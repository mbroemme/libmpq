/*
 *  test-mpq-wave.c -- libmpq regression tests.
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

/* Exercise RIFF/WAVE-shaped payload handling and boundary payloads. */
#include "../src/mpq-wave.h"
#include "test-mpq-helper.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Load serialized sector-table offsets independently of host byte order. */
static uint32_t
get_le32(const uint8_t *data)
{
    return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

/* Store a little-endian 16-bit value in a generated RIFF/WAVE header. */
static void
put_le16(uint8_t *data, uint16_t value)
{
    data[0] = (uint8_t)value;
    data[1] = (uint8_t)(value >> 8);
}

/* Store a little-endian 32-bit value in a generated RIFF/WAVE header. */
static void
put_le32(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)value;
    data[1] = (uint8_t)(value >> 8);
    data[2] = (uint8_t)(value >> 16);
    data[3] = (uint8_t)(value >> 24);
}

/* Generate a bounded triangular PCM waveform suitable for quality checks. */
static void
make_pcm(uint8_t *pcm, size_t samples, uint16_t channels)
{
    size_t i;
    uint16_t channel;
    for (i = 0; i < samples; ++i) {
        uint32_t phase = (uint32_t)((i * 17u) % 4096u);
        int32_t base = phase < 2048 ? (int32_t)phase - 1024 : 3072 - (int32_t)phase;
        for (channel = 0; channel < channels; ++channel) {
            int32_t sample = base * 24 + (channel ? 1800 : 0);
            put_le16(pcm + (i * channels + channel) * 2, (uint16_t)sample);
        }
    }
}

/* Construct a valid PCM16 RIFF/WAVE payload around deterministic samples. */
static uint8_t *
make_wave(size_t samples, uint16_t channels, size_t *size)
{
    static const uint8_t riff_wave_fmt[] = { 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ' };
    static const uint8_t data_tag[] = { 'd', 'a', 't', 'a' };
    uint8_t *wave;
    size_t pcm_size = samples * channels * 2;
    *size = 44 + pcm_size;
    wave = calloc(1, *size);
    if (wave == NULL)
        return NULL;
    memcpy(wave, "RIFF", 4);
    put_le32(wave + 4, (uint32_t)(*size - 8));
    memcpy(wave + 8, riff_wave_fmt, sizeof(riff_wave_fmt));
    put_le32(wave + 16, 16);
    put_le16(wave + 20, 1);
    put_le16(wave + 22, channels);
    put_le32(wave + 24, 22050);
    put_le32(wave + 28, 22050 * channels * 2);
    put_le16(wave + 32, (uint16_t)(channels * 2));
    put_le16(wave + 34, 16);
    memcpy(wave + 36, data_tag, sizeof(data_tag));
    put_le32(wave + 40, (uint32_t)pcm_size);
    make_pcm(wave + 44, samples, channels);
    return wave;
}

/* Check prefix chunk-header boundaries without buffering the PCM payload. */
static int
test_wave_prefix_boundaries(void)
{
    uint8_t wave[64];
    uint8_t shifted[64];
    uint8_t *canonical;
    libmpq_wave_info_s info;
    size_t size;

    canonical = make_wave(2, 1, &size);
    TEST_CHECK(canonical != NULL && size == 48);
    memcpy(wave, canonical, size);
    free(canonical);

    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(wave, 44, 48, &info) == 0);
    TEST_CHECK(info.channels == 1 && info.data_offset == 44 && info.data_size == 4);
    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(wave, 43, 48, &info) == LIBMPQ_ERROR_FORMAT);
    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(wave, 35, 48, &info) == LIBMPQ_ERROR_FORMAT);
    put_le32(wave + 40, 0);
    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(wave, 44, 44, &info) == 0);
    TEST_CHECK(info.data_offset == 44 && info.data_size == 0);
    put_le32(wave + 40, UINT32_MAX);
    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(wave, 44, 48, &info) == LIBMPQ_ERROR_FORMAT);

    memcpy(shifted, wave, 12);
    memcpy(shifted + 12, "JUNK", 4);
    put_le32(shifted + 16, 0);
    memcpy(shifted + 20, wave + 12, 36);
    put_le32(shifted + 48, 4);
    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(shifted, 52, 56, &info) == 0);
    TEST_CHECK(info.channels == 1 && info.data_offset == 52 && info.data_size == 4);

    put_le32(shifted + 16, 1);
    shifted[20] = 0x7f;
    shifted[21] = 0;
    memcpy(shifted + 22, wave + 12, 36);
    put_le32(shifted + 50, 4);
    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(shifted, 54, 58, &info) == 0);
    TEST_CHECK(info.channels == 1 && info.data_offset == 54 && info.data_size == 4);

    put_le32(shifted + 16, 1000);
    TEST_CHECK(libmpq__wave_probe_pcm16_prefix(shifted, 20, 2000, &info) == LIBMPQ_ERROR_FORMAT);
    return 0;
}

/* Check each PCM16 prefix validation outcome with independent expectations. */
static int
test_wave_prefix_validation(void)
{
    enum
    {
        VALID,
        BAD_RIFF,
        BAD_WAVE,
        BAD_FORMAT,
        ZERO_CHANNELS,
        THREE_CHANNELS,
        EIGHT_BITS,
        TWENTY_FOUR_BITS,
        MONO_TWO_BYTES,
        MONO_ODD_BYTES,
        STEREO,
        STEREO_TWO_BYTES,
        EMPTY_DATA,
        NO_FORMAT,
        NO_DATA,
        SHORT_FORMAT,
        SHORT_THEN_VALID,
        FIXTURE_COUNT
    };
    typedef struct
    {
        const char *name;
        uint8_t fixture;
        uint32_t prefix_size;
        uint64_t file_size;
        int32_t status;
        uint16_t channels;
        uint32_t data_offset;
        uint32_t data_size;
        uint8_t null_data;
        uint8_t null_info;
    } wave_prefix_case_s;
    const wave_prefix_case_s cases[] = {
        { "mono prefix", VALID, 44, 48, 0, 1, 44, 4, 0, 0 },
        { "mono complete", VALID, 48, 48, 0, 1, 44, 4, 0, 0 },
        { "null data", VALID, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 1, 0 },
        { "null info", VALID, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 1 },
        { "zero prefix", VALID, 0, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "short RIFF header", VALID, 11, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "RIFF header only", VALID, 12, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "file below prefix", VALID, 44, 43, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "bad RIFF", BAD_RIFF, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "bad WAVE", BAD_WAVE, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "short format", SHORT_FORMAT, 42, 46, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "short then valid format", SHORT_THEN_VALID, 66, 70, 0, 1, 66, 4, 0, 0 },
        { "missing format", NO_FORMAT, 20, 24, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "non-PCM format", BAD_FORMAT, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "zero channels", ZERO_CHANNELS, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "three channels", THREE_CHANNELS, 44, 50, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "eight-bit samples", EIGHT_BITS, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "24-bit samples", TWENTY_FOUR_BITS, 44, 48, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "missing data", NO_DATA, 36, 36, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "empty data", EMPTY_DATA, 44, 44, 0, 1, 44, 0, 0, 0 },
        { "mono two bytes", MONO_TWO_BYTES, 44, 46, 0, 1, 44, 2, 0, 0 },
        { "mono incomplete sample", MONO_ODD_BYTES, 44, 46, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 },
        { "stereo frame", STEREO, 44, 48, 0, 2, 44, 4, 0, 0 },
        { "stereo incomplete frame", STEREO_TWO_BYTES, 44, 46, LIBMPQ_ERROR_FORMAT, 0, 0, 0, 0, 0 }
    };
    uint8_t fixture[FIXTURE_COUNT][80] = { { 0 } };
    uint8_t *canonical;
    size_t wave_size;
    size_t i;

    canonical = make_wave(2, 1, &wave_size);
    TEST_CHECK(canonical != NULL && wave_size == 48);
    for (i = 0; i < FIXTURE_COUNT; ++i)
        memcpy(fixture[i], canonical, wave_size);
    free(canonical);

    fixture[BAD_RIFF][0] = 'X';
    fixture[BAD_WAVE][8] = 'X';
    put_le16(fixture[BAD_FORMAT] + 20, 3);
    put_le16(fixture[ZERO_CHANNELS] + 22, 0);
    put_le16(fixture[THREE_CHANNELS] + 22, 3);
    put_le32(fixture[THREE_CHANNELS] + 4, 42);
    put_le32(fixture[THREE_CHANNELS] + 40, 6);
    put_le16(fixture[EIGHT_BITS] + 34, 8);
    put_le16(fixture[TWENTY_FOUR_BITS] + 34, 24);
    put_le32(fixture[MONO_TWO_BYTES] + 4, 38);
    put_le32(fixture[MONO_TWO_BYTES] + 40, 2);
    put_le32(fixture[MONO_ODD_BYTES] + 4, 38);
    put_le32(fixture[MONO_ODD_BYTES] + 40, 1);
    put_le16(fixture[STEREO] + 22, 2);
    put_le32(fixture[STEREO] + 28, 32000);
    put_le16(fixture[STEREO] + 32, 4);
    memcpy(fixture[STEREO_TWO_BYTES], fixture[STEREO], wave_size);
    put_le32(fixture[STEREO_TWO_BYTES] + 4, 38);
    put_le32(fixture[STEREO_TWO_BYTES] + 40, 2);
    put_le32(fixture[EMPTY_DATA] + 4, 36);
    put_le32(fixture[EMPTY_DATA] + 40, 0);
    put_le32(fixture[NO_FORMAT] + 4, 16);
    memcpy(fixture[NO_FORMAT] + 12, fixture[VALID] + 36, 12);
    put_le32(fixture[NO_DATA] + 4, 28);
    put_le32(fixture[SHORT_FORMAT] + 4, 38);
    put_le32(fixture[SHORT_FORMAT] + 16, 14);
    memcpy(fixture[SHORT_FORMAT] + 34, fixture[VALID] + 36, 12);
    put_le32(fixture[SHORT_THEN_VALID] + 4, 62);
    memcpy(fixture[SHORT_THEN_VALID] + 12, fixture[SHORT_FORMAT] + 12, 22);
    memcpy(fixture[SHORT_THEN_VALID] + 34, fixture[VALID] + 12, 36);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const wave_prefix_case_s *item = &cases[i];
        libmpq_wave_info_s info = { 0x55aa, 0x13579bdf, 0x2468ace0 };
        int32_t status = libmpq__wave_probe_pcm16_prefix(
            item->null_data ? NULL : fixture[item->fixture], item->prefix_size, item->file_size,
            item->null_info ? NULL : &info
        );
        if (status != item->status ||
            (status == 0 &&
             (info.channels != item->channels || info.data_offset != item->data_offset ||
              info.data_size != item->data_size)) ||
            (status != 0 && !item->null_info &&
             (info.channels != 0x55aa || info.data_offset != 0x13579bdf ||
              info.data_size != 0x2468ace0))) {
            test_failure(__FILE__, __LINE__, item->name);
            return 1;
        }
    }
    return 0;
}

/* Check a fixed ADPCM stream and every byte outside its decoded output. */
static int
test_adpcm_vector(
    const char *name, uint8_t *input, size_t input_size, int32_t channels, int32_t capacity,
    int32_t expected_size, const int16_t *samples, size_t sample_count
)
{
    uint8_t output[128];
    uint8_t *pcm = output + 3;
    int32_t result;
    size_t i;

    TEST_CHECK(capacity >= 0 && (size_t)capacity <= sizeof(output) - 3);
    TEST_CHECK(expected_size == (int32_t)(sample_count * 2) && expected_size <= capacity);
    memset(output, 0xa5, sizeof(output));
    result = libmpq__wave_decompress(pcm, capacity, input, (int32_t)input_size, channels);
    if (result != expected_size)
        goto failure;
    for (i = 0; i < sample_count; i++) {
        uint16_t sample = (uint16_t)samples[i];
        if (pcm[i * 2] != (uint8_t)sample || pcm[i * 2 + 1] != (uint8_t)(sample >> 8))
            goto failure;
    }
    for (i = 0; i < sizeof(output); i++) {
        if ((i < 3 || i >= 3 + (size_t)result) && output[i] != 0xa5)
            goto failure;
    }
    return 0;

failure:
    test_failure(__FILE__, __LINE__, name);
    return 1;
}

/* Reject each invalid encoder operand without changing caller-owned outputs. */
static int
test_adpcm_encoder_boundaries(void)
{
    static const uint8_t pcm[8] = { 100, 0, 0xe8, 3, 0, 0, 0, 0 };
    static const uint8_t mono_encoded[] = { 0, 4, 100, 0 };
    static const uint8_t stereo_encoded[] = { 0, 4, 100, 0, 0xe8, 3 };
    struct
    {
        const char *name;
        uint32_t size;
        uint32_t channels;
        int null_input;
        int null_output;
        int null_size;
    } cases[] = { { "encoder null output", 2, 1, 0, 1, 0 },
                  { "encoder null size", 2, 1, 0, 0, 1 },
                  { "encoder null input", 2, 1, 1, 0, 0 },
                  { "encoder zero channels", 2, 0, 0, 0, 0 },
                  { "encoder three channels", 2, 3, 0, 0, 0 },
                  { "encoder maximum channels", 2, UINT32_MAX, 0, 0, 0 },
                  { "encoder empty mono", 0, 1, 0, 0, 0 },
                  { "encoder short mono", 1, 1, 0, 0, 0 },
                  { "encoder incomplete mono", 3, 1, 0, 0, 0 },
                  { "encoder empty stereo", 0, 2, 0, 0, 0 },
                  { "encoder short stereo", 2, 2, 0, 0, 0 },
                  { "encoder incomplete stereo", 5, 2, 0, 0, 0 },
                  { "encoder second incomplete frame", 6, 2, 0, 0, 0 } };
    uint8_t marker = 0xa5;
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t *encoded = &marker;
        uint32_t encoded_size = UINT32_C(0x13579bdf);
        int32_t result = libmpq__wave_compress(
            cases[i].null_input ? NULL : pcm, cases[i].size, cases[i].null_output ? NULL : &encoded,
            cases[i].null_size ? NULL : &encoded_size, cases[i].channels
        );
        if (result != LIBMPQ_ERROR_FORMAT || encoded != &marker ||
            encoded_size != UINT32_C(0x13579bdf) || marker != 0xa5) {
            test_failure(__FILE__, __LINE__, cases[i].name);
            return 1;
        }
    }

    for (i = 1; i <= 2; i++) {
        const uint8_t *expected = i == 1 ? mono_encoded : stereo_encoded;
        uint32_t expected_size = i == 1 ? sizeof(mono_encoded) : sizeof(stereo_encoded);
        uint8_t *encoded = NULL;
        uint32_t encoded_size = 0;
        uint8_t decoded[4] = { 0xa5, 0xa5, 0xa5, 0xa5 };
        if (libmpq__wave_compress(pcm, (uint32_t)(i * 2), &encoded, &encoded_size, (uint32_t)i) !=
                0 ||
            encoded == NULL || encoded_size != expected_size ||
            memcmp(encoded, expected, expected_size) != 0 ||
            libmpq__wave_decompress(
                decoded, (int32_t)(i * 2), encoded, (int32_t)encoded_size, (int32_t)i
            ) != (int32_t)(i * 2) ||
            memcmp(decoded, pcm, i * 2) != 0 ||
            (i == 1 && (decoded[2] != 0xa5 || decoded[3] != 0xa5))) {
            free(encoded);
            test_failure(__FILE__, __LINE__, "encoder minimum frame");
            return 1;
        }
        free(encoded);
    }
    return 0;
}

/* Verify the invalid decoder contract and preserve a real output backing. */
static int
test_adpcm_decoder_rejections(void)
{
    struct
    {
        const char *name;
        int32_t input_size;
        int32_t capacity;
        int32_t channels;
        int null_input;
        int null_output;
        uint8_t shift;
    } cases[] = { { "decoder null input", 4, 4, 1, 1, 0, 4 },
                  { "decoder null output", 4, 4, 1, 0, 1, 4 },
                  { "decoder both buffers null", 4, 4, 1, 1, 1, 4 },
                  { "decoder negative capacity", 4, -1, 1, 0, 0, 4 },
                  { "decoder zero channels", 4, 4, 0, 0, 0, 4 },
                  { "decoder negative channels", 4, 4, -1, 0, 0, 4 },
                  { "decoder three channels", 6, 4, 3, 0, 0, 4 },
                  { "decoder negative input size", -1, 4, 1, 0, 0, 4 },
                  { "decoder empty input", 0, 4, 1, 0, 0, 4 },
                  { "decoder short header", 1, 4, 1, 0, 0, 4 },
                  { "decoder no mono seed", 2, 4, 1, 0, 0, 4 },
                  { "decoder partial mono seed", 3, 4, 1, 0, 0, 4 },
                  { "decoder no second stereo seed", 4, 4, 2, 0, 0, 4 },
                  { "decoder partial second stereo seed", 5, 4, 2, 0, 0, 4 },
                  { "decoder first invalid shift", 4, 4, 1, 0, 0, 32 },
                  { "decoder extreme invalid shift", 4, 4, 1, 0, 0, 255 } };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t input[6] = { 0, 4, 100, 0, 0xe8, 3 };
        uint8_t output[12];
        size_t j;
        int32_t result;
        input[1] = cases[i].shift;
        memset(output, 0xa5, sizeof(output));
        result = libmpq__wave_decompress(
            cases[i].null_output ? NULL : output + 3, cases[i].capacity,
            cases[i].null_input ? NULL : input, cases[i].input_size, cases[i].channels
        );
        if (result != 0) {
            test_failure(__FILE__, __LINE__, cases[i].name);
            return 1;
        }
        for (j = 0; j < sizeof(output); j++) {
            if (output[j] != 0xa5) {
                test_failure(__FILE__, __LINE__, cases[i].name);
                return 1;
            }
        }
    }
    return 0;
}

/* Check seed and ordinary-delta boundaries with exact PCM and sentinels. */
static int
test_adpcm_decoder_boundaries(void)
{
    struct
    {
        const char *name;
        uint8_t input[8];
        uint8_t input_size;
        uint8_t channels;
        uint8_t capacity;
        uint8_t expected_size;
        int16_t samples[4];
        uint8_t sample_count;
    } cases[] = {
        { "mono seed zero", { 0, 4, 100, 0 }, 4, 1, 0, 0, { 0 }, 0 },
        { "mono seed one", { 0, 4, 100, 0 }, 4, 1, 1, 0, { 0 }, 0 },
        { "mono seed exact", { 0, 4, 100, 0 }, 4, 1, 2, 2, { 100 }, 1 },
        { "mono seed odd", { 0, 4, 100, 0 }, 4, 1, 3, 2, { 100 }, 1 },
        { "stereo seed zero", { 0, 4, 100, 0, 0xe8, 3 }, 6, 2, 0, 0, { 0 }, 0 },
        { "stereo seed one", { 0, 4, 100, 0, 0xe8, 3 }, 6, 2, 1, 0, { 0 }, 0 },
        { "stereo seed two", { 0, 4, 100, 0, 0xe8, 3 }, 6, 2, 2, 2, { 100 }, 1 },
        { "stereo seed three", { 0, 4, 100, 0, 0xe8, 3 }, 6, 2, 3, 2, { 100 }, 1 },
        { "stereo seed four", { 0, 4, 100, 0, 0xe8, 3 }, 6, 2, 4, 4, { 100, 1000 }, 2 },
        { "mono delta two", { 0, 4, 100, 0, 0 }, 5, 1, 2, 2, { 100 }, 1 },
        { "mono delta three", { 0, 4, 100, 0, 0 }, 5, 1, 3, 2, { 100 }, 1 },
        { "mono delta four", { 0, 4, 100, 0, 0 }, 5, 1, 4, 4, { 100, 130 }, 2 },
        { "mono delta five", { 0, 4, 100, 0, 0 }, 5, 1, 5, 4, { 100, 130 }, 2 },
        { "stereo delta four", { 0, 4, 100, 0, 0xe8, 3, 0, 0 }, 8, 2, 4, 4, { 100, 1000 }, 2 },
        { "stereo delta five", { 0, 4, 100, 0, 0xe8, 3, 0, 0 }, 8, 2, 5, 4, { 100, 1000 }, 2 },
        { "stereo delta six", { 0, 4, 100, 0, 0xe8, 3, 0, 0 }, 8, 2, 6, 6, { 100, 1000, 130 }, 3 },
        { "stereo delta seven",
          { 0, 4, 100, 0, 0xe8, 3, 0, 0 },
          8,
          2,
          7,
          6,
          { 100, 1000, 130 },
          3 },
        { "stereo delta eight",
          { 0, 4, 100, 0, 0xe8, 3, 0, 0 },
          8,
          2,
          8,
          8,
          { 100, 1000, 130, 1030 },
          4 },
        { "stereo delta nine",
          { 0, 4, 100, 0, 0xe8, 3, 0, 0 },
          8,
          2,
          9,
          8,
          { 100, 1000, 130, 1030 },
          4 },
        { "minimum shift", { 0, 0, 100, 0, 0 }, 5, 1, 4, 4, { 100, 594 }, 2 },
        { "maximum shift", { 0, 31, 100, 0, 0 }, 5, 1, 4, 4, { 100, 100 }, 2 }
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (test_adpcm_vector(
                cases[i].name, cases[i].input, cases[i].input_size, cases[i].channels,
                cases[i].capacity, cases[i].expected_size, cases[i].samples, cases[i].sample_count
            ) != 0)
            return 1;
    }
    return 0;
}

/* Exercise agreed controls and explicitly preserve historical libmpq controls. */
static int
test_adpcm_controls(void)
{
    typedef struct
    {
        const char *name;
        uint8_t input[16];
        uint8_t input_size;
        uint8_t channels;
        uint8_t capacity;
        uint8_t expected_size;
        int16_t samples[10];
        uint8_t sample_count;
    } wave_control_case_s;
    wave_control_case_s cases[] = {
        { "mono repeat", { 0, 4, 0, 0, 0x80, 0, 0 }, 7, 1, 16, 8, { 0, 0, 28, 53 }, 4 },
        { "negative repeat", { 0, 4, 0x9c, 0xff, 0x80, 0 }, 6, 1, 8, 6, { -100, -100, -72 }, 3 },
        { "stereo repeat",
          { 0, 4, 100, 0, 0xe8, 3, 0x80, 0x80, 0, 0 },
          10,
          2,
          20,
          12,
          { 100, 1000, 100, 1000, 128, 1028 },
          6 },
        { "repeat capacity", { 0, 4, 0, 0, 0x80, 0 }, 6, 1, 3, 2, { 0 }, 1 },
        { "repeat exact capacity", { 0, 4, 0, 0, 0x80 }, 5, 1, 4, 4, { 0, 0 }, 2 },
        { "mono index increase", { 0, 4, 0, 0, 0x81, 0, 0 }, 7, 1, 8, 6, { 0, 66, 126 }, 3 },
        { "index ceiling",
          { 0, 4, 0, 0, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0 },
          11,
          1,
          8,
          4,
          { 0, 2047 },
          2 },
        { "index above ceiling",
          { 0, 4, 0, 0, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0 },
          12,
          1,
          8,
          4,
          { 0, 2047 },
          2 },
        { "stereo index both",
          { 0, 4, 100, 0, 0xe8, 3, 0x81, 0, 0x81, 0 },
          10,
          2,
          16,
          8,
          { 100, 1000, 166, 1066 },
          4 },
        { "stereo index first",
          { 0, 4, 100, 0, 0xe8, 3, 0x81, 0, 0 },
          9,
          2,
          16,
          8,
          { 100, 1000, 166, 1030 },
          4 },
        { "stereo index second",
          { 0, 4, 100, 0, 0xe8, 3, 0, 0x81, 0 },
          9,
          2,
          16,
          8,
          { 100, 1000, 130, 1066 },
          4 },

        /* These values preserve historical libmpq behavior, not a format rule. */
        { "historical mono skip", { 0, 4, 0, 0, 0x82, 0, 0 }, 7, 1, 16, 6, { 0, 30, 58 }, 3 },
        { "historical stereo skip",
          { 0, 4, 100, 0, 0xe8, 3, 0x82, 0, 0 },
          9,
          2,
          16,
          8,
          { 100, 1000, 1030, 130 },
          4 },
        { "historical stereo skip other",
          { 0, 4, 100, 0, 0xe8, 3, 0, 0x82, 0 },
          9,
          2,
          16,
          8,
          { 100, 1000, 130, 158 },
          4 },
        { "historical repeated skip",
          { 0, 4, 100, 0, 0xe8, 3, 0x82, 0x82, 0, 0 },
          10,
          2,
          16,
          8,
          { 100, 1000, 130, 1030 },
          4 },
        { "historical mono reduction", { 0, 4, 0, 0, 0x83, 0, 0 }, 7, 1, 16, 6, { 0, 14, 27 }, 3 },
        { "historical stereo reduction",
          { 0, 4, 100, 0, 0xe8, 3, 0x83, 0, 0 },
          9,
          2,
          16,
          8,
          { 100, 1000, 114, 1030 },
          4 },
        { "historical stereo reduction other",
          { 0, 4, 100, 0, 0xe8, 3, 0, 0x83, 0 },
          9,
          2,
          16,
          8,
          { 100, 1000, 130, 1014 },
          4 },
        { "historical maximum control", { 0, 4, 0, 0, 0xff, 0, 0 }, 7, 1, 16, 6, { 0, 14, 27 }, 3 },
        { "historical mixed stereo",
          { 0, 4, 100, 0, 0xe8, 3, 0x81, 0, 0x82, 0x83, 0x41, 0 },
          12,
          2,
          16,
          10,
          { 100, 1000, 166, -311, 1030 },
          5 }
    };
    uint8_t repeat_floor[51] = { 0, 4, 0, 0 };
    uint8_t reduction_floor[12] = { 0, 4, 0, 0 };
    uint8_t default_code[] = { 0, 4, 0, 0, 0x83, 0, 0 };
    int16_t repeat_samples[48] = { 0 };
    const int16_t reduction_samples[] = { 0, 7 };
    const int16_t default_samples[] = { 0, 14, 27 };
    size_t i;
    uint32_t code;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        wave_control_case_s *item = &cases[i];
        TEST_CHECK(
            test_adpcm_vector(
                item->name, item->input, item->input_size, item->channels, item->capacity,
                item->expected_size, item->samples, item->sample_count
            ) == 0
        );
    }

    /* Step size seven at index zero gives a delta of seven for code 0x01. */
    memset(repeat_floor + 4, 0x80, 46);
    repeat_floor[50] = 0x01;
    repeat_samples[47] = 7;
    TEST_CHECK(
        test_adpcm_vector(
            "repeat index floor", repeat_floor, sizeof(repeat_floor), 1, 100, 96, repeat_samples, 48
        ) == 0
    );
    memset(reduction_floor + 4, 0x83, 7);
    reduction_floor[11] = 0x01;
    TEST_CHECK(
        test_adpcm_vector(
            "historical reduction floor", reduction_floor, sizeof(reduction_floor), 1, 8, 4,
            reduction_samples, 2
        ) == 0
    );

    /* Every historical default value has the same specified mono outcome. */
    for (code = 0x83; code <= 0xff; code++) {
        char name[40];
        default_code[4] = (uint8_t)code;
        TEST_CHECK(
            snprintf(name, sizeof(name), "historical control 0x%02x", (unsigned int)code) > 0
        );
        TEST_CHECK(
            test_adpcm_vector(
                name, default_code, sizeof(default_code), 1, 16, 6, default_samples, 3
            ) == 0
        );
    }
    return 0;
}

/* Exercise direct mono/stereo ADPCM encoding, decoding, determinism, and quality. */
static int
test_adpcm_codec(uint16_t channels)
{
    const size_t samples = 257;
    size_t sample_count;
    size_t pcm_size;
    uint8_t *pcm = NULL;
    uint8_t *encoded = NULL;
    uint8_t *encoded_again = NULL;
    uint8_t *decoded = NULL;
    uint8_t shift;
    uint32_t encoded_size = 0;
    uint32_t encoded_again_size = 0;
    int32_t decoded_size;
    uint64_t absolute_error = 0;
    int32_t maximum_error = 0;
    size_t i;

    if (channels != 1 && channels != 2)
        goto failure;
    sample_count = samples * channels;
    if (sample_count == 0 || sample_count > (size_t)INT32_MAX / 2)
        goto failure;
    pcm_size = sample_count * 2;
    pcm = malloc(pcm_size);
    decoded = calloc(1, pcm_size);
    if (pcm == NULL || decoded == NULL) {
        test_failure(__FILE__, __LINE__, "pcm != NULL && decoded != NULL");
        free(decoded);
        free(pcm);
        return 1;
    }
    make_pcm(pcm, samples, channels);
    if (libmpq__wave_compress(pcm, (uint32_t)pcm_size, &encoded, &encoded_size, channels) != 0)
        goto failure;
    if (libmpq__wave_compress(
            pcm, (uint32_t)pcm_size, &encoded_again, &encoded_again_size, channels
        ) != 0)
        goto failure;
    if (encoded_size != encoded_again_size || encoded_size < 2 || encoded_size >= pcm_size ||
        memcmp(encoded, encoded_again, encoded_size) != 0)
        goto failure;
    shift = encoded[1];
    decoded_size = libmpq__wave_decompress(
        decoded, (int32_t)pcm_size, encoded, (int32_t)encoded_size, channels
    );
    if (decoded_size != (int32_t)pcm_size)
        goto failure;
    for (i = 0; i < sample_count; ++i) {
        int32_t original = (int16_t)(pcm[i * 2] | ((uint16_t)pcm[i * 2 + 1] << 8));
        int32_t result = (int16_t)(decoded[i * 2] | ((uint16_t)decoded[i * 2 + 1] << 8));
        int32_t error = original - result;
        if (error < 0)
            error = -error;
        absolute_error += (uint32_t)error;
        if (error > maximum_error)
            maximum_error = error;
    }
    if (absolute_error / sample_count >= 6000 || maximum_error >= 16000)
        goto failure;
    encoded[1] = 32;
    if (libmpq__wave_decompress(
            decoded, (int32_t)pcm_size, encoded, (int32_t)encoded_size, channels
        ) != 0)
        goto failure;
    encoded[1] = shift;
    free(decoded);
    free(encoded_again);
    free(encoded);
    free(pcm);
    return 0;

failure:
    test_failure(__FILE__, __LINE__, "ADPCM round trip");
    free(decoded);
    free(encoded_again);
    free(encoded);
    free(pcm);
    return 1;
}

/* Preserve the first sector exactly and bound distortion in later PCM samples. */
static int
test_wave_quality(const uint8_t *wave, const uint8_t *output, size_t size)
{
    uint64_t absolute_error = 0;
    uint32_t maximum_error = 0;
    size_t compared = 0;
    size_t i;

    TEST_CHECK(size > 4096 && size % 2 == 0);
    TEST_CHECK(memcmp(output, wave, 4096) == 0);
    for (i = 4096; i < size; i += 2) {
        int32_t original = (int16_t)(wave[i] | ((uint16_t)wave[i + 1] << 8));
        int32_t decoded = (int16_t)(output[i] | ((uint16_t)output[i + 1] << 8));
        uint32_t error = (uint32_t)abs(original - decoded);
        absolute_error += error;
        if (error > maximum_error)
            maximum_error = error;
        compared++;
    }
    TEST_CHECK(absolute_error != 0 && absolute_error / compared < 6000);
    TEST_CHECK(maximum_error < 16000);
    return 0;
}

/* Check every stored method and extracted sample in one public WAVE member. */
static int
test_fixture_wave(mpq_archive_s *archive, const uint8_t *raw, size_t raw_size, uint16_t channels)
{
    const char *name = channels == 1 ? "wave-mono.wav" : "wave-stereo.wav";
    uint8_t method = channels == 1 ? 0x41 : 0x81;
    uint8_t *wave;
    uint8_t *output = NULL;
    size_t wave_size;
    size_t output_size;
    uint32_t number;
    uint32_t blocks;
    uint32_t block;
    uint32_t verification = UINT32_MAX;
    libmpq__off_t offset;
    libmpq__off_t packed;
    libmpq__off_t unpacked;
    const uint8_t *table;
    int result = 1;

    wave = make_wave(7000, channels, &wave_size);
    if (wave == NULL || libmpq__file_number(archive, name, &number) != 0 ||
        libmpq__file_blocks(archive, number, &blocks) != 0 ||
        libmpq__file_offset(archive, number, &offset) != 0 ||
        libmpq__file_size_packed(archive, number, &packed) != 0 ||
        libmpq__file_size_unpacked(archive, number, &unpacked) != 0)
        goto cleanup;
    if (unpacked != (libmpq__off_t)wave_size || wave_size % 4096 == 0 ||
        blocks != (wave_size + 4095) / 4096 || offset < 0 || packed <= 0 || packed >= unpacked ||
        (uint64_t)offset > raw_size || (uint64_t)packed > raw_size - (size_t)offset ||
        (uint64_t)packed < (blocks + 2U) * 4U)
        goto cleanup;
    table = raw + (size_t)offset;
    if (get_le32(table) != (blocks + 2U) * 4U || get_le32(table + (blocks + 1U) * 4U) != packed ||
        get_le32(table + blocks * 4U) + blocks * 4U != packed)
        goto cleanup;
    if (libmpq__file_verify(archive, number, LIBMPQ_VERIFY_SECTOR_CRC, &verification) != 0 ||
        verification != 0)
        goto cleanup;
    {
        uint32_t checked;
        uint32_t unavailable;
        if (libmpq__file_verify_ex(
                archive, number, name, LIBMPQ_VERIFY_ALL, &checked, &unavailable, &verification
            ) != 0 ||
            checked != LIBMPQ_VERIFY_SECTOR_CRC || unavailable != 14 || verification != 0)
            goto cleanup;

        /* Literal legacy source-byte comparisons remain available to callers. */
        if (libmpq__file_verify(archive, number, 6, &verification) != 0 || verification != 6)
            goto cleanup;
    }
    for (block = 0; block < blocks; ++block) {
        uint32_t start = get_le32(table + block * 4U);
        uint32_t end = get_le32(table + (block + 1U) * 4U);
        size_t sector_size = wave_size - block * 4096U;
        if (sector_size > 4096)
            sector_size = 4096;
        if (end > packed || start >= end || end - start >= sector_size ||
            table[start] != (block == 0 ? LIBMPQ_COMPRESSION_ZLIB : method))
            goto cleanup;
    }
    if (test_archive_read(archive, number, &output, &output_size) != 0 ||
        output_size != wave_size || test_wave_quality(wave, output, wave_size) != 0)
        goto cleanup;
    result = 0;

cleanup:
    free(output);
    free(wave);
    TEST_CHECK(result == 0);
    return 0;
}

/* Packed-sector checksums remain meaningful before lossy ADPCM decoding. */
static int
test_fixture_wave_checksum_mismatch(
    const char *fixture, uint8_t *raw, size_t raw_size, uint16_t channels
)
{
    const char *name = channels == 1 ? "wave-mono.wav" : "wave-stereo.wav";
    char path[128] = { 0 };
    mpq_archive_s *archive = NULL;
    uint8_t *output = NULL;
    uint32_t number;
    uint32_t blocks;
    uint32_t checksum_offset;
    libmpq__off_t offset;
    libmpq__off_t unpacked;
    FILE *stream = NULL;
    int result = 1;

    if (libmpq__archive_open(&archive, fixture, 0) != 0 ||
        libmpq__file_number(archive, name, &number) != 0 ||
        libmpq__file_blocks(archive, number, &blocks) != 0 ||
        libmpq__file_offset(archive, number, &offset) != 0 ||
        libmpq__file_size_unpacked(archive, number, &unpacked) != 0 || offset < 0 ||
        (uint64_t)offset > raw_size || blocks == 0 ||
        (uint64_t)blocks * 4U > raw_size - (size_t)offset) {
        goto cleanup;
    }
    checksum_offset = get_le32(raw + (size_t)offset + blocks * 4U);
    if ((uint64_t)checksum_offset > raw_size - (size_t)offset ||
        sizeof(uint32_t) > raw_size - (size_t)offset - checksum_offset) {
        goto cleanup;
    }
    raw[(size_t)offset + checksum_offset] ^= 1;
    if (libmpq__archive_close(archive) != 0)
        goto cleanup;
    archive = NULL;
    if (test_temp_path(path, sizeof(path), "wave-adpcm-checksum") != 0 ||
        (stream = fopen(path, "wb")) == NULL)
        goto cleanup;
    if (fwrite(raw, 1, raw_size, stream) != raw_size) {
        fclose(stream);
        stream = NULL;
        goto cleanup;
    }
    if (fclose(stream) != 0) {
        stream = NULL;
        goto cleanup;
    }
    stream = NULL;
    if (libmpq__archive_open(&archive, path, 0) != 0 ||
        libmpq__file_number(archive, name, &number) != 0 || unpacked < 0 ||
        (output = malloc((size_t)unpacked + 1U)) == NULL ||
        libmpq__file_read(archive, number, output, unpacked, NULL) != LIBMPQ_ERROR_READ) {
        goto cleanup;
    }
    result = 0;

cleanup:
    if (stream != NULL)
        fclose(stream);
    if (archive != NULL)
        libmpq__archive_close(archive);
    free(output);
    remove(path);
    TEST_CHECK(result == 0);
    return 0;
}

/* Exercise both real audio members through the ordinary and MPQE readers. */
static int
test_wave_fixtures(uint32_t version)
{
    static const uint8_t code[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    char path[512];
    uint8_t *raw = NULL;
    size_t raw_size;
    mpq_archive_s *archive = NULL;
    uint32_t encrypted;
    int result = 1;

    TEST_CHECK(snprintf(path, sizeof(path), "%s/mpq-v%u-features.mpq", FIXTURE_DIR, version) > 0);
    TEST_CHECK(test_read_path(path, &raw, &raw_size) == 0);
    for (encrypted = 0; encrypted < 2; ++encrypted) {
        int32_t opened;
        snprintf(
            path, sizeof(path), "%s/mpq-v%u-features.mpq%s", FIXTURE_DIR, version,
            encrypted ? "e" : ""
        );
        opened = encrypted ? libmpq__archive_open_mpqe(&archive, path, -1, code, sizeof(code) - 1U)
                           : libmpq__archive_open(&archive, path, 0);
        if (opened != 0 || test_fixture_wave(archive, raw, raw_size, 1) != 0 ||
            test_fixture_wave(archive, raw, raw_size, 2) != 0)
            goto cleanup;
        if (libmpq__archive_close(archive) != 0)
            goto cleanup;
        archive = NULL;
    }
    snprintf(path, sizeof(path), "%s/mpq-v%u-features.mpq", FIXTURE_DIR, version);
    if (test_fixture_wave_checksum_mismatch(path, raw, raw_size, 1) != 0)
        goto cleanup;
    result = 0;

cleanup:
    if (archive != NULL)
        libmpq__archive_close(archive);
    free(raw);
    TEST_CHECK(result == 0);
    return 0;
}

/* Exercise fresh mono/stereo archive creation beyond the public fixtures. */
static int
test_adpcm_archive(uint32_t version, uint16_t channels)
{
    char path[128];
    uint8_t *wave;
    uint8_t *output = NULL;
    size_t wave_size;
    size_t output_size;
    mpq_archive_s *archive = NULL;
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, 0,
                                   LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_HUFFMAN, 0,
                                   0 };
    uint32_t number;
    uint32_t blocks;
    uint32_t compressed;
    libmpq__off_t packed;
    libmpq__off_t unpacked;
    int32_t result;

    TEST_CHECK(test_temp_path(path, sizeof(path), "wave-adpcm") == 0);
    wave = make_wave(7000, channels, &wave_size);
    TEST_CHECK(wave != NULL);
    if (channels == 2)
        options.compression_next = LIBMPQ_COMPRESSION_WAVE_STEREO | LIBMPQ_COMPRESSION_HUFFMAN;
    options.compression_first = options.compression_next;
    TEST_CHECK(test_add_archive(&archive, path, version, 0) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "tone.wav", wave, wave_size, &options) == 0);
    result = libmpq__archive_close(archive);
    archive = NULL;
    TEST_CHECK(result == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "tone.wav", &number) == 0);
    TEST_CHECK(
        libmpq__file_flags(archive, number, &compressed) == 0 &&
        (compressed & LIBMPQ_FILE_FLAG_COMPRESS) != 0
    );
    TEST_CHECK(
        libmpq__file_blocks(archive, number, &blocks) == 0 && blocks == (wave_size + 4095) / 4096
    );
    TEST_CHECK(libmpq__file_size_packed(archive, number, &packed) == 0);
    TEST_CHECK(libmpq__file_size_unpacked(archive, number, &unpacked) == 0);
    TEST_CHECK(packed < unpacked);
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == wave_size);
    TEST_CHECK(memcmp(wave, output, wave_size < 4096 ? wave_size : 4096) == 0);
    if (version == LIBMPQ_ARCHIVE_VERSION_4) {
        uint32_t mismatches = UINT32_MAX;
        TEST_CHECK(libmpq__file_verify(archive, number, LIBMPQ_VERIFY_RAW_MD5, &mismatches) == 0);
        TEST_CHECK(mismatches == 0);
    }
    result = test_wave_quality(wave, output, wave_size);
    free(output);
    free(wave);
    TEST_CHECK(result == 0);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    remove(path);
    return 0;
}

/* Reject a lossy request when the declared WAVE data exceeds the file. */
static int
test_adpcm_rejects_invalid_wave(void)
{
    char path[128];
    uint8_t *wave;
    size_t wave_size;
    mpq_archive_s *archive = NULL;
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, 0, LIBMPQ_COMPRESSION_WAVE_MONO, 0,
                                   0 };

    TEST_CHECK(test_temp_path(path, sizeof(path), "wave-invalid") == 0);
    wave = make_wave(7000, 1, &wave_size);
    TEST_CHECK(wave != NULL);
    put_le32(wave + 40, 20000);
    TEST_CHECK(test_add_archive(&archive, path, LIBMPQ_ARCHIVE_VERSION_1, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(archive, "invalid.wav", wave, wave_size, &options) ==
        LIBMPQ_ERROR_FORMAT
    );
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    free(wave);
    remove(path);
    return 0;
}

/* Check explicit stored sector methods and all extracted non-PCM bytes. */
static int
test_wave_member(
    mpq_archive_s *archive, const uint8_t *raw, size_t raw_size, const char *name,
    const uint8_t *wave, size_t wave_size, size_t pcm_offset, size_t pcm_size, uint32_t sector_size,
    const char *methods
)
{
    uint8_t *output = NULL;
    uint8_t *lossy = NULL;
    uint32_t number;
    uint32_t blocks;
    uint32_t block;
    size_t output_size;
    size_t pcm_end;
    size_t expected_blocks;
    uint64_t sector_table_size;
    libmpq__off_t offset;
    libmpq__off_t packed;
    int result = 1;

    if (wave == NULL || wave_size == 0 || sector_size == 0 || pcm_offset > wave_size ||
        pcm_size > wave_size - pcm_offset)
        goto cleanup;
    pcm_end = pcm_offset + pcm_size;
    expected_blocks = 1 + (wave_size - 1) / sector_size;
    if (libmpq__file_number(archive, name, &number) != 0 ||
        libmpq__file_blocks(archive, number, &blocks) != 0 ||
        libmpq__file_offset(archive, number, &offset) != 0 ||
        libmpq__file_size_packed(archive, number, &packed) != 0 ||
        (size_t)blocks != expected_blocks || strlen(methods) != blocks || offset < 0 ||
        (uint64_t)offset > raw_size || (uint64_t)packed > raw_size - (size_t)offset)
        goto cleanup;
    sector_table_size = ((uint64_t)blocks + 1u) * 4u;
    if ((uint64_t)packed < sector_table_size || get_le32(raw + offset) != sector_table_size)
        goto cleanup;
    lossy = calloc(blocks ? blocks : 1, 1);
    if (lossy == NULL)
        goto cleanup;
    for (block = 0; block < blocks; block++) {
        size_t begin = (size_t)block * sector_size;
        size_t length = wave_size - begin;
        uint32_t relative_start = get_le32(raw + offset + (size_t)block * 4u);
        uint32_t relative_end = get_le32(raw + offset + ((size_t)block + 1u) * 4u);
        size_t start;
        size_t end;
        uint8_t expected;

        if (relative_start >= relative_end || relative_end > (uint64_t)packed)
            goto cleanup;
        start = (size_t)offset + relative_start;
        end = (size_t)offset + relative_end;
        if (length > sector_size)
            length = sector_size;
        switch (methods[block]) {
        case 'r':
            expected = 0;
            break;
        case 'z':
            expected = LIBMPQ_COMPRESSION_ZLIB;
            break;
        case 'm':
            expected = LIBMPQ_COMPRESSION_WAVE_MONO;
            break;
        case 's':
            expected = LIBMPQ_COMPRESSION_WAVE_STEREO;
            break;
        case 'h':
            expected = LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_WAVE_MONO;
            break;
        case 'u':
            expected = LIBMPQ_COMPRESSION_HUFFMAN;
            break;
        case 't':
            expected = LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_WAVE_STEREO;
            break;
        case 'c':
            expected = LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_WAVE_MONO;
            break;
        default:
            goto cleanup;
        }
        if (expected == 0) {
            if (end - start != length)
                goto cleanup;
        } else if (end - start >= length || raw[start] != expected)
            goto cleanup;
        lossy[block] =
            (uint8_t)(expected & (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO));
    }
    if (test_archive_read(archive, number, &output, &output_size) != 0 ||
        output_size != wave_size || memcmp(wave, output, pcm_offset) != 0 ||
        memcmp(wave + pcm_end, output + pcm_end, wave_size - pcm_end) != 0)
        goto cleanup;
    for (block = 0; block < blocks; block++) {
        size_t begin = (size_t)block * sector_size;
        size_t length = wave_size - begin;
        if (length > sector_size)
            length = sector_size;
        if (!lossy[block] && memcmp(wave + begin, output + begin, length) != 0)
            goto cleanup;
    }
    if (strpbrk(methods, "mshtc") != NULL) {
        uint64_t error_sum = 0;
        uint32_t maximum_error = 0;
        size_t sample_count = pcm_size / 2;
        size_t frame;
        if ((pcm_size & 1u) != 0 || sample_count == 0)
            goto cleanup;
        for (frame = 0; frame < sample_count; frame++) {
            size_t pos = pcm_offset + frame * 2;
            int32_t original = (int16_t)(wave[pos] | ((uint16_t)wave[pos + 1] << 8));
            int32_t decoded = (int16_t)(output[pos] | ((uint16_t)output[pos + 1] << 8));
            uint32_t error = (uint32_t)abs(original - decoded);
            error_sum += error;
            if (error > maximum_error)
                maximum_error = error;
        }
        if (maximum_error >= 16000 || error_sum / sample_count >= 6000)
            goto cleanup;
    }
    result = 0;

cleanup:
    free(output);
    free(lossy);
    TEST_CHECK(result == 0);
    return 0;
}

/* Preserve RIFF bytes outside the PCM range in mixed WAVE sectors. */
static int
test_wave_extent_case(
    uint32_t version, uint16_t channels, uint32_t sector_size, size_t pcm_size, size_t before_size,
    size_t after_size, int split, const char *methods, int extended, int huffman, int random_tail
)
{
    char path[128];
    uint8_t *base = NULL;
    uint8_t *wave = NULL;
    uint8_t *raw = NULL;
    uint8_t *output = NULL;
    uint8_t *next_wave = NULL;
    size_t base_size;
    size_t wave_size;
    size_t raw_size;
    size_t output_size;
    size_t next_size = 0;
    size_t pcm_offset = 44 + (before_size ? 8 + before_size + (before_size & 1u) : 0);
    uint32_t number;
    mpq_archive_s *archive = NULL;
    mpq_archive_create_options_s create = { version, 16, sector_size, 0, 0 };
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_ZLIB,
                                   channels == 1 ? LIBMPQ_COMPRESSION_WAVE_MONO
                                                 : LIBMPQ_COMPRESSION_WAVE_STEREO,
                                   0, 0 };
    int result = 1;

    TEST_CHECK(test_temp_path(path, sizeof(path), "wave-extent") == 0);
    if (extended)
        create.flags = LIBMPQ_ARCHIVE_CREATE_COMPRESSION_EXTENDED;
    base = make_wave(pcm_size / (channels * 2u), channels, &base_size);
    if (base == NULL)
        goto cleanup;
    if (huffman)
        options.compression_next |= LIBMPQ_COMPRESSION_HUFFMAN;
    if (before_size == 6)
        options.compression_next |= LIBMPQ_COMPRESSION_ZLIB;
    wave_size = base_size + pcm_offset - 44 + (after_size ? 8 + after_size + (after_size & 1u) : 0);
    wave = calloc(1, wave_size);
    if (wave == NULL)
        goto cleanup;
    memcpy(wave, base, 36);
    put_le32(wave + 4, (uint32_t)wave_size - 8);
    if (before_size) {
        memcpy(wave + 36, "JUNK", 4);
        put_le32(wave + 40, (uint32_t)before_size);
        memset(wave + 44, 0x53, before_size);
    }
    memcpy(wave + pcm_offset - 8, "data", 4);
    put_le32(wave + pcm_offset - 4, (uint32_t)pcm_size);
    memcpy(wave + pcm_offset, base + 44, pcm_size);
    if (after_size) {
        size_t tail = pcm_offset + pcm_size;
        memcpy(wave + tail, "JUNK", 4);
        put_le32(wave + tail + 4, (uint32_t)after_size);
        if (random_tail)
            test_payload(wave + tail + 8, after_size, 9);
        else
            memset(wave + tail + 8, 0x53, after_size);
    }
    if (libmpq__archive_create(&archive, path, &create) != 0)
        goto cleanup;
    if (split) {
        mpq_writer_s *writer = NULL;
        if (libmpq__writer_begin(archive, "tone.wav", wave_size, &options, &writer) != 0 ||
            libmpq__writer_write(writer, wave, 37) != 0 ||
            libmpq__writer_write(writer, wave + 37, wave_size - 37) != 0 ||
            libmpq__writer_finish(writer) != 0)
            goto cleanup;
    } else if (libmpq__archive_add_data(archive, "tone.wav", wave, wave_size, &options) != 0)
        goto cleanup;
    if (split) {
        uint16_t other_channels = channels == 1 ? 2 : 1;
        mpq_file_options_s next_options = options;
        next_wave = make_wave(7000, other_channels, &next_size);
        next_options.compression_next =
            other_channels == 1 ? LIBMPQ_COMPRESSION_WAVE_MONO : LIBMPQ_COMPRESSION_WAVE_STEREO;
        if (next_wave == NULL ||
            libmpq__archive_add_data(archive, "next.wav", next_wave, next_size, &next_options) !=
                0 ||
            libmpq__archive_add_data(archive, "plain", (const uint8_t *)"plain", 5, NULL) != 0)
            goto cleanup;
    }
    if (libmpq__archive_close(archive) != 0)
        goto cleanup;
    archive = NULL;
    if (split) {
        mpq_update_s *update = NULL;
        if (libmpq__update_begin(&update, path) != 0)
            goto cleanup;
        if (libmpq__update_add_data(update, "updated.wav", wave, wave_size, &options) != 0) {
            (void)libmpq__update_abort(update);
            goto cleanup;
        }
        if (libmpq__update_commit(update) != 0)
            goto cleanup;
    }
    if (test_read_path(path, &raw, &raw_size) != 0 ||
        libmpq__archive_open(&archive, path, 0) != 0 ||
        test_wave_member(
            archive, raw, raw_size, "tone.wav", wave, wave_size, pcm_offset, pcm_size, sector_size,
            methods
        ) != 0)
        goto cleanup;
    if (split) {
        const char *next_methods = channels == 1 ? "zssssss" : "zmmm";
        if (test_wave_member(
                archive, raw, raw_size, "next.wav", next_wave, next_size, 44, next_size - 44,
                sector_size, next_methods
            ) != 0 ||
            test_wave_member(
                archive, raw, raw_size, "updated.wav", wave, wave_size, pcm_offset, pcm_size,
                sector_size, methods
            ) != 0 ||
            libmpq__file_number(archive, "plain", &number) != 0 ||
            test_archive_read(archive, number, &output, &output_size) != 0 || output_size != 5 ||
            memcmp(output, "plain", 5) != 0)
            goto cleanup;
    }
    result = 0;

cleanup:
    if (archive != NULL)
        libmpq__archive_close(archive);
    remove(path);
    free(base);
    free(wave);
    free(raw);
    free(output);
    free(next_wave);
    TEST_CHECK(result == 0);
    return 0;
}

/* Preserve the default compression settings for WAVE extent tests. */
static int
test_wave_extent(
    uint32_t version, uint16_t channels, uint32_t sector_size, size_t pcm_size, size_t before_size,
    size_t after_size, int split, const char *methods
)
{
    int huffman = before_size == 4 || version >= LIBMPQ_ARCHIVE_VERSION_2;
    return test_wave_extent_case(
        version, channels, sector_size, pcm_size, before_size, after_size, split, methods, 0,
        huffman, 0
    );
}

/* Store and extract empty, sector-boundary, XML, WAVE, and nested payloads. */
int
main(void)
{
    static const uint8_t riff_tag[] = { 'R', 'I', 'F', 'F' };
    static const uint8_t riff_wave_fmt[] = { 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ' };
    static const uint8_t data_tag[] = { 'd', 'a', 't', 'a' };
    char path[128];
    char inner_path[128];
    char extracted_path[128];
    uint8_t exact[4096];
    uint8_t partial[4097];
    uint8_t wave[44 + 16];
    uint8_t *inner;
    uint8_t *output;
    size_t inner_size;
    size_t output_size;
    mpq_archive_s *archive = NULL;
    mpq_archive_s *inner_archive = NULL;
    mpq_file_options_s raw = { 0, 0, 0, 0, 0 };
    uint32_t number;

    TEST_CHECK(test_temp_path(path, sizeof(path), "wave") == 0);
    TEST_CHECK(test_wave_prefix_boundaries() == 0);
    TEST_CHECK(test_wave_prefix_validation() == 0);
    TEST_CHECK(test_adpcm_encoder_boundaries() == 0);
    TEST_CHECK(test_adpcm_decoder_rejections() == 0);
    TEST_CHECK(test_adpcm_decoder_boundaries() == 0);
    TEST_CHECK(test_adpcm_controls() == 0);
    TEST_CHECK(test_adpcm_codec(1) == 0);
    TEST_CHECK(test_adpcm_codec(2) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_1, 1) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_1, 2) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_2, 1) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_2, 2) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_3, 1) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_3, 2) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_4, 1) == 0);
    TEST_CHECK(test_adpcm_archive(LIBMPQ_ARCHIVE_VERSION_4, 2) == 0);
    TEST_CHECK(test_wave_fixtures(1) == 0);
    TEST_CHECK(test_wave_fixtures(2) == 0);
    TEST_CHECK(test_adpcm_rejects_invalid_wave() == 0);

    /* r=raw, z=zlib, u=Huffman, m/s=ADPCM, h/t=Huffman+ADPCM, c=zlib+mono ADPCM. */
    TEST_CHECK(test_wave_extent(0, 1, 4096, 5000, 0, 8000, 0, "zrrr") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 0, 0, 8000, 0, "zr") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 0, 0, 8000, 1, "zr") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 2000, 0, 8000, 0, "zrr") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 5000, 0, 0, 0, "zm") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 8192 - 44, 0, 8000, 0, "zmrr") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 12248, 0, 8001, 0, "zmmrr") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 12288 - 44, 0, 8000, 1, "zmmrr") == 0);
    TEST_CHECK(test_wave_extent(0, 2, 4096, 12288 - 44, 0, 8001, 0, "zssrr") == 0);
    TEST_CHECK(test_wave_extent(0, 2, 4096, 12288 - 44, 0, 8001, 1, "zssrr") == 0);
    TEST_CHECK(test_wave_extent(1, 1, 512, 2048, 2, 4000, 0, "rhhhrrrrrrrr") == 0);
    TEST_CHECK(test_wave_extent(1, 2, 4096, 12288, 2, 8000, 0, "zrrrr") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 12244, 4, 8000, 0, "zhhuu") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 12244, 6, 8000, 0, "zcczz") == 0);
    TEST_CHECK(test_wave_extent(0, 1, 4096, 12244, 1, 8001, 0, "zmmrr") == 0);
    TEST_CHECK(test_wave_extent(0, 2, 4096, 12244, 1, 8001, 0, "zrrrr") == 0);
    TEST_CHECK(test_wave_extent(2, 1, 4096, 12288 - 44, 0, 8000, 0, "zhhrr") == 0);
    TEST_CHECK(test_wave_extent(3, 2, 4096, 12288 - 44, 0, 8000, 0, "zttrr") == 0);
    TEST_CHECK(test_wave_extent_case(0, 1, 4096, 5000, 0, 8000, 0, "zuuu", 0, 1, 0) == 0);
    TEST_CHECK(test_wave_extent_case(0, 1, 4096, 12288 - 44, 0, 8000, 1, "zhhuu", 0, 1, 0) == 0);
    TEST_CHECK(test_wave_extent_case(0, 2, 4096, 12288 - 44, 0, 8000, 0, "zttuu", 0, 1, 0) == 0);
    TEST_CHECK(test_wave_extent_case(0, 1, 4096, 12288 - 44, 0, 8000, 0, "zhhuu", 1, 1, 0) == 0);
    TEST_CHECK(test_wave_extent_case(0, 1, 4096, 12288 - 44, 0, 8000, 0, "zhhrr", 0, 1, 1) == 0);
    for (uint32_t version = LIBMPQ_ARCHIVE_VERSION_2; version <= LIBMPQ_ARCHIVE_VERSION_4;
         version++) {
        TEST_CHECK(
            test_wave_extent_case(version, 1, 4096, 12288 - 44, 0, 8000, 0, "zhhrr", 0, 1, 0) == 0
        );
        TEST_CHECK(
            test_wave_extent_case(version, 1, 4096, 12288 - 44, 0, 8000, 0, "zhhuu", 1, 1, 0) == 0
        );
    }
    TEST_CHECK(test_wave_extent_case(1, 2, 4096, 12288 - 44, 0, 8000, 0, "zttrr", 0, 1, 0) == 0);
    TEST_CHECK(test_wave_extent_case(1, 2, 4096, 12288 - 44, 0, 8000, 0, "zttuu", 1, 1, 0) == 0);
    TEST_CHECK(test_temp_path(inner_path, sizeof(inner_path), "wave-inner") == 0);
    TEST_CHECK(test_temp_path(extracted_path, sizeof(extracted_path), "wave-extracted") == 0);
    test_payload(exact, sizeof(exact), 7);
    test_payload(partial, sizeof(partial), 8);
    memset(wave, 0, sizeof(wave));
    memcpy(wave, riff_tag, sizeof(riff_tag));
    memcpy(wave + 8, riff_wave_fmt, sizeof(riff_wave_fmt));
    wave[16] = 16;
    wave[20] = 1;
    wave[22] = 1;
    wave[24] = 0x44;
    wave[25] = 0xac;
    wave[32] = 2;
    wave[34] = 16;
    memcpy(wave + 36, data_tag, sizeof(data_tag));
    wave[40] = 16;
    TEST_CHECK(test_add_archive(&inner_archive, inner_path, 0, 0) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(inner_archive, "inner.txt", (const uint8_t *)"nested", 6, &raw) ==
        0
    );
    TEST_CHECK(libmpq__archive_close(inner_archive) == 0);
    TEST_CHECK(test_read_path(inner_path, &inner, &inner_size) == 0);
    TEST_CHECK(test_add_archive(&archive, path, 0, 0) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "empty", NULL, 0, &raw) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "exact", exact, sizeof(exact), &raw) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "partial", partial, sizeof(partial), &raw) == 0);
    TEST_CHECK(
        libmpq__archive_add_data(
            archive, "xml", (const uint8_t *)"<?xml version=\"1.0\"?><x/>",
            strlen("<?xml version=\"1.0\"?><x/>"), &raw
        ) == 0
    );
    TEST_CHECK(libmpq__archive_add_data(archive, "wave", wave, sizeof(wave), &raw) == 0);
    TEST_CHECK(libmpq__archive_add_data(archive, "nested.mpq", inner, inner_size, &raw) == 0);
    free(inner);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    TEST_CHECK(libmpq__archive_open(&archive, path, 0) == 0);
    TEST_CHECK(libmpq__file_number(archive, "wave", &number) == 0);
    TEST_CHECK(test_archive_read(archive, number, &output, &output_size) == 0);
    TEST_CHECK(output_size == sizeof(wave) && memcmp(output, "RIFF", 4) == 0);
    free(output);
    TEST_CHECK(libmpq__archive_close(archive) == 0);
    remove(path);
    remove(inner_path);
    remove(extracted_path);
    return 0;
}
