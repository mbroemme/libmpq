/*
 *  mpq-compression.c -- MPQ compression and decompression orchestration.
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

#include "mpq-compression.h"
#include "mpq-block.h"
#include "mpq-endian.h"
#include "mpq-huffman.h"
#include "mpq-pkware.h"
#include "mpq-sparse.h"
#include "mpq-wave.h"
#include <libmpq/mpq.h>

#include <stdlib.h>
#include <string.h>

#include <bzlib.h>
#include <limits.h>
#include <lzma.h>
#include <zlib.h>

/* Map MPQ compression flags to the backend that can decode that payload. */
static decompress_table_s dcmp_table[] = {

    /* Reverse of the canonical writer order. */
    { LIBMPQ_COMPRESSION_BZIP2, libmpq__compression_decompress_bzip2 },
    { LIBMPQ_COMPRESSION_PKZIP, libmpq__compression_decompress_pkzip },
    { LIBMPQ_COMPRESSION_ZLIB, libmpq__compression_decompress_zlib },
    { LIBMPQ_COMPRESSION_HUFFMAN, libmpq__compression_decompress_huffman },
    { LIBMPQ_COMPRESSION_WAVE_STEREO, libmpq__compression_decompress_wave_stereo },
    { LIBMPQ_COMPRESSION_WAVE_MONO, libmpq__compression_decompress_wave_mono },
    { LIBMPQ_COMPRESSION_SPARSE, libmpq__compression_decompress_sparse }
};

/* Return a raw-sector copy when a requested codec cannot beat raw storage. */
static int32_t
copy_raw(
    const uint8_t *input, size_t input_size, uint8_t **output, size_t *output_size,
    uint8_t *emitted_mask
)
{
    uint8_t *data = malloc(input_size ? input_size : 1);

    if (data == NULL)
        return LIBMPQ_ERROR_MALLOC;
    memcpy(data, input, input_size);
    *output = data;
    *output_size = input_size;
    *emitted_mask = 0;
    return 0;
}

/* Decode the MPQ v2+ LZMA framing using the caller-known unpacked sector size. */
static int64_t
decompress_lzma(uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size)
{
    lzma_filter filters[2] = { { LZMA_FILTER_LZMA1, NULL }, { LZMA_VLI_UNKNOWN, NULL } };
    lzma_stream strm = LZMA_STREAM_INIT;
    uint64_t memusage;
    lzma_ret ret;
    int decoder_initialized = 0;
    int64_t result = LIBMPQ_ERROR_UNPACK;

    if (in_buf == NULL || out_buf == NULL || in_size <= LIBMPQ_LZMA_HEADER_SIZE)
        return LIBMPQ_ERROR_UNPACK;
    if (in_buf[0] != LIBMPQ_LZMA_USE_FILTER)
        return LIBMPQ_ERROR_UNPACK;

    ret = lzma_properties_decode(&filters[0], NULL, in_buf + 1, LIBMPQ_LZMA_PROPERTIES_SIZE);
    if (ret == LZMA_MEM_ERROR)
        return LIBMPQ_ERROR_MALLOC;
    if (ret != LZMA_OK)
        return LIBMPQ_ERROR_UNPACK;

    if (((lzma_options_lzma *)filters[0].options)->dict_size > LIBMPQ_LZMA_DICTIONARY_SIZE_MAX)
        goto cleanup;

    memusage = lzma_raw_decoder_memusage(filters);
    if (memusage == UINT64_MAX || memusage > LIBMPQ_LZMA_DECODER_MEMORY_MAX)
        goto cleanup;

    ret = lzma_raw_decoder(&strm, filters);
    if (ret == LZMA_MEM_ERROR) {
        result = LIBMPQ_ERROR_MALLOC;
        goto cleanup;
    }
    if (ret != LZMA_OK)
        goto cleanup;
    decoder_initialized = 1;
    strm.next_in = in_buf + LIBMPQ_LZMA_HEADER_SIZE;
    strm.avail_in = in_size - LIBMPQ_LZMA_HEADER_SIZE;
    strm.next_out = out_buf;
    strm.avail_out = out_size;

    do {
        ret = lzma_code(&strm, LZMA_FINISH);
    } while (ret == LZMA_OK);

    /*
     * Raw LZMA1 with an EOPM returns STREAM_END. StormLib streams omit the
     * marker and finish with BUF_ERROR. Accept that only when all supplied
     * input was consumed and the expected output size was produced.
     */
    if ((ret == LZMA_STREAM_END || ret == LZMA_BUF_ERROR) && strm.total_out == out_size &&
        strm.avail_out == 0 && strm.avail_in == 0) {
        result = out_size;
    }

cleanup:
    if (decoder_initialized)
        lzma_end(&strm);
    free(filters[0].options);
    return result;
}

/* Encode one MPQ v2+ LZMA sector with an EOPM or return raw data when it cannot win. */
static int32_t
encode_lzma(
    const uint8_t *input, size_t input_size, uint8_t **output, size_t *output_size,
    uint8_t *emitted_mask
)
{
    lzma_options_lzma options;
    lzma_filter filters[2] = { { LZMA_FILTER_LZMA1, &options }, { LZMA_VLI_UNKNOWN, NULL } };
    uint8_t *packed;
    size_t encoded_size = 0;
    size_t candidate_capacity;
    uint32_t properties_size;
    lzma_ret ret;

    if (input_size <= LIBMPQ_LZMA_TOTAL_OVERHEAD)
        return copy_raw(input, input_size, output, output_size, emitted_mask);

    /* 15 + raw_lzma_size < input_size, so only input_size - 16 can win. */
    candidate_capacity = input_size - LIBMPQ_LZMA_TOTAL_OVERHEAD - 1;
    packed = malloc(LIBMPQ_LZMA_TOTAL_OVERHEAD + candidate_capacity);
    if (packed == NULL)
        return LIBMPQ_ERROR_MALLOC;

    memset(&options, 0, sizeof(options));
    if (lzma_lzma_preset(&options, 6)) {
        free(packed);
        return LIBMPQ_ERROR_UNPACK;
    }
    options.dict_size = 1U << 20;
    options.lc = 3;
    options.lp = 0;
    options.pb = 2;
    ret = lzma_properties_size(&properties_size, &filters[0]);
    if (ret != LZMA_OK || properties_size != LIBMPQ_LZMA_PROPERTIES_SIZE) {
        free(packed);
        return LIBMPQ_ERROR_UNPACK;
    }

    packed[0] = LIBMPQ_COMPRESSION_LZMA_METHOD;
    packed[1] = LIBMPQ_LZMA_USE_FILTER;
    if (lzma_properties_encode(&filters[0], packed + 2) != LZMA_OK) {
        free(packed);
        return LIBMPQ_ERROR_UNPACK;
    }
    libmpq__store_le64(packed + 7, input_size);
    ret = lzma_raw_buffer_encode(
        filters, NULL, input, input_size, packed + LIBMPQ_LZMA_TOTAL_OVERHEAD, &encoded_size,
        candidate_capacity
    );
    if (ret == LZMA_BUF_ERROR) {
        free(packed);
        return copy_raw(input, input_size, output, output_size, emitted_mask);
    }
    if (ret == LZMA_MEM_ERROR) {
        free(packed);
        return LIBMPQ_ERROR_MALLOC;
    }
    if (ret != LZMA_OK) {
        free(packed);
        return LIBMPQ_ERROR_UNPACK;
    }
    *output = packed;
    *output_size = LIBMPQ_LZMA_TOTAL_OVERHEAD + encoded_size;
    *emitted_mask = LIBMPQ_COMPRESSION_LZMA_METHOD;
    return 0;
}

/*
 * Decompress an MPQ Huffman-compressed stream into the caller-provided buffer.
 * The stream owns adaptive tree state, so the function initializes and frees
 * a separate tree and bit reader for each archive block.
 */
int64_t
libmpq__compression_decompress_huffman(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
)
{

    /* Huffman state and transferred-byte count for this stream. */
    int64_t tb = 0;
    struct huffman_tree_s *ht;
    struct huffman_input_stream_s *is;

    if (in_buf == NULL || out_buf == NULL || in_size < sizeof(uint32_t)) {
        return LIBMPQ_ERROR_FORMAT;
    }

    if ((ht = malloc(sizeof(struct huffman_tree_s))) == NULL) {
        return LIBMPQ_ERROR_MALLOC;
    }

    if ((is = malloc(sizeof(struct huffman_input_stream_s))) == NULL) {
        free(ht);
        return LIBMPQ_ERROR_MALLOC;
    }

    /* Start from a clean tree and input stream because both keep adaptive state. */
    memset(ht, 0, sizeof(struct huffman_tree_s));
    memset(is, 0, sizeof(struct huffman_input_stream_s));

    /* The first four bytes seed the bit buffer; remaining bytes form the stream. */
    is->bit_buf = libmpq__load_le32(in_buf);
    in_buf += sizeof(int32_t);
    is->in_buf = in_buf;
    is->in_end = in_buf + in_size - sizeof(uint32_t);
    is->bits = 32;

    libmpq__huffman_tree_init(ht, LIBMPQ_HUFF_DECOMPRESS);

    tb = libmpq__huffman_decode(ht, is, out_buf, out_size);

    free(is);
    free(ht);

    return tb;
}

/*
 * Decompress an MPQ zlib-compressed stream into the caller-provided buffer.
 * Return the decoded byte count only after zlib completes the stream.
 */
static int64_t
decompress_zlib(uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size, int exact)
{

    /* Zlib stream state and transferred-byte count for this stream. */
    int32_t result = 0;
    int64_t tb = 0;
    z_stream z;

    /* Zlib consumes the complete MPQ block and writes directly to the caller buffer. */
    memset(&z, 0, sizeof(z));
    z.next_in = (Bytef *)in_buf;
    z.avail_in = (uInt)in_size;
    z.total_in = in_size;
    z.next_out = (Bytef *)out_buf;
    z.avail_out = (uInt)out_size;
    z.total_out = 0;
    z.zalloc = NULL;
    z.zfree = NULL;

    /* Use zlib's default window handling; MPQ streams are standard zlib payloads. */
    if ((result = inflateInit(&z)) != Z_OK) {
        return result == Z_MEM_ERROR ? LIBMPQ_ERROR_MALLOC : LIBMPQ_ERROR_UNPACK;
    }

    if ((result = inflate(&z, Z_FINISH)) != Z_STREAM_END) {
        inflateEnd(&z);
        return result == Z_MEM_ERROR ? LIBMPQ_ERROR_MALLOC : LIBMPQ_ERROR_UNPACK;
    }

    if (z.total_out > out_size) {
        inflateEnd(&z);
        return LIBMPQ_ERROR_UNPACK;
    }
    tb = (int64_t)z.total_out;
    if (exact && z.avail_in != 0) {
        inflateEnd(&z);
        return LIBMPQ_ERROR_UNPACK;
    }

    if ((result = inflateEnd(&z)) != Z_OK) {
        return result == Z_MEM_ERROR ? LIBMPQ_ERROR_MALLOC : LIBMPQ_ERROR_UNPACK;
    }

    return tb;
}

int64_t
libmpq__compression_decompress_zlib(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
)
{
    return decompress_zlib(in_buf, in_size, out_buf, out_size, 0);
}

/*
 * Decompress an MPQ PKWARE Data Compression Library stream.
 * A scratch codec object and callback state isolate the decoder from the
 * caller's buffers while preserving the exact number of produced bytes.
 */
int64_t
libmpq__compression_decompress_pkzip(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
)
{

    /* PKZIP work buffer, callback state and transferred-byte count. */
    int64_t tb = 0;
    uint32_t status;
    pkzip_cmp_s *work_buf;
    pkzip_data_s info;

    if ((work_buf = malloc(sizeof(*work_buf))) == NULL) {
        return LIBMPQ_ERROR_MALLOC;
    }

    /* The PKWARE decoder uses caller-provided scratch memory as its full state. */
    memset(work_buf, 0, sizeof(*work_buf));

    /* Callback state tracks input and output positions for the decoder. */
    info.in_buf = in_buf;
    info.in_pos = 0;
    info.in_bytes = in_size;
    info.out_buf = out_buf;
    info.out_pos = 0;
    info.max_out = out_size;

    status = libmpq__pkzip_decompress((uint8_t *)work_buf, &info);
    if (status != LIBMPQ_PKZIP_CMP_NO_ERROR) {
        free(work_buf);
        return LIBMPQ_ERROR_UNPACK;
    }

    tb = info.out_pos;

    free(work_buf);

    return tb;
}

/*
 * Decompress an MPQ bzip2-compressed stream into the caller-provided buffer.
 * The bzip2 state consumes the compressed block and writes decoded bytes
 * directly to the destination supplied by the archive reader.
 */
static int64_t
decompress_bzip2(uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size, int exact)
{

    /* Bzip2 stream state and transferred-byte count for this stream. */
    int32_t result = 0;
    int64_t tb = 0;
    bz_stream strm;

    /* Default bzip2 allocators are sufficient for MPQ block decompression. */
    strm.bzalloc = NULL;
    strm.bzfree = NULL;

    if ((result = BZ2_bzDecompressInit(&strm, 0, 0)) != BZ_OK) {
        return result;
    }

    /* Bzip2 consumes the complete MPQ block and writes directly to the caller buffer. */
    strm.next_in = (char *)in_buf;
    strm.avail_in = in_size;
    strm.next_out = (char *)out_buf;
    strm.avail_out = out_size;

    for (;;) {
        uint32_t available_in = strm.avail_in;
        uint32_t available_out = strm.avail_out;

        result = BZ2_bzDecompress(&strm);
        if (result == BZ_STREAM_END) {
            if (exact && strm.avail_in != 0) {
                BZ2_bzDecompressEnd(&strm);
                return LIBMPQ_ERROR_UNPACK;
            }
            break;
        }
        if (result != BZ_OK || (strm.avail_in == available_in && strm.avail_out == available_out)) {
            BZ2_bzDecompressEnd(&strm);
            return LIBMPQ_ERROR_UNPACK;
        }
        if (strm.avail_out == 0) {
            BZ2_bzDecompressEnd(&strm);
            return LIBMPQ_ERROR_SIZE;
        }
        if (strm.avail_in == 0) {
            BZ2_bzDecompressEnd(&strm);
            return LIBMPQ_ERROR_UNPACK;
        }
    }

    if (strm.total_out_hi32 != 0 || strm.total_out_lo32 > out_size) {
        BZ2_bzDecompressEnd(&strm);
        return LIBMPQ_ERROR_UNPACK;
    }
    tb = strm.total_out_lo32;

    BZ2_bzDecompressEnd(&strm);

    return tb;
}

/*
 * Decompress an MPQ mono WAVE-compressed stream.
 * The channel count is fixed to one so the shared WAVE decoder can validate
 * the payload format and reconstruct the original PCM byte stream.
 */
int64_t
libmpq__compression_decompress_wave_mono(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
)
{

    /* Transferred-byte count reported by the shared WAVE decoder. */
    int64_t tb = 0;

    if ((tb = libmpq__wave_decompress(out_buf, out_size, in_buf, in_size, 1)) < 0) {
        return tb;
    }

    return tb;
}

/*
 * Decompress an MPQ stereo WAVE-compressed stream.
 * The channel count is fixed to two, matching the stereo ADPCM framing and
 * predictor state expected by the shared WAVE decoder.
 */
int64_t
libmpq__compression_decompress_wave_stereo(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
)
{

    /* Transferred-byte count reported by the shared WAVE decoder. */
    int64_t tb = 0;

    if ((tb = libmpq__wave_decompress(out_buf, out_size, in_buf, in_size, 2)) < 0) {
        return tb;
    }

    return tb;
}

/* Adapt the private SPARSE codec to the multi-compression callback signature. */
int64_t
libmpq__compression_decompress_sparse(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
)
{
    return libmpq__sparse_decompress(in_buf, in_size, out_buf, out_size);
}

/*
 * Decode a Blizzard multi-compression stream by applying each flagged backend in order.
 * The leading mask selects supported codecs, and intermediate buffers preserve
 * each stage's output while the next stage consumes it.
 */
static int64_t
decompress_multi(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size, uint32_t format_version,
    int exact
)
{

    /* Compression mask state, temporary buffers and transferred-byte count. */
    int64_t tb = 0;
    uint32_t count = 0;
    uint32_t entries = (sizeof(dcmp_table) / sizeof(decompress_table_s));
    uint8_t *temp_buf = NULL;
    uint8_t *work_buf = 0;
    uint8_t decompress_flag;
    uint8_t decompress_unsupp;
    uint32_t i;

    if (in_buf == NULL || out_buf == NULL || in_size == 0) {
        return LIBMPQ_ERROR_UNPACK;
    }

    /* First byte selects the chained decompression backends for this block. */
    decompress_flag = decompress_unsupp = *in_buf++;

    in_size--;

    /* MPQ v2+ serializes LZMA as special method 0x12, not a bitmask chain. */
    if (format_version >= LIBMPQ_ARCHIVE_VERSION_2 &&
        decompress_flag == LIBMPQ_COMPRESSION_LZMA_METHOD) {
        return decompress_lzma(in_buf, in_size, out_buf, out_size);
    }

    /* Count supported algorithms and remember flags that have no local backend. */
    for (i = 0; i < entries; i++) {
        if (decompress_flag & dcmp_table[i].mask) {
            count++;
            decompress_unsupp &= ~dcmp_table[i].mask;
        }
    }

    /* Refuse streams that use a compression method from a newer unsupported format. */
    if (decompress_unsupp) {
        return LIBMPQ_ERROR_UNPACK;
    }

    /* Multiple backends need a temporary buffer between decompression stages. */
    if (count > 1) {
        if ((temp_buf = malloc(out_size)) == NULL) {
            return LIBMPQ_ERROR_MALLOC;
        }

        memset(temp_buf, 0, out_size);
    }

    /* Apply selected backends in table order, alternating buffers between stages. */
    for (i = 0, count = 0; i < entries; i++) {

        /* Apply this decompressor if its bit is present in the stream header. */
        if (decompress_flag & dcmp_table[i].mask) {

            /* Chained stages ping-pong between output and temporary storage. */
            if (count == 0)
                work_buf = temp_buf != NULL ? temp_buf : out_buf;
            else
                work_buf = (in_buf == out_buf) ? temp_buf : out_buf;

            /* Decompress the current stage with the mapped backend. */
            if (exact && dcmp_table[i].mask == LIBMPQ_COMPRESSION_ZLIB)
                tb = decompress_zlib(in_buf, in_size, work_buf, out_size, 1);
            else if (exact && dcmp_table[i].mask == LIBMPQ_COMPRESSION_BZIP2)
                tb = decompress_bzip2(in_buf, in_size, work_buf, out_size, 1);
            else
                tb = dcmp_table[i].decompress(in_buf, in_size, work_buf, out_size);

            /* Validate the actual stage buffer before feeding the next backend. */
            tb = libmpq__compression_checked_result(tb, out_size);
            if (tb < 0) {
                free(temp_buf);
                return tb;
            }
            in_size = (uint32_t)tb;
            in_buf = work_buf;

            count++;
        }
    }

    /* Copy the final stage back if it ended in the temporary buffer. */
    if (work_buf != out_buf) {
        memcpy(out_buf, in_buf, (size_t)tb);
    }

    free(temp_buf);

    return tb;
}

int64_t
libmpq__compression_decompress_bzip2(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
)
{
    return decompress_bzip2(in_buf, in_size, out_buf, out_size, 0);
}

int64_t
libmpq__compression_decompress_multi(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size, uint32_t version
)
{
    return decompress_multi(in_buf, in_size, out_buf, out_size, version, 0);
}

/* Tables have exact extents: framed codecs must consume their entire input. */
int64_t
libmpq__compression_decompress_table(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size, uint32_t version
)
{
    return decompress_multi(in_buf, in_size, out_buf, out_size, version, 1);
}

/*
 * Return whether the compression mask is allowed for this archive version
 * and writer policy.
 */
int32_t
libmpq__compression_allowed(
    uint32_t format_version, uint32_t mask, libmpq_compression_policy_t policy
)
{
    if (format_version > LIBMPQ_ARCHIVE_VERSION_4 ||
        (policy != LIBMPQ_COMPRESSION_POLICY_STANDARD &&
         policy != LIBMPQ_COMPRESSION_POLICY_EXTENDED))
        return 0;
    if (mask == LIBMPQ_COMPRESSION_LZMA)
        return format_version >= LIBMPQ_ARCHIVE_VERSION_2;
    if (mask & LIBMPQ_COMPRESSION_LZMA)
        return 0;

    /* Lossy ADPCM would corrupt the preceding SPARSE control/data stream. */
    if ((mask & LIBMPQ_COMPRESSION_SPARSE) &&
        (mask & (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO)))
        return 0;
    if ((mask & (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO)) ==
        (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO))
        return 0;
    if (format_version >= LIBMPQ_ARCHIVE_VERSION_2 &&
        (mask & (LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_BZIP2)) ==
            (LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_BZIP2)) {
        return 0;
    }

    /* STANDARD v2 uses a fixed method list instead of arbitrary chains. */
    if (format_version >= LIBMPQ_ARCHIVE_VERSION_2 && policy == LIBMPQ_COMPRESSION_POLICY_STANDARD)
        return mask == 0 || mask == LIBMPQ_COMPRESSION_ZLIB || mask == LIBMPQ_COMPRESSION_PKZIP ||
               mask == LIBMPQ_COMPRESSION_BZIP2 || mask == LIBMPQ_COMPRESSION_SPARSE ||
               mask == (LIBMPQ_COMPRESSION_SPARSE | LIBMPQ_COMPRESSION_ZLIB) ||
               mask == (LIBMPQ_COMPRESSION_SPARSE | LIBMPQ_COMPRESSION_BZIP2) ||
               mask == (LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_WAVE_MONO) ||
               mask == (LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_WAVE_STEREO);
    return (mask &
            ~(LIBMPQ_COMPRESSION_HUFFMAN | LIBMPQ_COMPRESSION_ZLIB | LIBMPQ_COMPRESSION_PKZIP |
              LIBMPQ_COMPRESSION_BZIP2 | LIBMPQ_COMPRESSION_SPARSE | LIBMPQ_COMPRESSION_WAVE_MONO |
              LIBMPQ_COMPRESSION_WAVE_STEREO)) == 0;
}

/* Bound the actual current stage, without imposing its limits on earlier input. */
int32_t
libmpq__compression_candidate_size(size_t input_size, uint32_t mask, size_t *capacity)
{
    size_t size;
    if (capacity == NULL)
        return LIBMPQ_ERROR_FORMAT;
    *capacity = 0;
    if (input_size > UINT32_MAX)
        return LIBMPQ_ERROR_SIZE;
    if (mask == LIBMPQ_COMPRESSION_SPARSE) {
        if (input_size < 7)
            return LIBMPQ_ERROR_UNPACK;
        size = input_size - 2;
    } else if (mask == LIBMPQ_COMPRESSION_HUFFMAN) {
        if (input_size > (SIZE_MAX - 64) / 2 || input_size > (UINT32_MAX - 64u) / 2)
            return LIBMPQ_ERROR_SIZE;
        size = input_size * 2 + 64;
    } else {
        if (mask != LIBMPQ_COMPRESSION_ZLIB && mask != LIBMPQ_COMPRESSION_BZIP2 &&
            mask != LIBMPQ_COMPRESSION_PKZIP && mask != LIBMPQ_COMPRESSION_WAVE_MONO &&
            mask != LIBMPQ_COMPRESSION_WAVE_STEREO)
            return LIBMPQ_ERROR_FORMAT;
        if (input_size > SIZE_MAX - input_size / 100 ||
            input_size + input_size / 100 > SIZE_MAX - 1024)
            return LIBMPQ_ERROR_SIZE;
        size = input_size + input_size / 100 + 1024;

/* Both zlib's uInt and bzip2's transfer lengths are unsigned int. */
#if SIZE_MAX > UINT_MAX
        if ((mask == LIBMPQ_COMPRESSION_ZLIB || mask == LIBMPQ_COMPRESSION_BZIP2) &&
            (input_size > UINT_MAX || size > UINT_MAX))
            return LIBMPQ_ERROR_SIZE;
#endif
    }
    *capacity = size;
    return 0;
}

/*
 * Apply one selected compression backend and replace the current buffer.
 * Each backend receives the current stage output and returns a newly owned
 * buffer, allowing the caller to retain the previous stage on fallback.
 */
static int32_t
compression_stage(uint8_t **data, size_t *size, uint32_t mask)
{
    uint8_t *out;
    size_t out_size;
    z_stream z;
    bz_stream b;
    int result;

    int32_t bounded = libmpq__compression_candidate_size(*size, mask, &out_size);
    if (bounded != 0)
        return bounded;
    out = malloc(out_size ? out_size : 1);
    if (out == NULL)
        return LIBMPQ_ERROR_MALLOC;
    if (mask == LIBMPQ_COMPRESSION_SPARSE) {
        int64_t encoded = libmpq__sparse_compress(*data, (uint32_t)*size, out, (uint32_t)out_size);
        if (encoded < 0) {
            free(out);
            return encoded;
        }
        out_size = (size_t)encoded;
    } else if (mask == LIBMPQ_COMPRESSION_PKZIP) {
        uint8_t *candidate = NULL;
        uint32_t candidate_size = 0;
        int32_t status;
        free(out);
        status = libmpq__pkzip_compress(*data, (uint32_t)*size, &candidate, &candidate_size);
        if (status < 0)
            return status;
        free(*data);
        *data = candidate;
        *size = candidate_size;
        return 0;
    } else if (mask == LIBMPQ_COMPRESSION_HUFFMAN) {
        struct huffman_tree_s *tree = calloc(1, sizeof(*tree));
        struct huffman_output_stream_s stream;
        int32_t encoded;
        if (tree == NULL) {
            free(out);
            return LIBMPQ_ERROR_MALLOC;
        }
        stream.out_buf = out;
        stream.capacity = (uint32_t)out_size;
        encoded = libmpq__huffman_encode(tree, &stream, *data, (uint32_t)*size);
        free(tree);
        if (encoded < 0) {
            free(out);
            return encoded;
        }
        free(*data);
        *data = out;
        *size = (size_t)encoded;
        return 0;
    } else if (mask == LIBMPQ_COMPRESSION_WAVE_MONO || mask == LIBMPQ_COMPRESSION_WAVE_STEREO) {
        uint8_t *candidate = NULL;
        uint32_t candidate_size = 0;
        int32_t status = libmpq__wave_compress(
            *data, (uint32_t)*size, &candidate, &candidate_size,
            mask == LIBMPQ_COMPRESSION_WAVE_MONO ? 1 : 2
        );
        free(out);
        if (status < 0)
            return status;
        free(*data);
        *data = candidate;
        *size = candidate_size;
        return 0;
    } else if (mask == LIBMPQ_COMPRESSION_ZLIB) {
        memset(&z, 0, sizeof(z));
        z.next_in = *data;
        z.avail_in = (uInt)*size;
        z.next_out = out;
        z.avail_out = (uInt)out_size;
        result = deflateInit(&z, Z_DEFAULT_COMPRESSION);
        if (result != Z_OK) {
            free(out);
            return LIBMPQ_ERROR_UNPACK;
        }
        result = deflate(&z, Z_FINISH);
        if (result == Z_STREAM_END)
            result = deflateEnd(&z);
        else
            deflateEnd(&z);
        if (result != Z_OK) {
            free(out);
            return LIBMPQ_ERROR_UNPACK;
        }
        if ((uint64_t)z.total_out > out_size) {
            free(out);
            return LIBMPQ_ERROR_SIZE;
        }
        out_size = (size_t)z.total_out;
    } else {
        memset(&b, 0, sizeof(b));
        b.next_in = (char *)*data;
        b.avail_in = (unsigned int)*size;
        b.next_out = (char *)out;
        b.avail_out = (unsigned int)out_size;
        result = BZ2_bzCompressInit(&b, 9, 0, 30);
        if (result != BZ_OK) {
            free(out);
            return LIBMPQ_ERROR_UNPACK;
        }
        do {
            result = BZ2_bzCompress(&b, BZ_FINISH);
        } while (result == BZ_FINISH_OK);
        if (result == BZ_STREAM_END)
            result = BZ2_bzCompressEnd(&b);
        else
            BZ2_bzCompressEnd(&b);
        if (result != BZ_OK) {
            free(out);
            return LIBMPQ_ERROR_UNPACK;
        }
        if (b.total_out_hi32 != 0 || (uint64_t)b.total_out_lo32 > out_size) {
            free(out);
            return LIBMPQ_ERROR_SIZE;
        }
        out_size = (size_t)b.total_out_lo32;
    }
    free(*data);
    *data = out;
    *size = out_size;
    return 0;
}

/*
 * Apply the selected compression chain and return its actual successful mask.
 * Stages run in canonical Storm order, and a stage is kept only when it saves
 * at least two bytes; the emitted mask therefore describes actual reductions.
 */
int32_t
libmpq__compression_encode_sector(
    const uint8_t *input, size_t input_size, uint32_t requested, uint32_t format_version,
    libmpq_compression_policy_t policy, uint8_t **output, size_t *output_size, uint8_t *emitted_mask
)
{
    uint8_t *data;
    size_t size;
    uint32_t masks[] = { LIBMPQ_COMPRESSION_SPARSE,      LIBMPQ_COMPRESSION_WAVE_MONO,
                         LIBMPQ_COMPRESSION_WAVE_STEREO, LIBMPQ_COMPRESSION_HUFFMAN,
                         LIBMPQ_COMPRESSION_ZLIB,        LIBMPQ_COMPRESSION_PKZIP,
                         LIBMPQ_COMPRESSION_BZIP2 };
    size_t i;

    if (!libmpq__compression_allowed(format_version, requested, policy))
        return LIBMPQ_ERROR_FORMAT;
    if (input_size > UINT32_MAX)
        return LIBMPQ_ERROR_SIZE;
    if (requested == LIBMPQ_COMPRESSION_LZMA)
        return encode_lzma(input, input_size, output, output_size, emitted_mask);
    data = malloc(input_size ? input_size : 1);
    if (data == NULL)
        return LIBMPQ_ERROR_MALLOC;
    memcpy(data, input, input_size);
    size = input_size;
    *emitted_mask = 0;

    /* Try each requested codec independently so expansion does not poison later stages. */
    for (i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        if (requested & masks[i]) {
            size_t before = size;
            uint8_t *saved = malloc(before ? before : 1);
            int32_t result;
            if (saved == NULL) {
                free(data);
                return LIBMPQ_ERROR_MALLOC;
            }
            memcpy(saved, data, before);
            result = compression_stage(&data, &size, masks[i]);
            if (result < 0) {
                free(saved);
                continue;
            }
            if (size <= before - (before >= 2 ? 2 : before))
                *emitted_mask |= (uint8_t)masks[i];
            else {
                free(data);
                data = saved;
                size = before;
                saved = NULL;
            }
            free(saved);
        }
    }

    /* Skipped stages must not leave a disallowed method; restore raw input. */
    if (!libmpq__compression_allowed(format_version, *emitted_mask, policy)) {
        free(data);
        data = malloc(input_size ? input_size : 1);
        if (data == NULL)
            return LIBMPQ_ERROR_MALLOC;
        memcpy(data, input, input_size);
        size = input_size;
        *emitted_mask = 0;
    }
    if (*emitted_mask == 0 || size >= input_size || input_size - size <= 1) {
        *emitted_mask = 0;
        *output = data;
        *output_size = size;
    } else {
        if (size == SIZE_MAX || size >= UINT32_MAX) {
            free(data);
            return LIBMPQ_ERROR_SIZE;
        }
        uint8_t *packed = realloc(data, size + 1);
        if (packed == NULL) {
            free(data);
            return LIBMPQ_ERROR_MALLOC;
        }
        memmove(packed + 1, packed, size);
        packed[0] = *emitted_mask;
        *output = packed;
        *output_size = size + 1;
    }
    return 0;
}

/* Preserve a decoded byte count while rejecting output beyond its capacity. */
int64_t
libmpq__compression_checked_result(int64_t result, uint32_t capacity)
{
    if (result < 0)
        return result;
    if (result > capacity)
        return LIBMPQ_ERROR_UNPACK;
    return result;
}

/*
 * Decompress one archive block according to its MPQ compression flags.
 * Raw data is copied directly, while PKWARE and multi-compression payloads
 * are dispatched to the codec layer with MPQ-compatible expansion semantics.
 */
int64_t
libmpq__compression_decompress_block(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size,
    uint32_t compression_type, uint32_t format_version
)
{
    int64_t tb = 0;
    int pkzip = compression_type == LIBMPQ_FLAG_COMPRESS_PKZIP;

    if (compression_type == LIBMPQ_FLAG_COMPRESS_NONE) {
        if (in_size < out_size)
            return LIBMPQ_ERROR_SIZE;
        if (out_buf != in_buf)
            memcpy(out_buf, in_buf, out_size);
        tb = out_size;
    } else if (compression_type == LIBMPQ_FLAG_COMPRESS_PKZIP ||
               compression_type == LIBMPQ_FLAG_COMPRESS_MULTI) {
        if (compression_type == LIBMPQ_FLAG_COMPRESS_PKZIP) {
            if (in_size >= out_size) {
                memcpy(out_buf, in_buf, out_size);
                tb = out_size;
            } else if ((tb = libmpq__compression_decompress_pkzip(
                            in_buf, in_size, out_buf, out_size
                        )) < 0) {
                return tb;
            }
        } else if (in_size < out_size) {

            if (in_buf != NULL && in_size > 0)
                pkzip = (in_buf[0] & LIBMPQ_COMPRESSION_PKZIP) != 0;
            if ((tb = libmpq__compression_decompress_multi(
                     in_buf, in_size, out_buf, out_size, format_version
                 )) < 0)
                return tb;
        } else {
            memcpy(out_buf, in_buf, out_size);
            tb = out_size;
        }
    }

    /*
     * A PKWARE stage may produce a shorter intermediate stream, but a complete
     * MPQ block must produce exactly its declared unpacked size.
     */
    if (pkzip && tb >= 0 && tb != out_size)
        return LIBMPQ_ERROR_UNPACK;
    return libmpq__compression_checked_result(tb, out_size);
}
