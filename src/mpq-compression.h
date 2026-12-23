/*
 *  mpq-compression.h -- MPQ compression and decompression declarations.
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

#ifndef LIBMPQ_COMPRESSION_H
#define LIBMPQ_COMPRESSION_H

#include <stddef.h>
#include <stdint.h>

/* Use the public definitions for compression-stage bits and writer policies. */
#include <libmpq/mpq.h>

/* Internal marker for an uncompressed block in the dispatch path. */
#define LIBMPQ_FLAG_COMPRESS_NONE 0x00000300

/* MPQ v2+ serializes LZMA as a special method, not a stage-mask combination. */
#define LIBMPQ_COMPRESSION_LZMA_METHOD 0x12u
#define LIBMPQ_LZMA_USE_FILTER 0u
#define LIBMPQ_LZMA_PROPERTIES_SIZE 5u
#define LIBMPQ_LZMA_HEADER_SIZE 14u
#define LIBMPQ_LZMA_TOTAL_OVERHEAD 15u

/* Bound the LZMA1 dictionary and estimated decoder memory separately. */
#define LIBMPQ_LZMA_DICTIONARY_SIZE_MAX (64u * 1024u * 1024u)
#define LIBMPQ_LZMA_DECODER_MEMORY_MAX (65u * 1024u * 1024u)

/* A reader returns zero bytes only at end of its declared packed input. */
typedef int32_t (*libmpq_compression_read_fn)(
    void *context, uint8_t *buffer, size_t capacity, size_t *transferred
);

/* A writer borrows each decoded chunk only for the duration of the call. */
typedef int32_t (*libmpq_compression_write_fn)(void *context, const uint8_t *buffer, size_t size);

/*
 * Decode one framed codec payload after its MPQ method selector. The reader
 * must provide at most input_size bytes. Output is delivered in bounded
 * chunks no larger than output_chunk after checking output_capacity. The
 * chunk size must be from 1 through 4096. Exact input requires the reported
 * consumed count to match input_size. PKWARE bit refill can consume padding
 * after its end marker, so this check does not establish a strict trailing
 * byte policy for PKWARE. SPARSE and ADPCM consume all declared input on
 * success. LZMA always requires complete input and exact output regardless
 * of the flags. The reader may have fetched beyond the consumed position and
 * cannot be rewound through this interface. Exact output requires
 * output_capacity bytes for each supported codec. On failure, both counts are zero
 * and the caller must discard any chunks already delivered to its writer.
 * The caller owns both contexts and must keep them alive until return.
 */
int32_t libmpq__compression_decode_incremental(
    uint32_t method, uint32_t version, uint64_t input_size, uint64_t output_capacity,
    size_t output_chunk, int exact_input, int exact_output, libmpq_compression_read_fn reader,
    void *reader_context, libmpq_compression_write_fn writer, void *writer_context,
    uint64_t *input_consumed, uint64_t *output_size
);

/*
 * Decode a leading MPQ method selector and its selected stages. Each stage
 * is bounded by output_capacity, but only the final stage must satisfy
 * exact_output. Intermediate results are stored in private temporary files
 * and their measured lengths are passed to the next stage. The first stage
 * consumes caller-owned input; the last writes to caller-owned output.
 * input_consumed includes the selector and counts logical consumption; the
 * input callback may physically fetch beyond that position.
 * Zlib and Bzip2 require complete logical input only when exact_input is
 * requested. LZMA always requires complete input and exact output. Native
 * codecs retain their individual end-marker or whole-input contracts.
 * On failure, both counts are zero and the caller discards any final output
 * already delivered. No temporary file is created for a single method.
 */
int32_t libmpq__compression_decode_incremental_multi(
    uint32_t version, uint64_t input_size, uint64_t output_capacity, size_t output_chunk,
    int exact_input, int exact_output, libmpq_compression_read_fn reader, void *reader_context,
    libmpq_compression_write_fn writer, void *writer_context, uint64_t *input_consumed,
    uint64_t *output_size
);

/*
 * Codec callback signature used by the multi-compression dispatcher. The
 * input and output buffers are owned by the caller; a successful codec
 * returns the number of bytes written, while a negative result is a libmpq
 * error code. Implementations must not write beyond out_size bytes.
 */
typedef int64_t (*DECOMPRESS)(uint8_t *, uint32_t, uint8_t *, uint32_t);

/*
 * Associates one serialized MPQ compression flag with its decoder. The table
 * is ordered independently from the mask bits because chained streams are
 * decoded in the reverse of their encoding order.
 */
typedef struct
{
    uint32_t mask;         /* Compression flag handled by this entry. */
    DECOMPRESS decompress; /* Backend implementation. */
} decompress_table_s;

/*
 * Decode an adaptive-Huffman MPQ stream.
 *
 * The input and output storage remain caller-owned. The decoder consumes the
 * format's four-byte bit-buffer prefix and returns the number of bytes placed
 * in out_buf, or a negative libmpq error when the stream is invalid or memory
 * cannot be allocated.
 */
extern int64_t libmpq__compression_decompress_huffman(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
);

/* Decode a zlib stream into out_buf, returning bytes written or a codec error. */
extern int64_t libmpq__compression_decompress_zlib(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
);

/* Decode a PKWARE DCL stream into out_buf, returning bytes written or a codec error. */
extern int64_t libmpq__compression_decompress_pkzip(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
);

/* Decode a bzip2 stream into out_buf, returning bytes written or a codec error. */
extern int64_t libmpq__compression_decompress_bzip2(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
);

/* Decode a lossless SPARSE zero-run stream into caller-owned storage. */
extern int64_t libmpq__compression_decompress_sparse(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
);

/* Decode a mono MPQ ADPCM stream into PCM bytes in out_buf. */
extern int64_t libmpq__compression_decompress_wave_mono(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
);

/* Decode a stereo MPQ ADPCM stream into interleaved PCM bytes in out_buf. */
extern int64_t libmpq__compression_decompress_wave_stereo(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size
);

/*
 * Decode a Blizzard multi-compression block. The leading mask selects the
 * stages; each stage receives the previous stage's complete output, and the
 * final result is copied to out_buf. Unknown combinations and undersized
 * output buffers are rejected with a negative libmpq error. format_version
 * is the serialized MPQ header version: 0=v1, 1=v2, 2=v3.
 */
extern int64_t libmpq__compression_decompress_multi(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size, uint32_t format_version
);

/* Validate a writer policy and mask for the serialized MPQ version (0=v1, 1=v2, 2=v3). */
int32_t libmpq__compression_allowed(
    uint32_t format_version, uint32_t mask, libmpq_compression_policy_t policy
);

/* Check one stage's candidate arithmetic and native codec capacities before allocation. */
int32_t libmpq__compression_candidate_size(size_t input_size, uint32_t mask, size_t *capacity);

/*
 * Encode one sector through the requested codec chain.
 *
 * On success, output receives newly allocated storage owned by the caller and
 * output_size receives its length. emitted_mask reports the stages actually
 * used, allowing the writer to fall back to raw storage when compression
 * expands the sector. The input remains untouched on every return path.
 */
int32_t libmpq__compression_encode_sector(
    const uint8_t *input, size_t input_size, uint32_t requested, uint32_t format_version,
    libmpq_compression_policy_t policy, uint8_t **output, size_t *output_size, uint8_t *emitted_mask
);

/* Preserve errors and reject a decoded count beyond the supplied capacity. */
int64_t libmpq__compression_checked_result(int64_t result, uint32_t capacity);

/*
 * Decode one archive block according to compression_type. Raw blocks are
 * copied directly; compressed blocks are dispatched through the multi-stage
 * decoder. The return value is the number of unpacked bytes or a negative
 * libmpq error, and neither caller-provided buffer is released here.
 */
int64_t libmpq__compression_decompress_block(
    uint8_t *in_buf, uint32_t in_size, uint8_t *out_buf, uint32_t out_size,
    uint32_t compression_type, uint32_t format_version
);

/* Table-only dispatch: additionally reject trailing input in framed zlib/bzip2 stages. */
int64_t libmpq__compression_decompress_table(
    uint8_t *input, uint32_t input_size, uint8_t *output, uint32_t output_size, uint32_t version
);

#endif /* LIBMPQ_COMPRESSION_H */
