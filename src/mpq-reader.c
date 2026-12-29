/*
 *  mpq-reader.c -- internal archive reader implementation.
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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "mpq-api.h"
#include "mpq-attributes.h"
#include "mpq-block.h"
#include "mpq-compression.h"
#include "mpq-crypto.h"
#include "mpq-endian.h"
#include "mpq-file.h"
#include "mpq-md5.h"
#include "mpq-reader.h"
#include "mpq-source.h"
#include "mpq-verify.h"

#include <stdlib.h>
#include <string.h>
#include <zlib.h>

/*
 * Accumulate a serialized range without wrapping.
 * Callers decide whether zero-length ranges are meaningful.
 */
static int32_t
extend_extent(uint64_t offset, uint64_t length, uint64_t *extent)
{
    uint64_t end;
    if (offset > UINT64_MAX - length)
        return LIBMPQ_ERROR_FORMAT;
    end = offset + length;
    if (end > *extent)
        *extent = end;
    return 0;
}

/* Classic rows have explicit provenance; consumers never assume entry order. */
int32_t
libmpq__entry_index_from_classic(
    const mpq_archive_s *archive, uint32_t block_index, uint32_t *entry_index
)
{
    uint32_t index;
    if (entry_index != NULL)
        *entry_index = UINT32_MAX;
    if (archive == NULL || entry_index == NULL || archive->classic_entry_indices == NULL ||
        archive->mpq_entry == NULL || block_index >= archive->mpq_header.block_table_count)
        return LIBMPQ_ERROR_FORMAT;
    index = archive->classic_entry_indices[block_index];
    if (index >= archive->entry_count ||
        (archive->mpq_entry[index].source_mask & LIBMPQ_ENTRY_SOURCE_CLASSIC) == 0 ||
        archive->mpq_entry[index].classic_source_index != block_index)
        return LIBMPQ_ERROR_FORMAT;
    *entry_index = index;
    return 0;
}

int32_t
libmpq__entry_index_from_bet(
    const mpq_archive_s *archive, uint64_t bet_index, uint32_t *entry_index
)
{
    uint32_t index;
    if (entry_index != NULL)
        *entry_index = UINT32_MAX;
    if (archive == NULL || entry_index == NULL || archive->bet_entry_indices == NULL ||
        archive->mpq_entry == NULL || bet_index >= archive->mpq_bet.header.entry_count)
        return LIBMPQ_ERROR_FORMAT;
    index = archive->bet_entry_indices[bet_index];
    if (index >= archive->entry_count ||
        (archive->mpq_entry[index].source_mask & LIBMPQ_ENTRY_SOURCE_BET) == 0 ||
        archive->mpq_entry[index].bet_source_index != bet_index)
        return LIBMPQ_ERROR_FORMAT;
    *entry_index = index;
    return 0;
}

static int32_t table_size(uint32_t count, size_t item_size, size_t *size);

/* A zero digest denotes unavailable structural integrity metadata. */
static int
md5_present(const uint8_t expected[LIBMPQ_MD5_SIZE])
{
    static const uint8_t zero[LIBMPQ_MD5_SIZE] = { 0 };
    return memcmp(expected, zero, sizeof(zero)) != 0;
}

/* Check supplied digests against original stored bytes without modifying either. */
static int32_t
verify_md5(const uint8_t *data, size_t size, const uint8_t expected[LIBMPQ_MD5_SIZE])
{
    mpq_md5_s context;
    uint8_t actual[LIBMPQ_MD5_SIZE];
    if (!md5_present(expected))
        return 0;
    libmpq__md5_init(&context);
    libmpq__md5_update(&context, data, size);
    libmpq__md5_final(&context, actual);
    return memcmp(actual, expected, sizeof(actual)) == 0 ? 0 : LIBMPQ_ERROR_FORMAT;
}

/* Earlier headers delimit compressed classic tables by the next known boundary. */
static int32_t
classic_table_size(const mpq_archive_s *archive, int block, size_t decoded, size_t *stored)
{
    uint64_t position = block ? archive->mpq_header.block_table_offset |
                                    ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32)
                              : archive->mpq_header.hash_table_offset |
                                    ((uint64_t)archive->mpq_header_ex.hash_table_offset_high << 32);
    uint64_t next = block ? archive->mpq_header_ex.extended_offset
                          : archive->mpq_header.block_table_offset |
                                ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32);
    uint64_t length = decoded;
    uint32_t version = archive->mpq_header.version;
    *stored = decoded;
    if (version == LIBMPQ_ARCHIVE_VERSION_4) {
        length = block ? archive->mpq_header_v4.block_table_size
                       : archive->mpq_header_v4.hash_table_size;
    } else if (decoded != 0 && version >= LIBMPQ_ARCHIVE_VERSION_2) {
        if (next > position) {
            if (next - position < length)
                length = next - position;
        } else if (block && next == 0) {
            uint64_t end =
                libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3);

            /* V2's 32-bit size is reliable here only when it agrees with the source. */
            if (version == LIBMPQ_ARCHIVE_VERSION_3 ||
                (archive->archive_offset >= 0 &&
                 (uint64_t)archive->archive_offset <= archive->file_size &&
                 end == archive->file_size - (uint64_t)archive->archive_offset)) {
                if (end <= position)
                    return LIBMPQ_ERROR_FORMAT;
                if (end - position < length)
                    length = end - position;
            }
        }
    }
    if (length > decoded || (decoded != 0 && length == 0) || length > SIZE_MAX)
        return LIBMPQ_ERROR_FORMAT;

    /* Reuse the extended metadata decompression budget before allocating entry arrays. */
    if (length < decoded && decoded > LIBMPQ_EXT_TABLE_MAX_SIZE)
        return LIBMPQ_ERROR_UNPACK;
    *stored = (size_t)length;
    return 0;
}

/* Expose the same stored table bounds used by the reader to private layout validation. */
int32_t
libmpq__reader_classic_table_sizes(const mpq_archive_s *archive, uint64_t sizes[2])
{
    for (int block = 0; block < 2; ++block) {
        size_t decoded;
        size_t stored;
        uint32_t count =
            block ? archive->mpq_header.block_table_count : archive->mpq_header.hash_table_count;
        int32_t result = table_size(count, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &decoded);
        if (result == 0)
            result = classic_table_size(archive, block, decoded, &stored);
        if (result != 0)
            return result;
        sizes[block] = stored;
    }
    return 0;
}

/* Validate a v4 stored extent before allocation or archive-relative I/O translation. */
static int32_t
validate_table_extent(
    const mpq_archive_s *archive, uint64_t position, uint64_t stored_size, uint64_t minimum,
    uint64_t maximum
)
{
    uint64_t extent = libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3);
    uint64_t base;
    if (archive->archive_offset < 0)
        return LIBMPQ_ERROR_FORMAT;
    base = (uint64_t)archive->archive_offset;
    if (base > archive->file_size || extent < archive->mpq_header.header_size ||
        extent > (uint64_t)INT64_MAX - base || extent > archive->file_size - base)
        return LIBMPQ_ERROR_FORMAT;
    if (position == 0)
        return stored_size == 0 && minimum == 0 ? 0 : LIBMPQ_ERROR_FORMAT;
    if (stored_size < minimum || stored_size > maximum || stored_size > SIZE_MAX ||
        position < archive->mpq_header.header_size || position > extent ||
        stored_size > extent - position || position > (uint64_t)INT64_MAX - base ||
        base + position > archive->file_size || stored_size > archive->file_size - base - position)
        return LIBMPQ_ERROR_FORMAT;
    return 0;
}

/*
 * Verify trailing raw digests separately from header-level table hashes.
 * Older writers omitted these arrays; a following table/member at the exact
 * envelope end identifies unavailable storage, not a successful checksum.
 */
int32_t
libmpq__reader_verify_ext_raw_md5(mpq_archive_s *archive, uint32_t signature)
{
    uint64_t positions[5];
    uint64_t sizes[5];
    uint64_t position;
    uint64_t size;
    uint64_t chunks;
    uint64_t digest_position;
    uint64_t digest_end;
    uint64_t base;
    uint32_t chunk_size;
    uint32_t mismatch;
    int32_t result;
    if (archive == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (archive->write_mode)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    if (signature != LIBMPQ_HET_SIGNATURE && signature != LIBMPQ_BET_SIGNATURE)
        return LIBMPQ_ERROR_FORMAT;
    chunk_size = archive->mpq_header_v4.raw_chunk_size;
    if (archive->mpq_header.version != LIBMPQ_ARCHIVE_VERSION_4 || chunk_size == 0)
        return LIBMPQ_ERROR_EXIST;
    positions[0] = archive->mpq_header.hash_table_offset |
                   ((uint64_t)archive->mpq_header_ex.hash_table_offset_high << 32);
    positions[1] = archive->mpq_header.block_table_offset |
                   ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32);
    positions[2] = archive->mpq_header_ex.extended_offset;
    positions[3] = archive->mpq_header_v3.het_table_offset;
    positions[4] = archive->mpq_header_v3.bet_table_offset;
    sizes[0] = archive->mpq_header_v4.hash_table_size;
    sizes[1] = archive->mpq_header_v4.block_table_size;
    sizes[2] = archive->mpq_header_v4.hi_block_table_size;
    sizes[3] = archive->mpq_header_v4.het_table_size;
    sizes[4] = archive->mpq_header_v4.bet_table_size;
    position = positions[signature == LIBMPQ_HET_SIGNATURE ? 3 : 4];
    size = sizes[signature == LIBMPQ_HET_SIGNATURE ? 3 : 4];
    if (position == 0 && size == 0)
        return LIBMPQ_ERROR_EXIST;
    result = validate_table_extent(
        archive, position, size, LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE + 1, LIBMPQ_EXT_TABLE_MAX_SIZE
    );
    if (result != 0)
        return result;
    chunks = (size - 1) / chunk_size + 1;
    digest_position = position + size;
    for (uint64_t i = 0; i < (uint64_t)archive->entry_count + 5; ++i) {
        if (i >= 5 && (archive->mpq_entry[i - 5].flags & LIBMPQ_FLAG_EXISTS) == 0)
            continue;
        uint64_t start = i < 5 ? positions[i] : archive->mpq_entry[i - 5].offset;
        uint64_t length = i < 5 ? sizes[i] : archive->mpq_entry[i - 5].packed_size;
        if (length != 0 && start == digest_position)
            return LIBMPQ_ERROR_EXIST;
    }
    digest_end = libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3);
    if (digest_position == digest_end)
        return LIBMPQ_ERROR_EXIST;
    if (chunks > (digest_end - digest_position) / LIBMPQ_MD5_SIZE)
        return LIBMPQ_ERROR_FORMAT;
    digest_end = digest_position + chunks * LIBMPQ_MD5_SIZE;
    base = (uint64_t)archive->archive_offset;
    if (digest_end > (uint64_t)INT64_MAX - base || base > archive->file_size ||
        digest_end > archive->file_size - base)
        return LIBMPQ_ERROR_READ;

    /* Never interpret another table or a stored member as a digest array. */
    for (uint64_t i = 0; i < (uint64_t)archive->entry_count + 5; ++i) {
        if (i >= 5 && (archive->mpq_entry[i - 5].flags & LIBMPQ_FLAG_EXISTS) == 0)
            continue;
        uint64_t start = i < 5 ? positions[i] : archive->mpq_entry[i - 5].offset;
        uint64_t length = i < 5 ? sizes[i] : archive->mpq_entry[i - 5].packed_size;
        if (length != 0 && start < digest_end &&
            (start >= digest_position || length > digest_position - start))
            return start == digest_position ? LIBMPQ_ERROR_EXIST : LIBMPQ_ERROR_FORMAT;
    }
    position += base;
    digest_position += base;
    return libmpq__verify_raw_chunks(
        archive, position, size, digest_position, chunk_size, 1, &mismatch
    );
}

/* V4 table positions are independent; decoded classic geometry remains count-based. */
static int32_t
validate_v4_header(const mpq_archive_s *archive)
{
    const mpq_header_v4_s *v4 = &archive->mpq_header_v4;
    uint64_t positions[5] = { archive->mpq_header.hash_table_offset |
                                  ((uint64_t)archive->mpq_header_ex.hash_table_offset_high << 32),
                              archive->mpq_header.block_table_offset |
                                  ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32),
                              archive->mpq_header_ex.extended_offset,
                              archive->mpq_header_v3.het_table_offset,
                              archive->mpq_header_v3.bet_table_offset };
    uint64_t sizes[5] = { v4->hash_table_size, v4->block_table_size, v4->hi_block_table_size,
                          v4->het_table_size, v4->bet_table_size };
    const uint8_t *digests[5] = { v4->hash_table_md5, v4->block_table_md5, v4->hi_block_table_md5,
                                  v4->het_table_md5, v4->bet_table_md5 };
    size_t decoded[3];
    uint32_t hashes = archive->mpq_header.hash_table_count;
    uint32_t blocks = archive->mpq_header.block_table_count;
    int32_t result;
    if ((hashes != 0 && (hashes & (hashes - 1u)) != 0) ||
        (blocks != 0 && hashes == 0 && positions[3] == 0) ||
        ((positions[3] == 0) != (positions[4] == 0)) || ((positions[3] == 0) != (sizes[3] == 0)) ||
        ((positions[4] == 0) != (sizes[4] == 0)) ||
        table_size(hashes, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &decoded[0]) != 0 ||
        table_size(blocks, LIBMPQ_BLOCK_ENTRY_WIRE_SIZE, &decoded[1]) != 0 ||
        table_size(blocks, LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE, &decoded[2]) != 0 ||
        (blocks != 0 &&
         (SIZE_MAX / blocks < sizeof(mpq_entry_s) || SIZE_MAX / blocks < sizeof(mpq_map_s) ||
          SIZE_MAX / blocks < sizeof(mpq_file_s *))))
        return LIBMPQ_ERROR_FORMAT;
    for (size_t i = 0; i < 5; ++i) {
        uint64_t minimum = i < 3 ? (decoded[i] != 0 && (i != 2 || positions[i] != 0))
                                 : (positions[i] != 0 ? LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE + 1 : 0);
        result = validate_table_extent(
            archive, positions[i], sizes[i], minimum, i < 3 ? UINT32_MAX : LIBMPQ_EXT_TABLE_MAX_SIZE
        );
        if (result != 0)
            return result;
        if (positions[i] == 0 && md5_present(digests[i]))
            return LIBMPQ_ERROR_FORMAT;
    }
    for (size_t i = 0; i < 3; ++i) {
        if (i == 2 && positions[i] == 0)
            continue;
        if (sizes[i] > decoded[i] || (decoded[i] != 0 && sizes[i] == 0))
            return LIBMPQ_ERROR_FORMAT;

        /* Hi-block entries are neither encrypted nor compressed. */
        if (i == 2 && sizes[i] < decoded[i])
            return LIBMPQ_ERROR_UNPACK;
    }
    return 0;
}

/* V3 skips absent structures when deriving bounds; v4 uses explicit stored sizes. */
int32_t
libmpq__reader_ext_table_sizes(const mpq_archive_s *archive, uint64_t *het_size, uint64_t *bet_size)
{
    uint64_t positions[6];
    uint64_t lengths[5];
    size_t i;
    size_t j;
    if (het_size == NULL || bet_size == NULL || archive == NULL)
        return LIBMPQ_ERROR_FORMAT;
    *het_size = *bet_size = 0;
    if (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        int32_t result = validate_table_extent(
            archive, archive->mpq_header_v3.het_table_offset, archive->mpq_header_v4.het_table_size,
            archive->mpq_header_v3.het_table_offset != 0 ? LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE + 1
                                                         : 0,
            LIBMPQ_EXT_TABLE_MAX_SIZE
        );
        if (result == 0)
            result = validate_table_extent(
                archive, archive->mpq_header_v3.bet_table_offset,
                archive->mpq_header_v4.bet_table_size,
                archive->mpq_header_v3.bet_table_offset != 0 ? LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE + 1
                                                             : 0,
                LIBMPQ_EXT_TABLE_MAX_SIZE
            );
        if (result != 0)
            return result;
        *het_size = archive->mpq_header_v4.het_table_size;
        *bet_size = archive->mpq_header_v4.bet_table_size;
        return 0;
    }
    positions[0] = archive->mpq_header_v3.het_table_offset;
    positions[1] = archive->mpq_header_v3.bet_table_offset;
    positions[2] = archive->mpq_header.hash_table_count == 0
                       ? 0
                       : archive->mpq_header.hash_table_offset |
                             ((uint64_t)archive->mpq_header_ex.hash_table_offset_high << 32);
    positions[3] = archive->mpq_header.block_table_count == 0
                       ? 0
                       : archive->mpq_header.block_table_offset |
                             ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32);
    positions[4] = archive->mpq_header_ex.extended_offset;
    positions[5] = libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3);
    lengths[0] = lengths[1] = LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE;
    lengths[2] = (uint64_t)archive->mpq_header.hash_table_count * LIBMPQ_HASH_ENTRY_WIRE_SIZE;
    lengths[3] = (uint64_t)archive->mpq_header.block_table_count * LIBMPQ_BLOCK_ENTRY_WIRE_SIZE;
    lengths[4] = (uint64_t)archive->mpq_header.block_table_count * LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE;
    for (int block = 0; block < 2; ++block) {
        size_t decoded;
        size_t stored;
        uint32_t count =
            block ? archive->mpq_header.block_table_count : archive->mpq_header.hash_table_count;
        if (table_size(count, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &decoded) != 0 ||
            classic_table_size(archive, block, decoded, &stored) != 0)
            return LIBMPQ_ERROR_FORMAT;
        lengths[2 + block] = stored;
    }
    for (i = 0; i < 5; i++) {
        if (positions[i] == 0)
            continue;
        if (positions[i] < archive->mpq_header.header_size)
            return LIBMPQ_ERROR_FORMAT;
        for (j = i + 1; j < 5 && positions[j] == 0; j++) {
        }
        if (positions[i] >= positions[j] || lengths[i] > positions[j] - positions[i])
            return LIBMPQ_ERROR_FORMAT;
        if (i == 0)
            *het_size = positions[j] - positions[i];
        if (i == 1)
            *bet_size = positions[j] - positions[i];
    }
    return 0;
}

/* Bound every known v3 table range by its authoritative archive extent. */
static int32_t
validate_v3_header(const mpq_archive_s *archive)
{
    uint64_t size = libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3);
    uint64_t hash = archive->mpq_header.hash_table_offset |
                    ((uint64_t)archive->mpq_header_ex.hash_table_offset_high << 32);
    uint64_t block = archive->mpq_header.block_table_offset |
                     ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32);
    uint64_t high = archive->mpq_header_ex.extended_offset;
    uint64_t bet = archive->mpq_header_v3.bet_table_offset;
    uint64_t het = archive->mpq_header_v3.het_table_offset;
    uint32_t hashes = archive->mpq_header.hash_table_count;
    uint32_t blocks = archive->mpq_header.block_table_count;
    size_t decoded;
    size_t hash_size;
    size_t block_size;

    if (table_size(hashes, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &decoded) != 0 ||
        classic_table_size(archive, 0, decoded, &hash_size) != 0 ||
        table_size(blocks, LIBMPQ_BLOCK_ENTRY_WIRE_SIZE, &decoded) != 0 ||
        classic_table_size(archive, 1, decoded, &block_size) != 0)
        return LIBMPQ_ERROR_FORMAT;

    if (archive->archive_offset < 0 || size < archive->mpq_header.header_size ||
        size > (uint64_t)INT64_MAX - (uint64_t)archive->archive_offset ||
        (uint64_t)archive->archive_offset > archive->file_size ||
        size > archive->file_size - (uint64_t)archive->archive_offset)
        return LIBMPQ_ERROR_FORMAT;
    if ((blocks != 0 && hashes == 0 && het == 0) || ((bet == 0) != (het == 0)))
        return LIBMPQ_ERROR_FORMAT;
    if (hashes != 0 && ((hashes & (hashes - 1u)) != 0 || hash < archive->mpq_header.header_size ||
                        hash > size || hash_size > size - hash))
        return LIBMPQ_ERROR_FORMAT;
    if (blocks != 0 &&
        (block < archive->mpq_header.header_size || block > size || block_size > size - block))
        return LIBMPQ_ERROR_FORMAT;
    if (high != 0 && (high < archive->mpq_header.header_size || high > size ||
                      (uint64_t)blocks * LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE > size - high))
        return LIBMPQ_ERROR_FORMAT;
    if ((bet != 0 && (bet < archive->mpq_header.header_size || bet >= size)) ||
        (het != 0 && (het < archive->mpq_header.header_size || het >= size)))
        return LIBMPQ_ERROR_FORMAT;
    if (het != 0) {
        uint64_t het_size;
        uint64_t bet_size;
        return libmpq__reader_ext_table_sizes(archive, &het_size, &bet_size);
    }
    return 0;
}

/* Read exact stored bytes, authenticate before decryption, then decode bounded framing. */
static int32_t
classic_table_load(mpq_archive_s *archive, int block, size_t decoded, uint8_t **data)
{
    size_t stored;
    uint8_t *input = NULL;
    uint8_t *output = NULL;
    uint64_t position = block ? archive->mpq_header.block_table_offset |
                                    ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32)
                              : archive->mpq_header.hash_table_offset |
                                    ((uint64_t)archive->mpq_header_ex.hash_table_offset_high << 32);
    uint64_t base = (uint64_t)archive->archive_offset;
    int32_t result = classic_table_size(archive, block, decoded, &stored);
    int64_t decoded_result;
    *data = NULL;
    if (result != 0 || decoded == 0)
        return result;
    if (base > archive->file_size || position < archive->mpq_header.header_size ||
        position > (uint64_t)INT64_MAX - base || position > archive->file_size - base ||
        stored > archive->file_size - base - position)
        return LIBMPQ_ERROR_FORMAT;
    input = malloc(stored);
    if (input == NULL)
        return LIBMPQ_ERROR_MALLOC;
    result = libmpq__source_read_at(archive->source, base + position, input, stored);
    if (result == 0 && archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4)
        result = verify_md5(
            input, stored,
            block ? archive->mpq_header_v4.block_table_md5 : archive->mpq_header_v4.hash_table_md5
        );
    if (result != 0)
        goto done;
    libmpq__crypto_decrypt_block(
        input, (uint32_t)stored,
        libmpq__crypto_hash_string(block ? "(block table)" : "(hash table)", 0x300)
    );
    if (stored == decoded) {
        *data = input;
        return 0;
    }

    /* Classic metadata uses lossless MPQ method-byte framing. */
    switch (input[0]) {
    case 0x02:
    case 0x08:
    case 0x10:
    case 0x12:
    case 0x20:
    case 0x22:
    case 0x30:
        break;
    default:
        result = LIBMPQ_ERROR_UNPACK;
        goto done;
    }
    output = malloc(decoded);
    if (output == NULL) {
        result = LIBMPQ_ERROR_MALLOC;
        goto done;
    }
    decoded_result = libmpq__compression_decompress_table(
        input, (uint32_t)stored, output, (uint32_t)decoded, archive->mpq_header.version
    );
    if (decoded_result < 0 && decoded_result != LIBMPQ_ERROR_MALLOC)
        result = LIBMPQ_ERROR_UNPACK;
    else if (decoded_result >= 0) {
        if ((size_t)decoded_result != decoded)
            result = LIBMPQ_ERROR_UNPACK;
        else {
            *data = output;
            output = NULL;
            result = 0;
        }
    } else {
        result = LIBMPQ_ERROR_MALLOC;
    }
done:
    free(output);
    free(input);
    return result;
}

/* The envelope is plaintext; only its contained data is ciphered, then decompressed. */
static int32_t
ext_table_load(
    mpq_archive_s *archive, uint64_t offset, uint64_t stored_size, uint32_t signature, uint32_t key,
    uint8_t **output, size_t *output_size
)
{
    uint8_t envelope[LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE];
    uint8_t *stored = NULL;
    uint8_t *payload;
    uint8_t *decoded = NULL;
    uint32_t data_size;
    uint64_t decoded_size;
    size_t payload_size;
    int v4 = archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4;
    int32_t result;
    int64_t decoded_result;
    *output = NULL;
    *output_size = 0;
    if (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
        validate_table_extent(
            archive, offset, stored_size, sizeof(envelope) + 1, LIBMPQ_EXT_TABLE_MAX_SIZE
        ) != 0)
        return LIBMPQ_ERROR_FORMAT;
    if (stored_size < sizeof(envelope) || stored_size > LIBMPQ_EXT_TABLE_MAX_SIZE ||
        stored_size - sizeof(envelope) > INT32_MAX)
        return LIBMPQ_ERROR_FORMAT;
    if (v4) {
        stored = malloc((size_t)stored_size);
        if (stored == NULL)
            return LIBMPQ_ERROR_MALLOC;
        result = libmpq__source_read_at(
            archive->source, (uint64_t)archive->archive_offset + offset, stored, (size_t)stored_size
        );
        if (result == 0)
            result = verify_md5(
                stored, (size_t)stored_size,
                signature == LIBMPQ_HET_SIGNATURE ? archive->mpq_header_v4.het_table_md5
                                                  : archive->mpq_header_v4.bet_table_md5
            );
        if (result != 0)
            goto done;
        memcpy(envelope, stored, sizeof(envelope));
    } else {
        result = libmpq__source_read_at(
            archive->source, (uint64_t)archive->archive_offset + offset, envelope, sizeof(envelope)
        );
        if (result != 0)
            return result;
    }
    data_size = libmpq__load_le32(envelope + 8);
    decoded_size = (uint64_t)data_size + sizeof(envelope);
    if (libmpq__load_le32(envelope) != signature ||
        libmpq__load_le32(envelope + 4) != LIBMPQ_EXT_TABLE_VERSION || data_size == 0 ||
        data_size > INT32_MAX || decoded_size > LIBMPQ_EXT_TABLE_MAX_SIZE ||
        decoded_size > SIZE_MAX ||
        (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
         data_size < (signature == LIBMPQ_HET_SIGNATURE ? LIBMPQ_HET_HEADER_WIRE_SIZE
                                                        : LIBMPQ_BET_HEADER_WIRE_SIZE))) {
        result = LIBMPQ_ERROR_FORMAT;
        goto done;
    }
    payload_size = (size_t)(stored_size - sizeof(envelope));
    if (payload_size == 0 || payload_size > data_size) {
        result = LIBMPQ_ERROR_FORMAT;
        goto done;
    }
    if (!v4)
        stored = malloc(payload_size);
    decoded = malloc(sizeof(envelope) + data_size);
    if (stored == NULL || decoded == NULL) {
        result = LIBMPQ_ERROR_MALLOC;
        goto done;
    }
    payload = stored + (v4 ? sizeof(envelope) : 0);
    memcpy(decoded, envelope, sizeof(envelope));
    if (!v4) {
        result = libmpq__source_read_at(
            archive->source, (uint64_t)archive->archive_offset + offset + sizeof(envelope), payload,
            payload_size
        );
        if (result != 0)
            goto done;
    }
    libmpq__crypto_decrypt_block(payload, (uint32_t)payload_size, key);
    if (payload_size < data_size) {
        decoded_result = libmpq__compression_decompress_table(
            payload, (uint32_t)payload_size, decoded + sizeof(envelope), data_size,
            archive->mpq_header.version
        );
        if (decoded_result != data_size) {
            result = LIBMPQ_ERROR_FORMAT;
            goto done;
        }
    } else {
        memcpy(decoded + sizeof(envelope), payload, payload_size);
    }
    *output = decoded;
    *output_size = sizeof(envelope) + data_size;
    decoded = NULL;
    result = 0;
done:
    free(stored);
    free(decoded);
    return result;
}

/* BET establishes rows; live classic metadata overlays shared source rows. */
static int32_t
load_het_bet(mpq_archive_s *archive)
{
    uint64_t het_size;
    uint64_t bet_size;
    size_t size;
    uint32_t classic_count = archive->mpq_header.block_table_count;
    uint32_t count;
    uint32_t capacity;
    uint32_t i;
    int32_t result;
    if (archive->mpq_header_v3.het_table_offset == 0)
        return 0;
    result = libmpq__reader_ext_table_sizes(archive, &het_size, &bet_size);
    if (result != 0)
        return result;
    result = ext_table_load(
        archive, archive->mpq_header_v3.het_table_offset, het_size, LIBMPQ_HET_SIGNATURE,
        libmpq__crypto_hash_string("(hash table)", 0x300), &archive->het_data, &size
    );
    if (result != 0)
        return result;
    result = libmpq__het_view_init(archive->het_data, size, &archive->mpq_het);
    if (result != 0)
        return result;
    result = ext_table_load(
        archive, archive->mpq_header_v3.bet_table_offset, bet_size, LIBMPQ_BET_SIGNATURE,
        libmpq__crypto_hash_string("(block table)", 0x300), &archive->bet_data, &size
    );
    if (result != 0)
        return result;
    result = libmpq__bet_view_init(archive->bet_data, size, &archive->mpq_bet);
    if (result != 0)
        return result;
    count = archive->mpq_bet.header.entry_count;
    if (archive->mpq_het.header.entry_count != count ||
        archive->mpq_het.header.name_hash_bit_size - 8 != archive->mpq_bet.header.name_hash2_size)
        return LIBMPQ_ERROR_FORMAT;

    /* Reject malformed live slots at open, even if later lookup would miss them. */
    for (i = 0; i < archive->mpq_het.header.total_count; i++) {
        uint64_t index;
        uint8_t prefix = archive->mpq_het.name_hash1[i];
        if (prefix == LIBMPQ_HET_SLOT_FREE)
            continue;
        if ((prefix & 0x80) == 0 || libmpq__het_slot_index(&archive->mpq_het, i, &index) != 0 ||
            index >= count)
            return LIBMPQ_ERROR_FORMAT;
    }
    capacity = count > classic_count ? count : classic_count;
    if (capacity != 0 && SIZE_MAX / capacity < sizeof(mpq_entry_s))
        return LIBMPQ_ERROR_FORMAT;
    if (count != 0) {
        mpq_entry_s *entries = realloc(archive->mpq_entry, (size_t)capacity * sizeof(*entries));
        if (entries == NULL)
            return LIBMPQ_ERROR_MALLOC;
        archive->mpq_entry = entries;
        archive->bet_entry_indices = calloc(count, sizeof(uint32_t));
        if (archive->bet_entry_indices == NULL)
            return LIBMPQ_ERROR_MALLOC;
    }
    archive->entry_count = capacity;
    for (i = 0; i < count; i++) {
        uint64_t hash;
        mpq_entry_s decoded;
        mpq_entry_s *entry = &decoded;
        result = libmpq__bet_name_hash2(&archive->mpq_bet, i, &hash);
        if (result == 0)
            result = libmpq__bet_entry_decode(&archive->mpq_bet, i, hash, entry);
        if (result != 0)
            return result;
        archive->bet_entry_indices[i] = i;
        if (entry->offset > INT64_MAX || entry->packed_size > INT64_MAX ||
            entry->unpacked_size > INT64_MAX ||
            ((entry->flags & LIBMPQ_FLAG_EXISTS) != 0 &&
             (entry->offset < archive->mpq_header.header_size ||
              entry->offset >
                  libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3) ||
              entry->packed_size >
                  libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3) -
                      entry->offset)))
            return LIBMPQ_ERROR_FORMAT;
        if (i < classic_count) {
            const mpq_entry_s *classic = &archive->mpq_entry[i];
            if ((classic->flags & LIBMPQ_FLAG_EXISTS) != 0) {
                entry->offset = classic->offset;
                entry->packed_size = classic->packed_size;
                entry->unpacked_size = classic->unpacked_size;
                entry->flags = classic->flags;
            }
            entry->source_mask |= LIBMPQ_ENTRY_SOURCE_CLASSIC;
            entry->classic_source_index = i;
        }
        archive->mpq_entry[i] = decoded;
    }

    return 0;
}

int32_t
libmpq__archive_required_extent(const mpq_archive_s *archive, uint64_t *size)
{
    uint64_t extent;
    uint64_t hash;
    uint64_t block;
    uint32_t i;
    if (size != NULL)
        *size = 0;
    if (archive == NULL || size == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (archive->archive_offset < 0 || archive->mpq_header.version > LIBMPQ_ARCHIVE_VERSION_4 ||
        (archive->entry_count != 0 && archive->mpq_entry == NULL))
        return LIBMPQ_ERROR_FORMAT;
    extent = archive->mpq_header.header_size;
    if (extent < LIBMPQ_HEADER_WIRE_SIZE ||
        (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2 &&
         extent < LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE) ||
        (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3 &&
         extent != LIBMPQ_HEADER_WIRE_SIZE &&
         extent < LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE) ||
        (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
         extent != LIBMPQ_HEADER_V4_WIRE_SIZE))
        return LIBMPQ_ERROR_FORMAT;
    hash = archive->mpq_header.hash_table_offset |
           ((uint64_t)archive->mpq_header_ex.hash_table_offset_high << 32);
    block = archive->mpq_header.block_table_offset |
            ((uint64_t)archive->mpq_header_ex.block_table_offset_high << 32);
    for (int is_block = 0; is_block < 2; ++is_block) {
        size_t decoded;
        size_t stored;
        uint32_t count =
            is_block ? archive->mpq_header.block_table_count : archive->mpq_header.hash_table_count;
        if (table_size(count, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &decoded) != 0 ||
            classic_table_size(archive, is_block, decoded, &stored) != 0 ||
            extend_extent(is_block ? block : hash, stored, &extent) != 0)
            return LIBMPQ_ERROR_FORMAT;
    }
    if (archive->mpq_header_ex.extended_offset != 0 &&
        extend_extent(
            archive->mpq_header_ex.extended_offset,
            archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4
                ? archive->mpq_header_v4.hi_block_table_size
                : (uint64_t)archive->mpq_header.block_table_count * LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE,
            &extent
        ) != 0)
        return LIBMPQ_ERROR_FORMAT;
    for (i = 0; i < archive->entry_count; ++i) {
        if ((archive->mpq_entry[i].flags & LIBMPQ_FLAG_EXISTS) &&
            archive->mpq_entry[i].packed_size != 0 &&
            extend_extent(
                archive->mpq_entry[i].offset, archive->mpq_entry[i].packed_size, &extent
            ) != 0)
            return LIBMPQ_ERROR_FORMAT;
    }
    if (archive->het_data != NULL) {
        uint64_t het_size;
        uint64_t bet_size;
        if (libmpq__reader_ext_table_sizes(archive, &het_size, &bet_size) != 0 ||
            extend_extent(archive->mpq_header_v3.het_table_offset, het_size, &extent) != 0 ||
            extend_extent(archive->mpq_header_v3.bet_table_offset, bet_size, &extent) != 0)
            return LIBMPQ_ERROR_FORMAT;
    }
    *size = extent;
    return 0;
}

int32_t
libmpq__archive_signature_extent(const mpq_archive_s *archive, uint64_t *size)
{
    uint64_t required;
    uint64_t extent;
    int32_t result;
    if (size != NULL)
        *size = 0;
    if (archive == NULL || size == NULL)
        return LIBMPQ_ERROR_EXIST;
    result = libmpq__archive_required_extent(archive, &required);
    if (result != 0)
        return result;
    extent = archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2
                 ? required
                 : libmpq__header_archive_size(&archive->mpq_header, &archive->mpq_header_v3);
    if (extent < required || (uint64_t)archive->archive_offset > archive->file_size ||
        extent > archive->file_size - (uint64_t)archive->archive_offset)
        return LIBMPQ_ERROR_FORMAT;
    *size = extent;
    return 0;
}

/*
 * Release a cached block offset table when the last user closes it.
 * Reference counting permits nested block operations while ensuring the cache
 * is freed only after the final matching close.
 */
int32_t
libmpq__reader_offsets_release(mpq_archive_s *mpq_archive, uint32_t file_number)
{
    if (libmpq__reader_validate_file_number(mpq_archive, file_number) < 0) {
        return LIBMPQ_ERROR_EXIST;
    }

    if (mpq_archive->mpq_file[file_number] == NULL) {
        return LIBMPQ_ERROR_OPEN;
    }

    mpq_archive->mpq_file[file_number]->open_count--;

    if (mpq_archive->mpq_file[file_number]->open_count != 0) {

        /* Keep the cache alive until every matching open operation closes. */
        return 0;
    }

    free(mpq_archive->mpq_file[file_number]->packed_offset);
    free(mpq_archive->mpq_file[file_number]);

    mpq_archive->mpq_file[file_number] = NULL;

    return 0;
}

/*
 * Read a complete file by opening its block offset table and copying each block.
 * The output buffer must hold the complete unpacked file, and cached offset
 * state is closed on both successful and failed block reads.
 */
int32_t
libmpq__reader_file_read(
    mpq_archive_s *mpq_archive, uint32_t file_number, uint8_t *out_buf, libmpq__off_t out_size,
    libmpq__off_t *transferred
)
{

    /* Block loop state and total bytes transferred to the caller. */
    uint32_t i;
    uint32_t blocks = 0;
    int32_t result = 0;
    libmpq__off_t file_offset = 0;
    libmpq__off_t expected_size = 0;
    libmpq__off_t unpacked_size = 0;
    libmpq__off_t transferred_block = 0;
    libmpq__off_t transferred_total = 0;
    uint32_t *checksums = NULL;
    uint32_t mismatches = 0;
    uint32_t sector_mismatches = 0;
    int lossy = 0;

    if (libmpq__reader_validate_file_number(mpq_archive, file_number) < 0) {
        return LIBMPQ_ERROR_EXIST;
    }

    libmpq__file_size_unpacked(mpq_archive, file_number, &expected_size);

    if (expected_size > out_size) {
        return LIBMPQ_ERROR_SIZE;
    }

    libmpq__file_offset(mpq_archive, file_number, &file_offset);
    libmpq__file_blocks(mpq_archive, file_number, &blocks);

    if ((result = libmpq__reader_offsets_acquire(mpq_archive, file_number, NULL)) < 0) {
        return result;
    }

    /*
     * Sector tables are optional metadata. Explicit verification reports
     * malformed tables, while complete reads skip unusable tables and retain
     * normal extraction behavior.
     */
    if (libmpq__reader_sector_checksums(mpq_archive, file_number, &checksums) < 0)
        checksums = NULL;

    /* Read each block into its exact destination slice and maintain one total. */
    for (i = 0; i < blocks; i++) {
        int block_lossy = 0;

        unpacked_size = 0;

        libmpq__block_size_unpacked(mpq_archive, file_number, i, &unpacked_size);

        /* Offset state is already held for the complete file read. */
        if ((result = libmpq__reader_block_read_acquired(
                 mpq_archive, file_number, i, out_buf + transferred_total, unpacked_size,
                 &transferred_block, checksums != NULL ? checksums + i : NULL, &sector_mismatches,
                 &block_lossy
             )) < 0) {
            free(checksums);
            libmpq__reader_offsets_release(mpq_archive, file_number);
            return result;
        }

        if (block_lossy)
            lossy = 1;
        transferred_total += transferred_block;
    }

    if (transferred_total != expected_size) {
        free(checksums);
        (void)libmpq__reader_offsets_release(mpq_archive, file_number);
        return LIBMPQ_ERROR_READ;
    }
    result = libmpq__reader_offsets_release(mpq_archive, file_number);
    free(checksums);
    if (result < 0)
        return result;

    if (sector_mismatches != 0)
        return LIBMPQ_ERROR_READ;

    /*
     * file_read always decodes the complete logical member. Compare lossless
     * output against attributes without reopening or rereading the member.
     */
    if (!lossy) {
        result = libmpq__attributes_verify_data(
            mpq_archive, file_number, out_buf, (size_t)transferred_total, &mismatches
        );
        if (result < 0)
            return result;
        if (mismatches != 0)
            return LIBMPQ_ERROR_READ;
    }

    if (transferred != NULL) {
        *transferred = transferred_total;
    }

    return 0;
}

/*
 * Metadata-only sizes need no decryption key. For sectorized codec files,
 * reuse the reader's parsed offsets and exclude the checksum-table extent.
 */
int32_t
libmpq__reader_block_size_packed(
    mpq_archive_s *archive, uint32_t number, uint32_t block, libmpq__off_t *packed_size
)
{
    uint32_t index;
    uint32_t flags;
    uint64_t start = 0;
    uint64_t length;
    int32_t status;

    if (packed_size != NULL)
        *packed_size = 0;
    if (archive == NULL || packed_size == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (archive->write_mode)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    if (libmpq__reader_validate_file_number(archive, number) < 0 ||
        libmpq__reader_validate_block_number(archive, number, block) < 0)
        return LIBMPQ_ERROR_EXIST;
    index = archive->mpq_map[number].entry_index;
    flags = archive->mpq_entry[index].flags;
    if ((flags & LIBMPQ_FLAG_SINGLE) != 0) {
        length = archive->mpq_entry[index].packed_size;
    } else if ((flags & (LIBMPQ_FLAG_COMPRESSED | LIBMPQ_FLAG_COMPRESS_PKZIP)) == 0) {
        libmpq__off_t unpacked;
        status = libmpq__block_size_unpacked(archive, number, block, &unpacked);
        if (status < 0)
            return status;
        start = (uint64_t)block * archive->block_size;
        length = (uint64_t)unpacked;
    } else {
        uint32_t end;
        status = libmpq__reader_offsets_acquire(archive, number, NULL);
        if (status < 0)
            return status;
        start = archive->mpq_file[number]->packed_offset[block];
        end = archive->mpq_file[number]->packed_offset[block + 1U];
        status = libmpq__reader_offsets_release(archive, number);
        if (status < 0)
            return status;
        if (end < start)
            return LIBMPQ_ERROR_FORMAT;
        length = end - start;
    }
    if (start > archive->mpq_entry[index].packed_size ||
        length > archive->mpq_entry[index].packed_size - start)
        return LIBMPQ_ERROR_FORMAT;
    status = libmpq__reader_validate_payload_range(archive, index, start, length);
    if (status < 0)
        return status;
    *packed_size = (libmpq__off_t)length;
    return 0;
}

/* Confirm the hash and skip non-live BET rows without masking malformed mappings. */
int32_t
libmpq__reader_bet_match(void *context, uint64_t bet_index, uint64_t hash, int *matches)
{
    mpq_archive_s *archive = context;
    uint32_t index;
    int32_t result = libmpq__bet_match(&archive->mpq_bet, bet_index, hash, matches);
    if (result != 0 || !*matches)
        return result;
    result = libmpq__entry_index_from_bet(archive, bet_index, &index);
    if (result != 0)
        return result;
    *matches = (archive->mpq_entry[index].flags & LIBMPQ_FLAG_EXISTS) != 0;
    return 0;
}

/* Validate canonical mappings without inferring filename-specific provenance. */
static int32_t
reader_identity_entry(mpq_archive_s *a, uint32_t index, mpq_file_identity_s *out)
{
    const mpq_entry_s *entry;
    uint32_t mapped;

    if (a->mpq_entry == NULL || index >= a->entry_count)
        return LIBMPQ_ERROR_FORMAT;
    entry = &a->mpq_entry[index];
    if (!(entry->flags & LIBMPQ_FLAG_EXISTS))
        return LIBMPQ_ERROR_EXIST;
    if (!entry->source_mask || (entry->source_mask & ~3u) || entry->file_number >= a->files ||
        entry->file_number >= a->entry_count || a->mpq_map == NULL ||
        a->mpq_map[entry->file_number].entry_index != index)
        return LIBMPQ_ERROR_FORMAT;
    if ((entry->source_mask & LIBMPQ_ENTRY_SOURCE_CLASSIC) &&
        (libmpq__entry_index_from_classic(a, entry->classic_source_index, &mapped) != 0 ||
         mapped != index))
        return LIBMPQ_ERROR_FORMAT;
    if ((entry->source_mask & LIBMPQ_ENTRY_SOURCE_BET) &&
        (libmpq__entry_index_from_bet(a, entry->bet_source_index, &mapped) != 0 || mapped != index))
        return LIBMPQ_ERROR_FORMAT;
    out->file_number = entry->file_number;
    return 0;
}

typedef struct
{
    mpq_archive_s *archive;
    uint32_t index;
    uint8_t found;
} reader_identity_bet_s;

/* Inspect all reachable candidates using the existing validated HET probe loop. */
static int32_t
reader_identity_bet_match(void *context, uint64_t row, uint64_t hash, int *matches)
{
    reader_identity_bet_s *state = context;
    int32_t result = libmpq__reader_bet_match(state->archive, row, hash, matches);

    if (result != 0 || !*matches)
        return result;
    if (state->found)
        return LIBMPQ_ERROR_FORMAT;
    result = libmpq__entry_index_from_bet(state->archive, row, &state->index);
    if (result != 0)
        return result;
    state->found = 1;
    *matches = 0;
    return 0;
}

/* Sort a temporary list only to detect duplicate locale/platform identities. */
static int
reader_identity_compare(const void *left, const void *right)
{
    const mpq_named_identity_s *a = left;
    const mpq_named_identity_s *b = right;

    if (a->identity.locale != b->identity.locale)
        return a->identity.locale < b->identity.locale ? -1 : 1;
    return a->identity.platform < b->identity.platform
               ? -1
               : a->identity.platform != b->identity.platform;
}

/* Restore classic wire-slot enumeration order after checking tuple uniqueness. */
static int
reader_identity_slot_compare(const void *left, const void *right)
{
    const mpq_named_identity_s *a = left;
    const mpq_named_identity_s *b = right;

    return a->slot < b->slot ? -1 : a->slot != b->slot;
}

/* Return all qualified rows using the existing exact reader rules. */
int32_t
libmpq__reader_name_identities(
    mpq_archive_s *a, const char *name, mpq_named_identity_s **identities, uint32_t *used_out
)
{
    reader_identity_bet_s bet = { a, 0, 0 };
    mpq_named_identity_s *rows = NULL;
    uint32_t hash1;
    uint32_t hash2;
    uint32_t hash3;
    uint32_t count;
    uint32_t start = 0;
    uint32_t probes = 0;
    uint32_t capacity = 0;
    uint32_t used = 0;
    int32_t result = LIBMPQ_ERROR_EXIST;

    *identities = NULL;
    *used_out = 0;
    if (a == NULL || name == NULL || *name == '\0')
        return LIBMPQ_ERROR_EXIST;
    if (a->write_mode)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    count = a->mpq_header.hash_table_count;
    if ((a->het_data == NULL) != (a->bet_data == NULL))
        return LIBMPQ_ERROR_FORMAT;
    if (count && a->mpq_hash == NULL)
        return LIBMPQ_ERROR_FORMAT;
    libmpq__file_hash(name, &hash1, &hash2, &hash3);
    if (count) {
        uint32_t slot = start = hash1 % count;

        while (probes < count) {
            const mpq_hash_s *row = &a->mpq_hash[slot];

            if (row->block_table_index == LIBMPQ_HASH_FREE)
                break;
            if (row->block_table_index != LIBMPQ_HASH_DELETED && row->hash_a == hash2 &&
                row->hash_b == hash3)
                capacity++;
            probes++;
            slot = slot == count - 1 ? 0 : slot + 1;
        }
    }
    if (capacity) {
        if ((uint64_t)capacity * sizeof(*rows) > SIZE_MAX)
            return LIBMPQ_ERROR_SIZE;
        rows = calloc(capacity, sizeof(*rows));
        if (rows == NULL)
            return LIBMPQ_ERROR_MALLOC;
    }

    /* Reachability follows the probe chain, but enumeration uses original slot order. */
    for (uint32_t slot = 0; slot < count; slot++) {
        const mpq_hash_s *row = &a->mpq_hash[slot];
        uint32_t distance = slot >= start ? slot - start : count - start + slot;
        uint32_t index;

        if (distance >= probes || row->block_table_index == LIBMPQ_HASH_DELETED ||
            row->hash_a != hash2 || row->hash_b != hash3)
            continue;
        if (rows == NULL || used >= capacity) {
            result = LIBMPQ_ERROR_FORMAT;
            goto done;
        }
        if (libmpq__entry_index_from_classic(a, row->block_table_index, &index) != 0) {
            result = LIBMPQ_ERROR_FORMAT;
            goto done;
        }
        result = reader_identity_entry(a, index, &rows[used].identity);
        if (result == LIBMPQ_ERROR_EXIST)
            continue;
        if (result != 0)
            goto done;
        rows[used].identity.flags = LIBMPQ_IDENTITY_CLASSIC;
        rows[used].identity.locale = row->locale;
        rows[used].identity.platform = row->platform;
        rows[used++].slot = slot;
    }
    if (a->het_data != NULL) {
        uint64_t ignored;

        if (a->bet_data == NULL || a->mpq_het.header.name_hash_bit_size != 64 ||
            a->mpq_bet.header.name_hash2_size != 56 || strlen(name) > LIBMPQ_HET_FILENAME_LIMIT) {
            result = LIBMPQ_ERROR_FORMAT;
            goto done;
        }
        result = libmpq__het_lookup(
            &a->mpq_het, name, a->mpq_bet.header.entry_count, reader_identity_bet_match, &bet,
            &ignored
        );
        if (result != LIBMPQ_ERROR_EXIST) {
            if (result == 0)
                result = LIBMPQ_ERROR_FORMAT;
            goto done;
        }
        if (bet.found) {
            mpq_file_identity_s checked = { 0 };

            result = reader_identity_entry(a, bet.index, &checked);
            if (result != 0)
                goto done;
        }
    }
    if (used != 0) {
        uint8_t reconciled = !bet.found;
        for (uint32_t i = 0; i < used; ++i)
            if (bet.found && a->mpq_map[rows[i].identity.file_number].entry_index == bet.index) {
                rows[i].identity.flags |= LIBMPQ_IDENTITY_BET;
                reconciled = 1;
            }
        if (!reconciled) {
            result = LIBMPQ_ERROR_FORMAT;
            goto done;
        }
        qsort(rows, used, sizeof(*rows), reader_identity_compare);
        for (uint32_t i = 1; i < used; ++i)
            if (reader_identity_compare(&rows[i - 1], &rows[i]) == 0) {
                result = LIBMPQ_ERROR_FORMAT;
                goto done;
            }
        qsort(rows, used, sizeof(*rows), reader_identity_slot_compare);
    } else if (bet.found) {
        if (rows == NULL) {
            rows = calloc(1, sizeof(*rows));
            if (rows == NULL)
                return LIBMPQ_ERROR_MALLOC;
        }
        result = reader_identity_entry(a, bet.index, &rows[0].identity);
        if (result != 0)
            goto done;
        rows[0].identity.flags = LIBMPQ_IDENTITY_BET;
        rows[0].slot = UINT32_MAX;
        used = 1;
    }
    result = used == 0 ? LIBMPQ_ERROR_EXIST : 0;
    if (result == 0) {
        *identities = rows;
        *used_out = used;
        rows = NULL;
    }
done:
    free(rows);
    return result;
}

/* Locate a sector using an acquired table and check its physical bounds. */
static int32_t
reader_block_span(
    mpq_archive_s *archive, uint32_t number, uint32_t block, uint64_t *offset, uint32_t *size
)
{
    uint32_t index;
    const mpq_file_s *file;
    if (libmpq__reader_validate_file_number(archive, number) < 0 ||
        libmpq__reader_validate_block_number(archive, number, block) < 0)
        return LIBMPQ_ERROR_EXIST;
    file = archive->mpq_file[number];
    if (file == NULL || file->packed_offset == NULL)
        return LIBMPQ_ERROR_OPEN;
    if (file->packed_offset_count <= block + 1)
        return LIBMPQ_ERROR_EXIST;
    index = archive->mpq_map[number].entry_index;
    uint32_t start = file->packed_offset[block];
    uint32_t end = file->packed_offset[block + 1];
    if (end < start || end > archive->mpq_entry[index].packed_size)
        return LIBMPQ_ERROR_FORMAT;
    *size = end - start;
    if (libmpq__reader_validate_payload_range(archive, index, start, *size) < 0)
        return LIBMPQ_ERROR_READ;
    *offset = (uint64_t)archive->archive_offset + archive->mpq_entry[index].offset + start;
    return 0;
}

/* Read one complete stored sector into a reusable caller buffer. */
int32_t
libmpq__reader_block_stored_acquired(
    mpq_archive_s *archive, uint32_t number, uint32_t block, uint8_t *buffer, uint32_t capacity,
    uint32_t *size
)
{
    uint64_t offset;
    int32_t result = reader_block_span(archive, number, block, &offset, size);
    if (result != 0)
        return result;
    if (*size > capacity)
        return LIBMPQ_ERROR_SIZE;
    return libmpq__source_read_at(archive->source, offset, buffer, *size);
}

/* Inspect the decrypted representation without running the sector codec. */
void
libmpq__reader_packed_block_check(
    uint32_t flags, const uint8_t *packed, uint32_t size, uint32_t plain_size,
    const uint32_t *checksum, uint32_t *mismatches, int *lossy
)
{
    if (lossy != NULL && (flags & LIBMPQ_FILE_FLAG_COMPRESS) != 0 && size < plain_size &&
        size != 0 && (packed[0] & (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO)))
        *lossy = 1;

    /* Zero and all-ones entries are unavailable legacy checksums. */
    if (checksum != NULL && *checksum != 0 && *checksum != UINT32_MAX &&
        (uint32_t)adler32(0, packed, (uInt)size) != *checksum)
        *mismatches |= LIBMPQ_VERIFY_SECTOR_CRC;
}

/* Invoke the same codec selection for normal reads and retained sectors. */
int64_t
libmpq__reader_packed_block_decode(
    uint32_t flags, uint32_t version, uint8_t *packed, uint32_t size, uint8_t *out,
    uint32_t plain_size
)
{
    uint32_t method = flags & (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE);
    if (method == (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE))
        return LIBMPQ_ERROR_UNPACK;
    int64_t result = libmpq__compression_decompress_block(
        packed, size, out, plain_size, method != 0 ? method : LIBMPQ_FLAG_COMPRESS_NONE, version
    );
    return result < 0 ? LIBMPQ_ERROR_UNPACK : result;
}

/*
 * Read all or a prefix of an already bounded packed sector. Encryption uses
 * complete words; a short final word remains literal as in the full reader.
 */
static int32_t
read_packed(mpq_archive_s *archive, uint32_t number, uint32_t block, uint8_t *buffer, size_t size)
{
    uint32_t index = archive->mpq_map[number].entry_index;
    uint32_t seed;
    uint64_t offset = (uint64_t)archive->archive_offset + archive->mpq_entry[index].offset +
                      archive->mpq_file[number]->packed_offset[block];
    int32_t status = libmpq__source_read_at(archive->source, offset, buffer, size);
    if (status < 0)
        return status;
    if ((archive->mpq_entry[index].flags & LIBMPQ_FLAG_ENCRYPTED) != 0 &&
        size >= sizeof(uint32_t)) {
        if (libmpq__reader_get_block_seed(archive, number, block, &seed) < 0 ||
            libmpq__crypto_decrypt_block(buffer, (uint32_t)size, seed) < 0)
            return LIBMPQ_ERROR_DECRYPT;
    }
    return 0;
}

/* Keep the offset reference and the original block cipher seed for this reader. */
int32_t
libmpq__reader_packed_open(
    mpq_packed_reader_s *reader, mpq_archive_s *archive, uint32_t number, uint32_t block,
    const char *name, const uint32_t *seed
)
{
    uint32_t length;
    uint32_t block_seed;
    uint32_t index;
    int32_t status;

    if (reader == NULL)
        return LIBMPQ_ERROR_EXIST;
    memset(reader, 0, sizeof(*reader));
    if (libmpq__reader_validate_file_number(archive, number) < 0 ||
        libmpq__reader_validate_block_number(archive, number, block) < 0)
        return LIBMPQ_ERROR_EXIST;
    status = libmpq__reader_offsets_acquire_key(archive, number, name, seed);
    if (status < 0)
        return status;
    status = reader_block_span(archive, number, block, &reader->offset, &length);
    if (status < 0)
        goto failed;
    index = archive->mpq_map[number].entry_index;
    if ((archive->mpq_entry[index].flags & LIBMPQ_FLAG_ENCRYPTED) != 0 && length >= 4) {
        status = libmpq__reader_get_block_seed(archive, number, block, &block_seed);
        if (status < 0)
            goto failed;
        reader->cipher[0] = block_seed;
        reader->cipher[1] = 0xeeeeeeee;
        reader->encrypted = 1;
    }
    reader->archive = archive;
    reader->number = number;
    reader->length = length;
    return 0;
failed:
    (void)libmpq__reader_offsets_release(archive, number);
    memset(reader, 0, sizeof(*reader));
    return status;
}

/* Read an exact bounded source portion without advancing on a short read. */
static int32_t
packed_reader_fetch(mpq_packed_reader_s *reader, uint8_t *buffer, uint32_t size)
{
    int32_t status = libmpq__source_read_at(
        reader->archive->source, reader->offset + reader->fetched, buffer, size
    );
    if (status < 0) {
        reader->failed = 1;
        return status;
    }
    reader->fetched += size;
    return 0;
}

/* Return plain packed bytes while decrypting only complete MPQ words. */
int32_t
libmpq__reader_packed_read(
    mpq_packed_reader_s *reader, uint8_t *buffer, size_t capacity, size_t *transferred
)
{
    size_t written = 0;
    int32_t status;

    if (transferred != NULL)
        *transferred = 0;
    if (reader == NULL || reader->archive == NULL || reader->failed || transferred == NULL ||
        (capacity != 0 && buffer == NULL))
        return LIBMPQ_ERROR_EXIST;
    while (written < capacity && reader->position < reader->length) {
        uint32_t available = reader->length - reader->position;
        size_t wanted = capacity - written;
        if (wanted > available)
            wanted = available;
        if (reader->pending_position < reader->pending_length) {
            size_t pending = reader->pending_length - reader->pending_position;
            if (wanted > pending)
                wanted = pending;
            memcpy(buffer + written, reader->pending + reader->pending_position, wanted);
            reader->pending_position += (uint8_t)wanted;
        } else if (reader->encrypted && reader->length - reader->fetched >= 4 && wanted >= 4) {
            uint32_t direct = (uint32_t)(wanted > 4096 ? 4096 : wanted) & ~3U;
            status = packed_reader_fetch(reader, buffer + written, direct);
            if (status < 0)
                return status;
            libmpq__crypto_decrypt_chunk(buffer + written, direct, reader->cipher);
            wanted = direct;
        } else if (reader->encrypted) {
            uint32_t next = reader->length - reader->fetched;
            if (next > 4)
                next = 4;
            status = packed_reader_fetch(reader, reader->pending, next);
            if (status < 0)
                return status;
            if (next == 4)
                libmpq__crypto_decrypt_chunk(reader->pending, next, reader->cipher);
            reader->pending_length = (uint8_t)next;
            reader->pending_position = 0;
            continue;
        } else {
            uint32_t direct = (uint32_t)(wanted > 4096 ? 4096 : wanted);
            status = packed_reader_fetch(reader, buffer + written, direct);
            if (status < 0)
                return status;
            wanted = direct;
        }
        written += wanted;
        reader->position += (uint32_t)wanted;
    }
    *transferred = written;
    return 0;
}

int32_t
libmpq__reader_packed_close(mpq_packed_reader_s *reader)
{
    int32_t status;
    if (reader == NULL || reader->archive == NULL)
        return LIBMPQ_ERROR_EXIST;
    status = libmpq__reader_offsets_release(reader->archive, reader->number);
    memset(reader, 0, sizeof(*reader));
    return status;
}

/* Inspect the stored method without a sector-sized buffer or decompression. */
int32_t
libmpq__reader_block_compression(
    mpq_archive_s *archive, uint32_t number, uint32_t block, uint32_t *compression
)
{
    libmpq__off_t packed;
    libmpq__off_t unpacked;
    uint32_t flags;
    uint8_t prefix[4];
    size_t prefix_size;
    int32_t status;

    if (compression != NULL)
        *compression = 0;
    if (compression == NULL)
        return LIBMPQ_ERROR_EXIST;
    status = libmpq__reader_block_size_packed(archive, number, block, &packed);
    if (status < 0)
        return status;
    status = libmpq__block_size_unpacked(archive, number, block, &unpacked);
    if (status < 0)
        return status;
    flags = archive->mpq_entry[archive->mpq_map[number].entry_index].flags;
    if (packed >= unpacked ||
        (flags & (LIBMPQ_FLAG_COMPRESS_MULTI | LIBMPQ_FLAG_COMPRESS_PKZIP)) == 0)
        return 0;
    if (packed == 0)
        return LIBMPQ_ERROR_FORMAT;
    if ((flags & LIBMPQ_FLAG_COMPRESS_MULTI) == 0) {
        *compression = LIBMPQ_COMPRESSION_PKZIP;
        return 0;
    }
    status = libmpq__reader_offsets_acquire(archive, number, NULL);
    if (status < 0)
        return status;
    prefix_size = (flags & LIBMPQ_FLAG_ENCRYPTED) ? sizeof(prefix) : 1U;
    if (packed < (libmpq__off_t)prefix_size)
        prefix_size = (size_t)packed;
    status = read_packed(archive, number, block, prefix, prefix_size);
    (void)libmpq__reader_offsets_release(archive, number);
    if (status < 0)
        return status;
    *compression = prefix[0];
    return 0;
}

/*
 * Sector checksums follow packed sectors and are not encrypted, even when
 * file data is encrypted. Reuse the offset table loaded by open_named().
 */
static int32_t sector_checksums(mpq_archive_s *archive, uint32_t number, uint32_t **checksums);

int32_t
libmpq__reader_sector_checksums(mpq_archive_s *archive, uint32_t number, uint32_t **checksums)
{
    int32_t result = libmpq__reader_offsets_acquire(archive, number, NULL);
    *checksums = NULL;
    if (result < 0)
        return result;
    result = sector_checksums(archive, number, checksums);
    (void)libmpq__reader_offsets_release(archive, number);
    return result;
}

static int32_t
sector_checksums(mpq_archive_s *archive, uint32_t number, uint32_t **checksums)
{
    uint32_t index = archive->mpq_map[number].entry_index;
    uint32_t flags = archive->mpq_entry[index].flags;
    uint32_t blocks = libmpq__reader_count_file_blocks(archive, number);
    uint32_t start;
    uint32_t end;
    uint32_t packed_size;
    size_t size;
    uint64_t offset;
    uint8_t *packed = NULL;
    uint32_t *table = NULL;
    int32_t status;

    *checksums = NULL;
    if (blocks == 0 || (flags & LIBMPQ_FLAG_CRC) == 0 || (flags & LIBMPQ_FLAG_SINGLE) != 0 ||
        (flags & (LIBMPQ_FLAG_COMPRESSED | LIBMPQ_FLAG_COMPRESS_PKZIP)) == 0)
        return 0;
    if (archive->mpq_file[number] == NULL ||
        archive->mpq_file[number]->packed_offset_count != blocks + 1)
        return LIBMPQ_ERROR_OPEN;

    /* The existing parser allocates and decodes one extra offset for CRC files. */
    start = archive->mpq_file[number]->packed_offset[blocks];
    end = archive->mpq_file[number]->packed_offset[blocks + 1];
    if (end == 0 || end == start)
        return 0;
    if (end < start || end > archive->mpq_entry[index].packed_size)
        return LIBMPQ_ERROR_FORMAT;
    if ((uint64_t)blocks * sizeof(uint32_t) > INT32_MAX ||
        (uint64_t)blocks * sizeof(uint32_t) > SIZE_MAX)
        return LIBMPQ_ERROR_SIZE;
    size = (size_t)blocks * sizeof(uint32_t);
    packed_size = end - start;
    if (packed_size > size)
        return LIBMPQ_ERROR_FORMAT;
    status = libmpq__reader_validate_payload_range(archive, index, start, packed_size);
    if (status < 0)
        return status;
    offset = (uint64_t)archive->archive_offset + archive->mpq_entry[index].offset + start;
    packed = malloc(packed_size);
    table = malloc(size);
    if (packed == NULL || table == NULL) {
        status = LIBMPQ_ERROR_MALLOC;
        goto cleanup;
    }
    status = libmpq__source_read_at(archive->source, offset, packed, packed_size);
    if (status < 0)
        goto cleanup;
    if (libmpq__compression_decompress_block(
            packed, packed_size, (uint8_t *)table, size, LIBMPQ_FLAG_COMPRESS_MULTI,
            archive->mpq_header.version
        ) != (int64_t)size) {
        status = LIBMPQ_ERROR_FORMAT;
        goto cleanup;
    }
    libmpq__reader_decode_uint32_table(table, (const uint8_t *)table, blocks);
    *checksums = table;
    table = NULL;
    status = 0;
cleanup:
    free(table);
    free(packed);
    return status;
}

/*
 * Read, decrypt and decompress one block from an opened file entry.
 * The routine computes packed bounds, applies per-block encryption, selects
 * raw or codec output, and reports the exact unpacked byte count.
 */
int32_t libmpq__reader_block_read_acquired(
    mpq_archive_s *archive, uint32_t number, uint32_t block, uint8_t *buffer, libmpq__off_t size,
    libmpq__off_t *transferred, const uint32_t *checksum, uint32_t *mismatches, int *lossy
);

int32_t
libmpq__reader_block_read(
    mpq_archive_s *archive, uint32_t number, uint32_t block, uint8_t *buffer, libmpq__off_t size,
    libmpq__off_t *transferred, const uint32_t *checksum, uint32_t *mismatches, int *lossy
)
{
    int32_t result;
    if (lossy != NULL)
        *lossy = 0;
    if (libmpq__reader_validate_file_number(archive, number) < 0 ||
        libmpq__reader_validate_block_number(archive, number, block) < 0)
        return LIBMPQ_ERROR_EXIST;
    result = libmpq__reader_offsets_acquire(archive, number, NULL);
    if (result < 0)
        return result;
    result = libmpq__reader_block_read_acquired(
        archive, number, block, buffer, size, transferred, checksum, mismatches, lossy
    );
    (void)libmpq__reader_offsets_release(archive, number);
    return result;
}

int32_t
libmpq__reader_block_read_acquired(
    mpq_archive_s *mpq_archive, uint32_t file_number, uint32_t block_number, uint8_t *out_buf,
    libmpq__off_t out_size, libmpq__off_t *transferred, const uint32_t *checksum,
    uint32_t *mismatches, int *lossy
)
{

    uint64_t offset;
    uint32_t in_size;
    libmpq__off_t unpacked_size;
    uint8_t *in_buf;
    int64_t decoded = 0;
    int32_t result = reader_block_span(mpq_archive, file_number, block_number, &offset, &in_size);

    if (result != 0)
        return result;
    result = libmpq__block_size_unpacked(mpq_archive, file_number, block_number, &unpacked_size);
    if (result != 0)
        return result;
    if (unpacked_size > out_size)
        return LIBMPQ_ERROR_SIZE;
    uint32_t flags = mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].flags;

    /* Raw unencrypted blocks can fill the caller's buffer directly. */
    if ((flags & (LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_COMPRESS |
                  LIBMPQ_FILE_FLAG_IMPLODE)) == 0 &&
        in_size <= out_size)
        in_buf = out_buf;
    else {
        in_buf = calloc(1, in_size);
        if (in_buf == NULL)
            return LIBMPQ_ERROR_MALLOC;
    }
    result = read_packed(mpq_archive, file_number, block_number, in_buf, in_size);
    if (result == 0) {
        libmpq__reader_packed_block_check(
            flags, in_buf, in_size, (uint32_t)unpacked_size, checksum, mismatches, lossy
        );
        decoded = libmpq__reader_packed_block_decode(
            flags, mpq_archive->mpq_header.version, in_buf, in_size, out_buf,
            (uint32_t)unpacked_size
        );
    }
    if (in_buf != out_buf)
        free(in_buf);
    if (result < 0)
        return result;
    if (decoded < 0)
        return LIBMPQ_ERROR_UNPACK;
    if (transferred != NULL)
        *transferred = decoded;
    return 0;
}

/*
 * Verify that a file payload subrange is both internally consistent and
 * contained in the physical backing file captured when the archive opened.
 * Sector offsets and block-table sizes are archive-controlled, so this check
 * must happen before using either value for allocation or source reads.
 */
int32_t
libmpq__reader_validate_payload_range(
    const mpq_archive_s *mpq_archive, uint32_t entry_index, uint64_t relative_offset, uint64_t size
)
{
    uint64_t payload_offset;
    uint64_t absolute_offset;

    if (mpq_archive == NULL || mpq_archive->mpq_entry == NULL ||
        entry_index >= mpq_archive->entry_count)
        return LIBMPQ_ERROR_EXIST;
    if (mpq_archive->archive_offset < 0) {
        return LIBMPQ_ERROR_FORMAT;
    }

    payload_offset = mpq_archive->mpq_entry[entry_index].offset;
    if (mpq_archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3 ||
        mpq_archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        uint64_t extent =
            libmpq__header_archive_size(&mpq_archive->mpq_header, &mpq_archive->mpq_header_v3);

        if (payload_offset > extent || relative_offset > extent - payload_offset ||
            size > extent - payload_offset - relative_offset)
            return LIBMPQ_ERROR_FORMAT;
    }
    absolute_offset = (uint64_t)mpq_archive->archive_offset;
    if (payload_offset > UINT64_MAX - absolute_offset) {
        return LIBMPQ_ERROR_FORMAT;
    }
    absolute_offset += payload_offset;
    if (relative_offset > UINT64_MAX - absolute_offset) {
        return LIBMPQ_ERROR_FORMAT;
    }
    absolute_offset += relative_offset;
    if (absolute_offset > mpq_archive->file_size ||
        size > mpq_archive->file_size - absolute_offset) {
        return LIBMPQ_ERROR_READ;
    }

    return 0;
}

/* Named decryption shares the writer's basename-key derivation. */
static int32_t
reader_name_key(const char *name, uint32_t *key)
{
    *key = libmpq__crypto_file_key(name);
    return 0;
}

/* Retain the adjusted named key without opening or retaining a sector table. */
void
libmpq__reader_note_file_name(mpq_archive_s *archive, uint32_t number, const char *name)
{
    mpq_entry_s *entry = &archive->mpq_entry[archive->mpq_map[number].entry_index];

    if ((entry->flags & LIBMPQ_FILE_FLAG_ENCRYPTED) == 0)
        return;
    entry->named_seed = libmpq__crypto_file_key(name);
    if ((entry->flags & LIBMPQ_FILE_FLAG_KEY) != 0)
        entry->named_seed =
            (entry->named_seed + (uint32_t)entry->offset) ^ (uint32_t)entry->unpacked_size;
    entry->named_seed_known = 1;
}

/*
 * Open a file entry and cache its packed block offset table for block operations.
 * Compressed entries load and decrypt their serialized offsets, while raw or
 * single-unit entries receive synthesized offsets from block metadata.
 */
int32_t
libmpq__reader_offsets_acquire(mpq_archive_s *mpq_archive, uint32_t file_number, const char *name)
{
    return libmpq__reader_offsets_acquire_key(mpq_archive, file_number, name, NULL);
}

/* Payload views can retain a key derived before changing offset/size metadata. */
int32_t
libmpq__reader_offsets_acquire_key(
    mpq_archive_s *mpq_archive, uint32_t file_number, const char *name,
    const uint32_t *provided_seed
)
{

    /* Packed block table state, file seed and read status. */
    uint32_t blocks;
    uint32_t i;
    uint32_t entry_index;
    uint32_t packed_offset_count;
    uint32_t packed_size;
    uint32_t stored_table_size;
    int32_t result = 0;
    uint8_t *packed_data = NULL;

    if (libmpq__reader_validate_file_number(mpq_archive, file_number) < 0) {
        return LIBMPQ_ERROR_EXIST;
    }

    /* Sector offsets and codec lengths still require representable 32-bit sizes. */
    if (mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].packed_size >
            UINT32_MAX ||
        mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].unpacked_size >
            UINT32_MAX)
        return LIBMPQ_ERROR_SIZE;

    if (mpq_archive->mpq_file[file_number]) {

        /* A named internal read can supply a key to an anonymous cached open. */
        if ((name != NULL || provided_seed != NULL ||
             mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index]
                 .named_seed_known) &&
            !mpq_archive->mpq_file[file_number]->seed_known) {
            uint32_t index = mpq_archive->mpq_map[file_number].entry_index;
            uint32_t seed;
            if (provided_seed != NULL)
                seed = *provided_seed;
            else if (name != NULL) {
                result = reader_name_key(name, &seed);
                if (result != 0)
                    return result;
                if (mpq_archive->mpq_entry[index].flags & LIBMPQ_FILE_FLAG_KEY)
                    seed = (seed + (uint32_t)mpq_archive->mpq_entry[index].offset) ^
                           (uint32_t)mpq_archive->mpq_entry[index].unpacked_size;
            } else
                seed = mpq_archive->mpq_entry[index].named_seed;
            mpq_archive->mpq_file[file_number]->seed = seed;
            mpq_archive->mpq_file[file_number]->seed_known = 1;
        }

        /* Nested callers share the cached offsets through a reference count. */
        mpq_archive->mpq_file[file_number]->open_count++;
        return 0;
    }

    entry_index = mpq_archive->mpq_map[file_number].entry_index;
    blocks = libmpq__reader_count_file_blocks(mpq_archive, file_number);
    if (blocks > UINT32_MAX / sizeof(uint32_t) - 2U) {
        return LIBMPQ_ERROR_FORMAT;
    }
    packed_offset_count = blocks + 1;
    if (blocks == 0 && mpq_archive->mpq_entry[entry_index].unpacked_size == 0 &&
        (mpq_archive->mpq_entry[entry_index].flags &
         (LIBMPQ_FLAG_COMPRESSED | LIBMPQ_FLAG_COMPRESS_PKZIP)) != 0 &&
        (mpq_archive->mpq_entry[entry_index].flags & LIBMPQ_FLAG_SINGLE) == 0 &&
        mpq_archive->mpq_entry[entry_index].packed_size == 2 * sizeof(uint32_t))
        packed_offset_count = 2;
    packed_size = sizeof(uint32_t) * packed_offset_count;

    if ((mpq_archive->mpq_entry[entry_index].flags & LIBMPQ_FLAG_CRC) != 0) {
        packed_size += sizeof(uint32_t);
    }
    stored_table_size = packed_size;

    if ((mpq_archive->mpq_file[file_number] = calloc(1, sizeof(mpq_file_s))) == NULL) {
        result = LIBMPQ_ERROR_MALLOC;
        goto error;
    }

    if ((mpq_archive->mpq_file[file_number]->packed_offset = calloc(1, packed_size)) == NULL) {
        result = LIBMPQ_ERROR_MALLOC;
        goto error;
    }

    mpq_archive->mpq_file[file_number]->packed_offset_count = packed_offset_count;
    mpq_archive->mpq_file[file_number]->open_count = 1;

    if (name != NULL || provided_seed != NULL ||
        mpq_archive->mpq_entry[entry_index].named_seed_known) {
        uint32_t seed;
        if (provided_seed != NULL)
            seed = *provided_seed;
        else if (name != NULL) {
            result = reader_name_key(name, &seed);
            if (result != 0)
                goto error;
            if (mpq_archive->mpq_entry[entry_index].flags & LIBMPQ_FILE_FLAG_KEY)
                seed = (seed + (uint32_t)mpq_archive->mpq_entry[entry_index].offset) ^
                       (uint32_t)mpq_archive->mpq_entry[entry_index].unpacked_size;
        } else
            seed = mpq_archive->mpq_entry[entry_index].named_seed;
        mpq_archive->mpq_file[file_number]->seed = seed;
        mpq_archive->mpq_file[file_number]->seed_known = 1;
    }

    /*
     * Compressed multi-sector files carry serialized offsets before their first
     * payload, so load that table before any block can be read.
     */
    if ((mpq_archive->mpq_entry[entry_index].flags &
         (LIBMPQ_FLAG_COMPRESSED | LIBMPQ_FLAG_COMPRESS_PKZIP)) != 0 &&
        (mpq_archive->mpq_entry[entry_index].flags & LIBMPQ_FLAG_SINGLE) == 0 &&
        (blocks != 0 || mpq_archive->mpq_entry[entry_index].packed_size != 0)) {
        if (mpq_archive->mpq_entry[entry_index].packed_size < packed_size ||
            libmpq__reader_validate_payload_range(mpq_archive, entry_index, 0, packed_size) < 0) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        if ((packed_data = malloc(packed_size)) == NULL) {
            result = LIBMPQ_ERROR_MALLOC;
            goto error;
        }
        if ((result = libmpq__source_read_at(
                 mpq_archive->source,
                 mpq_archive->mpq_entry[entry_index].offset + (uint64_t)mpq_archive->archive_offset,
                 packed_data, packed_size
             )) < 0) {
            goto error;
        }

        /* WoW MPQs may contain bounded extra DWORDs before the first sector. */
        if ((mpq_archive->mpq_entry[entry_index].flags & LIBMPQ_FLAG_ENCRYPTED) == 0) {
            uint32_t first_offset = libmpq__load_le32(packed_data);

            if (first_offset >= packed_size && first_offset - packed_size <= 0x400u &&
                (first_offset & 3u) == 0 &&
                first_offset <= mpq_archive->mpq_entry[entry_index].packed_size) {
                if (first_offset > packed_size) {
                    uint8_t *expanded = realloc(packed_data, first_offset);

                    if (expanded == NULL) {
                        result = LIBMPQ_ERROR_MALLOC;
                        goto error;
                    }
                    packed_data = expanded;
                    result = libmpq__source_read_at(
                        mpq_archive->source,
                        mpq_archive->mpq_entry[entry_index].offset +
                            (uint64_t)mpq_archive->archive_offset + packed_size,
                        packed_data + packed_size, first_offset - packed_size
                    );
                    if (result != 0)
                        goto error;
                }
                stored_table_size = first_offset;
            } else {

                /* Some protected archives omit the encrypted flag. */
                mpq_archive->mpq_entry[entry_index].flags |= LIBMPQ_FLAG_ENCRYPTED;

                /* Preserve discovered flags for classic rebuilds, when that storage exists. */
                if ((mpq_archive->mpq_entry[entry_index].source_mask &
                     LIBMPQ_ENTRY_SOURCE_CLASSIC) != 0 &&
                    mpq_archive->mpq_entry[entry_index].classic_source_index <
                        mpq_archive->mpq_header.block_table_count &&
                    mpq_archive->mpq_block != NULL)
                    mpq_archive->mpq_block[mpq_archive->mpq_entry[entry_index].classic_source_index]
                        .flags |= LIBMPQ_FLAG_ENCRYPTED;
            }
        }

        /* The packed offset table uses seed - 1, so recover the file seed first. */
        if (mpq_archive->mpq_entry[entry_index].flags & LIBMPQ_FLAG_ENCRYPTED) {
            uint32_t seed = mpq_archive->mpq_file[file_number]->seed;

            if (!mpq_archive->mpq_file[file_number]->seed_known &&
                libmpq__crypto_derive_block_table_seed(
                    packed_data, packed_size, mpq_archive->block_size, &seed
                ) < 0) {
                result = LIBMPQ_ERROR_DECRYPT;
                goto error;
            }
            mpq_archive->mpq_file[file_number]->seed = seed;
            mpq_archive->mpq_file[file_number]->seed_known = 1;

            if (libmpq__crypto_decrypt_block(
                    packed_data, packed_size, mpq_archive->mpq_file[file_number]->seed - 1
                ) < 0) {
                result = LIBMPQ_ERROR_DECRYPT;
                goto error;
            }

            /* A valid decrypted table starts with its own byte size. */
            if (libmpq__load_le32(packed_data) != packed_size) {
                result = LIBMPQ_ERROR_DECRYPT;
                goto error;
            }
        }

        libmpq__reader_decode_uint32_table(
            mpq_archive->mpq_file[file_number]->packed_offset, packed_data,
            packed_size / sizeof(uint32_t)
        );
        if (mpq_archive->mpq_file[file_number]->packed_offset[0] != stored_table_size) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        for (i = 1; i < packed_offset_count; i++) {
            if (mpq_archive->mpq_file[file_number]->packed_offset[i] <
                    mpq_archive->mpq_file[file_number]->packed_offset[i - 1] ||
                mpq_archive->mpq_file[file_number]->packed_offset[i] >
                    mpq_archive->mpq_entry[entry_index].packed_size) {
                result = LIBMPQ_ERROR_FORMAT;
                goto error;
            }
        }
        free(packed_data);
        packed_data = NULL;
    } else {

        /* Raw sectorized files derive offsets directly from their fixed sector size. */
        if ((mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].flags &
             LIBMPQ_FLAG_SINGLE) == 0) {

            /* Synthesize offsets for uncompressed multi-sector files. */
            for (i = 0; i < packed_offset_count; i++) {
                if (i == blocks) {
                    mpq_archive->mpq_file[file_number]->packed_offset[i] =
                        mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index]
                            .unpacked_size;
                } else {
                    mpq_archive->mpq_file[file_number]->packed_offset[i] =
                        i * mpq_archive->block_size;
                }
            }
        } else {
            mpq_archive->mpq_file[file_number]->packed_offset[0] = 0;
            mpq_archive->mpq_file[file_number]->packed_offset[1] =
                mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].packed_size;
        }
    }

    /*
     * Raw encrypted files have no encrypted offset table from which to derive a seed.
     * The MPQ cipher leaves a trailing partial word unchanged, so an anonymous
     * payload shorter than one word needs no seed and remains readable.
     */
    if ((mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].flags &
         (LIBMPQ_FLAG_ENCRYPTED | LIBMPQ_FLAG_COMPRESSED)) == LIBMPQ_FLAG_ENCRYPTED &&
        !mpq_archive->mpq_file[file_number]->seed_known &&
        mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].packed_size >=
            sizeof(uint32_t)) {
        uint8_t first_block[8];
        uint32_t first_offset;
        uint32_t second_offset;
        uint32_t first_size;
        uint32_t seed;

        if (packed_offset_count < 2) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }

        first_offset = mpq_archive->mpq_file[file_number]->packed_offset[0];
        second_offset = mpq_archive->mpq_file[file_number]->packed_offset[1];
        if (second_offset < first_offset) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }

        first_size = second_offset - first_offset;
        if (first_size < sizeof(first_block)) {
            result = LIBMPQ_ERROR_DECRYPT;
            goto error;
        }

        if ((result = libmpq__source_read_at(
                 mpq_archive->source,
                 mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].offset +
                     (uint64_t)mpq_archive->archive_offset,
                 first_block, sizeof(first_block)
             )) < 0) {
            goto error;
        }

        /* Raw encrypted payloads require signature-based key recovery instead. */
        if (libmpq__crypto_detect_file_key(
                first_block, sizeof(first_block),
                mpq_archive->mpq_entry[mpq_archive->mpq_map[file_number].entry_index].unpacked_size,
                &seed
            ) < 0) {
            result = LIBMPQ_ERROR_DECRYPT;
            goto error;
        }

        mpq_archive->mpq_file[file_number]->seed = seed;
        mpq_archive->mpq_file[file_number]->seed_known = 1;
    }

    return 0;

error:

    free(packed_data);

    if (mpq_archive->mpq_file[file_number] != NULL) {
        free(mpq_archive->mpq_file[file_number]->packed_offset);
        free(mpq_archive->mpq_file[file_number]);
        mpq_archive->mpq_file[file_number] = NULL;
    }

    return result;
}

/*
 * Calculate a decoded classic table size from its entry count. Both native
 * allocation size and the classic cipher's uint32_t length must fit. V4 stored
 * extents are validated independently before using these decoded lengths.
 */
static int32_t
table_size(uint32_t count, size_t item_size, size_t *size)
{
    if (item_size == 0 || count > SIZE_MAX / item_size || (size_t)count * item_size > UINT32_MAX) {
        return LIBMPQ_ERROR_FORMAT;
    }

    *size = (size_t)count * item_size;
    return 0;
}

/*
 * Decode a packed array of little-endian 32-bit values in place.
 * This is used for sector offset tables whose serialized representation is
 * independent of the host CPU's byte order.
 */
void
libmpq__reader_decode_uint32_table(uint32_t *table, const uint8_t *raw, uint32_t count)
{
    uint32_t i;

    for (i = 0; i < count; i++) {
        table[i] = libmpq__load_le32(raw + i * sizeof(uint32_t));
    }
}

/* Share the strict one-hop user-data validation used by normal discovery. */
static int32_t
reader_user_data_header(
    const uint8_t *data, uint64_t position, uint64_t size, mpq_prefix_info_s *prefix
)
{
    uint32_t data_size = libmpq__load_le32(data + 4);
    uint32_t header_offset = libmpq__load_le32(data + 8);
    uint32_t header_size = libmpq__load_le32(data + 12);
    if (position > size || header_size < LIBMPQ_USER_DATA_HEADER_WIRE_SIZE ||
        data_size < header_size || header_offset < data_size || header_offset > size - position ||
        LIBMPQ_HEADER_WIRE_SIZE > size - position - header_offset ||
        position > (uint64_t)INT64_MAX - header_offset)
        return LIBMPQ_ERROR_FORMAT;
    *prefix = (mpq_prefix_info_s){ .origin = position + header_offset,
                                   .user_data_position = position,
                                   .user_data_size = data_size,
                                   .user_data_header_size = header_size,
                                   .header_offset = header_offset,
                                   .has_user_data = 1 };
    return 0;
}

/* Replay only the normal discovery path; user-data payload bytes remain opaque. */
int32_t
libmpq__reader_archive_prefix_info(const mpq_archive_s *archive, mpq_prefix_info_s *prefix)
{
    mpq_prefix_info_s found = { 0 };
    uint64_t position = 0;
    uint8_t data[LIBMPQ_HEADER_WIRE_SIZE];
    if (prefix == NULL)
        return LIBMPQ_ERROR_EXIST;
    memset(prefix, 0, sizeof(*prefix));
    if (archive == NULL || archive->source == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (archive->archive_offset < 0)
        return LIBMPQ_ERROR_FORMAT;
    uint64_t origin = (uint64_t)archive->archive_offset;
    for (;;) {
        if (position > origin || position > archive->file_size ||
            sizeof(data) > archive->file_size - position)
            return LIBMPQ_ERROR_FORMAT;
        int32_t result = libmpq__source_read_at(archive->source, position, data, sizeof(data));
        if (result != 0)
            return result;
        uint32_t magic = libmpq__load_le32(data);
        if (magic == LIBMPQ_HEADER) {
            if (position != origin)
                return LIBMPQ_ERROR_FORMAT;
            found.origin = origin;
            *prefix = found;
            return 0;
        }
        if (found.has_user_data || position == origin)
            return LIBMPQ_ERROR_FORMAT;
        if (magic == LIBMPQ_USER_DATA_HEADER) {
            result = reader_user_data_header(data, position, archive->file_size, &found);
            if (result != 0 || found.origin != origin)
                return result != 0 ? result : LIBMPQ_ERROR_FORMAT;
            position = found.origin;
        } else {
            if (position > (uint64_t)INT64_MAX - 512)
                return LIBMPQ_ERROR_FORMAT;
            position += 512;
        }
    }
}

/*
 * Open an MPQ archive path and prepare decoded metadata for later operations.
 * The routine locates the header, loads and decrypts all metadata tables, and
 * builds the compact file map used by the public archive and block APIs.
 */
static int32_t
libmpq__reader_archive_open_source(
    mpq_archive_s **mpq_archive, const char *mpq_filename, libmpq__off_t archive_offset,
    mpq_source_s *source
)
{

    /* Archive table counters and status used while building the file map. */
    uint32_t i = 0;
    uint32_t count = 0;
    int32_t result = 0;
    uint32_t header_search = 0;
    uint8_t header_data[LIBMPQ_HEADER_WIRE_SIZE];
    uint8_t header_ex_data[LIBMPQ_HEADER_EX_WIRE_SIZE];
    uint8_t header_v3_data[LIBMPQ_HEADER_V3_EX_WIRE_SIZE];
    uint8_t header_v4_data[LIBMPQ_HEADER_V4_WIRE_SIZE];
    uint8_t *table_data = NULL;
    size_t table_bytes = 0;

    if (mpq_archive == NULL) {
        libmpq__source_discard(source);
        return LIBMPQ_ERROR_EXIST;
    }
    *mpq_archive = NULL;

    /* A sentinel offset requests the embedded-archive scan used by readers. */
    if (archive_offset == -1) {
        archive_offset = 0;
        header_search = 1;
    } else if (archive_offset < 0) {
        libmpq__source_discard(source);
        return LIBMPQ_ERROR_SEEK;
    }

    if ((*mpq_archive = calloc(1, sizeof(mpq_archive_s))) == NULL) {
        libmpq__source_discard(source);
        return LIBMPQ_ERROR_MALLOC;
    }

    /* Transfer source ownership before any later archive initialization can fail. */
    (*mpq_archive)->source = source;

    if (mpq_filename != NULL) {
        (*mpq_archive)->filename = malloc(strlen(mpq_filename) + 1);
        if ((*mpq_archive)->filename == NULL) {
            result = LIBMPQ_ERROR_MALLOC;
            goto error;
        }
        memcpy((*mpq_archive)->filename, mpq_filename, strlen(mpq_filename) + 1);
    }

    (*mpq_archive)->file_identity_valid =
        libmpq__source_file_identity(
            source, &(*mpq_archive)->file_device, &(*mpq_archive)->file_inode
        ) == 0;

    (*mpq_archive)->file_size = libmpq__source_size(source);

    (*mpq_archive)->mpq_header.mpq_magic = 0;
    (*mpq_archive)->files = 0;

    /* Probe the requested location, or advance in 512-byte steps for embedded archives. */
    while (1) {
        (*mpq_archive)->mpq_header.mpq_magic = 0;

        if ((uint64_t)archive_offset > (*mpq_archive)->file_size ||
            sizeof(header_data) > (*mpq_archive)->file_size - (uint64_t)archive_offset) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        if ((result = libmpq__source_read_at(
                 (*mpq_archive)->source, (uint64_t)archive_offset, header_data, sizeof(header_data)
             )) < 0)
            goto error;

        /* Follow a validated user-data pointer once, without permissive header recovery. */
        if (header_search && libmpq__load_le32(header_data) == LIBMPQ_USER_DATA_HEADER) {
            mpq_prefix_info_s prefix;
            result = reader_user_data_header(
                header_data, (uint64_t)archive_offset, (*mpq_archive)->file_size, &prefix
            );
            if (result != 0)
                goto error;
            archive_offset = (libmpq__off_t)prefix.origin;
            header_search = 0;
            continue;
        }

        if ((result = libmpq__header_decode(
                 &(*mpq_archive)->mpq_header, header_data, sizeof(header_data)
             )) < 0)
            goto error;

        if ((*mpq_archive)->mpq_header.mpq_magic == LIBMPQ_HEADER) {
            if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_1) {

                /* Protected archives may store a bogus header size; normalize it locally. */
                if ((*mpq_archive)->mpq_header.header_size != LIBMPQ_HEADER_WIRE_SIZE) {
                    (*mpq_archive)->mpq_header.header_size = LIBMPQ_HEADER_WIRE_SIZE;
                }
            }

            if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2) {
                if ((*mpq_archive)->mpq_header.header_size !=
                    LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE) {
                    (*mpq_archive)->mpq_header.header_size =
                        LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE;
                }
            }

            if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3 &&
                ((*mpq_archive)->mpq_header.header_size < LIBMPQ_HEADER_WIRE_SIZE ||
                 ((*mpq_archive)->mpq_header.header_size != LIBMPQ_HEADER_WIRE_SIZE &&
                  (*mpq_archive)->mpq_header.header_size <
                      LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE) ||
                 (*mpq_archive)->mpq_header.header_size > LIBMPQ_HEADER_V3_WIRE_SIZE ||
                 (*mpq_archive)->mpq_header.header_size >
                     (*mpq_archive)->file_size - (uint64_t)archive_offset)) {
                result = LIBMPQ_ERROR_FORMAT;
                goto error;
            }

            if ((*mpq_archive)->mpq_header.version > LIBMPQ_ARCHIVE_VERSION_4 ||
                ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
                 ((*mpq_archive)->mpq_header.header_size != LIBMPQ_HEADER_V4_WIRE_SIZE ||
                  sizeof(header_v4_data) > (*mpq_archive)->file_size - (uint64_t)archive_offset))) {
                result = LIBMPQ_ERROR_FORMAT;
                goto error;
            }

            break;
        }

        if (!header_search) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        if (archive_offset > INT64_MAX - 512) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        archive_offset += 512;
    }

    if ((*mpq_archive)->mpq_header.block_size > 22) {
        result = LIBMPQ_ERROR_FORMAT;
        goto error;
    }

    (*mpq_archive)->block_size = 512U << (*mpq_archive)->mpq_header.block_size;
    (*mpq_archive)->archive_offset = archive_offset;

    if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_1 &&
        (table_size(
             (*mpq_archive)->mpq_header.hash_table_count, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &table_bytes
         ) < 0 ||
         (uint64_t)table_bytes > (*mpq_archive)->file_size ||
         table_size(
             (*mpq_archive)->mpq_header.block_table_count, LIBMPQ_BLOCK_ENTRY_WIRE_SIZE,
             &table_bytes
         ) < 0 ||
         (uint64_t)table_bytes > (*mpq_archive)->file_size)) {
        result = LIBMPQ_ERROR_FORMAT;
        goto error;
    }

    /* MPQ v2 and v3 store high table offsets immediately after the base header. */
    if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2 ||
        ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3 &&
         (*mpq_archive)->mpq_header.header_size >=
             LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE)) {
        if ((uint64_t)archive_offset > UINT64_MAX - LIBMPQ_HEADER_WIRE_SIZE ||
            (uint64_t)archive_offset + LIBMPQ_HEADER_WIRE_SIZE > (*mpq_archive)->file_size ||
            sizeof(header_ex_data) >
                (*mpq_archive)->file_size - ((uint64_t)archive_offset + LIBMPQ_HEADER_WIRE_SIZE)) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        if ((result = libmpq__source_read_at(
                 (*mpq_archive)->source, (uint64_t)archive_offset + LIBMPQ_HEADER_WIRE_SIZE,
                 header_ex_data, sizeof(header_ex_data)
             )) < 0)
            goto error;

        if ((result = libmpq__header_ex_decode(
                 &(*mpq_archive)->mpq_header_ex, header_ex_data, sizeof(header_ex_data)
             )) < 0)
            goto error;
    }

    /* A short v3 header has no v3 extension; its zeroed fields remain absent. */
    if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3) {
        if ((*mpq_archive)->mpq_header.header_size == LIBMPQ_HEADER_V3_WIRE_SIZE) {
            result = libmpq__source_read_at(
                source,
                (uint64_t)archive_offset + LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE,
                header_v3_data, sizeof(header_v3_data)
            );
            if (result != 0)
                goto error;
            result = libmpq__header_v3_decode(
                &(*mpq_archive)->mpq_header_v3, header_v3_data, sizeof(header_v3_data)
            );
            if (result != 0)
                goto error;
        }
        result = validate_v3_header(*mpq_archive);
        if (result != 0)
            goto error;
    }

    if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        result = libmpq__source_read_at(
            source, (uint64_t)archive_offset, header_v4_data, sizeof(header_v4_data)
        );
        if (result == 0)
            result = verify_md5(
                header_v4_data, LIBMPQ_HEADER_V4_MD5_INPUT_SIZE,
                header_v4_data + LIBMPQ_HEADER_V4_MD5_OFFSET
            );
        if (result == 0)
            result = libmpq__header_v4_full_decode(
                &(*mpq_archive)->mpq_header, &(*mpq_archive)->mpq_header_ex,
                &(*mpq_archive)->mpq_header_v3, &(*mpq_archive)->mpq_header_v4, header_v4_data,
                sizeof(header_v4_data)
            );
        if (result == 0)
            result = validate_v4_header(*mpq_archive);
        if (result != 0)
            goto error;
    }

    /* Validate compressed-table budgets and stored extents before allocating canonical rows. */
    for (int block = 0; block < 2; ++block) {
        size_t stored;
        uint32_t count = block ? (*mpq_archive)->mpq_header.block_table_count
                               : (*mpq_archive)->mpq_header.hash_table_count;
        if (table_size(count, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &table_bytes) != 0 ||
            (result = classic_table_size(*mpq_archive, block, table_bytes, &stored)) != 0) {
            if (result == 0)
                result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        uint64_t position =
            block ? (*mpq_archive)->mpq_header.block_table_offset |
                        ((uint64_t)(*mpq_archive)->mpq_header_ex.block_table_offset_high << 32)
                  : (*mpq_archive)->mpq_header.hash_table_offset |
                        ((uint64_t)(*mpq_archive)->mpq_header_ex.hash_table_offset_high << 32);
        if ((uint64_t)archive_offset > (*mpq_archive)->file_size ||
            position > (*mpq_archive)->file_size - (uint64_t)archive_offset ||
            stored > (*mpq_archive)->file_size - (uint64_t)archive_offset - position) {
            result = LIBMPQ_ERROR_READ;
            goto error;
        }
    }

    /* Metadata tables are decoded once and kept with the archive handle for later lookups. */
    if (((*mpq_archive)->mpq_header.block_table_count != 0 &&
         (((*mpq_archive)->mpq_block =
               calloc((*mpq_archive)->mpq_header.block_table_count, sizeof(mpq_block_s))) == NULL ||
          ((*mpq_archive)->mpq_block_ex =
               calloc((*mpq_archive)->mpq_header.block_table_count, sizeof(mpq_block_ex_s))) ==
              NULL ||
          ((*mpq_archive)->mpq_entry =
               calloc((*mpq_archive)->mpq_header.block_table_count, sizeof(mpq_entry_s))) == NULL ||
          ((*mpq_archive)->classic_entry_indices =
               calloc((*mpq_archive)->mpq_header.block_table_count, sizeof(uint32_t))) == NULL)) ||
        ((*mpq_archive)->mpq_header.hash_table_count != 0 &&
         ((*mpq_archive)->mpq_hash =
              calloc((*mpq_archive)->mpq_header.hash_table_count, sizeof(mpq_hash_s))) == NULL)) {
        result = LIBMPQ_ERROR_MALLOC;
        goto error;
    }

    if (table_size(
            (*mpq_archive)->mpq_header.hash_table_count, LIBMPQ_HASH_ENTRY_WIRE_SIZE, &table_bytes
        ) < 0) {
        result = LIBMPQ_ERROR_FORMAT;
        goto error;
    }
    result = classic_table_load(*mpq_archive, 0, table_bytes, &table_data);
    if (result != 0)
        goto error;
    result = libmpq__hash_table_decode(
        table_data, table_bytes, (*mpq_archive)->mpq_hash,
        (*mpq_archive)->mpq_header.hash_table_count
    );
    if (result < 0)
        goto error;
    free(table_data);
    table_data = NULL;

    if (table_size(
            (*mpq_archive)->mpq_header.block_table_count, LIBMPQ_BLOCK_ENTRY_WIRE_SIZE, &table_bytes
        ) < 0) {
        result = LIBMPQ_ERROR_FORMAT;
        goto error;
    }
    result = classic_table_load(*mpq_archive, 1, table_bytes, &table_data);
    if (result != 0)
        goto error;
    result = libmpq__block_table_decode(
        table_data, table_bytes, (*mpq_archive)->mpq_block,
        (*mpq_archive)->mpq_header.block_table_count
    );
    if (result < 0)
        goto error;
    free(table_data);
    table_data = NULL;

    /* v2 block high words are optional and are loaded only when present. */
    if ((*mpq_archive)->mpq_header_ex.extended_offset > 0) {
        if (table_size(
                (*mpq_archive)->mpq_header.block_table_count, LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE,
                &table_bytes
            ) < 0) {
            result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2) {
            uint64_t base = (uint64_t)archive_offset;
            uint64_t position = (*mpq_archive)->mpq_header_ex.extended_offset;

            /* The v2 size field can wrap; use the physical archive span. */
            if (base > (*mpq_archive)->file_size ||
                position < (*mpq_archive)->mpq_header.header_size ||
                position > (*mpq_archive)->file_size - base ||
                (uint64_t)table_bytes > (*mpq_archive)->file_size - base - position) {
                result = LIBMPQ_ERROR_FORMAT;
                goto error;
            }
        }
        if (table_bytes != 0 && (table_data = malloc(table_bytes)) == NULL) {
            result = LIBMPQ_ERROR_MALLOC;
            goto error;
        }

        if ((result = libmpq__source_read_at(
                 (*mpq_archive)->source,
                 (*mpq_archive)->mpq_header_ex.extended_offset + (uint64_t)archive_offset,
                 table_data, table_bytes
             )) < 0) {
            if (result == LIBMPQ_ERROR_READ)
                result = LIBMPQ_ERROR_FORMAT;
            goto error;
        }
        if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
            result = verify_md5(
                table_data, (size_t)(*mpq_archive)->mpq_header_v4.hi_block_table_size,
                (*mpq_archive)->mpq_header_v4.hi_block_table_md5
            );
            if (result != 0)
                goto error;
        }
        result = libmpq__block_ex_table_decode(
            table_data, table_bytes, (*mpq_archive)->mpq_block_ex,
            (*mpq_archive)->mpq_header.block_table_count
        );
        if (result < 0)
            goto error;
        free(table_data);
        table_data = NULL;
    }

    /* Classic rows retain their indices; only public numbering skips unused entries. */
    (*mpq_archive)->entry_count = (*mpq_archive)->mpq_header.block_table_count;
    for (i = 0; i < (*mpq_archive)->entry_count; ++i) {
        (*mpq_archive)->classic_entry_indices[i] = i;
        libmpq__entry_from_classic(
            &(*mpq_archive)->mpq_entry[i], &(*mpq_archive)->mpq_block[i],
            &(*mpq_archive)->mpq_block_ex[i], i
        );
    }

    if ((*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_3 ||
        (*mpq_archive)->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        uint64_t extent;

        result = load_het_bet(*mpq_archive);
        if (result != 0)
            goto error;
        result = libmpq__archive_signature_extent(*mpq_archive, &extent);
        if (result != 0)
            goto error;
    }

    if ((*mpq_archive)->entry_count != 0) {
        (*mpq_archive)->mpq_map = calloc((*mpq_archive)->entry_count, sizeof(mpq_map_s));
        (*mpq_archive)->mpq_file = calloc((*mpq_archive)->entry_count, sizeof(mpq_file_s *));
        if ((*mpq_archive)->mpq_map == NULL || (*mpq_archive)->mpq_file == NULL) {
            result = LIBMPQ_ERROR_MALLOC;
            goto error;
        }
    }

    /* Build public numbering from canonical entries, independent of table provenance. */
    for (i = 0; i < (*mpq_archive)->entry_count; i++) {
        if (((*mpq_archive)->mpq_entry[i].flags & LIBMPQ_FLAG_EXISTS) == 0) {
            continue;
        }

        (*mpq_archive)->mpq_map[count].entry_index = i;
        (*mpq_archive)->mpq_entry[i].file_number = count;
        count++;
    }

    (*mpq_archive)->files = count;

    free(table_data);
    return 0;

error:

    /* All partially allocated reader state is released through one failure path. */
    free(table_data);
    if ((*mpq_archive)->source)
        libmpq__source_discard((*mpq_archive)->source);

    free((*mpq_archive)->mpq_map);
    free((*mpq_archive)->mpq_entry);
    free((*mpq_archive)->classic_entry_indices);
    free((*mpq_archive)->bet_entry_indices);
    free((*mpq_archive)->het_data);
    free((*mpq_archive)->bet_data);
    free((*mpq_archive)->mpq_file);
    free((*mpq_archive)->mpq_hash);
    free((*mpq_archive)->mpq_block);
    free((*mpq_archive)->mpq_block_ex);
    free((*mpq_archive)->filename);
    free(*mpq_archive);

    *mpq_archive = NULL;

    return result;
}

int32_t
libmpq__reader_archive_open_path(
    mpq_archive_s **mpq_archive, const char *mpq_filename, libmpq__off_t archive_offset
)
{
    mpq_source_s *source = NULL;
    int32_t result;

    if (mpq_archive == NULL)
        return LIBMPQ_ERROR_EXIST;
    *mpq_archive = NULL;
    result = libmpq__source_open_file(&source, mpq_filename);

    return result == 0 ? libmpq__reader_archive_open_source(
                             mpq_archive, mpq_filename, archive_offset, source
                         )
                       : result;
}

int32_t
libmpq__reader_archive_open_mpqe(
    mpq_archive_s **mpq_archive, const char *mpq_filename, libmpq__off_t archive_offset,
    const uint8_t *auth_code, size_t auth_code_size
)
{
    mpq_source_s *source = NULL;
    int32_t result;

    if (mpq_archive == NULL)
        return LIBMPQ_ERROR_EXIST;
    *mpq_archive = NULL;
    result = libmpq__source_open_mpqe(&source, mpq_filename, auth_code, auth_code_size);

    return result == 0 ? libmpq__reader_archive_open_source(
                             mpq_archive, mpq_filename, archive_offset, source
                         )
                       : result;
}

int32_t
libmpq__reader_archive_open_io(
    mpq_archive_s **mpq_archive, void *context, libmpq_read_at_fn read_at,
    libmpq__off_t source_size, libmpq__off_t archive_offset, const char *source_name
)
{
    mpq_source_s *source = NULL;
    int32_t result;

    if (mpq_archive == NULL)
        return LIBMPQ_ERROR_EXIST;
    *mpq_archive = NULL;
    if (read_at == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (source_size < 0)
        return LIBMPQ_ERROR_SIZE;
    if (archive_offset < -1)
        return LIBMPQ_ERROR_SEEK;
    if (archive_offset >= 0 && (uint64_t)archive_offset > (uint64_t)source_size)
        return LIBMPQ_ERROR_SEEK;
    result = libmpq__source_open_io(&source, context, read_at, (uint64_t)source_size);
    return result == 0 ? libmpq__reader_archive_open_source(
                             mpq_archive, source_name, archive_offset, source
                         )
                       : result;
}

int32_t
libmpq__reader_archive_open_mpqe_io(
    mpq_archive_s **mpq_archive, void *context, libmpq_read_at_fn read_at,
    libmpq__off_t source_size, libmpq__off_t archive_offset, const uint8_t *auth_code,
    size_t auth_code_size, const char *source_name
)
{
    mpq_source_s *source = NULL;
    int32_t result;

    if (mpq_archive == NULL)
        return LIBMPQ_ERROR_EXIST;
    *mpq_archive = NULL;
    if (read_at == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (source_size < 0)
        return LIBMPQ_ERROR_SIZE;
    if (archive_offset < -1)
        return LIBMPQ_ERROR_SEEK;
    if (archive_offset >= 0 && (uint64_t)archive_offset > (uint64_t)source_size)
        return LIBMPQ_ERROR_SEEK;
    result = libmpq__source_open_mpqe_io(
        &source, context, read_at, (uint64_t)source_size, auth_code, auth_code_size
    );
    return result == 0 ? libmpq__reader_archive_open_source(
                             mpq_archive, source_name, archive_offset, source
                         )
                       : result;
}

int32_t
libmpq__reader_archive_clone(mpq_archive_s **clone, const mpq_archive_s *source)
{
    mpq_source_s *clone_source = NULL;
    int32_t result;

    if (clone == NULL)
        return LIBMPQ_ERROR_EXIST;
    *clone = NULL;
    if (source == NULL || source->source == NULL)
        return LIBMPQ_ERROR_EXIST;
    result = libmpq__source_clone(&clone_source, source->source, source->filename);
    if (result == 0 && source->file_identity_valid) {
        uint64_t device;
        uint64_t inode;

        result = libmpq__source_file_identity(clone_source, &device, &inode);
        if (result == 0 && (device != source->file_device || inode != source->file_inode))
            result = LIBMPQ_ERROR_EXIST;
        if (result != 0)
            libmpq__source_discard(clone_source);
    }

    if (result == 0)
        result = libmpq__reader_archive_open_source(
            clone, source->filename, source->archive_offset, clone_source
        );
    if (result == 0) {
        result = libmpq__raw_index_share(*clone, source);
        if (result != 0) {
            (void)libmpq__archive_close(*clone);
            *clone = NULL;
        }
    }
    return result;
}

/*
 * Validate that a public file number maps to an extractable archive entry.
 * Public numbering excludes unused entries, so this check protects all later
 * map and canonical-metadata accesses from an invalid compact index.
 */
int32_t
libmpq__reader_validate_file_number(mpq_archive_s *mpq_archive, uint32_t file_number)
{
    if (mpq_archive == NULL || file_number >= mpq_archive->files || mpq_archive->mpq_map == NULL ||
        mpq_archive->mpq_entry == NULL ||
        mpq_archive->mpq_map[file_number].entry_index >= mpq_archive->entry_count) {
        return LIBMPQ_ERROR_EXIST;
    }

    return 0;
}

/*
 * Return the number of sectors needed to represent a file entry.
 * Single-unit files always have one payload block; sectorized files use the
 * archive block size and round the unpacked length up to a complete sector.
 */
uint32_t
libmpq__reader_count_file_blocks(mpq_archive_s *mpq_archive, uint32_t file_number)
{
    uint32_t entry_index = mpq_archive->mpq_map[file_number].entry_index;
    uint64_t unpacked_size = mpq_archive->mpq_entry[entry_index].unpacked_size;

    if ((mpq_archive->mpq_entry[entry_index].flags & LIBMPQ_FLAG_SINGLE) != 0) {
        return 1;
    }

    uint64_t blocks =
        unpacked_size / mpq_archive->block_size + (unpacked_size % mpq_archive->block_size != 0);
    return blocks <= UINT32_MAX ? (uint32_t)blocks : 0;
}

/*
 * Validate that a block number exists for the selected file entry.
 * The file's storage mode determines the valid range, including the special
 * one-block case for single-unit entries.
 */
int32_t
libmpq__reader_validate_block_number(
    mpq_archive_s *mpq_archive, uint32_t file_number, uint32_t block_number
)
{
    if (block_number >= libmpq__reader_count_file_blocks(mpq_archive, file_number)) {
        return LIBMPQ_ERROR_EXIST;
    }

    return 0;
}

/*
 * Return the per-block decryption seed derived from the file seed and block number.
 * The helper validates file and block ownership, ensures offset metadata is
 * available, and refuses to guess a key when anonymous decryption failed.
 */
int32_t
libmpq__reader_get_block_seed(
    mpq_archive_s *mpq_archive, uint32_t file_number, uint32_t block_number, uint32_t *seed
)
{
    if (libmpq__reader_validate_file_number(mpq_archive, file_number) < 0) {
        return LIBMPQ_ERROR_EXIST;
    }

    if (libmpq__reader_validate_block_number(mpq_archive, file_number, block_number) < 0) {
        return LIBMPQ_ERROR_EXIST;
    }

    if (mpq_archive->mpq_file[file_number] == NULL ||
        mpq_archive->mpq_file[file_number]->packed_offset == NULL) {
        return LIBMPQ_ERROR_OPEN;
    }

    if (mpq_archive->mpq_file[file_number]->packed_offset_count <= block_number + 1) {
        return LIBMPQ_ERROR_EXIST;
    }

    if (!mpq_archive->mpq_file[file_number]->seed_known) {
        return LIBMPQ_ERROR_DECRYPT;
    }

    *seed = mpq_archive->mpq_file[file_number]->seed + block_number;

    return 0;
}
