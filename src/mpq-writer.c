/*
 *  mpq-writer.c -- seekable MPQ archive creation.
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
#include "mpq-ext-table-builder.h"
#include "mpq-file.h"
#include "mpq-mpqe.h"
#include "mpq-patch-reader.h"
#include "mpq-pkware.h"
#include "mpq-reader.h"
#include "mpq-signature.h"
#include "mpq-source.h"
#include "mpq-wave.h"
#include "mpq-writer.h"
#include <libmpq/mpq.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

/* Resolve the private writer policy from the existing archive-creation flags. */
static libmpq_compression_policy_t
compression_policy(const mpq_archive_s *archive)
{
    return (archive->write_flags & LIBMPQ_ARCHIVE_CREATE_COMPRESSION_EXTENDED) != 0
               ? LIBMPQ_COMPRESSION_POLICY_EXTENDED
               : LIBMPQ_COMPRESSION_POLICY_STANDARD;
}

/* Internal v4 members reuse v3 codec semantics without changing public policy queries. */
static uint32_t
writer_codec_version(const mpq_archive_s *archive)
{
    return archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 ? LIBMPQ_ARCHIVE_VERSION_3
                                                                   : archive->mpq_header.version;
}

/* Hash exactly the final serialized bytes supplied by the table/header encoder. */
static void
writer_md5(const uint8_t *data, size_t size, uint8_t digest[LIBMPQ_MD5_SIZE])
{
    mpq_md5_s context;
    libmpq__md5_init(&context);
    libmpq__md5_update(&context, data, size);
    libmpq__md5_final(&context, digest);
}

static int32_t writer_raw_md5(mpq_archive_s *archive, uint64_t offset, uint64_t size);

/*
 * Return the smallest supported power-of-two table capacity at or above value.
 * MPQ hash tables use power-of-two probing, so this helper provides the next
 * legal capacity without exceeding the format's 32-bit range.
 */
static uint32_t
next_power_two(uint32_t value)
{
    uint32_t result = 4;
    while (result < value && result < 0x80000000u)
        result <<= 1;
    return result;
}

/*
 * FILE writers keep their existing cursor rules. A borrowed sink implements
 * exact positioned transfers, while the writer maintains cursor and extent.
 */
int32_t
libmpq__writer_output_seek(mpq_archive_s *archive, uint64_t offset, int origin)
{
    mpq_writer_io_s *io = archive->fp != NULL ? NULL : archive->write_io;

    if (io == NULL)
        return libmpq__file_seek(archive->fp, offset, origin);
    if (origin == SEEK_END && offset == 0)
        offset = io->extent;
    else if (origin != SEEK_SET || offset > INT64_MAX)
        return LIBMPQ_ERROR_SEEK;
    io->position = offset;
    return 0;
}

static libmpq__off_t
writer_output_tell(mpq_archive_s *archive)
{
    if (archive->fp != NULL || archive->write_io == NULL)
        return libmpq__file_tell(archive->fp);
    return (libmpq__off_t)archive->write_io->position;
}

static int32_t
writer_output_callback_status(mpq_archive_s *archive, int32_t status, int32_t fallback)
{
    if (status > 0)
        status = fallback;
    if (status != 0 && archive->write_error == 0)
        archive->write_error = status;
    return status;
}

/* Append an exact range to the caller-owned sink and advance only on success. */
static int32_t
writer_sink_write(mpq_archive_s *archive, const void *data, size_t size)
{
    mpq_writer_io_s *io = archive->write_io;
    int32_t status;

    if (archive->write_error != 0)
        return archive->write_error;
    if (io == NULL)
        return LIBMPQ_ERROR_EXIST;
    if ((uint64_t)size > (uint64_t)INT64_MAX - io->position)
        return writer_output_callback_status(archive, LIBMPQ_ERROR_SIZE, LIBMPQ_ERROR_WRITE);
    if (size == 0)
        return 0;
    status = writer_output_callback_status(
        archive, io->write_at(io->context, (libmpq__off_t)io->position, data, size),
        LIBMPQ_ERROR_WRITE
    );
    if (status == 0) {
        io->position += size;
        if (io->position > io->extent)
            io->extent = io->position;
    }
    return status;
}

/* The private MPQE stage uses the same FILE path as ordinary archive output. */
static int32_t
writer_output_write(mpq_archive_s *archive, const void *data, size_t size)
{
    if (archive->fp == NULL)
        return writer_sink_write(archive, data, size);
    return size == 0 || fwrite(data, 1, size, archive->fp) == size ? 0 : LIBMPQ_ERROR_WRITE;
}

/* A supplied flush belongs to the final sink, after its last successful write. */
static int32_t
writer_sink_flush(mpq_archive_s *archive)
{
    mpq_writer_io_s *io = archive->write_io;

    if (io == NULL || io->flush == NULL)
        return 0;
    return writer_output_callback_status(archive, io->flush(io->context), LIBMPQ_ERROR_CLOSE);
}

int32_t
libmpq__writer_output_write_at(
    mpq_archive_s *archive, uint64_t offset, const void *data, size_t size
)
{
    if (archive->fp == NULL) {
        if (archive->write_error != 0)
            return archive->write_error;
        if (offset > INT64_MAX || (uint64_t)size > (uint64_t)INT64_MAX - offset)
            return writer_output_callback_status(archive, LIBMPQ_ERROR_SIZE, LIBMPQ_ERROR_WRITE);
    }
    if (libmpq__writer_output_seek(archive, offset, SEEK_SET) != 0)
        return LIBMPQ_ERROR_WRITE;
    return writer_output_write(archive, data, size);
}

static int32_t
writer_output_read_at(void *context, uint64_t offset, uint8_t *data, size_t size)
{
    mpq_archive_s *archive = context;
    mpq_writer_io_s *io = archive->write_io;

    if (io == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (archive->write_error != 0)
        return archive->write_error;
    if (io->read_at == NULL || offset > io->extent || (uint64_t)size > io->extent - offset)
        return writer_output_callback_status(archive, LIBMPQ_ERROR_READ, LIBMPQ_ERROR_READ);
    if (size == 0)
        return 0;
    return writer_output_callback_status(
        archive, io->read_at(io->context, (libmpq__off_t)offset, data, size), LIBMPQ_ERROR_READ
    );
}

/* Read completed stored ranges without transferring ownership of the sink. */
int32_t
libmpq__writer_output_borrow_source(mpq_archive_s *archive, mpq_source_s *source, uint64_t size)
{
    if (archive->fp != NULL || archive->write_io == NULL)
        return libmpq__source_borrow_file(source, archive->fp, size);
    if (size > archive->write_io->extent)
        return LIBMPQ_ERROR_READ;
    source->size = size;
    source->backend.size = size;
    source->backend.context = archive;
    source->backend.read_at = writer_output_read_at;
    return 0;
}

/* A callback sink already exposes prior writes to read-back. */
static int32_t
writer_output_prepare_read(mpq_archive_s *archive)
{
    return archive->fp != NULL && fflush(archive->fp) != 0 ? LIBMPQ_ERROR_WRITE : 0;
}

/* KEY uses the basename key and the already-final archive-relative payload position. */
uint32_t
libmpq__writer_file_key(const mpq_writer_s *writer)
{
    uint32_t key = libmpq__crypto_file_key(writer->name);
    if ((writer->options.flags & LIBMPQ_FILE_FLAG_KEY) != 0)
        key = (key + (uint32_t)(writer->payload_offset - writer->prefix_size)) ^
              (writer->patch_file ? writer->patch_result_size : (uint32_t)writer->expected);
    return key;
}

/* Place a prepared sector and record its geometry and packed-plaintext checksum. */
static int32_t
stream_store_sector(mpq_writer_s *writer, uint8_t *packed, size_t size, const uint8_t *ciphertext)
{
    mpq_archive_s *archive = writer->archive;
    int32_t result;
    if (size > UINT32_MAX || size > UINT64_MAX - writer->packed_total)
        return LIBMPQ_ERROR_SIZE;
    if (writer->checksums != NULL)
        writer->checksums[writer->sector_index] = (uint32_t)adler32(0, packed, (uInt)size);
    if (ciphertext == NULL) {
        if (writer->options.flags & LIBMPQ_FILE_FLAG_ENCRYPTED)
            libmpq__crypto_encrypt_block(
                packed, (uint32_t)size, libmpq__writer_file_key(writer) + writer->sector_index
            );
        ciphertext = packed;
    }
    if (writer->offsets != NULL) {
        libmpq__off_t position = writer_output_tell(archive);
        if (position < 0)
            return LIBMPQ_ERROR_SEEK;
        if ((uint64_t)position < writer->payload_offset ||
            (uint64_t)position - writer->payload_offset > UINT32_MAX)
            return LIBMPQ_ERROR_SIZE;
        writer->offsets[writer->sector_index] =
            (uint32_t)((uint64_t)position - writer->payload_offset);
    }
    result = writer_output_write(archive, ciphertext, size);
    if (result == 0)
        writer->packed_total += size;
    return result;
}

/*
 * Compress, encrypt, and append the writer's currently buffered sector.
 * Sector zero and later sectors may use different masks; the resulting offset
 * is recorded relative to the payload for the table written during finish.
 */
static int32_t
stream_flush_sector(mpq_writer_s *writer)
{
    mpq_archive_s *archive = writer->archive;
    uint8_t *packed = NULL;
    size_t packed_size = writer->data_size;
    uint8_t emitted = 0;
    uint32_t requested = writer->sector_index == 0 ? writer->options.compression_first
                                                   : writer->options.compression_next;
    int32_t result;

    /* Reject an extra flush before touching the archive stream. */
    if (writer->sector_index >= writer->block_count)
        return LIBMPQ_ERROR_SIZE;
    if (writer->sector_index != 0 &&
        (requested & (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO))) {
        uint64_t start = (uint64_t)writer->sector_index * writer->data_capacity;
        uint64_t end = start + writer->data_size;
        uint64_t pcm_end = (uint64_t)writer->wave_data_offset + writer->wave_data_size;
        uint32_t frame_size = (uint32_t)writer->wave_channels * 2u;
        uint32_t mode = writer->wave_channels == 1 ? LIBMPQ_COMPRESSION_WAVE_MONO
                                                   : LIBMPQ_COMPRESSION_WAVE_STEREO;

        if (writer->wave_channels == 0 || (requested & mode) == 0 ||
            start < writer->wave_data_offset || end > pcm_end ||
            (start - writer->wave_data_offset) % frame_size != 0 ||
            writer->data_size < frame_size || writer->data_size % frame_size != 0) {
            requested &= ~(LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO);

            /* Huffman alone is disallowed by v2+ standard and failed a v1 mixed sector. */
            if (requested == LIBMPQ_COMPRESSION_HUFFMAN ||
                !libmpq__compression_allowed(
                    writer_codec_version(archive), requested, compression_policy(archive)
                ))
                requested = 0;
        }
    }
    if ((writer->options.flags & LIBMPQ_FILE_FLAG_COMPRESS) != 0)
        result = libmpq__compression_encode_sector(
            writer->data, writer->data_size, requested, writer_codec_version(archive),
            compression_policy(archive), &packed, &packed_size, &emitted
        );
    else if ((writer->options.flags & LIBMPQ_FILE_FLAG_IMPLODE) != 0) {
        uint32_t packed32 = 0;
        result = libmpq__pkzip_compress(writer->data, writer->data_size, &packed, &packed32);
        packed_size = packed32;
        if (result == 0 && packed_size >= writer->data_size) {
            free(packed);
            packed = malloc(writer->data_size ? writer->data_size : 1);
            if (packed == NULL)
                result = LIBMPQ_ERROR_MALLOC;
            else {
                memcpy(packed, writer->data, writer->data_size);
                packed_size = writer->data_size;
            }
        }
    } else {
        packed = malloc(packed_size ? packed_size : 1);
        result = packed == NULL ? LIBMPQ_ERROR_MALLOC : 0;
        if (result == 0)
            memcpy(packed, writer->data, packed_size);
    }
    if (result < 0) {
        free(packed);
        return result;
    }

    result = stream_store_sector(writer, packed, packed_size, NULL);
    if (result != 0) {
        free(packed);
        return result;
    }
    if (writer->sector_index == 0 &&
        (writer->options.compression_next &
         (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO))) {
        libmpq_wave_info_s wave;

        /* Validate the complete WAVE geometry before preserving lossy output. */
        if (libmpq__wave_probe_pcm16_prefix(
                writer->data, writer->data_size, (uint64_t)writer->expected, &wave
            ) == 0) {
            writer->wave_channels = wave.channels;
            writer->wave_data_offset = wave.data_offset;
            writer->wave_data_size = wave.data_size;
            writer->options.compression_next &=
                ~(LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO);
            writer->options.compression_next |=
                wave.channels == 1 ? LIBMPQ_COMPRESSION_WAVE_MONO : LIBMPQ_COMPRESSION_WAVE_STEREO;
        } else {
            free(packed);
            return LIBMPQ_ERROR_FORMAT;
        }
    }
    writer->sector_index++;
    writer->data_size = 0;
    free(packed);
    return 0;
}

/*
 * Append the optional checksum table without file encryption. Like sector data,
 * zlib framing is retained only when it reduces the serialized table size.
 */
static int32_t
stream_write_checksums(mpq_writer_s *writer)
{
    size_t size = (size_t)writer->block_count * sizeof(uint32_t);
    uint8_t *raw = malloc(size);
    uint8_t *packed = NULL;
    size_t packed_size = 0;
    uint8_t emitted = 0;
    uint32_t i;
    int32_t result;

    if (raw == NULL)
        return LIBMPQ_ERROR_MALLOC;
    for (i = 0; i < writer->block_count; ++i)
        libmpq__store_le32(raw + i * 4, writer->checksums[i]);
    result = libmpq__compression_encode_sector(
        raw, size, LIBMPQ_COMPRESSION_ZLIB, writer_codec_version(writer->archive),
        LIBMPQ_COMPRESSION_POLICY_STANDARD, &packed, &packed_size, &emitted
    );
    free(raw);
    if (result == 0) {
        if (packed_size > UINT32_MAX - writer->offsets[writer->block_count])
            result = LIBMPQ_ERROR_SIZE;
        else
            result = writer_output_write(writer->archive, packed, packed_size);
        if (result == 0) {
            writer->packed_total += packed_size;
            writer->offsets[writer->block_count + 1] =
                writer->offsets[writer->block_count] + (uint32_t)packed_size;
        }
    }
    free(packed);
    return result;
}

/*
 * Finish the streamed file by writing its offset table and archive metadata.
 * The serialized table is placed before packed sectors, encrypted separately,
 * and then the completed file is inserted into the block and hash tables.
 */
static int32_t
stream_finish(mpq_writer_s *writer)
{
    mpq_archive_s *archive = writer->archive;
    uint32_t index;
    uint32_t slot;
    uint32_t hash1;
    uint32_t hash2;
    uint32_t hash3;
    uint32_t i;
    uint64_t total;
    uint64_t block_offset;
    size_t table_size;
    uint8_t *table;
    int32_t result;

    /* A file is publishable only after its declared byte and sector counts match. */
    if (writer->written != writer->expected || writer->sector_index != writer->block_count)
        return LIBMPQ_ERROR_SIZE;
    if (writer->offsets) {
        uint32_t entries = writer->block_count + 1 + (writer->checksums != NULL);
        table_size = (size_t)entries * 4;
        if (writer->packed_total > UINT32_MAX - table_size)
            return LIBMPQ_ERROR_SIZE;
        writer->offsets[writer->block_count] =
            (uint32_t)writer->packed_total + (uint32_t)table_size;
        if (writer->checksums != NULL) {
            result = stream_write_checksums(writer);
            if (result < 0)
                return result;
        }
        table = malloc(table_size);
        if (table == NULL)
            return LIBMPQ_ERROR_MALLOC;
        for (i = 0; i < entries; i++)
            libmpq__store_le32(table + i * 4, writer->offsets[i]);
        if (writer->options.flags & LIBMPQ_FILE_FLAG_ENCRYPTED)
            libmpq__crypto_encrypt_block(
                table, (uint32_t)table_size, libmpq__writer_file_key(writer) - 1
            );
        result = libmpq__writer_output_write_at(archive, writer->payload_offset, table, table_size);
        free(table);
        if (result < 0)
            return result;
        total = writer->packed_total + table_size;
    } else {
        total = writer->packed_total;
    }

    if (total > UINT64_MAX - writer->payload_offset || writer->payload_offset + total > INT64_MAX)
        return LIBMPQ_ERROR_SIZE;

    if (writer->payload_offset < writer->prefix_size || total > UINT32_MAX - writer->prefix_size ||
        (uint64_t)writer->expected > UINT32_MAX)
        return LIBMPQ_ERROR_SIZE;
    block_offset = writer->payload_offset - writer->prefix_size;
    if (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_1
            ? writer->payload_offset > UINT32_MAX
            : block_offset >> 32 > UINT16_MAX)
        return LIBMPQ_ERROR_SIZE;

    /* Restoring the append position can flush buffered output. */
    if (libmpq__writer_output_seek(archive, (writer->payload_offset + total), SEEK_SET) < 0)
        return archive->fp != NULL && ferror(archive->fp) ? LIBMPQ_ERROR_WRITE : LIBMPQ_ERROR_SEEK;

    result = writer_raw_md5(archive, block_offset, total + writer->prefix_size);
    if (result != 0)
        return result;

    /* Reserve the next block slot only after payload and offset sizes validate. */
    index = archive->write_next_block;
    libmpq__file_hash(writer->name, &hash1, &hash2, &hash3);
    archive->mpq_block[index].offset = (uint32_t)block_offset;
    archive->mpq_block[index].packed_size = (uint32_t)total + writer->prefix_size;
    archive->mpq_block[index].unpacked_size =
        writer->patch_file ? writer->patch_result_size : (uint32_t)writer->expected;
    archive->mpq_block[index].flags = LIBMPQ_FLAG_EXISTS | writer->options.flags |
                                      (writer->patch_file ? LIBMPQ_FILE_FLAG_PATCH_FILE : 0);
    if (writer->options.flags & LIBMPQ_FILE_FLAG_COMPRESS)
        archive->mpq_block[index].flags |= LIBMPQ_FLAG_COMPRESS_MULTI;
    archive->mpq_block_ex[index].offset_high = (uint16_t)(block_offset >> 32);
    archive->write_names[index] = writer->name;
    archive->write_locales[index] = writer->options.locale;
    archive->write_platforms[index] = writer->options.platform;
    writer->name = NULL;
    archive->write_next_block++;
    archive->files = archive->write_next_block;
    for (slot = 0; slot < archive->write_hash_capacity; slot++) {
        uint32_t pos = (hash1 + slot) & (archive->write_hash_capacity - 1);
        if (archive->mpq_hash[pos].block_table_index == LIBMPQ_HASH_FREE) {
            archive->mpq_hash[pos].hash_a = hash2;
            archive->mpq_hash[pos].hash_b = hash3;
            archive->mpq_hash[pos].locale = writer->options.locale;
            archive->mpq_hash[pos].platform = writer->options.platform;
            archive->mpq_hash[pos].block_table_index = index;
            if (archive->write_attributes != NULL) {
                if (writer->attributes.flags & LIBMPQ_ATTRIBUTE_MD5)
                    libmpq__md5_final(&writer->md5, writer->attributes.md5);
                archive->write_attributes[index] = writer->attributes;
            }
            return 0;
        }
    }
    return LIBMPQ_ERROR_SIZE;
}

/* Register final packed metadata after successful serialization. */
static int32_t
writer_register_member(
    mpq_archive_s *archive, const char *name, const mpq_entry_s *entry, uint16_t locale,
    uint16_t platform, const mpq_file_attributes_s *attributes
)
{
    uint32_t index = archive->write_next_block;
    char *copy = NULL;
    if (index >= archive->write_capacity || entry->offset >> 32 > UINT16_MAX ||
        entry->packed_size > UINT32_MAX || entry->unpacked_size > UINT32_MAX)
        return LIBMPQ_ERROR_SIZE;
    if (name == NULL && archive->write_identity == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (name != NULL) {
        copy = malloc(strlen(name) + 1);
        if (copy == NULL)
            return LIBMPQ_ERROR_MALLOC;
        memcpy(copy, name, strlen(name) + 1);
    }
    if (attributes != NULL && archive->write_attributes == NULL) {
        if ((uint64_t)archive->write_capacity * sizeof(*archive->write_attributes) > SIZE_MAX) {
            free(copy);
            return LIBMPQ_ERROR_SIZE;
        }
        archive->write_attributes =
            calloc(archive->write_capacity, sizeof(*archive->write_attributes));
        if (archive->write_attributes == NULL) {
            free(copy);
            return LIBMPQ_ERROR_MALLOC;
        }
    }
    if (name != NULL) {
        uint32_t hash[3];
        uint32_t i;
        libmpq__file_hash(name, &hash[0], &hash[1], &hash[2]);
        for (i = 0; i < archive->write_hash_capacity; ++i) {
            uint32_t slot = (hash[0] + i) & (archive->write_hash_capacity - 1);
            if (archive->mpq_hash[slot].block_table_index != LIBMPQ_HASH_FREE)
                continue;
            archive->mpq_hash[slot] = (mpq_hash_s){ hash[1], hash[2], locale, platform, index };
            break;
        }
        if (i == archive->write_hash_capacity) {
            free(copy);
            return LIBMPQ_ERROR_SIZE;
        }
    }
    archive->mpq_block[index] =
        (mpq_block_s){ (uint32_t)entry->offset, (uint32_t)entry->packed_size,
                       (uint32_t)entry->unpacked_size, entry->flags };
    archive->mpq_block_ex[index].offset_high = (uint16_t)(entry->offset >> 32);
    archive->write_names[index] = copy;
    archive->write_locales[index] = locale;
    archive->write_platforms[index] = platform;
    if (attributes != NULL)
        archive->write_attributes[index] = *attributes;
    archive->files = ++archive->write_next_block;
    return 0;
}

/* Free optional source-identity state independently of writer initialization. */
static void
writer_identity_destroy(mpq_writer_identity_s *identity)
{
    if (identity != NULL) {
        free(identity->classic);
        free(identity->classic_rows);
        free(identity->source_hashes);
        free(identity->hashes);
        free(identity);
    }
}

void
libmpq__writer_identity_free(mpq_archive_s *writer)
{
    writer_identity_destroy(writer->write_identity);
    writer->write_identity = NULL;
}

/* Retain only identities whose complete lookup information can be serialized again. */
int32_t
libmpq__writer_identity_init(mpq_archive_s *writer, const mpq_archive_s *source)
{
    mpq_writer_identity_s *identity;
    int32_t result = LIBMPQ_ERROR_FORMAT;
    uint32_t count = source->mpq_header.hash_table_count;
    if (writer->write_identity != NULL || writer->write_next_block != 0)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    if ((count != 0 && (count & (count - 1)) != 0) ||
        (source->het_data != NULL && (source->mpq_het.header.name_hash_bit_size != 64 ||
                                      source->mpq_bet.header.name_hash2_size != 56 ||
                                      source->mpq_bet.header.name_hash2_extra != 0 ||
                                      source->mpq_het.header.index_size_extra != 0)))
        return LIBMPQ_ERROR_FORMAT;
    if ((uint64_t)count * sizeof(mpq_hash_s) > SIZE_MAX ||
        (uint64_t)source->entry_count * sizeof(uint64_t) > SIZE_MAX ||
        (uint64_t)source->mpq_header.block_table_count * sizeof(uint32_t) > SIZE_MAX ||
        (uint64_t)writer->write_capacity * sizeof(uint64_t) > SIZE_MAX)
        return LIBMPQ_ERROR_SIZE;
    identity = calloc(1, sizeof(*identity));
    if (identity == NULL)
        return LIBMPQ_ERROR_MALLOC;
    identity->classic_count = count;
    identity->block_count = source->mpq_header.block_table_count;
    identity->extended = source->het_data != NULL;
    identity->source_hashes = calloc(source->entry_count, sizeof(*identity->source_hashes));
    identity->hashes = calloc(writer->write_capacity, sizeof(*identity->hashes));
    if (identity->source_hashes == NULL || identity->hashes == NULL)
        goto allocation;
    if (count != 0) {
        identity->classic = malloc((size_t)count * sizeof(*identity->classic));
        identity->classic_rows = malloc((size_t)identity->block_count * sizeof(uint32_t));
        if (identity->classic == NULL || identity->classic_rows == NULL)
            goto allocation;
        memcpy(identity->classic, source->mpq_hash, (size_t)count * sizeof(*identity->classic));
        for (uint32_t i = 0; i < identity->block_count; ++i)
            identity->classic_rows[i] = UINT32_MAX;
    }
    if (identity->extended) {
        for (uint32_t slot = 0; slot < source->mpq_het.header.total_count; ++slot) {
            uint64_t row;
            uint64_t low;
            uint32_t entry;
            uint8_t high = source->mpq_het.name_hash1[slot];
            if (high == LIBMPQ_HET_SLOT_FREE)
                continue;
            if ((high & 0x80u) == 0 || libmpq__het_slot_index(&source->mpq_het, slot, &row) != 0 ||
                row >= source->mpq_bet.header.entry_count ||
                libmpq__bet_name_hash2(&source->mpq_bet, row, &low) != 0)
                goto done;
            entry = source->bet_entry_indices[row];
            if (entry >= source->entry_count)
                goto done;
            if (source->mpq_entry[entry].file_number == UINT32_MAX)
                continue;
            if (identity->source_hashes[entry] != 0)
                goto done;
            identity->source_hashes[entry] = ((uint64_t)high << 56) | low;
        }
    }
    for (uint32_t i = 0; i < source->files; ++i) {
        uint32_t index = source->mpq_map[i].entry_index;
        const mpq_entry_s *entry = &source->mpq_entry[index];
        if ((count != 0 && (entry->source_mask & LIBMPQ_ENTRY_SOURCE_CLASSIC) == 0) ||
            (identity->extended && ((entry->source_mask & LIBMPQ_ENTRY_SOURCE_BET) == 0 ||
                                    identity->source_hashes[index] == 0)))
            goto done;
    }
    writer->write_identity = identity;
    return 0;
allocation:
    result = LIBMPQ_ERROR_MALLOC;
done:
    writer_identity_destroy(identity);
    return result;
}

/* Associate a completed output row with its source identity, never with a guessed name. */
int32_t
libmpq__writer_identity_bind(mpq_archive_s *writer, const mpq_archive_s *source, uint32_t number)
{
    mpq_writer_identity_s *identity = writer->write_identity;
    const mpq_entry_s *entry = &source->mpq_entry[source->mpq_map[number].entry_index];
    uint32_t row = writer->write_next_block - 1;
    if (identity == NULL || writer->write_next_block == 0)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    if (identity->extended) {
        uint64_t hash = identity->source_hashes[source->mpq_map[number].entry_index];
        if (writer->write_names[row] != NULL) {
            uint64_t named;
            mpq_het_hash_s parts;
            if (libmpq__het_hash_filename(writer->write_names[row], &named) != 0 ||
                libmpq__het_hash_partition(named, 64, 3, &parts) != 0 || parts.hash != hash)
                return LIBMPQ_ERROR_FORMAT;
        }
        identity->hashes[row] = hash;
    }
    if (identity->classic_count != 0) {
        if (entry->classic_source_index >= identity->block_count ||
            identity->classic_rows[entry->classic_source_index] != UINT32_MAX)
            return LIBMPQ_ERROR_FORMAT;
        identity->classic_rows[entry->classic_source_index] = row;
    }
    return 0;
}

/* Keep classic probe chains fixed; only named new identities can choose new slots. */
static int32_t
writer_identity_prepare(mpq_archive_s *writer)
{
    mpq_writer_identity_s *identity = writer->write_identity;
    uint8_t *assigned;
    int32_t result = LIBMPQ_ERROR_FORMAT;
    if (identity == NULL)
        return 0;
    for (uint32_t row = 0; row < writer->write_next_block; ++row) {
        if (identity->extended && identity->hashes[row] == 0) {
            uint64_t hash;
            mpq_het_hash_s parts;
            if (writer->write_names[row] == NULL ||
                libmpq__het_hash_filename(writer->write_names[row], &hash) != 0 ||
                libmpq__het_hash_partition(hash, 64, 3, &parts) != 0)
                return LIBMPQ_ERROR_FORMAT;
            identity->hashes[row] = parts.hash;
        }
        if (identity->classic_count == 0 &&
            (writer->write_locales[row] != 0 || writer->write_platforms[row] != 0))
            return LIBMPQ_ERROR_FORMAT;
    }
    if (identity->classic_count == 0) {
        writer->write_hash_capacity = writer->mpq_header.hash_table_count = 0;
        return 0;
    }
    assigned = calloc(writer->write_next_block ? writer->write_next_block : 1, 1);
    if (assigned == NULL)
        return LIBMPQ_ERROR_MALLOC;
    for (uint32_t slot = 0; slot < identity->classic_count; ++slot) {
        mpq_hash_s *hash = &identity->classic[slot];
        uint32_t row;
        if (hash->block_table_index >= LIBMPQ_HASH_DELETED)
            continue;
        if (hash->block_table_index >= identity->block_count)
            goto done;
        row = identity->classic_rows[hash->block_table_index];
        if (row == UINT32_MAX)
            hash->block_table_index = LIBMPQ_HASH_DELETED;
        else {
            if (row >= writer->write_next_block)
                goto done;
            hash->block_table_index = row;
            assigned[row] = 1;
        }
    }
    for (uint32_t row = 0; row < writer->write_next_block; ++row) {
        uint32_t hashes[3];
        uint32_t slot;
        uint32_t probes;
        if (assigned[row])
            continue;
        if (writer->write_names[row] == NULL)
            goto done;
        libmpq__file_hash(writer->write_names[row], &hashes[0], &hashes[1], &hashes[2]);
        for (slot = 0; slot < identity->classic_count; ++slot)
            if (identity->classic[slot].block_table_index < LIBMPQ_HASH_DELETED &&
                identity->classic[slot].hash_a == hashes[1] &&
                identity->classic[slot].hash_b == hashes[2]) {
                result = LIBMPQ_ERROR_EXIST;
                goto done;
            }
        slot = hashes[0] & (identity->classic_count - 1);
        for (probes = 0; probes < identity->classic_count; ++probes) {
            if (identity->classic[slot].block_table_index >= LIBMPQ_HASH_DELETED)
                break;
            slot = (slot + 1) & (identity->classic_count - 1);
        }
        if (probes == identity->classic_count) {
            result = LIBMPQ_ERROR_SIZE;
            goto done;
        }
        identity->classic[slot] = (mpq_hash_s){ hashes[1], hashes[2], writer->write_locales[row],
                                                writer->write_platforms[row], row };
    }
    free(writer->mpq_hash);
    writer->mpq_hash = identity->classic;
    identity->classic = NULL;
    writer->write_hash_capacity = writer->mpq_header.hash_table_count = identity->classic_count;
    result = 0;
done:
    free(assigned);
    return result;
}

/* Keep configuration separate from creation-option layout and physical serialization. */
int32_t
libmpq__writer_set_raw_chunk_size(mpq_archive_s *archive, uint32_t raw_chunk_size)
{
    if (archive == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (archive->write_error != 0)
        return archive->write_error;
    if (!archive->write_mode)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    if (archive->mpq_header.version != LIBMPQ_ARCHIVE_VERSION_4)
        return LIBMPQ_ERROR_FORMAT;
    if (archive->write_raw_locked || archive->write_current != NULL ||
        archive->write_next_block != 0 || archive->write_signature ||
        archive->write_strong_signature || archive->write_finalized)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    archive->mpq_header_v4.raw_chunk_size = raw_chunk_size;
    return 0;
}

/* The original import contract cannot reserve trailing digest space or relocate ciphertext. */
int32_t
libmpq__writer_import_member(
    mpq_archive_s *archive, const char *name, const mpq_entry_s *entry, uint16_t locale,
    uint16_t platform, const mpq_file_attributes_s *attributes
)
{
    if (archive->write_error != 0)
        return archive->write_error;
    if (archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        if (archive->write_finalized)
            return LIBMPQ_ERROR_NOT_INITIALIZED;
        if (archive->mpq_header_v4.raw_chunk_size != 0)
            return LIBMPQ_ERROR_FORMAT;
    }
    return writer_register_member(archive, name, entry, locale, platform, attributes);
}

/* Advance one archive-relative range without overflowing multiplication or signed I/O. */
static int32_t
writer_layout_advance(uint64_t *position, uint64_t count, uint64_t entry_size)
{
    uint64_t bytes;
    if (*position > INT64_MAX || (entry_size != 0 && count > UINT64_MAX / entry_size))
        return LIBMPQ_ERROR_SIZE;
    bytes = count * entry_size;
    if (bytes > (uint64_t)INT64_MAX - *position)
        return LIBMPQ_ERROR_SIZE;
    *position += bytes;
    return 0;
}

/* Append raw digests after final compression, sector-table rewriting and encryption. */
static int32_t
writer_raw_md5(mpq_archive_s *archive, uint64_t offset, uint64_t size)
{
    uint32_t chunk_size = archive->mpq_header_v4.raw_chunk_size;
    uint64_t chunks;
    uint64_t position = offset;
    uint64_t digest_position = offset;
    uint64_t end;
    uint64_t remaining = size;
    uint8_t buffer[16384];
    uint8_t digest[LIBMPQ_MD5_SIZE];
    int32_t result;
    mpq_source_s source = { 0 };
    if (archive->mpq_header.version != LIBMPQ_ARCHIVE_VERSION_4 || chunk_size == 0 || size == 0)
        return 0;
    chunks = (size - 1) / chunk_size + 1;
    result = writer_layout_advance(&digest_position, size, 1);
    end = digest_position;
    if (result != 0 || writer_layout_advance(&end, chunks, LIBMPQ_MD5_SIZE) != 0)
        return LIBMPQ_ERROR_SIZE;
    if (writer_output_prepare_read(archive) != 0)
        return LIBMPQ_ERROR_WRITE;
    if (archive->fp == NULL) {
        result = libmpq__writer_output_borrow_source(archive, &source, digest_position);
        if (result != 0)
            return result;
    }
    while (remaining != 0) {
        uint64_t in_chunk = remaining < chunk_size ? remaining : chunk_size;
        mpq_md5_s md5;
        remaining -= in_chunk;
        libmpq__md5_init(&md5);
        if (archive->fp != NULL && libmpq__file_seek(archive->fp, position, SEEK_SET) != 0)
            return LIBMPQ_ERROR_SEEK;
        while (in_chunk != 0) {
            size_t take = in_chunk < sizeof(buffer) ? (size_t)in_chunk : sizeof(buffer);

            result = archive->fp == NULL
                         ? libmpq__source_read_at(&source, position, buffer, take)
                         : (fread(buffer, 1, take, archive->fp) == take ? 0 : LIBMPQ_ERROR_READ);
            if (result != 0)
                return result;
            libmpq__md5_update(&md5, buffer, take);
            in_chunk -= take;
            position += take;
        }
        libmpq__md5_final(&md5, digest);
        result = libmpq__writer_output_write_at(archive, digest_position, digest, sizeof(digest));
        if (result != 0)
            return result;
        digest_position += sizeof(digest);
    }
    return libmpq__writer_output_seek(archive, end, SEEK_SET) == 0 ? 0 : LIBMPQ_ERROR_SEEK;
}

/* Copy a checked stored range, optionally continuing one sector's re-encryption state. */
static int32_t
writer_copy_range(
    mpq_archive_s *writer, mpq_archive_s *source, const mpq_entry_s *entry, uint64_t start,
    uint64_t size, uint32_t old_key, uint32_t new_key, uint8_t *modified
)
{
    uint8_t buffer[16384];
    uint32_t state[4] = { old_key, 0xeeeeeeee, new_key, 0xeeeeeeee };
    uint64_t position = (uint64_t)source->archive_offset + entry->offset + start;
    while (size != 0) {
        uint32_t take = size < sizeof(buffer) ? (uint32_t)size : sizeof(buffer);
        int32_t result = libmpq__source_read_at(source->source, position, buffer, take);
        if (result != 0)
            return result;
        if (old_key != new_key)
            libmpq__crypto_reencrypt_block(buffer, take, state);
        *modified = 1;
        result = writer_output_write(writer, buffer, take);
        if (result != 0)
            return result;
        position += take;
        size -= take;
    }
    return 0;
}

/* Pin opaque ciphertext and packed metadata inside the already reserved source extent. */
int32_t
libmpq__writer_preserve_member(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number,
    const mpq_file_attributes_s *attributes
)
{
    const uint32_t supported = LIBMPQ_FLAG_EXISTS | LIBMPQ_FILE_FLAG_ENCRYPTED |
                               LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_SECTOR_CRC |
                               LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE |
                               LIBMPQ_FILE_FLAG_KEY;
    const mpq_entry_s *entry;
    uint32_t mismatches;
    uint8_t modified = 0;
    uint64_t end;
    libmpq__off_t reserved;
    int32_t result;
    if (writer->write_error != 0)
        return writer->write_error;
    if (writer->write_identity == NULL || writer->write_current != NULL || writer->write_finalized)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    result = libmpq__reader_validate_file_number(source, number);
    if (result != 0)
        return result;
    entry = &source->mpq_entry[source->mpq_map[number].entry_index];
    if (writer->mpq_header.version != source->mpq_header.version ||
        entry->offset < writer->mpq_header.header_size || (entry->flags & ~supported) != 0 ||
        (entry->unpacked_size != 0 && entry->packed_size == 0))
        return LIBMPQ_ERROR_FORMAT;
    if (entry->offset >> 32 > UINT16_MAX || entry->packed_size > UINT32_MAX ||
        entry->unpacked_size > UINT32_MAX || writer->write_next_block >= writer->write_capacity)
        return LIBMPQ_ERROR_SIZE;
    result = libmpq__reader_validate_payload_range(
        source, source->mpq_map[number].entry_index, 0, entry->packed_size
    );
    if (result != 0)
        return result;
    result = libmpq__file_verify(source, number, LIBMPQ_VERIFY_RAW_MD5, &mismatches);
    if (result != 0 || mismatches != 0)
        return result != 0 ? result : LIBMPQ_ERROR_READ;
    end = entry->offset;
    result = writer_layout_advance(&end, entry->packed_size, 1);
    if (result == 0 && writer->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
        writer->mpq_header_v4.raw_chunk_size != 0 && entry->packed_size != 0)
        result = writer_layout_advance(
            &end, (entry->packed_size - 1) / writer->mpq_header_v4.raw_chunk_size + 1,
            LIBMPQ_MD5_SIZE
        );
    if (result != 0)
        return result;
    if (libmpq__writer_output_seek(writer, 0, SEEK_END) != 0 ||
        (reserved = writer_output_tell(writer)) < 0)
        return LIBMPQ_ERROR_SEEK;
    if (end > (uint64_t)reserved)
        return LIBMPQ_ERROR_SIZE;
    if (libmpq__writer_output_seek(writer, (libmpq__off_t)entry->offset, SEEK_SET) != 0)
        return LIBMPQ_ERROR_SEEK;
    result = writer_copy_range(writer, source, entry, 0, entry->packed_size, 0, 0, &modified);
    if (result == 0)
        result = writer_raw_md5(writer, entry->offset, entry->packed_size);
    if (result == 0)
        result = writer_register_member(writer, NULL, entry, 0, 0, attributes);
    if (result == 0)
        result = libmpq__writer_identity_bind(writer, source, number);
    if (result != 0 && modified)
        writer->write_error = result;
    return result;
}

static int32_t writer_copy_member_checked(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number, const char *old_name,
    const char *new_name, uint16_t locale, uint16_t platform,
    const mpq_file_attributes_s *attributes, uint8_t opaque
);

/* Relocate opaque packed bytes only when the encryption key is position independent. */
int32_t
libmpq__writer_relocate_member(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number, const char *name,
    const mpq_file_attributes_s *attributes
)
{
    mpq_entry_s entry = source->mpq_entry[source->mpq_map[number].entry_index];
    libmpq__off_t output;
    uint8_t modified = 0;
    uint32_t mismatches;
    int32_t result;
    if (writer->write_error != 0)
        return writer->write_error;
    if (libmpq__writer_output_seek(writer, 0, SEEK_END) != 0 ||
        (output = writer_output_tell(writer)) < 0)
        return LIBMPQ_ERROR_SEEK;
    if ((entry.flags & (LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY)) ==
            (LIBMPQ_FILE_FLAG_ENCRYPTED | LIBMPQ_FILE_FLAG_KEY) &&
        (uint32_t)output != (uint32_t)entry.offset && entry.packed_size != 0) {
        if (name == NULL)
            return LIBMPQ_ERROR_DECRYPT;
        result =
            writer_copy_member_checked(writer, source, number, name, name, 0, 0, attributes, 1);
        if (result == 0) {

            /* A key spelling is not necessarily this payload's extended lookup identity. */
            free(writer->write_names[writer->write_next_block - 1]);
            writer->write_names[writer->write_next_block - 1] = NULL;
        }
    } else {
        uint64_t end = (uint64_t)output;
        result = writer_layout_advance(&end, entry.packed_size, 1);
        if (result != 0 || (uint64_t)output >> 32 > UINT16_MAX)
            return LIBMPQ_ERROR_SIZE;
        result = libmpq__file_verify(source, number, LIBMPQ_VERIFY_RAW_MD5, &mismatches);
        if (result != 0 || mismatches != 0)
            return result != 0 ? result : LIBMPQ_ERROR_READ;
        result = writer_copy_range(writer, source, &entry, 0, entry.packed_size, 0, 0, &modified);
        if (result == 0)
            result = writer_raw_md5(writer, (uint64_t)output, entry.packed_size);
        entry.offset = (uint64_t)output;
        if (result == 0)
            result = writer_register_member(writer, NULL, &entry, 0, 0, attributes);
        if (result != 0 && modified)
            writer->write_error = result;
    }
    if (result == 0)
        result = libmpq__writer_identity_bind(writer, source, number);
    return result;
}

/* Place retained payloads without recompression; only changed keys alter stored bytes. */
static int32_t
writer_copy_member_checked(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number, const char *old_name,
    const char *new_name, uint16_t locale, uint16_t platform,
    const mpq_file_attributes_s *attributes, uint8_t opaque
)
{
    const uint32_t supported = LIBMPQ_FLAG_EXISTS | LIBMPQ_FILE_FLAG_ENCRYPTED |
                               LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_SECTOR_CRC |
                               LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE |
                               LIBMPQ_FILE_FLAG_KEY;
    mpq_entry_s entry;
    mpq_file_s *file;
    libmpq__off_t output;
    uint64_t end;
    uint64_t copied = 0;
    uint32_t old_key = 0;
    uint32_t new_key = 0;
    uint32_t checks = LIBMPQ_VERIFY_RAW_MD5 | (opaque ? 0 : LIBMPQ_VERIFY_SECTOR_CRC);
    uint32_t mismatches;
    int32_t result;
    int32_t released;
    uint8_t modified = 0;
    if (writer == NULL || source == NULL || old_name == NULL || new_name == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (writer->write_error != 0)
        return writer->write_error;
    if (!writer->write_mode || writer->write_current || writer->write_finalized ||
        (writer->mpq_header.version != LIBMPQ_ARCHIVE_VERSION_4 &&
         writer->mpq_header.version != source->mpq_header.version) ||
        source->write_mode)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    result = libmpq__reader_validate_file_number(source, number);
    if (result != 0)
        return result;
    entry = source->mpq_entry[source->mpq_map[number].entry_index];
    if ((entry.flags & ~supported) != 0 || source->block_size != writer->write_sector_size ||
        (entry.unpacked_size != 0 && entry.packed_size == 0) ||
        ((entry.flags & (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE)) == 0 &&
         entry.packed_size < entry.unpacked_size))
        return LIBMPQ_ERROR_FORMAT;
    if (entry.packed_size > UINT32_MAX || entry.unpacked_size > UINT32_MAX ||
        writer->write_next_block >= writer->write_capacity)
        return LIBMPQ_ERROR_SIZE;
    result = libmpq__reader_validate_payload_range(
        source, source->mpq_map[number].entry_index, 0, entry.packed_size
    );
    if (result != 0)
        return result;
    result = libmpq__reader_offsets_acquire(source, number, old_name);
    if (result != 0)
        return result;
    file = source->mpq_file[number];
    if (attributes != NULL && !opaque) {
        if ((attributes->flags & LIBMPQ_ATTRIBUTE_CRC32) != 0)
            checks |= LIBMPQ_VERIFY_FILE_CRC32;
        if ((attributes->flags & LIBMPQ_ATTRIBUTE_MD5) != 0)
            checks |= LIBMPQ_VERIFY_FILE_MD5;
    }

    /* Ordinary reads cannot compare pre-compression source checksums with lossy PCM. */
    if ((entry.flags & LIBMPQ_FILE_FLAG_COMPRESS) != 0 &&
        (checks & (LIBMPQ_VERIFY_FILE_CRC32 | LIBMPQ_VERIFY_FILE_MD5)) != 0) {
        uint32_t blocks = libmpq__reader_count_file_blocks(source, number);
        for (uint32_t i = 0; i < blocks; ++i) {
            uint32_t method;
            result = libmpq__block_compression(source, number, i, &method);
            if (result != 0)
                goto done;
            if ((method & (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO)) != 0) {
                checks &= ~(LIBMPQ_VERIFY_FILE_CRC32 | LIBMPQ_VERIFY_FILE_MD5);
                break;
            }
        }
    }
    result = libmpq__file_verify(source, number, checks, &mismatches);
    if (result != 0 || mismatches != 0) {
        if (result == 0)
            result = LIBMPQ_ERROR_READ;
        goto done;
    }
    if (libmpq__writer_output_seek(writer, 0, SEEK_END) != 0 ||
        (output = writer_output_tell(writer)) < 0) {
        result = LIBMPQ_ERROR_SEEK;
        goto done;
    }
    end = (uint64_t)output;
    if ((uint64_t)output >> 32 > UINT16_MAX ||
        writer_layout_advance(&end, entry.packed_size, 1) != 0 ||
        (entry.packed_size != 0 && writer->mpq_header_v4.raw_chunk_size != 0 &&
         writer_layout_advance(
             &end, (entry.packed_size - 1) / writer->mpq_header_v4.raw_chunk_size + 1,
             LIBMPQ_MD5_SIZE
         ) != 0)) {
        result = LIBMPQ_ERROR_SIZE;
        goto done;
    }
    if ((entry.flags & LIBMPQ_FILE_FLAG_ENCRYPTED) != 0) {
        old_key = file->seed;
        new_key = libmpq__crypto_file_key(new_name);
        if ((entry.flags & LIBMPQ_FILE_FLAG_KEY) != 0)
            new_key = (new_key + (uint32_t)output) ^ (uint32_t)entry.unpacked_size;
    }

    /* All source offsets are validated before output; CRC and extra bytes stay unencrypted. */
    for (uint32_t i = 0; i < file->packed_offset_count; ++i)
        if (file->packed_offset[i] > entry.packed_size ||
            (i != 0 && file->packed_offset[i] < file->packed_offset[i - 1])) {
            result = LIBMPQ_ERROR_FORMAT;
            goto done;
        }
    if (old_key != new_key) {
        uint32_t blocks = libmpq__reader_count_file_blocks(source, number);
        if ((entry.flags & LIBMPQ_FILE_FLAG_SINGLE) != 0)
            blocks = 1;
        if ((entry.flags & (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE)) != 0 &&
            (entry.flags & LIBMPQ_FILE_FLAG_SINGLE) == 0) {
            copied = file->packed_offset[0];
            result = writer_copy_range(
                writer, source, &entry, 0, copied, old_key - 1, new_key - 1, &modified
            );
        }
        for (uint32_t i = 0; result == 0 && i < blocks; ++i) {
            uint64_t next = file->packed_offset[i + 1];
            result = writer_copy_range(
                writer, source, &entry, copied, next - copied, old_key + i, new_key + i, &modified
            );
            copied = next;
        }
    }
    if (result == 0)
        result = writer_copy_range(
            writer, source, &entry, copied, entry.packed_size - copied, 0, 0, &modified
        );
    if (result == 0)
        result = writer_raw_md5(writer, (uint64_t)output, entry.packed_size);
    if (result == 0) {
        entry.offset = (uint64_t)output;
        result = writer_register_member(writer, new_name, &entry, locale, platform, attributes);
    }
done:
    released = libmpq__reader_offsets_release(source, number);
    if (result == 0)
        result = released;
    if (result != 0 && modified)
        writer->write_error = result;
    return result;
}

/* Ordinary updates retain their existing logical/sector verification policy. */
int32_t
libmpq__writer_copy_member(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number, const char *old_name,
    const char *new_name, uint16_t locale, uint16_t platform,
    const mpq_file_attributes_s *attributes
)
{
    return writer_copy_member_checked(
        writer, source, number, old_name, new_name, locale, platform, attributes, 0
    );
}

/* Share one HET/BET layout and serializer for v3 and private v4 output. */
static int32_t
finalize_extended_tables(mpq_archive_s *a)
{
    mpq_ext_table_file_s *files = NULL;
    mpq_het_builder_s het = { 0 };
    mpq_bet_builder_s bet = { 0 };
    uint8_t *wire = NULL;
    uint8_t *stored[2] = { NULL, NULL };
    size_t sizes[2] = { 0, 0 };
    size_t wire_size;
    uint64_t position;
    uint64_t bet_position;
    uint64_t hash_position;
    uint64_t block_position;
    uint64_t high_position;
    uint64_t end;
    uint32_t i;
    bool high = false;
    bool extended = a->write_identity == NULL || a->write_identity->extended;
    bool classic = a->write_identity == NULL || a->write_identity->classic_count != 0;
    int32_t result;
    libmpq__off_t current;

    /* NameHash2 needs seven bytes per row, even before BET record/flag storage. */
    if (a->write_next_block > (LIBMPQ_EXT_TABLE_MAX_SIZE - LIBMPQ_EXT_TABLE_HEADER_WIRE_SIZE -
                               LIBMPQ_BET_HEADER_WIRE_SIZE) /
                                  7u ||
        (uint64_t)a->write_next_block * sizeof(*files) > SIZE_MAX)
        return LIBMPQ_ERROR_SIZE;
    if (a->write_next_block != 0) {
        files = calloc(a->write_next_block, sizeof(*files));
        if (files == NULL)
            return LIBMPQ_ERROR_MALLOC;
    }
    for (i = 0; i < a->write_next_block; ++i) {
        files[i].filename = a->write_names[i];
        files[i].offset = a->mpq_block[i].offset | ((uint64_t)a->mpq_block_ex[i].offset_high << 32);
        files[i].packed_size = a->mpq_block[i].packed_size;
        files[i].unpacked_size = a->mpq_block[i].unpacked_size;
        files[i].flags = a->mpq_block[i].flags;
        high |= a->mpq_block_ex[i].offset_high != 0;
    }
    if (!classic)
        high = false;
    if (extended) {
        result = a->write_identity != NULL
                     ? libmpq__ext_tables_build_hashes(
                           files, a->write_identity->hashes, a->write_next_block, &het, &bet
                       )
                     : libmpq__ext_tables_build(files, a->write_next_block, &het, &bet);
        if (result != 0)
            goto done;
    }
    for (i = 0; extended && i < 2; ++i) {
        result = i == 0 ? libmpq__het_serialize(&het, &wire, &wire_size)
                        : libmpq__bet_serialize(&bet, &wire, &wire_size);
        if (result != 0)
            goto done;
        result = libmpq__ext_table_encode(
            wire, wire_size, a->write_ext_compress != 0, &stored[i], &sizes[i]
        );
        free(wire);
        wire = NULL;
        if (result != 0)
            goto done;
    }
    if (libmpq__writer_output_seek(a, 0, SEEK_END) < 0 || (current = writer_output_tell(a)) < 0) {
        result = LIBMPQ_ERROR_SEEK;
        goto done;
    }
    position = (uint64_t)current;
    end = position;
    result = writer_layout_advance(&end, sizes[0], 1);
    if (result == 0 && a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
        a->mpq_header_v4.raw_chunk_size != 0 && sizes[0] != 0)
        result = writer_layout_advance(
            &end, (sizes[0] - 1) / a->mpq_header_v4.raw_chunk_size + 1, LIBMPQ_MD5_SIZE
        );
    if (result != 0)
        goto done;
    bet_position = end;
    result = writer_layout_advance(&end, sizes[1], 1);
    if (result == 0 && a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
        a->mpq_header_v4.raw_chunk_size != 0 && sizes[1] != 0)
        result = writer_layout_advance(
            &end, (sizes[1] - 1) / a->mpq_header_v4.raw_chunk_size + 1, LIBMPQ_MD5_SIZE
        );
    if (result != 0)
        goto done;
    hash_position = end;
    result = writer_layout_advance(&end, a->write_hash_capacity, LIBMPQ_HASH_ENTRY_WIRE_SIZE);

    /* Classic cipher lengths are uint32_t; allocated byte buffers use size_t. */
    if (result != 0 || end - hash_position > UINT32_MAX || end - hash_position > SIZE_MAX) {
        result = LIBMPQ_ERROR_SIZE;
        goto done;
    }
    block_position = end;
    result = writer_layout_advance(
        &end, classic ? a->write_next_block : 0, LIBMPQ_BLOCK_ENTRY_WIRE_SIZE
    );
    if (result != 0 || end - block_position > UINT32_MAX || end - block_position > SIZE_MAX) {
        result = LIBMPQ_ERROR_SIZE;
        goto done;
    }
    high_position = end;
    result = writer_layout_advance(
        &end, high ? a->write_next_block : 0, LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE
    );
    if (result != 0 || end - high_position > SIZE_MAX) {
        result = LIBMPQ_ERROR_SIZE;
        goto done;
    }

    /* Classic offsets have exactly a low uint32_t and a high uint16_t wire word. */
    if (hash_position >> 32 > UINT16_MAX || block_position >> 32 > UINT16_MAX) {
        result = LIBMPQ_ERROR_SIZE;
        goto done;
    }
    if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        a->mpq_header_v4.het_table_size = sizes[0];
        a->mpq_header_v4.bet_table_size = sizes[1];
        if (extended) {
            writer_md5(stored[0], sizes[0], a->mpq_header_v4.het_table_md5);
            writer_md5(stored[1], sizes[1], a->mpq_header_v4.bet_table_md5);
        }
        if (a->write_next_block == 0)
            block_position = 0;
    }
    a->mpq_header_v3.het_table_offset = extended ? position : 0;
    a->mpq_header_v3.bet_table_offset = extended ? bet_position : 0;
    if (!classic)
        hash_position = block_position = 0;
    a->mpq_header_v3.archive_size = end;
    a->mpq_header.hash_table_offset = (uint32_t)(hash_position & UINT32_MAX);
    a->mpq_header_ex.hash_table_offset_high = (uint16_t)(hash_position >> 32);
    a->mpq_header.block_table_offset = (uint32_t)(block_position & UINT32_MAX);
    a->mpq_header_ex.block_table_offset_high = (uint16_t)(block_position >> 32);
    a->mpq_header.block_table_count = classic ? a->write_next_block : 0;
    a->mpq_header_ex.extended_offset = high ? high_position : 0;
    result = libmpq__writer_output_write_at(a, position, stored[0], sizes[0]);
    if (result == 0)
        result = writer_raw_md5(a, position, sizes[0]);
    if (result == 0)
        result = libmpq__writer_output_write_at(a, bet_position, stored[1], sizes[1]);
    if (result == 0)
        result = writer_raw_md5(a, bet_position, sizes[1]);
done:
    free(wire);
    free(stored[0]);
    free(stored[1]);
    free(files);
    libmpq__het_builder_free(&het);
    libmpq__bet_builder_free(&bet);
    return result;
}

/*
 * Serialize the completed hash, block, extended tables, and archive header.
 * Finalization optionally creates the listfile, encrypts metadata with the
 * fixed MPQ table keys, writes high offsets, and commits the header last.
 */
static int32_t
finalize_archive(mpq_archive_s *a)
{
    uint8_t *raw;
    uint32_t i;
    size_t bytes;
    uint64_t end;
    uint8_t header[LIBMPQ_HEADER_V4_WIRE_SIZE];
    mpq_header_s wire_header;
    mpq_header_ex_s wire_ex;
    int32_t result;
    uint32_t blocks;

    /* An unfinished streamed file would leave archive tables inconsistent. */
    if (a->write_current)
        return LIBMPQ_ERROR_SIZE;

    /* Signing would rewrite bytes already protected by a trailing raw digest. */
    if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 && a->mpq_header_v4.raw_chunk_size != 0 &&
        a->write_signature)
        return LIBMPQ_ERROR_FORMAT;

    /* Append beyond existing payloads and any sparse legacy table reservation. */
    {
        libmpq__off_t position;
        if (libmpq__writer_output_seek(a, 0, SEEK_END) < 0 ||
            (position = writer_output_tell(a)) < 0)
            return LIBMPQ_ERROR_SEEK;
        if (a->write_data_offset > INT64_MAX)
            return LIBMPQ_ERROR_SIZE;
        if ((uint64_t)position < a->write_data_offset &&
            libmpq__writer_output_seek(a, (libmpq__off_t)a->write_data_offset, SEEK_SET) < 0)
            return LIBMPQ_ERROR_SEEK;
    }
    a->write_internal = 1;
    if (libmpq__attributes_write_flags(a) != 0 && a->write_attributes == NULL) {
        a->write_attributes = calloc(a->write_capacity, sizeof(*a->write_attributes));
        if (a->write_attributes == NULL)
            return LIBMPQ_ERROR_MALLOC;
    }
    if ((a->write_flags & LIBMPQ_ARCHIVE_CREATE_LISTFILE) != 0) {
        size_t total = 1 + (libmpq__attributes_write_flags(a) ? sizeof(LIBMPQ_ATTRIBUTES_NAME) : 0);
        uint8_t *list;
        for (i = 0; i < a->write_next_block; i++)
            if (a->write_names[i] != NULL)
                total += strlen(a->write_names[i]) + 1;
        list = malloc(total);
        if (!list)
            return LIBMPQ_ERROR_MALLOC;
        total = 0;
        for (i = 0; i < a->write_next_block; i++) {
            size_t n;
            if (a->write_names[i] == NULL)
                continue;
            n = strlen(a->write_names[i]);
            memcpy(list + total, a->write_names[i], n);
            total += n;
            list[total++] = '\n';
        }
        if (libmpq__attributes_write_flags(a)) {
            memcpy(list + total, LIBMPQ_ATTRIBUTES_NAME "\n", sizeof(LIBMPQ_ATTRIBUTES_NAME));
            total += sizeof(LIBMPQ_ATTRIBUTES_NAME);
        }
        {
            mpq_file_options_s o = { total <= a->write_sector_size ? LIBMPQ_FILE_FLAG_SINGLE : 0, 0,
                                     0, 0, 0 };
            int32_t r =
                libmpq__writer_file_add(a, LIBMPQ_LISTFILE_NAME, list, (libmpq__off_t)total, &o);
            free(list);
            if (r < 0)
                return r;
        }
    }

    if (libmpq__attributes_write_flags(a) != 0) {
        mpq_file_options_s options = { LIBMPQ_FILE_FLAG_COMPRESS, LIBMPQ_COMPRESSION_ZLIB,
                                       LIBMPQ_COMPRESSION_ZLIB, 0, 0 };
        if (a->write_patch_mode &&
            (libmpq__attributes_write_flags(a) & LIBMPQ_ATTRIBUTE_PATCH_BIT) != 0) {
            for (i = 0; i < a->write_next_block; i++)
                a->write_attributes[i].patch_bit =
                    (a->mpq_block[i].flags & LIBMPQ_FILE_FLAG_PATCH_FILE) != 0;
        }
        int32_t result =
            (a->write_patch_mode ? libmpq__attributes_serialize_patch_bits
                                 : libmpq__attributes_serialize)(
                a->write_attributes,
                a->mpq_header.version >= LIBMPQ_ARCHIVE_VERSION_3 ? a->write_next_block + 1
                                                                  : a->write_capacity,
                a->write_next_block, libmpq__attributes_write_flags(a), &raw, &bytes
            );
        if (result != 0)
            return result;
        result =
            libmpq__writer_file_add(a, LIBMPQ_ATTRIBUTES_NAME, raw, (libmpq__off_t)bytes, &options);
        free(raw);
        if (result != 0)
            return result;
    }

    result = writer_identity_prepare(a);
    if (result != 0)
        return result;
    if (a->mpq_header.version >= LIBMPQ_ARCHIVE_VERSION_3) {
        result = finalize_extended_tables(a);
        if (result != 0)
            return result;
    }

    /* Preserved probe capacity can exceed the legacy writer's initial reservation. */
    if (a->write_identity != NULL && a->mpq_header.version < LIBMPQ_ARCHIVE_VERSION_3) {
        libmpq__off_t position;
        uint64_t tables;
        if (libmpq__writer_output_seek(a, 0, SEEK_END) != 0 ||
            (position = writer_output_tell(a)) < 0)
            return LIBMPQ_ERROR_SEEK;
        tables = (uint64_t)position;
        a->mpq_header.hash_table_offset = (uint32_t)tables;
        result =
            writer_layout_advance(&tables, a->write_hash_capacity, LIBMPQ_HASH_ENTRY_WIRE_SIZE);
        if (result != 0 || tables > UINT32_MAX)
            return result != 0 ? result : LIBMPQ_ERROR_SIZE;
        a->mpq_header.block_table_offset = (uint32_t)tables;
        result = writer_layout_advance(&tables, a->write_capacity, LIBMPQ_BLOCK_ENTRY_WIRE_SIZE);
        if (result != 0 || tables > UINT32_MAX)
            return result != 0 ? result : LIBMPQ_ERROR_SIZE;
        if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2) {
            a->mpq_header_ex.extended_offset = tables;
            result =
                writer_layout_advance(&tables, a->write_capacity, LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE);
            if (result != 0 || tables > UINT32_MAX)
                return result != 0 ? result : LIBMPQ_ERROR_SIZE;
        }
    }

    /* Legacy tables retain reserved capacity; v3 shares only completed BET/classic rows. */
    blocks =
        a->mpq_header.version >= LIBMPQ_ARCHIVE_VERSION_3 ? a->write_next_block : a->write_capacity;
    if (a->write_identity != NULL && a->write_identity->classic_count == 0)
        blocks = 0;
    a->mpq_header.block_table_count = blocks;

    /* Serialize and encrypt the hash table before writing the block metadata. */
    bytes = (size_t)a->write_hash_capacity * LIBMPQ_HASH_ENTRY_WIRE_SIZE;
    raw = malloc(bytes ? bytes : 1);
    if (!raw)
        return LIBMPQ_ERROR_MALLOC;
    result = libmpq__hash_table_encode(a->mpq_hash, a->write_hash_capacity, raw, bytes);
    if (result < 0) {
        free(raw);
        return result;
    }
    libmpq__crypto_encrypt_block(
        raw, (uint32_t)bytes, libmpq__crypto_hash_string("(hash table)", 0x300)
    );
    if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        a->mpq_header_v4.hash_table_size = bytes;
        if (bytes != 0)
            writer_md5(raw, bytes, a->mpq_header_v4.hash_table_md5);
    }
    if (libmpq__writer_output_write_at(
            a,
            a->mpq_header.hash_table_offset |
                ((uint64_t)a->mpq_header_ex.hash_table_offset_high << 32),
            raw, bytes
        ) < 0) {
        free(raw);
        return a->write_error != 0 ? a->write_error : LIBMPQ_ERROR_WRITE;
    }
    free(raw);

    /* Serialize the fixed-capacity block table before its existing encryption. */
    bytes = (size_t)blocks * LIBMPQ_BLOCK_ENTRY_WIRE_SIZE;
    raw = malloc(bytes ? bytes : 1);
    if (!raw)
        return LIBMPQ_ERROR_MALLOC;
    result = libmpq__block_table_encode(a->mpq_block, blocks, raw, bytes);
    if (result < 0) {
        free(raw);
        return result;
    }
    libmpq__crypto_encrypt_block(
        raw, (uint32_t)bytes, libmpq__crypto_hash_string("(block table)", 0x300)
    );
    if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        a->mpq_header_v4.block_table_size = bytes;
        if (bytes != 0)
            writer_md5(raw, bytes, a->mpq_header_v4.block_table_md5);
    }
    if (libmpq__writer_output_write_at(
            a,
            a->mpq_header.block_table_offset |
                ((uint64_t)a->mpq_header_ex.block_table_offset_high << 32),
            raw, bytes
        ) < 0) {
        free(raw);
        return a->write_error != 0 ? a->write_error : LIBMPQ_ERROR_WRITE;
    }
    free(raw);
    if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2 ||
        (a->mpq_header.version >= LIBMPQ_ARCHIVE_VERSION_3 &&
         a->mpq_header_ex.extended_offset != 0)) {
        bytes = (size_t)blocks * LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE;
        raw = malloc(bytes ? bytes : 1);
        if (!raw)
            return LIBMPQ_ERROR_MALLOC;
        result = libmpq__block_ex_table_encode(a->mpq_block_ex, blocks, raw, bytes);
        if (result < 0) {
            free(raw);
            return result;
        }
        if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
            a->mpq_header_v4.hi_block_table_size = bytes;
            writer_md5(raw, bytes, a->mpq_header_v4.hi_block_table_md5);
        }
        if (libmpq__writer_output_write_at(a, a->mpq_header_ex.extended_offset, raw, bytes) < 0) {
            free(raw);
            return a->write_error != 0 ? a->write_error : LIBMPQ_ERROR_WRITE;
        }
        free(raw);
    }
    if (libmpq__writer_output_seek(a, 0, SEEK_END) < 0)
        return LIBMPQ_ERROR_SEEK;
    end = (uint64_t)writer_output_tell(a);
    if (end > INT64_MAX)
        return LIBMPQ_ERROR_SEEK;
    if (end > UINT32_MAX && a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_1)
        return LIBMPQ_ERROR_SIZE;
    memset(header, 0, sizeof(header));
    wire_header = a->mpq_header;
    wire_header.mpq_magic = LIBMPQ_HEADER;

    /* V2 readers use physical bounds and hi-block offsets. MPQ v3 and v4 store the full extent. */
    wire_header.archive_size = (uint32_t)(end & UINT32_MAX);
    result = libmpq__header_encode(&wire_header, header, sizeof(header));
    if (result < 0)
        return result;
    if (a->mpq_header.version >= LIBMPQ_ARCHIVE_VERSION_2) {
        wire_ex = a->mpq_header_ex;
        if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_2) {
            wire_ex.hash_table_offset_high =
                (uint16_t)(((uint64_t)a->mpq_header.hash_table_offset) >> 32);
            wire_ex.block_table_offset_high =
                (uint16_t)(((uint64_t)a->mpq_header.block_table_offset) >> 32);
        }
        result = libmpq__header_ex_encode(
            &wire_ex, header + LIBMPQ_HEADER_WIRE_SIZE, LIBMPQ_HEADER_EX_WIRE_SIZE
        );
        if (result < 0)
            return result;
    }
    if (a->mpq_header.version >= LIBMPQ_ARCHIVE_VERSION_3) {
        a->mpq_header_v3.archive_size = end;
        result = libmpq__header_v3_encode(
            &a->mpq_header_v3, header + LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE,
            LIBMPQ_HEADER_V3_EX_WIRE_SIZE
        );
        if (result != 0)
            return result;
    }
    if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        result = libmpq__header_v4_full_encode(
            &wire_header, &wire_ex, &a->mpq_header_v3, &a->mpq_header_v4, header, sizeof(header)
        );
        if (result != 0)
            return result;
        writer_md5(header, LIBMPQ_HEADER_V4_MD5_INPUT_SIZE, a->mpq_header_v4.header_md5);
        memcpy(header + LIBMPQ_HEADER_V4_MD5_OFFSET, a->mpq_header_v4.header_md5, LIBMPQ_MD5_SIZE);
    }
    result = libmpq__writer_output_write_at(a, 0, header, a->mpq_header.header_size);
    if (result != 0)
        return result;
    if (writer_output_prepare_read(a) != 0)
        return LIBMPQ_ERROR_WRITE;
    {
        int32_t result = libmpq__signature_finish(a, end);
        if (result != 0)
            return result;
    }
    if (a->fp == NULL) {
        result = writer_sink_flush(a);
        if (result != 0)
            return result;
    }
    if (!a->write_mpqe)
        a->write_finalized = 1;
    return 0;
}

/* Read and encrypt exact transport ranges, rounding up only the cipher input. */
static int32_t
writer_mpqe_transform(
    FILE *input, FILE *output, mpq_archive_s *sink, const uint8_t key[LIBMPQ_MPQE_CHUNK_SIZE],
    uint8_t *buffer, size_t capacity
)
{
    uint64_t offset = 0;
    size_t read;
    int32_t result = 0;

    if (input == NULL || (output == NULL && sink == NULL) || key == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (libmpq__file_seek(input, 0, SEEK_SET) < 0)
        return ferror(input) ? LIBMPQ_ERROR_WRITE : LIBMPQ_ERROR_SEEK;
    while ((read = fread(buffer, 1, capacity, input)) != 0) {
        size_t tail = read % LIBMPQ_MPQE_CHUNK_SIZE;

        if (sink != NULL && ferror(input))
            break;
        if (read > UINT64_MAX - offset) {
            result = LIBMPQ_ERROR_SIZE;
            break;
        }
        if (tail != 0)
            memset(buffer + read, 0, LIBMPQ_MPQE_CHUNK_SIZE - tail);
        for (size_t at = 0; at < read; at += LIBMPQ_MPQE_CHUNK_SIZE)
            libmpq__mpqe_transform_chunk(buffer + at, key, offset + at);
        if (sink != NULL)
            result = writer_sink_write(sink, buffer, read);
        else if (fwrite(buffer, 1, read, output) != read)
            result = LIBMPQ_ERROR_WRITE;
        if (result != 0)
            break;
        offset += read;
    }
    libmpq__mpqe_clear(buffer, capacity);
    if (result != 0)
        return result;
    if (ferror(input))
        return sink != NULL ? LIBMPQ_ERROR_READ : LIBMPQ_ERROR_WRITE;
    if (output != NULL && fflush(output) != 0)
        return LIBMPQ_ERROR_WRITE;
    return 0;
}

/* Preserve the filesystem transform and its one-block transfer granularity. */
int32_t
libmpq__writer_mpqe_transform_file(
    FILE *input, FILE *output, const uint8_t key[LIBMPQ_MPQE_CHUNK_SIZE]
)
{
    uint8_t block[LIBMPQ_MPQE_CHUNK_SIZE];

    return writer_mpqe_transform(input, output, NULL, key, block, sizeof(block));
}

/* Batch the encrypted output while the transport loop keeps the block positions. */
static int32_t
transform_mpqe_sink(mpq_archive_s *a)
{
    uint8_t batch[LIBMPQ_WRITER_MPQE_BATCH_SIZE];

    return writer_mpqe_transform(a->fp, NULL, a, a->write_mpqe_key, batch, sizeof(batch));
}

/* Send encrypted bytes to either the path candidate or the external sink. */
static int32_t
transform_mpqe(mpq_archive_s *a)
{
    if (a->write_io != NULL)
        return transform_mpqe_sink(a);
    return libmpq__writer_mpqe_transform_file(a->fp, a->write_mpqe_output, a->write_mpqe_key);
}

/* Production MPQE finalization operations used by every newly created MPQE archive. */
static const mpq_writer_mpqe_ops_s default_mpqe_ops = {
    finalize_archive,
    transform_mpqe,
    fclose,
    libmpq__directory_replace,
};

/* Finish MPQE output only after the ordinary MPQ writer has finalized its raw stream. */
int32_t
libmpq__writer_finalize_mpqe(mpq_archive_s *a)
{
    const mpq_writer_mpqe_ops_s *ops;
    int32_t result;

    if (a == NULL || !a->write_mpqe)
        return LIBMPQ_ERROR_EXIST;
    if (a->write_io != NULL || a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4) {
        if (a->write_error != 0)
            return a->write_error;
        if (a->write_finalized)
            return 0;
    }
    ops = a->write_mpqe_ops;
    if (ops == NULL)
        return LIBMPQ_ERROR_EXIST;
    result = ops->transform(a);
    if (a->fp != NULL && fclose(a->fp) != 0 && result == 0)
        result = LIBMPQ_ERROR_CLOSE;
    a->fp = NULL;
    if (result != 0)
        goto done;
    if (libmpq__directory_remove(a->write_mpqe_directory, a->filename) != 0) {
        result = LIBMPQ_ERROR_WRITE;
        goto done;
    }
    if (a->write_io != NULL) {
        result = writer_sink_flush(a);
        if (result == 0)
            a->write_finalized = 1;
        goto done;
    }
    if (ops->close_output(a->write_mpqe_output) != 0) {
        a->write_mpqe_output = NULL;
        result = LIBMPQ_ERROR_CLOSE;
        goto done;
    }
    a->write_mpqe_output = NULL;
    result =
        ops->publish(a->write_mpqe_directory, a->write_mpqe_output_path, a->write_mpqe_destination);
    if (result == 0)
        a->write_finalized = 1;
done:
    if (result != 0 && a->write_error == 0 &&
        (a->write_io != NULL || a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4))
        a->write_error = result;
    return result;
}

/* Close/unlink private MPQE artifacts on every handled completion or failure. */
void
libmpq__writer_mpqe_cleanup(mpq_archive_s *a)
{
    if (a == NULL)
        return;
    if (a->write_mpqe_output != NULL)
        (void)fclose(a->write_mpqe_output);
    a->write_mpqe_output = NULL;
    if (a->write_mpqe && a->write_mpqe_directory != NULL && a->filename != NULL)
        (void)libmpq__directory_remove(a->write_mpqe_directory, a->filename);
    if (a->write_mpqe_directory != NULL && a->write_mpqe_output_path != NULL)
        (void)libmpq__directory_remove(a->write_mpqe_directory, a->write_mpqe_output_path);
    if (a->write_mpqe_directory != NULL)
        (void)libmpq__directory_close(a->write_mpqe_directory);
    a->write_mpqe_directory = NULL;
    libmpq__mpqe_clear(a->write_mpqe_key, sizeof(a->write_mpqe_key));
}

/*
 * Validate supported versions and the existing archive-creation options.
 * The function validates creation options, reserves table space, initializes
 * empty hash entries, and leaves the file positioned at the first payload.
 */
int32_t
libmpq__writer_validate_options(const mpq_archive_create_options_s *options)
{
    if (options == NULL)
        return 0;

    /* The next extended-table capacity step would require a 4 GiB classic cipher buffer. */
    if (options->version > LIBMPQ_ARCHIVE_VERSION_4 || options->max_files == UINT32_MAX ||
        (options->max_files && options->max_files > 0x40000000u) ||
        (options->version >= LIBMPQ_ARCHIVE_VERSION_3 && options->max_files > 0x04000000u))
        return LIBMPQ_ERROR_FORMAT;
    if (options->sector_size &&
        (options->sector_size < 512 || (options->sector_size & (options->sector_size - 1)) != 0))
        return LIBMPQ_ERROR_FORMAT;
    if ((options->flags &
         ~(LIBMPQ_ARCHIVE_CREATE_LISTFILE | LIBMPQ_ARCHIVE_CREATE_COMPRESSION_EXTENDED)) != 0)
        return LIBMPQ_ERROR_FORMAT;
    if ((options->attributes & ~LIBMPQ_ATTRIBUTES_ALL) != 0)
        return LIBMPQ_ERROR_FORMAT;
    if (options->attributes != 0 && options->max_files != 0 &&
        options->max_files < 1u + ((options->flags & LIBMPQ_ARCHIVE_CREATE_LISTFILE) != 0))
        return LIBMPQ_ERROR_SIZE;
    return 0;
}

/* Allocate the writer before opening ordinary output, or adopt a private stream. */
static int32_t
writer_archive_create_handle(
    mpq_archive_s **out, const char *path, FILE *file, const mpq_archive_create_options_s *options,
    uint8_t dense, const mpq_writer_io_s *io
)
{
    mpq_archive_create_options_s defaults = { LIBMPQ_ARCHIVE_VERSION_1, 1024, 4096, 0, 0 };
    mpq_archive_s *a;
    uint32_t i;
    uint32_t header_size;
    uint64_t offset;
    uint8_t *zero;
    int32_t result;
    bool extended;

    if (out == NULL || (path == NULL && io == NULL))
        return LIBMPQ_ERROR_EXIST;
    *out = NULL;
    if (options == NULL)
        options = &defaults;

    if (libmpq__writer_validate_options(options) != 0) {
        if (file != NULL)
            (void)fclose(file);
        return LIBMPQ_ERROR_FORMAT;
    }
    a = calloc(1, sizeof(*a));
    if (a == NULL) {
        if (file != NULL)
            (void)fclose(file);
        return LIBMPQ_ERROR_MALLOC;
    }
    a->write_mpqe_directory = NULL;
    if (io != NULL) {
        a->write_io = malloc(sizeof(*a->write_io));
        if (a->write_io == NULL) {
            if (file != NULL)
                (void)fclose(file);
            free(a);
            return LIBMPQ_ERROR_MALLOC;
        }
        *a->write_io = *io;
    }
    if (io == NULL || file != NULL) {
        a->fp = file;
        if (a->fp == NULL)
            a->fp = libmpq__file_open(path, "w+b");
        a->filename = libmpq__string_duplicate(path);
        if (a->fp == NULL || a->filename == NULL) {
            result = io != NULL ? LIBMPQ_ERROR_MALLOC : LIBMPQ_ERROR_OPEN;
            goto create_failure;
        }
    }
    a->write_mode = 1;
    a->write_capacity = options->max_files ? options->max_files : 1024;
    a->write_sector_size = options->sector_size ? options->sector_size : 4096;
    a->write_flags = options->flags;
    a->write_attributes_flags = options->attributes;
    extended = options->version >= LIBMPQ_ARCHIVE_VERSION_3;
    a->write_ext_compress = extended;

    /* Keep hash load below one half so linear probing remains bounded. */
    a->write_hash_capacity = next_power_two(a->write_capacity * 2);
    header_size = options->version == LIBMPQ_ARCHIVE_VERSION_4 ? LIBMPQ_HEADER_V4_WIRE_SIZE
                  : extended                                   ? LIBMPQ_HEADER_V3_WIRE_SIZE
                  : options->version == LIBMPQ_ARCHIVE_VERSION_2
                      ? LIBMPQ_HEADER_WIRE_SIZE + LIBMPQ_HEADER_EX_WIRE_SIZE
                      : LIBMPQ_HEADER_WIRE_SIZE;
    a->mpq_header.version = (uint16_t)options->version;
    a->mpq_header.header_size = header_size;
    a->mpq_header.block_size = 0;
    while ((512u << a->mpq_header.block_size) < a->write_sector_size)
        a->mpq_header.block_size++;
    a->mpq_header.hash_table_count = a->write_hash_capacity;
    a->mpq_header.block_table_count = a->write_capacity;
    a->mpq_header.hash_table_offset = header_size;

    /*
     * StormLib skips v1 attributes when a table starts exactly at header end.
     * Reserve a small gap only for opt-in attributes, leaving ordinary output unchanged.
     */
    if (options->version == LIBMPQ_ARCHIVE_VERSION_1 && libmpq__attributes_write_flags(a))
        a->mpq_header.hash_table_offset += 16;
    if (io != NULL && ((uint64_t)a->mpq_header.hash_table_offset +
                               (uint64_t)a->write_hash_capacity * LIBMPQ_HASH_ENTRY_WIRE_SIZE >
                           UINT32_MAX ||
                       (uint64_t)a->write_capacity * LIBMPQ_BLOCK_ENTRY_WIRE_SIZE > UINT32_MAX ||
                       (uint64_t)a->write_capacity * sizeof(*a->write_names) > SIZE_MAX ||
                       (libmpq__attributes_write_flags(a) != 0 &&
                        (uint64_t)a->write_capacity * sizeof(*a->write_attributes) > SIZE_MAX))) {
        result = LIBMPQ_ERROR_SIZE;
        goto create_failure;
    }
    a->mpq_header.block_table_offset =
        a->mpq_header.hash_table_offset + a->write_hash_capacity * LIBMPQ_HASH_ENTRY_WIRE_SIZE;
    a->mpq_header_ex.extended_offset = 0;
    offset = (uint64_t)a->mpq_header.block_table_offset +
             (uint64_t)a->write_capacity * LIBMPQ_BLOCK_ENTRY_WIRE_SIZE;
    if (options->version == LIBMPQ_ARCHIVE_VERSION_2) {
        a->mpq_header_ex.extended_offset = offset;
        offset += (uint64_t)a->write_capacity * LIBMPQ_BLOCK_EX_ENTRY_WIRE_SIZE;
    }
    offset = extended || dense ? header_size : (offset + 511) & ~UINT64_C(511);
    if (options->version == LIBMPQ_ARCHIVE_VERSION_1 && offset > UINT32_MAX) {
        result = LIBMPQ_ERROR_SIZE;
        goto create_failure;
    }
    a->mpq_hash = calloc(a->write_hash_capacity, sizeof(*a->mpq_hash));
    a->mpq_block = calloc(a->write_capacity, sizeof(*a->mpq_block));
    a->mpq_block_ex = calloc(a->write_capacity, sizeof(*a->mpq_block_ex));
    a->write_names = calloc(a->write_capacity, sizeof(*a->write_names));
    a->write_locales = calloc(a->write_capacity, sizeof(*a->write_locales));
    a->write_platforms = calloc(a->write_capacity, sizeof(*a->write_platforms));
    if (!a->mpq_hash || !a->mpq_block || !a->mpq_block_ex || !a->write_names || !a->write_locales ||
        !a->write_platforms) {
        result = LIBMPQ_ERROR_MALLOC;
        goto create_failure;
    }
    for (i = 0; i < a->write_hash_capacity; i++)
        a->mpq_hash[i].block_table_index = LIBMPQ_HASH_FREE;
    zero = calloc(1, (size_t)(offset > 4096 ? 4096 : offset));
    result = zero == NULL ? (io == NULL ? LIBMPQ_ERROR_WRITE : LIBMPQ_ERROR_MALLOC)
                          : writer_output_write(a, zero, (size_t)(offset > 4096 ? 4096 : offset));
    free(zero);
    if (result != 0)
        goto create_failure;
    if (libmpq__writer_output_seek(a, offset, SEEK_SET) < 0) {
        result = LIBMPQ_ERROR_SEEK;
        goto create_failure;
    }
    a->write_data_offset = offset;
    *out = a;
    return 0;

create_failure:
    if (a->fp != NULL)
        (void)fclose(a->fp);
    free(a->filename);
    free(a->mpq_hash);
    free(a->mpq_block);
    free(a->mpq_block_ex);
    free(a->write_names);
    free(a->write_locales);
    free(a->write_platforms);
    free(a->write_io);
    free(a);
    return result;
}

/* Create an ordinary seekable MPQ directly at its requested destination. */
int32_t
libmpq__writer_archive_create(
    mpq_archive_s **out, const char *path, const mpq_archive_create_options_s *options
)
{
    if (out == NULL || path == NULL)
        return LIBMPQ_ERROR_EXIST;
    *out = NULL;
    if (libmpq__writer_validate_options(options) != 0)
        return LIBMPQ_ERROR_FORMAT;
    return libmpq__writer_archive_create_file(out, path, NULL, options);
}

int32_t
libmpq__writer_archive_create_file(
    mpq_archive_s **out, const char *path, FILE *file, const mpq_archive_create_options_s *options
)
{
    if (options != NULL && options->version == LIBMPQ_ARCHIVE_VERSION_4)
        return libmpq__writer_archive_create_v4(
            out, path, file, options, LIBMPQ_WRITER_V4_RAW_CHUNK_SIZE
        );
    return writer_archive_create_handle(out, path, file, options, 0, NULL);
}

/* Borrow a fresh sink without opening, publishing or freeing caller storage. */
int32_t
libmpq__writer_archive_create_io(
    mpq_archive_s **out, void *context, libmpq_read_at_fn read_at, libmpq_write_at_fn write_at,
    libmpq_flush_fn flush, const mpq_archive_create_options_s *options
)
{
    mpq_writer_io_s io = { context, read_at, write_at, flush, 0, 0 };
    int32_t result;

    if (out == NULL)
        return LIBMPQ_ERROR_EXIST;
    *out = NULL;
    if (write_at == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (libmpq__writer_validate_options(options) != 0)
        return LIBMPQ_ERROR_FORMAT;
    if (options != NULL && options->version == LIBMPQ_ARCHIVE_VERSION_4 && read_at == NULL)
        return LIBMPQ_ERROR_EXIST;
    result = writer_archive_create_handle(out, NULL, NULL, options, 0, &io);
    if (result == 0 && options != NULL && options->version == LIBMPQ_ARCHIVE_VERSION_4)
        (*out)->mpq_header_v4.raw_chunk_size = LIBMPQ_WRITER_V4_RAW_CHUNK_SIZE;
    return result;
}

/* Dense transactions append tables after packed payloads, without source reservations. */
int32_t
libmpq__writer_archive_create_compact(
    mpq_archive_s **out, const char *path, FILE *file, const mpq_archive_create_options_s *options,
    uint32_t raw_chunk_size
)
{
    int32_t result = writer_archive_create_handle(out, path, file, options, 1, NULL);
    if (result == 0)
        (*out)->mpq_header_v4.raw_chunk_size = raw_chunk_size;
    return result;
}

/* Initialize private v4 output with an explicit pre-write raw policy. */
int32_t
libmpq__writer_archive_create_v4(
    mpq_archive_s **out, const char *path, FILE *file, const mpq_archive_create_options_s *options,
    uint32_t raw_chunk_size
)
{
    int32_t result;
    if (out == NULL || path == NULL)
        return LIBMPQ_ERROR_EXIST;
    *out = NULL;
    if (options == NULL || options->version != LIBMPQ_ARCHIVE_VERSION_4) {
        if (file != NULL)
            (void)fclose(file);
        return LIBMPQ_ERROR_FORMAT;
    }
    result = writer_archive_create_handle(out, path, file, options, 0, NULL);
    if (result == 0)
        (*out)->mpq_header_v4.raw_chunk_size = raw_chunk_size;
    return result;
}

/*
 * Create raw and encrypted private files, then initialize the unchanged MPQ writer on raw output.
 */
int32_t
libmpq__writer_archive_create_mpqe(
    mpq_archive_s **out, const char *path, const uint8_t *auth_code, size_t auth_code_size,
    const mpq_archive_create_options_s *options
)
{
    FILE *raw = NULL;
    FILE *encrypted = NULL;
    char *raw_path = NULL;
    char *encrypted_path = NULL;
    char *destination = NULL;
    uint8_t key[LIBMPQ_MPQE_CHUNK_SIZE];
    mpq_directory_s *directory = NULL;
    int32_t result;

    if (out == NULL)
        return LIBMPQ_ERROR_EXIST;
    *out = NULL;
    result = libmpq__mpqe_key(key, auth_code, auth_code_size);
    if (result != 0)
        return result;
    result = libmpq__writer_validate_options(options);
    if (result != 0) {
        libmpq__mpqe_clear(key, sizeof(key));
        return result;
    }
    result = libmpq__directory_open(path, &directory, &destination);
    if (result == 0)
        result = libmpq__directory_temporary(
            directory, ".libmpq-raw-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", 1, &raw_path, &raw
        );
    if (result == 0)
        result = libmpq__directory_temporary(
            directory, ".libmpq-mpqe-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", 0, &encrypted_path,
            &encrypted
        );
    if (result == 0) {
        result = libmpq__writer_archive_create_file(out, raw_path, raw, options);
        raw = NULL;
    }
    if (result != 0) {
        if (raw != NULL)
            (void)fclose(raw);
        if (encrypted != NULL)
            (void)fclose(encrypted);
        if (directory != NULL && raw_path != NULL)
            (void)libmpq__directory_remove(directory, raw_path);
        if (directory != NULL && encrypted_path != NULL)
            (void)libmpq__directory_remove(directory, encrypted_path);
        if (directory != NULL)
            (void)libmpq__directory_close(directory);
        free(raw_path);
        free(encrypted_path);
        free(destination);
        libmpq__mpqe_clear(key, sizeof(key));
        return result;
    }
    (*out)->write_mpqe = 1;
    memcpy((*out)->write_mpqe_key, key, sizeof(key));
    (*out)->write_mpqe_output = encrypted;
    (*out)->write_mpqe_directory = directory;
    (*out)->write_mpqe_destination = destination;
    (*out)->write_mpqe_output_path = encrypted_path;
    (*out)->write_mpqe_ops = &default_mpqe_ops;
    encrypted = NULL;
    encrypted_path = NULL;
    destination = NULL;
    directory = NULL;
    free(raw_path);
    libmpq__mpqe_clear(key, sizeof(key));
    return 0;
}

/* Stage plaintext privately and reserve caller callbacks for the final transport. */
int32_t
libmpq__writer_archive_create_mpqe_io(
    mpq_archive_s **out, void *context, libmpq_read_at_fn read_at, libmpq_write_at_fn write_at,
    libmpq_flush_fn flush, const uint8_t *code, size_t code_size,
    const mpq_archive_create_options_s *options
)
{
    mpq_writer_io_s io = { context, read_at, write_at, flush, 0, 0 };
    uint8_t key[LIBMPQ_MPQE_CHUNK_SIZE];
    mpq_directory_s *directory = NULL;
    char *name = NULL;
    char *stage_path = NULL;
    char *anchor;
    FILE *stage;
    int32_t result;

    if (out == NULL)
        return LIBMPQ_ERROR_EXIST;
    *out = NULL;
    if (write_at == NULL)
        return LIBMPQ_ERROR_EXIST;
    result = libmpq__mpqe_key(key, code, code_size);
    if (result != 0)
        return result;
    if (libmpq__writer_validate_options(options) != 0) {
        result = LIBMPQ_ERROR_FORMAT;
        goto done;
    }
    anchor = libmpq__file_temporary_anchor();
    if (anchor == NULL) {
        result = LIBMPQ_ERROR_OPEN;
        goto done;
    }
    result = libmpq__directory_open(anchor, &directory, &name);
    free(anchor);
    if (result == 0)
        result = libmpq__directory_temporary(
            directory, ".libmpq-raw-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", 1, &stage_path, &stage
        );
    if (result == 0)
        result = writer_archive_create_handle(out, stage_path, stage, options, 0, &io);
    if (result == 0) {
        (*out)->write_mpqe = 1;
        (*out)->write_mpqe_directory = directory;
        (*out)->write_mpqe_ops = &default_mpqe_ops;
        if (options != NULL && options->version == LIBMPQ_ARCHIVE_VERSION_4)
            (*out)->mpq_header_v4.raw_chunk_size = LIBMPQ_WRITER_V4_RAW_CHUNK_SIZE;
        memcpy((*out)->write_mpqe_key, key, sizeof(key));
    } else if (directory != NULL) {
        if (stage_path != NULL)
            (void)libmpq__directory_remove(directory, stage_path);
        libmpq__directory_close(directory);
    }
    free(name);
    free(stage_path);
done:
    libmpq__mpqe_clear(key, sizeof(key));
    return result;
}

/*
 * Begin one file, optionally reserving a plaintext patch prefix before its
 * normally encoded body. Option and duplicate-name validation precedes the
 * prefix write; the eventual block entry remains unpublished until finish.
 */
static int32_t
writer_file_begin(
    mpq_archive_s *a, const char *name, libmpq__off_t size, const mpq_file_options_s *options,
    const uint8_t *prefix, uint32_t prefix_size, libmpq__off_t result_size, mpq_writer_s **out
)
{
    mpq_file_options_s defaults = { 0, 0, 0, 0, 0 };
    mpq_writer_s *w;
    if (a != NULL && a->write_error != 0)
        return a->write_error;
    if (a != NULL && a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 && a->write_finalized)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    if (name == NULL || name[0] == '\0')
        return LIBMPQ_ERROR_EXIST;
    if (!a || !a->write_mode || !out || size < 0 || a->write_current ||
        (prefix_size != 0 && (!a->write_patch_mode || prefix == NULL || result_size < 0 ||
                              (uint64_t)result_size > UINT32_MAX)))
        return LIBMPQ_ERROR_FORMAT;
    if (a->write_signature) {
        uint32_t h1;
        uint32_t h2;
        uint32_t h3;
        uint32_t s1;
        uint32_t s2;
        uint32_t s3;
        libmpq__file_hash(name, &h1, &h2, &h3);
        libmpq__file_hash(LIBMPQ_SIGNATURE_NAME, &s1, &s2, &s3);
        if (h2 == s2 && h3 == s3)
            return LIBMPQ_ERROR_FORMAT;
    }
    if (options == NULL)
        options = &defaults;
    if (!a->write_patch_mode &&
        (options->flags &
         ~(LIBMPQ_FILE_FLAG_IMPLODE | LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_ENCRYPTED |
           LIBMPQ_FILE_FLAG_KEY | LIBMPQ_FILE_FLAG_SINGLE | LIBMPQ_FILE_FLAG_SECTOR_CRC)) != 0)
        return LIBMPQ_ERROR_FORMAT;
    if ((options->flags & LIBMPQ_FILE_FLAG_DELETE_MARKER) != 0 &&
        (!a->write_patch_mode || options->flags != LIBMPQ_FILE_FLAG_DELETE_MARKER || size != 0))
        return LIBMPQ_ERROR_FORMAT;
    if (libmpq__attributes_write_flags(a) != 0) {
        uint32_t reserved = 1u + ((a->write_flags & LIBMPQ_ARCHIVE_CREATE_LISTFILE) != 0);
        uint32_t hash1;
        uint32_t hash2;
        uint32_t hash3;
        uint32_t internal1;
        uint32_t internal2;
        uint32_t internal3;
        if (!a->write_internal &&
            (reserved > a->write_capacity || a->write_next_block >= a->write_capacity - reserved))
            return LIBMPQ_ERROR_SIZE;
        libmpq__file_hash(name, &hash1, &hash2, &hash3);
        libmpq__file_hash(LIBMPQ_ATTRIBUTES_NAME, &internal1, &internal2, &internal3);
        if (!a->write_internal && hash1 == internal1 && hash2 == internal2 && hash3 == internal3)
            return LIBMPQ_ERROR_FORMAT;
        if (a->write_attributes == NULL) {
            if ((uint64_t)a->write_capacity * sizeof(*a->write_attributes) > SIZE_MAX)
                return LIBMPQ_ERROR_SIZE;
            a->write_attributes = calloc(a->write_capacity, sizeof(*a->write_attributes));
            if (a->write_attributes == NULL)
                return LIBMPQ_ERROR_MALLOC;
        }
    }
    w = calloc(1, sizeof(*w));
    if (w == NULL)
        return LIBMPQ_ERROR_MALLOC;
    if ((uint64_t)size > SIZE_MAX || a->write_next_block >= a->write_capacity ||
        (a->mpq_header.version >= LIBMPQ_ARCHIVE_VERSION_2 && (uint64_t)size > UINT32_MAX)) {
        free(w);
        return LIBMPQ_ERROR_SIZE;
    }
    if ((options->flags & LIBMPQ_FILE_FLAG_IMPLODE) &&
        (options->flags & LIBMPQ_FILE_FLAG_COMPRESS)) {
        free(w);
        return LIBMPQ_ERROR_FORMAT;
    }
    if ((options->flags & LIBMPQ_FILE_FLAG_COMPRESS) &&
        (!libmpq__compression_allowed(
             writer_codec_version(a), options->compression_first, compression_policy(a)
         ) ||
         !libmpq__compression_allowed(
             writer_codec_version(a), options->compression_next, compression_policy(a)
         ))) {
        free(w);
        return LIBMPQ_ERROR_FORMAT;
    }
    if ((options->flags & LIBMPQ_FILE_FLAG_SINGLE) &&
        ((options->compression_first | options->compression_next) &
         (LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO))) {
        free(w);
        return LIBMPQ_ERROR_FORMAT;
    }

    /* Existing writer entries already occupy their MPQ hash probe sequence. */
    {
        uint32_t h1;
        uint32_t h2;
        uint32_t h3;
        uint32_t i;
        libmpq__file_hash(name, &h1, &h2, &h3);
        for (i = 0; i < a->write_hash_capacity; i++) {
            const mpq_hash_s *entry = &a->mpq_hash[(h1 + i) & (a->write_hash_capacity - 1)];

            if (entry->block_table_index == LIBMPQ_HASH_FREE)
                break;
            if (entry->hash_a == h2 && entry->hash_b == h3 && entry->locale == options->locale &&
                entry->platform == options->platform) {
                uint32_t existing1;
                uint32_t existing2;
                uint32_t existing3;

                /* Hash entries omit h1, so confirm it for matching identities. */
                libmpq__file_hash(
                    a->write_names[entry->block_table_index], &existing1, &existing2, &existing3
                );
                if (existing1 == h1) {
                    free(w);
                    return LIBMPQ_ERROR_EXIST;
                }
            }
        }
    }
    w->data_capacity = a->write_sector_size;
    if ((options->flags & LIBMPQ_FILE_FLAG_SINGLE) != 0 && (uint64_t)size > w->data_capacity) {

        /* New one-block output must remain representable by the existing reader. */
        if ((uint64_t)size > INT32_MAX || (uint64_t)size > UINT32_MAX ||
            (uint64_t)size > SIZE_MAX) {
            free(w);
            return LIBMPQ_ERROR_SIZE;
        }
        w->data_capacity = (uint32_t)size;
    }
    w->data = malloc(w->data_capacity ? w->data_capacity : 1);
    w->name = libmpq__string_duplicate(name);
    if (w->data == NULL || w->name == NULL) {
        free(w->data);
        free(w->name);
        free(w);
        return LIBMPQ_ERROR_MALLOC;
    }
    w->archive = a;
    w->expected = size;
    w->options = *options;
    w->prefix_size = prefix_size;
    w->patch_file = prefix_size != 0;
    w->patch_result_size = (uint32_t)result_size;
    if (size == 0 || (w->options.flags & LIBMPQ_FILE_FLAG_SINGLE) != 0 ||
        (w->options.flags & (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE)) == 0)
        w->options.flags &= ~LIBMPQ_FILE_FLAG_SECTOR_CRC;
    w->options.compression_first &=
        ~(LIBMPQ_COMPRESSION_WAVE_MONO | LIBMPQ_COMPRESSION_WAVE_STEREO);

    /* STANDARD v2 keeps the first WAVE sector lossless without standalone Huffman. */
    if (!libmpq__compression_allowed(
            writer_codec_version(a), w->options.compression_first, compression_policy(a)
        ))
        w->options.compression_first = LIBMPQ_COMPRESSION_ZLIB;
    if (w->options.compression_next == 0)
        w->options.compression_next = w->options.compression_first;
    if (a->write_sector_size == 0) {
        free(w->name);
        free(w->data);
        free(w);
        return LIBMPQ_ERROR_FORMAT;
    }
    w->block_count = (w->options.flags & LIBMPQ_FILE_FLAG_SINGLE)
                         ? 1
                         : (uint32_t)((size + a->write_sector_size - 1) / a->write_sector_size);
    if (w->block_count == 0)
        w->block_count = 1;
    w->payload_offset = (uint64_t)writer_output_tell(a);
    if (w->payload_offset > (uint64_t)INT64_MAX - prefix_size) {
        free(w->data);
        free(w->name);
        free(w);
        return LIBMPQ_ERROR_SEEK;
    }
    if (prefix_size != 0) {
        int32_t result;
        a->write_raw_locked = 1;
        result = libmpq__writer_output_write_at(a, w->payload_offset, prefix, prefix_size);

        if (result != 0) {
            if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4)
                a->write_error = result;
            free(w->data);
            free(w->name);
            free(w);
            return result;
        }
        w->payload_offset += prefix_size;
    }

    /* Reserve offset-table space before the first packed sector is written. */
    if (!(w->options.flags & LIBMPQ_FILE_FLAG_SINGLE) &&
        (w->options.flags & (LIBMPQ_FILE_FLAG_COMPRESS | LIBMPQ_FILE_FLAG_IMPLODE))) {
        uint32_t crc = (w->options.flags & LIBMPQ_FILE_FLAG_SECTOR_CRC) != 0;
        uint64_t entries = (uint64_t)w->block_count + 1 + crc;
        uint64_t allocated = entries + (crc ? w->block_count : 0);
        size_t table_size;
        if (entries > UINT32_MAX / 4 || allocated > SIZE_MAX / sizeof(*w->offsets)) {
            if (prefix_size != 0 && a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4)
                a->write_error = LIBMPQ_ERROR_SIZE;
            free(w->data);
            free(w->name);
            free(w);
            return LIBMPQ_ERROR_SIZE;
        }
        table_size = (size_t)entries * 4;
        if (a->write_io != NULL && table_size > (uint64_t)INT64_MAX - w->payload_offset) {
            free(w->data);
            free(w->name);
            free(w);
            return LIBMPQ_ERROR_SIZE;
        }
        w->offsets = calloc((size_t)allocated, sizeof(*w->offsets));
        if (w->offsets == NULL) {
            if (prefix_size != 0 && a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4)
                a->write_error = LIBMPQ_ERROR_MALLOC;
            free(w->offsets);
            free(w->data);
            free(w->name);
            free(w);
            return LIBMPQ_ERROR_MALLOC;
        }
        w->offsets[0] = (uint32_t)table_size;
        if (crc)
            w->checksums = w->offsets + (size_t)entries;
        if (a->write_io == NULL)
            a->write_raw_locked = 1;
        if (libmpq__writer_output_seek(a, (w->payload_offset + table_size), SEEK_SET) < 0) {
            if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 &&
                (prefix_size != 0 || (a->fp != NULL && ferror(a->fp))))
                a->write_error = LIBMPQ_ERROR_SEEK;
            free(w->offsets);
            free(w->data);
            free(w->name);
            free(w);
            return LIBMPQ_ERROR_SEEK;
        }
    }
    a->write_raw_locked = 1;
    a->write_current = w;
    w->attributes.flags = libmpq__attributes_write_flags(a);

    /* Include the plaintext patch prefix before normal body writes extend CRC32. */
    if (prefix_size != 0 && (w->attributes.flags & LIBMPQ_ATTRIBUTE_CRC32) != 0)
        w->attributes.crc32 = (uint32_t)crc32(w->attributes.crc32, prefix, prefix_size);
    if (w->attributes.flags & LIBMPQ_ATTRIBUTE_MD5)
        libmpq__md5_init(&w->md5);
    *out = w;
    return 0;
}

/*
 * Begin an ordinary streamed member with no plaintext prefix or patch flags.
 * This wrapper preserves the public file-writer path unchanged.
 */
int32_t
libmpq__writer_file_begin(
    mpq_archive_s *archive, const char *name, libmpq__off_t size, const mpq_file_options_s *options,
    mpq_writer_s **out
)
{
    return writer_file_begin(archive, name, size, options, NULL, 0, 0, out);
}

/* Share logical-attribute accumulation for decoded and reused sectors. */
static void
stream_hash_plaintext(mpq_writer_s *writer, const uint8_t *data, uint32_t size)
{
    if (writer->attributes.flags & LIBMPQ_ATTRIBUTE_CRC32)
        writer->attributes.crc32 = (uint32_t)crc32(writer->attributes.crc32, data, size);
    if (writer->attributes.flags & LIBMPQ_ATTRIBUTE_MD5)
        libmpq__md5_update(&writer->md5, data, size);
}

/* Accept one validated packed sector at its original logical ordinal. */
int32_t
libmpq__writer_file_packed_sector(
    mpq_writer_s *writer, uint32_t ordinal, uint8_t *packed, uint32_t packed_size,
    const uint8_t *stored, uint32_t source_key, const uint8_t *plain, uint32_t plain_size
)
{
    int32_t result;
    if (writer->archive->write_error != 0)
        return writer->archive->write_error;
    if (writer->archive->write_current != writer || writer->data_size != 0 ||
        writer->sector_index != ordinal || ordinal >= writer->block_count || writer->patch_file ||
        (writer->options.flags & LIBMPQ_FILE_FLAG_SINGLE) != 0)
        return LIBMPQ_ERROR_FORMAT;
    libmpq__off_t remaining = writer->expected - writer->written;
    if (plain_size != (remaining < writer->data_capacity ? remaining : writer->data_capacity) ||
        packed_size == 0 || packed_size > plain_size ||
        (packed_size != plain_size && writer->offsets == NULL))
        return LIBMPQ_ERROR_SIZE;
    if ((writer->attributes.flags & (LIBMPQ_ATTRIBUTE_CRC32 | LIBMPQ_ATTRIBUTE_MD5)) != 0) {
        if (plain == NULL)
            return LIBMPQ_ERROR_EXIST;
        stream_hash_plaintext(writer, plain, plain_size);
    }
    if (stored != NULL && source_key != libmpq__writer_file_key(writer) + ordinal)
        stored = NULL;
    result = stream_store_sector(writer, packed, packed_size, stored);
    if (result == 0) {
        writer->written += plain_size;
        writer->sector_index++;
    } else if (writer->archive->write_io != NULL ||
               writer->archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4)
        writer->archive->write_error = result;
    return result;
}

/*
 * Append caller-provided bytes and flush complete sectors immediately.
 * Sectorized input retains its sector buffer. An oversized SINGLE accumulates
 * the complete declared unit before its one compression/encryption pass.
 */
int32_t
libmpq__writer_file_write(mpq_writer_s *w, const uint8_t *buffer, libmpq__off_t size)
{
    if (w != NULL && w->archive->write_error != 0)
        return w->archive->write_error;
    if (!w || (!buffer && size != 0) || size < 0 || size > w->expected - w->written)
        return LIBMPQ_ERROR_SIZE;

    /* Fill one input unit; SINGLE capacity is independent of archive sectors. */
    while (size != 0) {
        uint32_t room = w->data_capacity - w->data_size;
        uint32_t take = (uint32_t)((size < room) ? size : room);
        stream_hash_plaintext(w, buffer, take);
        memcpy(w->data + w->data_size, buffer, take);
        w->data_size += take;
        w->written += take;
        buffer += take;
        size -= take;
        if (w->data_size == w->data_capacity) {
            int32_t result = stream_flush_sector(w);
            if (result < 0) {
                if (w->archive->write_error == 0 &&
                    (w->archive->write_io != NULL ||
                     w->archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4))
                    w->archive->write_error = result;
                return result;
            }
        }
    }
    return 0;
}

/*
 * Assign FILETIME without importing filesystem state or altering file bytes.
 * Only the currently active writer can accept this metadata.
 */
int32_t
libmpq__writer_file_timestamp(mpq_writer_s *writer, uint64_t filetime)
{
    if (writer == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (writer->archive->write_error != 0)
        return writer->archive->write_error;
    if (writer->archive->write_current != writer)
        return LIBMPQ_ERROR_NOT_INITIALIZED;
    if (!(writer->attributes.flags & LIBMPQ_ATTRIBUTE_FILETIME))
        return LIBMPQ_ERROR_FORMAT;
    writer->attributes.filetime = filetime;
    return 0;
}

/*
 * Flush the final sector and commit the file's block and hash-table entries.
 * Cleanup occurs on both success and failure so the archive never retains an
 * active writer after this function returns.
 */
int32_t
libmpq__writer_file_finish(mpq_writer_s *w)
{
    int32_t result;
    if (!w)
        return LIBMPQ_ERROR_EXIST;
    if (w->archive->write_error != 0) {
        result = w->archive->write_error;
    } else if (w->written != w->expected &&
               (w->archive->write_io != NULL || w->data_capacity > w->archive->write_sector_size)) {

        /* Do not encode an incomplete callback member or oversized SINGLE. */
        result = LIBMPQ_ERROR_SIZE;
    } else if (w->data_size != 0 || w->expected == 0) {
        result = stream_flush_sector(w);
    } else {
        result = 0;
    }
    if (result == 0)
        result = stream_finish(w);
    if (result != 0 && w->archive->write_error == 0 &&
        (w->archive->write_io != NULL ||
         w->archive->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4))
        w->archive->write_error = result;
    w->archive->write_current = NULL;
    free(w->name);
    free(w->data);
    free(w->offsets);
    free(w);
    return result;
}

/*
 * Discard an unfinished file after a write failure or archive close.
 * Any partially written payload remains unreachable because no block or hash
 * table entry is committed until writer_file_finish succeeds.
 */
void
libmpq__writer_file_abort(mpq_writer_s *writer)
{
    if (writer == NULL)
        return;
    if (writer->archive->write_current == writer)
        writer->archive->write_current = NULL;
    free(writer->name);
    free(writer->data);
    free(writer->offsets);
    free(writer);
}

/*
 * Add an in-memory file through the streaming writer interface.
 * This convenience wrapper uses the same sector pipeline as explicit begin,
 * write, and finish calls and cleans up an aborted stream.
 */
int32_t
libmpq__writer_file_add(
    mpq_archive_s *a, const char *name, const uint8_t *data, libmpq__off_t size,
    const mpq_file_options_s *options
)
{
    mpq_writer_s *w;
    int32_t result;

    if (a != NULL && a->write_io != NULL) {
        if (a->write_error != 0)
            return a->write_error;
        if (data == NULL && size > 0)
            return LIBMPQ_ERROR_SIZE;
    }
    result = libmpq__writer_file_begin(a, name, size, options, &w);
    if (result < 0)
        return result;
    result = libmpq__writer_file_write(w, data, size);
    if (result < 0) {
        libmpq__writer_file_abort(w);
        return result;
    }
    return libmpq__writer_file_finish(w);
}

/*
 * Store one patch member with a plaintext patch prefix followed by a
 * normally encoded PTCH body. The writer state owns the composite block
 * offset, packed size, flags, and final reconstructed size from the outset.
 */
int32_t
libmpq__writer_patch_file_add(
    mpq_archive_s *archive, const char *name, const uint8_t *prefix, uint32_t prefix_size,
    const uint8_t *body, libmpq__off_t body_size, libmpq__off_t result_size,
    const mpq_file_options_s *options
)
{
    mpq_writer_s *writer;
    int32_t result;

    if (archive == NULL || !archive->write_patch_mode || name == NULL || prefix == NULL ||
        (body == NULL && body_size != 0))
        return LIBMPQ_ERROR_EXIST;
    if (body_size < 0 || result_size < 0 || (uint64_t)body_size > UINT32_MAX ||
        (uint64_t)result_size > UINT32_MAX)
        return LIBMPQ_ERROR_SIZE;
    if (prefix_size < LIBMPQ_PATCH_INFO_SIZE || libmpq__load_le32(prefix) != prefix_size ||
        libmpq__load_le32(prefix + 8) != (uint32_t)body_size ||
        (libmpq__load_le32(prefix + 4) & 0x80000000u) == 0)
        return LIBMPQ_ERROR_FORMAT;
    result = writer_file_begin(
        archive, name, body_size, options, prefix, prefix_size, result_size, &writer
    );
    if (result != 0)
        return result;
    result = libmpq__writer_file_write(writer, body, body_size);
    if (result != 0) {
        libmpq__writer_file_abort(writer);
        return result;
    }
    return libmpq__writer_file_finish(writer);
}

/* Supply marker storage flags at begin, before its block and hash entries exist. */
int32_t
libmpq__writer_patch_delete_marker(
    mpq_archive_s *archive, const char *name, uint16_t locale, uint16_t platform
)
{
    mpq_file_options_s options = { LIBMPQ_FILE_FLAG_DELETE_MARKER, 0, 0, locale, platform };

    if (archive == NULL || !archive->write_patch_mode)
        return LIBMPQ_ERROR_FORMAT;
    return libmpq__writer_file_add(archive, name, NULL, 0, &options);
}

/*
 * Add a filesystem file with bounded input reads. The writer may buffer a full SINGLE unit.
 * The source length is determined first so the streaming writer can enforce
 * its declared size while reading bounded chunks from disk.
 */
int32_t
libmpq__writer_file_add_path(
    mpq_archive_s *a, const char *name, const char *source, const mpq_file_options_s *options
)
{
    FILE *fp;
    libmpq__off_t size;
    uint8_t buffer[4096];
    size_t got;
    int32_t result;
    mpq_writer_s *writer;
    if (a != NULL && a->write_io != NULL && a->write_error != 0)
        return a->write_error;
    if (name == NULL || name[0] == '\0')
        return LIBMPQ_ERROR_EXIST;
    fp = libmpq__file_open(source, "rb");
    if (!fp)
        return LIBMPQ_ERROR_OPEN;
    if (libmpq__file_seek(fp, 0, SEEK_END) < 0 || (size = libmpq__file_tell(fp)) < 0 ||
        libmpq__file_seek(fp, 0, SEEK_SET) < 0) {
        fclose(fp);
        return LIBMPQ_ERROR_SEEK;
    }
    result = libmpq__writer_file_begin(a, name, size, options, &writer);
    if (result < 0) {
        fclose(fp);
        return result;
    }
    a = writer->archive;
    while (!feof(fp) && !ferror(fp)) {
        got = fread(buffer, 1, sizeof(buffer), fp);
        if (got == 0)
            break;
        result = libmpq__writer_file_write(writer, buffer, (libmpq__off_t)got);
        if (result < 0)
            break;
    }
    if (ferror(fp) && (a->write_io == NULL || result == 0))
        result = LIBMPQ_ERROR_READ;
    if (fclose(fp) != 0 && a->write_io != NULL && result == 0)
        result = LIBMPQ_ERROR_CLOSE;
    if (result == 0)
        result = libmpq__writer_file_finish(writer);
    else {
        if (a->write_error == 0 &&
            (a->write_io != NULL ||
             (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 && writer->packed_total != 0)))
            a->write_error = result;
        libmpq__writer_file_abort(writer);
    }
    return result;
}

/*
 * Finalize a writer archive and make it readable by libmpq.
 * The public close path uses this internal wrapper to keep serialization in
 * the writer module while preserving the archive handle lifecycle.
 */
int32_t
libmpq__writer_finalize(mpq_archive_s *a)
{
    if (a == NULL)
        return LIBMPQ_ERROR_EXIST;
    if (a->write_error != 0)
        return a->write_error;
    a->write_raw_locked = 1;
    if (a->mpq_header.version == LIBMPQ_ARCHIVE_VERSION_4 || a->write_identity != NULL ||
        (a->write_mpqe && a->write_io != NULL)) {
        int32_t result;
        if (a->write_finalized)
            return 0;
        if (a->write_current != NULL)
            return LIBMPQ_ERROR_SIZE;
        result = a->write_mpqe && a->write_mpqe_ops != NULL ? a->write_mpqe_ops->finalize(a)
                                                            : finalize_archive(a);
        if (result != 0)
            a->write_error = result;
        return result;
    }
    if (a->write_mpqe && a->write_mpqe_ops != NULL)
        return a->write_mpqe_ops->finalize(a);
    return finalize_archive(a);
}
