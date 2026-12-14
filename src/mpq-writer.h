/*
 *  mpq-writer.h -- internal archive writer declarations.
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

#ifndef LIBMPQ_WRITER_H
#define LIBMPQ_WRITER_H

#include "mpq-entry.h"
#include "mpq-file.h"
#include "mpq-hash.h"
#include "mpq-md5.h"
#include "mpq-mpqe.h"
#include "mpq-source.h"
#include <libmpq/mpq.h>
#include <stdio.h>

#define LIBMPQ_WRITER_V4_RAW_CHUNK_SIZE 0x4000u
#define LIBMPQ_WRITER_MPQE_BATCH_SIZE (256u * LIBMPQ_MPQE_CHUNK_SIZE)

/* Configure writable v4 output only before its raw policy becomes fixed. */
int32_t libmpq__writer_set_raw_chunk_size(mpq_archive_s *archive, uint32_t raw_chunk_size);

/* Owned lookup identities used only when a transaction retains unnamed members. */
typedef struct mpq_writer_identity
{
    mpq_hash_s *classic;
    uint32_t classic_count;
    uint32_t block_count;
    uint32_t *classic_rows;
    uint64_t *source_hashes;
    uint64_t *hashes;
    uint8_t extended;
} mpq_writer_identity_s;

int32_t libmpq__writer_identity_init(mpq_archive_s *writer, const mpq_archive_s *source);
int32_t
libmpq__writer_identity_bind(mpq_archive_s *writer, const mpq_archive_s *source, uint32_t number);
void libmpq__writer_identity_free(mpq_archive_s *writer);

/* Keep an unnamed member at its original offset in a reserved source extent. */
int32_t libmpq__writer_preserve_member(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number,
    const mpq_file_attributes_s *attributes
);

/*
 * A live writer owns the state for one file being streamed into an archive.
 * It buffers one archive sector or one complete oversized SINGLE unit, applies
 * the selected compression and encryption options when that unit is flushed,
 * and records packed offsets
 * for compressed files. The archive owns the active writer through
 * mpq_archive.write_current; the writer is released after file finish or an
 * aborted write, and must not outlive its parent archive.
 */
struct mpq_writer
{
    mpq_archive_s *archive;           /* Parent archive that owns the output stream. */
    char *name;                       /* File name used for hashing and encryption keys. */
    uint8_t *data;                    /* Buffer for the current uncompressed input unit. */
    uint32_t data_size;               /* Number of valid bytes currently buffered in data. */
    uint32_t data_capacity;           /* Sector size, or declared oversized SINGLE size. */
    uint32_t sector_index;            /* Index of the next sector to flush. */
    uint32_t block_count;             /* Number of sectors expected for this file. */
    uint32_t wave_data_offset;        /* PCM16 data start in the uncompressed member. */
    uint32_t wave_data_size;          /* PCM16 data length in the member. */
    uint16_t wave_channels;           /* Validated PCM16 channel count. */
    uint64_t payload_offset;          /* Archive offset where this file's payload begins. */
    uint32_t prefix_size;             /* Plaintext patch prefix before stored member data. */
    uint32_t patch_result_size;       /* Reconstructed size recorded for a patch-file block. */
    uint8_t patch_file;               /* This writer emits a private patch-file entry. */
    uint64_t packed_total;            /* Bytes written for packed sectors, excluding the table. */
    uint32_t *offsets;                /* Relative sector offsets for compressed files. */
    uint32_t *checksums;              /* Optional slice owned by the offsets allocation. */
    libmpq__off_t expected;           /* File size declared when the writer was opened. */
    libmpq__off_t written;            /* Number of source bytes accepted by the writer. */
    mpq_file_options_s options;       /* Storage, compression, encryption, and identity options. */
    mpq_file_attributes_s attributes; /* Metadata accumulated for this source file. */
    mpq_md5_s md5;                    /* Incremental source-byte digest when requested. */
};

/* Register an unchanged packed member already copied to its original position. */
int32_t libmpq__writer_import_member(
    mpq_archive_s *archive, const char *name, const mpq_entry_s *entry, uint16_t locale,
    uint16_t platform, const mpq_file_attributes_s *attributes
);

/* Append a source member's packed representation, rekeying and generating v4 raw MD5. */
int32_t libmpq__writer_copy_member(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number, const char *old_name,
    const char *new_name, uint16_t locale, uint16_t platform,
    const mpq_file_attributes_s *attributes
);

/* Private dense-placement initialization and opaque relocation for transactions. */
int32_t libmpq__writer_archive_create_compact(
    mpq_archive_s **out, const char *path, FILE *file, const mpq_archive_create_options_s *options,
    uint32_t raw_chunk_size
);
int32_t libmpq__writer_relocate_member(
    mpq_archive_s *writer, mpq_archive_s *source, uint32_t number, const char *name,
    const mpq_file_attributes_s *attributes
);

/* Set caller-controlled FILETIME on an active writer with generation enabled. */
int32_t libmpq__writer_file_timestamp(mpq_writer_s *writer, uint64_t filetime);

/* Private backend operations used during MPQE writer finalization. */
typedef struct mpq_writer_mpqe_ops
{
    int32_t (*finalize)(mpq_archive_s *archive);
    int32_t (*transform)(mpq_archive_s *archive);
    int (*close_output)(FILE *output);
    int32_t (*publish)(mpq_directory_s *directory, const char *temporary, const char *destination);
} mpq_writer_mpqe_ops_s;

/* Check creation options without opening output or allocating table storage. */
int32_t libmpq__writer_validate_options(const mpq_archive_create_options_s *options);

/* Create a seekable archive and initialize its writer metadata from options. */
int32_t libmpq__writer_archive_create(
    mpq_archive_s **out, const char *path, const mpq_archive_create_options_s *options
);
int32_t libmpq__writer_archive_create_file(
    mpq_archive_s **out, const char *path, FILE *file, const mpq_archive_create_options_s *options
);

/*
 * Private v4 initialization; adopts file like create_file with an explicit chunk size.
 * Nonzero raw_chunk_size requires readable, seekable output. The chunk size
 * is fixed before the first member and must remain unchanged.
 */
int32_t libmpq__writer_archive_create_v4(
    mpq_archive_s **out, const char *path, FILE *file, const mpq_archive_create_options_s *options,
    uint32_t raw_chunk_size
);

int32_t libmpq__writer_archive_create_mpqe_io(
    mpq_archive_s **out, void *context, libmpq_read_at_fn read_at, libmpq_write_at_fn write_at,
    libmpq_flush_fn flush, const uint8_t *code, size_t code_size,
    const mpq_archive_create_options_s *options
);
int32_t libmpq__writer_archive_create_mpqe(
    mpq_archive_s **out, const char *path, const uint8_t *auth_code, size_t auth_code_size,
    const mpq_archive_create_options_s *options
);

/* Begin one named file and return a stateful streaming writer for its payload. */
int32_t libmpq__writer_file_begin(
    mpq_archive_s *archive, const char *name, libmpq__off_t size, const mpq_file_options_s *options,
    mpq_writer_s **out
);

/* Append bytes to the current file, buffering and flushing complete sectors. */
int32_t libmpq__writer_file_write(mpq_writer_s *writer, const uint8_t *buffer, libmpq__off_t size);

/* Derive the effective base seed from the writer name and placement. */
uint32_t libmpq__writer_file_key(const mpq_writer_s *writer);

/* Consume a checked sector. Encryption may mutate packed when stored cannot be reused. */
int32_t libmpq__writer_file_packed_sector(
    mpq_writer_s *writer, uint32_t ordinal, uint8_t *packed, uint32_t packed_size,
    const uint8_t *stored, uint32_t source_key, const uint8_t *plain, uint32_t plain_size
);

/* Finish the current file, write its sector offsets, and publish its block entry. */
int32_t libmpq__writer_file_finish(mpq_writer_s *writer);

/* Discard an unfinished writer and release its private stream state. */
void libmpq__writer_file_abort(mpq_writer_s *writer);

/* Add a complete in-memory file using begin, write, and finish semantics. */
int32_t libmpq__writer_file_add(
    mpq_archive_s *archive, const char *name, const uint8_t *data, libmpq__off_t size,
    const mpq_file_options_s *options
);

/* Store a plaintext patch prefix and encoded body as one patch member. */
int32_t libmpq__writer_patch_file_add(
    mpq_archive_s *archive, const char *name, const uint8_t *prefix, uint32_t prefix_size,
    const uint8_t *body, libmpq__off_t body_size, libmpq__off_t result_size,
    const mpq_file_options_s *options
);

/* Write a zero-byte delete marker only for a private patch-mode archive. */
int32_t libmpq__writer_patch_delete_marker(
    mpq_archive_s *archive, const char *name, uint16_t locale, uint16_t platform
);

/* Read source from disk and add it as a named archive file. */
int32_t libmpq__writer_file_add_path(
    mpq_archive_s *archive, const char *name, const char *source, const mpq_file_options_s *options
);

/* Write final tables, optional listfile, and the completed archive header. */
int32_t libmpq__writer_finalize(mpq_archive_s *archive);
int32_t libmpq__writer_finalize_mpqe(mpq_archive_s *archive);
int32_t libmpq__writer_mpqe_transform_file(
    FILE *input, FILE *output, const uint8_t key[LIBMPQ_MPQE_CHUNK_SIZE]
);
void libmpq__writer_mpqe_cleanup(mpq_archive_s *archive);

/* Create a writer over a borrowed, initially empty sink. */
int32_t libmpq__writer_archive_create_io(
    mpq_archive_s **archive, void *context, libmpq_read_at_fn read_at, libmpq_write_at_fn write_at,
    libmpq_flush_fn flush, const mpq_archive_create_options_s *options
);
int32_t libmpq__writer_output_seek(mpq_archive_s *archive, uint64_t offset, int origin);
int32_t
libmpq__writer_output_borrow_source(mpq_archive_s *archive, mpq_source_s *source, uint64_t size);
int32_t libmpq__writer_output_write_at(
    mpq_archive_s *archive, uint64_t offset, const void *data, size_t size
);

#endif /* LIBMPQ_WRITER_H */
