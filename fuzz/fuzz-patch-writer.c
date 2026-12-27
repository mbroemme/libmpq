/*
 *  fuzz-patch-writer.c -- Fuzz bounded public patch creation transactions.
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

#define _POSIX_C_SOURCE 200809L

#include <libmpq/mpq.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PATCH_WRITER_MAX_INPUT 128U
#define PATCH_WRITER_MAX_MEMBERS 4U
#define PATCH_WRITER_MAX_BYTES 640U

typedef struct
{
    uint8_t bytes[PATCH_WRITER_MAX_BYTES];
    size_t size;
    uint16_t locale;
    uint16_t platform;
    int present;
} patch_member_s;

static const char *member_names[PATCH_WRITER_MAX_MEMBERS] = { "base-a", "base-b", "new-a",
                                                              "new-b" };
static const uint8_t auth_code[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
static char temporary_directory[4096];
static char base_path[4096];
static char patch_path[4096];
static uint64_t successful_patches;
static uint64_t verified_members;

/* Release both archive paths and their private directory on normal exit. */
static void
cleanup_paths(void)
{
    unlink(base_path);
    unlink(patch_path);
    rmdir(temporary_directory);
    fprintf(
        stderr, "patch-writer: patches=%llu comparisons=%llu\n",
        (unsigned long long)successful_patches, (unsigned long long)verified_members
    );
}

/* Place both archive paths inside one process-private temporary directory. */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *directory = getenv("TMPDIR");
    int length;

    (void)argc;
    (void)argv;
    if (directory == NULL || directory[0] == '\0')
        directory = "/tmp";
    length = snprintf(
        temporary_directory, sizeof(temporary_directory), "%s/libmpq-fuzz-patch.XXXXXX", directory
    );
    if (length < 0 || (size_t)length >= sizeof(temporary_directory) ||
        mkdtemp(temporary_directory) == NULL)
        exit(EXIT_FAILURE);
    if (atexit(cleanup_paths) != 0) {
        rmdir(temporary_directory);
        exit(EXIT_FAILURE);
    }
    length = snprintf(base_path, sizeof(base_path), "%s/base.mpq", temporary_directory);
    if (length < 0 || (size_t)length >= sizeof(base_path))
        exit(EXIT_FAILURE);
    length = snprintf(patch_path, sizeof(patch_path), "%s/patch.mpq", temporary_directory);
    if (length < 0 || (size_t)length >= sizeof(patch_path))
        exit(EXIT_FAILURE);
    return 0;
}

/* Select supported storage variants without changing writer policy. */
static mpq_file_options_s
storage_options(uint8_t selector, uint32_t version, uint16_t locale, uint16_t platform)
{
    static const uint32_t methods[] = { 0, LIBMPQ_COMPRESSION_ZLIB, LIBMPQ_COMPRESSION_BZIP2,
                                        LIBMPQ_COMPRESSION_PKZIP };
    mpq_file_options_s options = { 0, 0, 0, locale, platform };
    uint32_t method = methods[selector & 3U];

    if (method != 0 &&
        libmpq__archive_compression_allowed(version, method, LIBMPQ_COMPRESSION_POLICY_STANDARD)) {
        options.flags = LIBMPQ_FILE_FLAG_COMPRESS;
        options.compression_first = method;
        options.compression_next = method;
    }
    if ((selector & 4U) != 0U)
        options.flags |= LIBMPQ_FILE_FLAG_ENCRYPTED;
    if ((selector & 8U) != 0U && (options.flags & LIBMPQ_FILE_FLAG_ENCRYPTED) != 0U)
        options.flags |= LIBMPQ_FILE_FLAG_KEY;
    if ((selector & 16U) != 0U)
        options.flags |= LIBMPQ_FILE_FLAG_SINGLE;
    return options;
}

/* Derive bounded independent input bytes, including empty and long members. */
static void
fill_member(patch_member_s *member, const uint8_t *input, size_t input_size, uint8_t selector)
{
    size_t i;

    member->size = (selector & 31U);
    if ((selector & 32U) != 0U)
        member->size += 512U;
    for (i = 0; i < member->size; i++)
        member->bytes[i] = input_size == 0 ? (uint8_t)(selector + i * 29U)
                                           : (uint8_t)(input[i % input_size] + i * 29U);
}

/* Build a base with two known identities and independently retained bytes. */
static int
create_base(uint32_t version, patch_member_s members[PATCH_WRITER_MAX_MEMBERS])
{
    mpq_archive_create_options_s options = { 0, 16, 512, LIBMPQ_ARCHIVE_CREATE_LISTFILE,
                                             LIBMPQ_ATTRIBUTE_CRC32 | LIBMPQ_ATTRIBUTE_MD5 };
    mpq_archive_s *archive = NULL;
    int32_t result;
    size_t i;

    options.version = version;
    result = libmpq__archive_create(&archive, base_path, &options);
    if (result != 0 || archive == NULL)
        abort();
    for (i = 0; i < 2; i++) {
        mpq_file_options_s storage = { 0, 0, 0, members[i].locale, members[i].platform };

        result = libmpq__archive_add_data(
            archive, member_names[i], members[i].bytes, (libmpq__off_t)members[i].size, &storage
        );
        if (result != 0)
            abort();
    }
    result = libmpq__archive_close(archive);
    return result;
}

/* Check one public archive member against the input-derived expected state. */
static void
verify_member(mpq_archive_s *archive, const patch_member_s *member, size_t index)
{
    uint8_t output[PATCH_WRITER_MAX_BYTES] = { 0 };
    libmpq__off_t length = -1;
    libmpq__off_t transferred = -1;
    uint32_t number = UINT32_MAX;
    uint32_t mismatches = UINT32_MAX;
    int32_t result = libmpq__file_number_from_identity(
        archive, member_names[index], member->locale, member->platform, &number
    );

    if (!member->present) {
        if (result != LIBMPQ_ERROR_EXIST)
            abort();
        return;
    }
    if (result != 0 || libmpq__file_size_unpacked(archive, number, &length) != 0 ||
        length != (libmpq__off_t)member->size ||
        libmpq__file_read(archive, number, output, sizeof(output), &transferred) != 0 ||
        transferred != length || memcmp(output, member->bytes, member->size) != 0 ||
        libmpq__file_verify(
            archive, number, LIBMPQ_VERIFY_FILE_CRC32 | LIBMPQ_VERIFY_FILE_MD5, &mismatches
        ) != 0 ||
        mismatches != 0)
        abort();
    verified_members++;
}

/* Independently check selected-member streaming and complete materialization. */
static void
verify_patch(const patch_member_s members[PATCH_WRITER_MAX_MEMBERS], int mpqe)
{
    mpq_archive_s *base = NULL;
    mpq_archive_s *patch = NULL;
    mpq_archive_s *view = NULL;
    mpq_archive_s *layers[1];
    size_t i;
    int32_t result;

    if (libmpq__archive_open(&base, base_path, 0) != 0 || base == NULL)
        abort();
    result =
        mpqe ? libmpq__archive_open_mpqe(&patch, patch_path, 0, auth_code, sizeof(auth_code) - 1U)
             : libmpq__archive_open(&patch, patch_path, 0);
    if (result != 0 || patch == NULL)
        abort();
    layers[0] = patch;
    result = libmpq__archive_open_patch(&view, base, layers, NULL, 1);
    if (result != 0 || view == NULL)
        abort();
    for (i = 0; i < PATCH_WRITER_MAX_MEMBERS; i++) {
        mpq_stream_s *stream = NULL;
        uint8_t output[PATCH_WRITER_MAX_BYTES] = { 0 };
        libmpq__off_t length = -1;
        libmpq__off_t transferred = -1;

        verify_member(view, &members[i], i);
        result = libmpq__stream_open_patch_identity(
            base, layers, NULL, 1, member_names[i], members[i].locale, members[i].platform, &stream
        );
        if (!members[i].present) {
            if (result != LIBMPQ_ERROR_EXIST || stream != NULL)
                abort();
            continue;
        }
        if (result != 0 || stream == NULL || libmpq__stream_size(stream, &length) != 0 ||
            length != (libmpq__off_t)members[i].size ||
            libmpq__stream_read(stream, output, sizeof(output), &transferred) != 0 ||
            transferred != length || memcmp(output, members[i].bytes, members[i].size) != 0 ||
            libmpq__stream_close(stream) != 0)
            abort();
        verified_members++;
    }
    if (libmpq__archive_close(view) != 0 || libmpq__archive_close(patch) != 0 ||
        libmpq__archive_close(base) != 0)
        abort();
}

/* Confirm that a patch transaction never changes the original base archive. */
static void
verify_base(const patch_member_s members[PATCH_WRITER_MAX_MEMBERS])
{
    mpq_archive_s *base = NULL;
    size_t i;

    if (libmpq__archive_open(&base, base_path, 0) != 0 || base == NULL)
        abort();
    for (i = 0; i < PATCH_WRITER_MAX_MEMBERS; i++)
        verify_member(base, &members[i], i);
    if (libmpq__archive_close(base) != 0)
        abort();
}

/* Apply a bounded sequence and compare committed results with the model. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    patch_member_s members[PATCH_WRITER_MAX_MEMBERS] = { { { 0 }, 0, 0, 0, 0 } };
    patch_member_s original[PATCH_WRITER_MAX_MEMBERS];
    uint8_t touched[PATCH_WRITER_MAX_MEMBERS] = { 0 };
    mpq_patch_s *patch = NULL;
    uint32_t version;
    uint32_t operations;
    size_t i;
    int mpqe;
    int32_t result;

    if (size < 3U || size > PATCH_WRITER_MAX_INPUT)
        return 0;
    version = data[0] & 3U;
    mpqe = (data[0] & 4U) != 0U;
    members[0].present = 1;
    members[1].present = 1;
    members[0].locale = members[1].locale = (data[0] & 8U) != 0U ? 0x409U : 0U;
    members[0].platform = members[1].platform = (data[0] & 16U) != 0U ? 1U : 0U;
    fill_member(&members[0], data + 3, size - 3U, data[2] & 31U);
    fill_member(&members[1], data + 3, size - 3U, (uint8_t)(data[2] >> 2));
    unlink(base_path);
    unlink(patch_path);
    if (create_base(version, members) != 0)
        abort();
    memcpy(original, members, sizeof(original));
    result = mpqe ? libmpq__patch_begin_mpqe(
                        &patch, base_path, patch_path, auth_code, sizeof(auth_code) - 1U
                    )
                  : libmpq__patch_begin(&patch, base_path, patch_path);
    if (result != 0 || patch == NULL)
        abort();
    operations = 1U + ((data[1] >> 1) & 3U);
    for (i = 0; i < operations && size >= 7U + i * 4U; i++) {
        const uint8_t *operation = data + 3U + i * 4U;
        uint32_t kind = operation[0] % 4U;
        uint32_t index = kind == 0 ? 2U + operation[1] % 2U : operation[1] % 2U;
        patch_member_s candidate = members[index];
        mpq_file_options_s storage;

        if (kind == 3U) {
            result = libmpq__patch_add_data(patch, member_names[index], NULL, 0, NULL);
            if (result != LIBMPQ_ERROR_EXIST)
                abort();
            continue;
        }
        if (touched[index] != 0U)
            continue;
        if (kind != 2U) {
            fill_member(&candidate, data + 3, size - 3U, operation[2]);
            if (kind == 1U && (operation[2] & 0x80U) != 0U)
                candidate = members[index];
        }
        storage = storage_options(operation[3], version, candidate.locale, candidate.platform);

        if (kind == 0U && members[index].present)
            continue;
        if (kind != 0U && !members[index].present)
            continue;
        if (kind == 0U)
            result = libmpq__patch_add_data(
                patch, member_names[index], candidate.bytes, (libmpq__off_t)candidate.size, &storage
            );
        else if (kind == 1U)
            result = libmpq__patch_replace_data(
                patch, member_names[index], candidate.bytes, (libmpq__off_t)candidate.size, &storage
            );
        else
            result = libmpq__patch_remove(patch, member_names[index]);
        if (result != 0)
            abort();
        touched[index] = 1U;
        if (kind == 2U)
            members[index].present = 0;
        else {
            candidate.present = 1;
            members[index] = candidate;
        }
    }
    if ((data[1] & 1U) != 0U) {
        if (libmpq__patch_abort(patch) != 0 || access(patch_path, F_OK) == 0)
            abort();
        verify_base(original);
    } else {
        if (libmpq__patch_finish(patch) != 0)
            abort();
        successful_patches++;
        verify_patch(members, mpqe);
        verify_base(original);
    }
    unlink(patch_path);
    unlink(base_path);
    return 0;
}
