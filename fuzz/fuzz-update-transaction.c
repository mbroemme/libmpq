/*
 *  fuzz-update-transaction.c -- Fuzz bounded archive update sequences.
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

#define LIBMPQ_FUZZ_UPDATE_MAX_INPUT 256U
#define LIBMPQ_FUZZ_UPDATE_MEMBERS 4U
#define LIBMPQ_FUZZ_UPDATE_BYTES 8U

typedef struct
{
    int present;
    uint16_t locale;
    uint8_t bytes[LIBMPQ_FUZZ_UPDATE_BYTES];
    size_t size;
    uint64_t filetime;
} update_member_s;

static const char *member_names[LIBMPQ_FUZZ_UPDATE_MEMBERS] = {
    "member-a", "member-b", "member-c", "member-d"
};
static const uint8_t mpqe_auth_code[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
static char archive_path[4096];

static void
archive_cleanup(void)
{
    unlink(archive_path);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *directory = getenv("TMPDIR");
    int length;
    int descriptor;

    (void)argc;
    (void)argv;
    if (directory == NULL || directory[0] == '\0')
        directory = "/tmp";
    length = snprintf(
        archive_path, sizeof(archive_path), "%s/libmpq-fuzz-update.XXXXXX", directory
    );
    if (length < 0 || (size_t)length >= sizeof(archive_path))
        exit(EXIT_FAILURE);
    descriptor = mkstemp(archive_path);
    if (descriptor < 0 || close(descriptor) != 0 || atexit(archive_cleanup) != 0) {
        archive_cleanup();
        exit(EXIT_FAILURE);
    }
    unlink(archive_path);
    return 0;
}

static int32_t
open_archive(mpq_archive_s **archive, int mpqe)
{
    if (mpqe)
        return libmpq__archive_open_mpqe(
            archive, archive_path, 0, mpqe_auth_code, sizeof(mpqe_auth_code) - 1U
        );
    return libmpq__archive_open(archive, archive_path, 0);
}

static int32_t
begin_update(mpq_update_s **update, int mpqe)
{
    if (mpqe)
        return libmpq__update_begin_mpqe(
            update, archive_path, mpqe_auth_code, sizeof(mpqe_auth_code) - 1U
        );
    return libmpq__update_begin(update, archive_path);
}

static void
fill_member(update_member_s *member, uint8_t selector)
{
    size_t i;

    member->size = (size_t)(selector & 7U);
    for (i = 0; i < member->size; i++)
        member->bytes[i] = (uint8_t)(selector + i * 17U);
}

static void
verify_archive(const update_member_s *members, int mpqe)
{
    mpq_archive_s *archive = NULL;
    uint32_t i;

    if (open_archive(&archive, mpqe) != 0)
        abort();
    for (i = 0; i < LIBMPQ_FUZZ_UPDATE_MEMBERS; i++) {
        uint32_t number = UINT32_MAX;
        uint32_t other_number = UINT32_MAX;
        int32_t result = libmpq__file_number_from_identity(
            archive, member_names[i], members[i].locale, 0, &number
        );
        uint16_t other_locale = members[i].locale == 0 ? 0x409U : 0U;

        if (libmpq__file_number_from_identity(
                archive, member_names[i], other_locale, 0, &other_number
            ) != LIBMPQ_ERROR_EXIST)
            abort();

        if (!members[i].present) {
            if (result != LIBMPQ_ERROR_EXIST)
                abort();
            continue;
        }
        if (result != 0) {
            abort();
        } else {
            uint8_t output[LIBMPQ_FUZZ_UPDATE_BYTES] = { 0 };
            libmpq__off_t size = -1;
            libmpq__off_t transferred = -1;
            mpq_file_attributes_s attributes;

            if (libmpq__file_size_unpacked(archive, number, &size) != 0 ||
                size != (libmpq__off_t)members[i].size ||
                libmpq__file_read(
                    archive, number, output, sizeof(output), &transferred
                ) != 0 ||
                transferred != size ||
                memcmp(output, members[i].bytes, members[i].size) != 0 ||
                libmpq__file_attributes(archive, number, &attributes) != 0 ||
                attributes.filetime != members[i].filetime)
                abort();
        }
    }
    if (libmpq__archive_close(archive) != 0)
        abort();
}

static void
apply_operation(
    mpq_update_s *update, update_member_s *members, const uint8_t *operation
)
{
    uint32_t kind = operation[0] % 7U;
    uint32_t source = operation[1] % LIBMPQ_FUZZ_UPDATE_MEMBERS;
    uint32_t destination = operation[2] % LIBMPQ_FUZZ_UPDATE_MEMBERS;
    uint8_t selector = operation[3];
    update_member_s candidate = { 0, 0, { 0 }, 0, 0 };
    mpq_file_options_s options = { 0, 0, 0, 0, 0 };
    int32_t result;

    fill_member(&candidate, selector);
    switch (kind) {
        case 0:
            options.locale = (selector & 0x80U) != 0U ? 0x409U : 0U;
            result = libmpq__update_add_data(
                update, member_names[source], candidate.bytes,
                (libmpq__off_t)candidate.size, &options
            );
            if (members[source].present) {
                if (result != LIBMPQ_ERROR_EXIST)
                    abort();
            } else {
                if (result != 0)
                    abort();
                candidate.present = 1;
                candidate.locale = options.locale;
                members[source] = candidate;
            }
            break;
        case 1:
            result = libmpq__update_replace_data_identity(
                update, member_names[source], members[source].locale, 0,
                candidate.bytes, (libmpq__off_t)candidate.size, NULL
            );
            if (!members[source].present) {
                if (result != LIBMPQ_ERROR_EXIST)
                    abort();
            } else {
                if (result != 0)
                    abort();
                members[source].size = candidate.size;
                memcpy(members[source].bytes, candidate.bytes, candidate.size);
            }
            break;
        case 2:
            result = libmpq__update_remove_identity(
                update, member_names[source], members[source].locale, 0
            );
            if (!members[source].present) {
                if (result != LIBMPQ_ERROR_EXIST)
                    abort();
            } else {
                if (result != 0)
                    abort();
                memset(&members[source], 0, sizeof(members[source]));
            }
            break;
        case 3:
            if (source == destination || members[destination].present)
                break;
            result = libmpq__update_rename_identity(
                update, member_names[source], member_names[destination],
                members[source].locale, 0
            );
            if (!members[source].present) {
                if (result != LIBMPQ_ERROR_EXIST)
                    abort();
            } else {
                if (result != 0)
                    abort();
                members[destination] = members[source];
                memset(&members[source], 0, sizeof(members[source]));
            }
            break;
        case 4:
            candidate.locale = members[source].locale == 0 ? 0x409U : 0U;
            result = libmpq__update_change_identity(
                update, member_names[source], members[source].locale, 0,
                candidate.locale, 0
            );
            if (!members[source].present) {
                if (result != LIBMPQ_ERROR_EXIST)
                    abort();
            } else {
                if (result != 0)
                    abort();
                members[source].locale = candidate.locale;
            }
            break;
        case 5:
            candidate.filetime = (uint64_t)selector + 1U;
            result = libmpq__update_timestamp_identity(
                update, member_names[source], members[source].locale, 0,
                candidate.filetime
            );
            if (!members[source].present) {
                if (result != LIBMPQ_ERROR_EXIST)
                    abort();
            } else {
                if (result != 0)
                    abort();
                members[source].filetime = candidate.filetime;
            }
            break;
        default:
            if (libmpq__update_compact(update) != 0)
                abort();
            break;
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mpq_archive_s *archive = NULL;
    mpq_update_s *update = NULL;
    mpq_archive_create_options_s options = { 0, 16, 512,
                                              LIBMPQ_ARCHIVE_CREATE_LISTFILE,
                                              LIBMPQ_ATTRIBUTE_FILETIME };
    update_member_s committed[LIBMPQ_FUZZ_UPDATE_MEMBERS] = { { 0 } };
    size_t position = 2;
    uint32_t transactions;
    uint32_t transaction;
    int mpqe;

    if (size < 3 || size > LIBMPQ_FUZZ_UPDATE_MAX_INPUT)
        return 0;
    options.version = data[0] & 3U;
    mpqe = (data[0] & 4U) != 0U;
    transactions = 1U + (data[1] & 1U);
    unlink(archive_path);
    if ((mpqe ? libmpq__archive_create_mpqe(
                    &archive, archive_path, mpqe_auth_code,
                    sizeof(mpqe_auth_code) - 1U, &options
                )
              : libmpq__archive_create(&archive, archive_path, &options)) != 0)
        goto cleanup;
    committed[0].present = 1;
    committed[0].bytes[0] = 'A';
    committed[0].size = 1;
    if (libmpq__archive_add_data(
            archive, member_names[0], committed[0].bytes, 1, NULL
        ) != 0)
        goto cleanup;
    if (libmpq__archive_close(archive) != 0) {
        archive = NULL;
        goto cleanup;
    }
    archive = NULL;
    verify_archive(committed, mpqe);
    for (transaction = 0; transaction < transactions && position < size; transaction++) {
        update_member_s staged[LIBMPQ_FUZZ_UPDATE_MEMBERS];
        uint8_t control = data[position++];
        uint32_t operations = 1U + ((control >> 1) & 3U);
        uint32_t operation;

        memcpy(staged, committed, sizeof(staged));
        if (begin_update(&update, mpqe) != 0)
            abort();
        for (operation = 0; operation < operations && size - position >= 4U; operation++) {
            apply_operation(update, staged, data + position);
            position += 4U;
        }
        if ((control & 1U) != 0U) {
            if (libmpq__update_commit(update) != 0)
                abort();
            memcpy(committed, staged, sizeof(committed));
        } else if (libmpq__update_abort(update) != 0) {
            abort();
        }
        update = NULL;
        verify_archive(committed, mpqe);
    }

cleanup:
    if (update != NULL)
        (void)libmpq__update_abort(update);
    if (archive != NULL)
        (void)libmpq__archive_close(archive);
    unlink(archive_path);
    return 0;
}
