/*
 *  fuzz-patch-chain.c -- Fuzz public archive patch chains and streams.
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

#define LIBMPQ_FUZZ_PATCH_CHAIN_MAX_INPUT 128U
#define LIBMPQ_FUZZ_PATCH_CHAIN_MAX_IMAGE 65536U
#define LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT 128U

static const char *base_paths[4] = { LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v1-features.mpq",
                                     LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v2-features.mpq",
                                     LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v3-features.mpq",
                                     LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v4-features.mpq" };
static const char *layer_paths[5] = { LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v1-features-patch.mpq",
                                      LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v2-features-patch.mpq",
                                      LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v3-features-patch.mpq",
                                      LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v4-features-patch.mpq",
                                      LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v1-features-patch.w3x" };
static uint8_t layer_images[6][LIBMPQ_FUZZ_PATCH_CHAIN_MAX_IMAGE];
static size_t layer_sizes[6];
static size_t mutation_starts[6];
static size_t mutation_lengths[6];
static char mutation_path[4096];
static char copy_path[4096];
static int mutation_fd = -1;

static void
cleanup_paths(void)
{
    if (mutation_fd >= 0)
        close(mutation_fd);
    unlink(mutation_path);
    unlink(copy_path);
}

static int
temporary_name(char *path, size_t capacity, const char *suffix)
{
    const char *directory = getenv("TMPDIR");
    int length;

    if (directory == NULL || directory[0] == '\0')
        directory = "/tmp";
    length = snprintf(path, capacity, "%s/libmpq-fuzz-%s.XXXXXX", directory, suffix);
    return length < 0 || (size_t)length >= capacity ? -1 : 0;
}

static int
load_image(const char *path, uint8_t *image, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;

    if (file == NULL)
        return -1;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) <= 0 ||
        length > LIBMPQ_FUZZ_PATCH_CHAIN_MAX_IMAGE || fseek(file, 0, SEEK_SET) != 0 ||
        fread(image, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        return -1;
    }
    *size = (size_t)length;
    return fclose(file) == 0 ? 0 : -1;
}

static int
load_mutation_range(const char *path, size_t image_size, size_t index)
{
    mpq_archive_s *archive = NULL;
    libmpq__off_t archive_offset;
    libmpq__off_t file_offset;
    libmpq__off_t packed_size;
    uint32_t number;
    int result = -1;

    if (libmpq__archive_open(&archive, path, -1) != 0 || archive == NULL)
        return -1;
    if (libmpq__archive_offset(archive, &archive_offset) != 0 ||
        libmpq__file_number(archive, "overview.txt", &number) != 0 ||
        libmpq__file_offset(archive, number, &file_offset) != 0 ||
        libmpq__file_size_packed(archive, number, &packed_size) != 0 || archive_offset < 0 ||
        file_offset < 0 || packed_size < 2 ||
        (uint64_t)archive_offset + (uint64_t)file_offset + (uint64_t)packed_size > image_size)
        goto done;
    mutation_starts[index] = (size_t)(archive_offset + file_offset + packed_size / 2);
    mutation_lengths[index] = (size_t)(packed_size - packed_size / 2);
    result = 0;

done:
    (void)libmpq__archive_close(archive);
    return result;
}

static int
create_copy_layer(void)
{
    static const uint8_t overview[] = "Synthetic MPQ v4 overview.\n";
    mpq_patch_s *patch = NULL;
    int32_t result;

    unlink(copy_path);
    result = libmpq__patch_begin(&patch, base_paths[3], copy_path);
    if (result != 0 || patch == NULL)
        return -1;
    result =
        libmpq__patch_replace_data(patch, "overview.txt", overview, sizeof(overview) - 1U, NULL);
    if (result != 0) {
        (void)libmpq__patch_abort(patch);
        return -1;
    }
    return libmpq__patch_finish(patch) == 0 ? 0 : -1;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    size_t i;

    (void)argc;
    (void)argv;
    if (temporary_name(mutation_path, sizeof(mutation_path), "patch-chain") != 0 ||
        temporary_name(copy_path, sizeof(copy_path), "copy-layer") != 0)
        exit(EXIT_FAILURE);
    mutation_fd = mkstemp(mutation_path);
    if (mutation_fd < 0 || atexit(cleanup_paths) != 0)
        exit(EXIT_FAILURE);
    {
        int copy_fd = mkstemp(copy_path);

        if (copy_fd < 0 || close(copy_fd) != 0 || create_copy_layer() != 0)
            exit(EXIT_FAILURE);
    }
    for (i = 0; i < 5; i++)
        if (load_image(layer_paths[i], layer_images[i], &layer_sizes[i]) != 0 ||
            load_mutation_range(layer_paths[i], layer_sizes[i], i) != 0)
            exit(EXIT_FAILURE);
    if (load_image(copy_path, layer_images[5], &layer_sizes[5]) != 0 ||
        load_mutation_range(copy_path, layer_sizes[5], 5) != 0)
        exit(EXIT_FAILURE);
    return 0;
}

static int
write_mutation(const uint8_t *data, size_t size, size_t image_index)
{
    uint8_t image[LIBMPQ_FUZZ_PATCH_CHAIN_MAX_IMAGE];
    size_t image_size = layer_sizes[image_index];
    size_t edits = data[1] & 3U;
    size_t i;

    if (size < 3)
        edits = 0;
    else if (edits > (size - 3U) / 3U)
        edits = (size - 3U) / 3U;
    memcpy(image, layer_images[image_index], image_size);
    for (i = 0; i < edits; i++) {
        size_t offset = mutation_starts[image_index] +
                        (((size_t)data[3U + i * 3U] | ((size_t)data[4U + i * 3U] << 8)) %
                         mutation_lengths[image_index]);

        image[offset] ^= data[5U + i * 3U];
    }
    if ((data[1] & 0x80U) != 0U)
        image_size = size < 3 ? 0 : data[2] % image_size;
    if (ftruncate(mutation_fd, 0) != 0 || lseek(mutation_fd, 0, SEEK_SET) < 0)
        return -1;
    for (i = 0; i < image_size;) {
        ssize_t written = write(mutation_fd, image + i, image_size - i);

        if (written <= 0)
            return -1;
        i += (size_t)written;
    }
    return 0;
}

static const char *
selected_name(uint32_t version, uint32_t layers, uint32_t choice)
{
    if (choice == 0)
        return "overview.txt";
    if (choice == 1)
        return version < 2 ? "patch-only.txt" : "folder/reference.bin";
    if (choice == 2) {
        if (version == 0 && layers == 2)
            return "bzip2.txt";
        if (version < 2)
            return "pkware.txt";
        return version == 2 ? "zero.bin" : "remove.txt";
    }
    return "missing-member.bin";
}

static void
expected_bytes(
    uint32_t version, uint32_t layers, uint32_t choice, int copy, const uint8_t **expected,
    size_t *size
)
{
    static const uint8_t *overview[] = { (const uint8_t *)"Patch layer one\n",
                                         (const uint8_t *)"Version two patch\n",
                                         (const uint8_t *)"Version three patch\n",
                                         (const uint8_t *)"Version four patch\n" };
    static const uint8_t added[] = "Patch-only member\n";
    static const uint8_t reference[32] = { 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B',
                                           'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B',
                                           'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B', 'B' };

    *expected = NULL;
    *size = 0;
    if (choice == 0) {
        *expected = copy                          ? (const uint8_t *)"Synthetic MPQ v4 overview.\n"
                    : version == 0 && layers == 2 ? (const uint8_t *)"Patch layer two\n"
                                                  : overview[version];
        *size = strlen((const char *)*expected);
    } else if (choice == 1) {
        *expected = version < 2 ? added : reference;
        *size = version < 2 ? sizeof(added) - 1U : sizeof(reference);
    }
}

static int
read_stream(mpq_stream_s *stream, uint8_t output[LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT], size_t *size)
{
    libmpq__off_t length;
    libmpq__off_t transferred;
    libmpq__off_t first;

    if (libmpq__stream_size(stream, &length) != 0 || length < 0 ||
        length > LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT)
        return -1;
    first = length / 2;
    if (libmpq__stream_read(stream, output, first, &transferred) != 0 || transferred != first)
        return -1;
    if (libmpq__stream_read(stream, output + first, length - first, &transferred) != 0 ||
        transferred != length - first)
        return -1;
    *size = (size_t)length;
    return 0;
}

static int
bounded_archive(mpq_archive_s *archive)
{
    uint32_t files;
    uint32_t number;

    if (libmpq__archive_files(archive, &files) != 0 || files > 64U)
        return 0;
    for (number = 0; number < files; number++) {
        libmpq__off_t length;

        if (libmpq__file_size_unpacked(archive, number, &length) != 0 || length < 0 ||
            length > LIBMPQ_FUZZ_PATCH_CHAIN_MAX_IMAGE)
            return 0;
    }
    return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mpq_archive_s *base = NULL;
    mpq_archive_s *patches[2] = { NULL, NULL };
    mpq_archive_s *view = NULL;
    mpq_stream_s *direct = NULL;
    mpq_stream_s *via_view = NULL;
    const char *paths[2];
    const char *prefixes[2] = { "", "" };
    const char *name;
    const uint8_t *expected;
    uint8_t direct_bytes[LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT] = { 0 };
    uint8_t view_bytes[LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT] = { 0 };
    size_t direct_size = 0;
    size_t view_size = 0;
    size_t expected_size;
    uint32_t version;
    uint32_t choice;
    uint32_t count;
    uint32_t mutate_layer;
    uint32_t i;
    int copy;
    int pristine;
    int32_t view_result;
    int32_t direct_result;

    if (size < 2 || size > LIBMPQ_FUZZ_PATCH_CHAIN_MAX_INPUT)
        return 0;
    version = data[0] & 3U;
    copy = (data[0] & 8U) != 0U;
    if (copy)
        version = 3;
    count = version == 0 && (data[0] & 4U) != 0U ? 2U : 1U;
    choice = copy ? 0U : (data[0] >> 4) & 3U;
    name = selected_name(version, count, choice);
    expected_bytes(version, count, choice, copy, &expected, &expected_size);
    paths[0] = copy ? copy_path : layer_paths[version];
    paths[1] = layer_paths[4];
    pristine = (data[1] & 0x83U) == 0U;
    mutate_layer = count == 2 && size > 2 && (data[2] & 1U) != 0U ? 1U : 0U;
    if (!pristine) {
        size_t index = mutate_layer == 1 ? 4U : copy ? 5U : version;

        if (write_mutation(data, size, index) != 0)
            return 0;
        paths[mutate_layer] = mutation_path;
    }
    if (libmpq__archive_open(&base, base_paths[version], -1) != 0 || base == NULL)
        abort();
    for (i = 0; i < count; i++) {
        int32_t result = libmpq__archive_open(&patches[i], paths[i], -1);

        if (result != 0) {
            if (pristine || patches[i] != NULL)
                abort();
            goto cleanup;
        }
        if (patches[i] == NULL)
            abort();
        if (!bounded_archive(patches[i])) {
            if (pristine)
                abort();
            goto cleanup;
        }
    }
    view_result = libmpq__archive_open_patch(
        &view, base, patches, (data[0] & 0x80U) != 0U ? prefixes : NULL, count
    );
    if ((data[1] & 0x10U) != 0U)
        direct_result = libmpq__stream_open_patch_identity(
            base, patches, (data[0] & 0x80U) != 0U ? prefixes : NULL, count, name, 0, 0, &direct
        );
    else
        direct_result = libmpq__stream_open_patch(
            base, patches, (data[0] & 0x80U) != 0U ? prefixes : NULL, count, name, &direct
        );
    if ((view_result == 0) != (view != NULL) || (direct_result == 0) != (direct != NULL))
        abort();
    if (view != NULL) {
        uint32_t number;
        int32_t lookup = libmpq__file_number(view, name, &number);

        if (lookup == 0) {
            int32_t result = libmpq__stream_open_name(view, name, &via_view);

            if (result != 0 || via_view == NULL)
                abort();
        } else if (lookup != LIBMPQ_ERROR_EXIST)
            abort();
    }
    if (pristine &&
        (view_result != 0 || (expected == NULL ? direct_result == 0 : direct_result != 0) ||
         (expected != NULL && via_view == NULL) || (expected == NULL && via_view != NULL)))
        abort();
    for (i = 0; i < count; i++) {
        if (libmpq__archive_close(patches[i]) != 0)
            abort();
        patches[i] = NULL;
    }
    if (libmpq__archive_close(base) != 0)
        abort();
    base = NULL;
    if (view != NULL) {
        if (libmpq__archive_close(view) != 0)
            abort();
        view = NULL;
    }
    if (direct != NULL && read_stream(direct, direct_bytes, &direct_size) != 0) {
        if (pristine)
            abort();
        direct_size = LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT + 1U;
    }
    if (via_view != NULL && read_stream(via_view, view_bytes, &view_size) != 0) {
        if (pristine)
            abort();
        view_size = LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT + 1U;
    }
    if (direct != NULL && via_view != NULL && direct_size <= LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT &&
        view_size <= LIBMPQ_FUZZ_PATCH_CHAIN_MAX_OUTPUT &&
        (direct_size != view_size || memcmp(direct_bytes, view_bytes, direct_size) != 0))
        abort();
    if (pristine && expected != NULL &&
        (direct_size != expected_size || view_size != expected_size ||
         memcmp(direct_bytes, expected, expected_size) != 0 ||
         memcmp(view_bytes, expected, expected_size) != 0))
        abort();

cleanup:
    if (direct != NULL)
        (void)libmpq__stream_close(direct);
    if (via_view != NULL)
        (void)libmpq__stream_close(via_view);
    if (view != NULL)
        (void)libmpq__archive_close(view);
    for (i = 0; i < count; i++)
        if (patches[i] != NULL)
            (void)libmpq__archive_close(patches[i]);
    if (base != NULL)
        (void)libmpq__archive_close(base);
    return 0;
}
