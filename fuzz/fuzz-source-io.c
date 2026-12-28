/*
 *  fuzz-source-io.c -- Fuzz public custom source operations.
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

#include <libmpq/mpq.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMAGE_LIMIT 65536U
#define OUTPUT_LIMIT 8192U
#define FRAME_LIMIT 64U
#define FIXTURE_COUNT 9U

static const char *fixture_paths[FIXTURE_COUNT] = {
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v1-features.mpq",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v2-features.mpq",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v3-features.mpq",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v4-features.mpq",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v1-features.mpqe",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v2-features.mpqe",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v3-features.mpqe",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v4-features.mpqe",
    LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v1-features.w3x"
};
static const char *patch_paths[4] = { LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v1-features-patch.mpq",
                                      LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v2-features-patch.mpq",
                                      LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v3-features-patch.mpq",
                                      LIBMPQ_FUZZ_FIXTURE_DIR "/mpq-v4-features-patch.mpq" };
static const uint8_t auth_code[] = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
static uint8_t fixture_bytes[FIXTURE_COUNT][IMAGE_LIMIT];
static uint8_t patch_bytes[4][IMAGE_LIMIT];
static size_t fixture_sizes[FIXTURE_COUNT];
static size_t patch_sizes[4];

/* A negative callback result is required for every incomplete read. */
typedef struct
{
    const uint8_t *bytes;
    size_t size;
    size_t advertised;
    uint32_t calls;
    uint32_t faults;
    uint32_t trigger_call;
    uint8_t kind;
    uint8_t trigger;
    uint8_t region;
    uint8_t once;
} source_context_s;

static unsigned long long executions;
static unsigned long long opens;
static unsigned long long complete_reads;
static unsigned long long partial_reads;
static unsigned long long exact_comparisons;
static unsigned long long checksum_comparisons;
static unsigned long long integrity_checks;
static unsigned long long callbacks;
static unsigned long long selected[7];
static unsigned long long reached[7];
static unsigned long long errors;
static unsigned long long attributed_errors;
static unsigned long long position_checks;
static unsigned long long invalid_seek_checks;
static unsigned long long output_checks;
static unsigned long long recovery_attempts;
static unsigned long long recoveries;
static unsigned long long failed_prefixes;
static unsigned long long zero_reads;
static unsigned long long eof_reads;

typedef struct
{
    uint32_t base_faults;
    uint32_t patch_faults;
} fault_mark_s;

static void
print_stats(void)
{
    size_t i;

    if (getenv("LIBMPQ_FUZZ_STATS") == NULL)
        return;
    fprintf(
        stderr,
        "source-io executions=%llu opens=%llu complete_reads=%llu partial_reads=%llu "
        "exact_comparisons=%llu checksum_comparisons=%llu integrity_checks=%llu "
        "callbacks=%llu errors=%llu attributed_errors=%llu\n",
        executions, opens, complete_reads, partial_reads, exact_comparisons, checksum_comparisons,
        integrity_checks, callbacks, errors, attributed_errors
    );
    fprintf(
        stderr,
        "source-io position_checks=%llu invalid_seek_checks=%llu output_checks=%llu "
        "recovery_attempts=%llu recoveries=%llu failed_prefixes=%llu zero_reads=%llu "
        "eof_reads=%llu\n",
        position_checks, invalid_seek_checks, output_checks, recovery_attempts, recoveries,
        failed_prefixes, zero_reads, eof_reads
    );
    for (i = 0; i < 7; i++)
        fprintf(
            stderr, "source-io fault=%zu selected=%llu reached=%llu\n", i, selected[i], reached[i]
        );
}

static void
require(int condition)
{
    if (!condition)
        abort();
}

static fault_mark_s
mark_faults(const source_context_s *base, const source_context_s *patch)
{
    fault_mark_s mark = { base != NULL ? base->faults : 0U, patch != NULL ? patch->faults : 0U };

    return mark;
}

static void
check_failure(
    int32_t result, fault_mark_s mark, const source_context_s *base, const source_context_s *patch
)
{
    require(result < 0);
    require(
        (base != NULL && base->faults > mark.base_faults) ||
        (patch != NULL && patch->faults > mark.patch_faults)
    );
    attributed_errors++;
    errors++;
}

static int
load_image(const char *path, uint8_t *bytes, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;

    if (file == NULL)
        return -1;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 || length > IMAGE_LIMIT ||
        fseek(file, 0, SEEK_SET) != 0 || fread(bytes, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        return -1;
    }
    *size = (size_t)length;
    return fclose(file) == 0 ? 0 : -1;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    size_t i;

    (void)argc;
    (void)argv;
    for (i = 0; i < FIXTURE_COUNT; i++)
        if (load_image(fixture_paths[i], fixture_bytes[i], &fixture_sizes[i]) != 0)
            exit(EXIT_FAILURE);
    for (i = 0; i < 4; i++)
        if (load_image(patch_paths[i], patch_bytes[i], &patch_sizes[i]) != 0)
            exit(EXIT_FAILURE);
    if (atexit(print_stats) != 0)
        exit(EXIT_FAILURE);
    return 0;
}

static int
fault_due(const source_context_s *source, libmpq__off_t offset, size_t size)
{
    if (source->kind == 0 || source->kind >= 7 || (source->once && source->faults != 0))
        return 0;
    if (source->kind == 4 && source->calls <= source->trigger)
        return 0;
    if (source->kind == 5 &&
        (offset < source->region * 512U || offset >= (source->region + 1U) * 512U))
        return 0;
    if (source->kind == 6 && ((uint64_t)offset < source->size / 2U || size == 0))
        return 0;
    if (source->kind < 4 &&
        source->calls != (source->trigger_call != 0 ? source->trigger_call : source->trigger) + 1U)
        return 0;
    return 1;
}

static int32_t
source_read(void *context, libmpq__off_t offset, uint8_t *buffer, size_t size)
{
    source_context_s *source = context;
    size_t position;
    size_t available;

    source->calls++;
    callbacks++;
    if (offset < 0 || (uint64_t)offset > source->advertised ||
        size > source->advertised - (size_t)offset)
        return LIBMPQ_ERROR_READ;
    position = (size_t)offset;
    if (fault_due(source, offset, size)) {
        source->faults++;
        if (source->kind < 7)
            reached[source->kind]++;
        if (source->kind == 1 && size > 1)
            memset(buffer, 0, size / 2U);
        return source->kind == 3 ? LIBMPQ_ERROR_SEEK : LIBMPQ_ERROR_READ;
    }
    available = position < source->size ? source->size - position : 0;
    if (available > size)
        available = size;
    if (available != 0)
        memcpy(buffer, source->bytes + position, available);
    if (size > available)
        memset(buffer + available, 0, size - available);
    return 0;
}

static int32_t
open_source(mpq_archive_s **archive, source_context_s *source, int mpqe, int scan)
{
    fault_mark_s mark = mark_faults(source, NULL);
    int32_t result;

    *archive = (mpq_archive_s *)(uintptr_t)1;
    if (mpqe)
        result = libmpq__archive_open_mpqe_io(
            archive, source, source_read, (libmpq__off_t)source->advertised, scan ? -1 : 0,
            auth_code, sizeof(auth_code) - 1U, NULL
        );
    else
        result = libmpq__archive_open_io(
            archive, source, source_read, (libmpq__off_t)source->advertised, scan ? -1 : 0, NULL
        );
    if (result != 0) {
        require(*archive == NULL);
        check_failure(result, mark, source, NULL);
    } else {
        opens++;
        require(*archive != NULL);
        require(*archive != (mpq_archive_s *)(uintptr_t)1);
    }
    return result;
}

static void
expected_overview(unsigned version, const uint8_t **bytes, size_t *size)
{
    static const char sentence[] = "This regression archive was created with libmpq.\n";
    static uint8_t repeated[8U * (sizeof(sentence) - 1U)];
    size_t i;

    for (i = 0; i < 8; i++)
        memcpy(repeated + i * (sizeof(sentence) - 1U), sentence, sizeof(sentence) - 1U);
    *bytes = version == 3 ? (const uint8_t *)"Synthetic MPQ v4 overview.\n" : repeated;
    *size = version == 3 ? 27U : sizeof(repeated);
}

static uint32_t
expected_crc32(const uint8_t *buffer, size_t size)
{
    uint32_t value = UINT32_MAX;
    size_t i;
    unsigned bit;

    for (i = 0; i < size; i++) {
        value ^= buffer[i];
        for (bit = 0; bit < 8; bit++)
            value = (value >> 1) ^ ((value & 1U) != 0 ? UINT32_C(0xedb88320) : 0U);
    }
    return ~value;
}

static const char *
expected_member(unsigned version, uint8_t mode, const uint8_t **bytes, size_t *size, uint32_t *crc)
{
    static const char zlib_sentence[] =
        "This text uses zlib compression and decompression as a masked MPQ COMPRESS stage.\n";
    static const char encrypted_sentence[] =
        "This text uses zlib COMPRESS followed by MPQ sector encryption. "
        "The encrypted sector offset table uses the preceding key.\n";
    static uint8_t zlib_repeated[32U * (sizeof(zlib_sentence) - 1U)];
    static uint8_t encrypted_repeated[48U * (sizeof(encrypted_sentence) - 1U)];
    size_t i;

    if (version != 3 && (mode & 0x30U) == 0x10U) {
        for (i = 0; i < 32; i++)
            memcpy(
                zlib_repeated + i * (sizeof(zlib_sentence) - 1U), zlib_sentence,
                sizeof(zlib_sentence) - 1U
            );
        *bytes = zlib_repeated;
        *size = sizeof(zlib_repeated);
        *crc = UINT32_C(0xea5fc117);
        return "zlib.txt";
    }
    if (version != 3 && (mode & 0x30U) == 0x20U) {
        for (i = 0; i < 48; i++)
            memcpy(
                encrypted_repeated + i * (sizeof(encrypted_sentence) - 1U), encrypted_sentence,
                sizeof(encrypted_sentence) - 1U
            );
        *bytes = encrypted_repeated;
        *size = sizeof(encrypted_repeated);
        *crc = UINT32_C(0xfbef4a69);
        return "encrypted-compress.txt";
    }
    expected_overview(version, bytes, size);
    *crc = version == 3 ? 0U : UINT32_C(0xf71965ba);
    return "overview.txt";
}

static void
check_buffer(
    const uint8_t *buffer, size_t capacity, libmpq__off_t transferred, const uint8_t *expected,
    size_t expected_size, int32_t result
)
{
    size_t i;

    require(buffer[-1] == 0xa5U);
    require(buffer[capacity] == 0xa5U);
    require(buffer[OUTPUT_LIMIT] == 0xa5U);
    require(transferred >= 0 && (uint64_t)transferred <= capacity);
    output_checks++;
    if (transferred > 0) {
        require(expected != NULL);
        require((size_t)transferred <= expected_size);
        require(memcmp(buffer, expected, (size_t)transferred) == 0);
        exact_comparisons++;
    }
    if (result == 0) {
        require((size_t)transferred == (capacity < expected_size ? capacity : expected_size));
        for (i = (size_t)transferred; i < OUTPUT_LIMIT; i++)
            require(buffer[i] == 0xa5U);
        if (capacity == 0 || expected_size == 0)
            return;
        if (capacity >= expected_size)
            complete_reads++;
        else
            partial_reads++;
    }
}

static libmpq__off_t
stream_position(mpq_stream_s *stream)
{
    libmpq__off_t position = INT64_MAX;

    require(libmpq__stream_tell(stream, &position) == 0);
    position_checks++;
    return position;
}

static int32_t
read_stream(
    mpq_stream_s *stream, source_context_s *base, source_context_s *patch, const uint8_t *expected,
    size_t expected_size, size_t requested, libmpq__off_t *transferred
)
{
    uint8_t storage[OUTPUT_LIMIT + 2U];
    uint8_t *output = storage + 1U;
    libmpq__off_t before = stream_position(stream);
    fault_mark_s mark = mark_faults(base, patch);
    int32_t result;

    require(before >= 0 && (uint64_t)before <= expected_size);
    require(requested <= OUTPUT_LIMIT);
    memset(storage, 0xa5, sizeof(storage));
    *transferred = INT64_MAX;
    result = libmpq__stream_read(stream, output, (libmpq__off_t)requested, transferred);
    require(*transferred >= 0 && (uint64_t)*transferred <= requested);
    require(stream_position(stream) == before + *transferred);
    check_buffer(
        output, requested, *transferred, expected + (size_t)before, expected_size - (size_t)before,
        result
    );
    if (result != 0) {
        size_t i;

        for (i = (size_t)*transferred; i < OUTPUT_LIMIT; i++)
            require(output[i] == 0xa5U);
        if (*transferred > 0)
            failed_prefixes++;
        check_failure(result, mark, base, patch);
    } else if (requested == 0)
        zero_reads++;
    else if ((size_t)before == expected_size)
        eof_reads++;
    return result;
}

static void
check_seek(mpq_stream_s *stream, libmpq__off_t offset, int32_t origin, libmpq__off_t expected)
{
    libmpq__off_t before = stream_position(stream);
    int32_t result = libmpq__stream_seek(stream, offset, origin);

    if (expected < 0) {
        require(result == LIBMPQ_ERROR_SEEK);
        require(stream_position(stream) == before);
        invalid_seek_checks++;
    } else {
        require(result == 0);
        require(stream_position(stream) == expected);
    }
}

/* Exercise source clones and independent stream ownership. */
static void
read_member(
    mpq_archive_s *archive, source_context_s *source, unsigned version, uint8_t mode,
    uint8_t options
)
{
    const uint8_t *expected;
    size_t expected_size;
    uint32_t number = UINT32_MAX;
    libmpq__off_t length;
    libmpq__off_t transferred;
    uint32_t mismatches = UINT32_MAX;
    uint32_t expected_crc;
    const char *name;
    uint8_t storage[OUTPUT_LIMIT + 2U];
    uint8_t *output = storage + 1U;
    mpq_stream_s *stream;
    mpq_archive_s *clone;
    fault_mark_s mark;
    int32_t result;

    name = expected_member(version, mode, &expected, &expected_size, &expected_crc);
    mark = mark_faults(source, NULL);
    result = libmpq__file_number(archive, name, &number);
    if (result != 0) {
        require(number == 0);
        check_failure(result, mark, source, NULL);
        return;
    }
    result = libmpq__file_size_unpacked(archive, number, &length);
    require(result == 0);
    require(length == (libmpq__off_t)expected_size);
    if ((mode & 1U) == 0) {
        memset(storage, 0xa5, sizeof(storage));
        transferred = 0;
        mark = mark_faults(source, NULL);
        result =
            libmpq__file_read(archive, number, output, (libmpq__off_t)expected_size, &transferred);
        check_buffer(output, expected_size, transferred, expected, expected_size, result);
        if (result != 0)
            check_failure(result, mark, source, NULL);
        if (result == 0 && expected_crc != 0) {
            require(expected_crc32(output, expected_size) == expected_crc);
            checksum_comparisons++;
        }
        if (result == 0 && version != 3) {
            mark = mark_faults(source, NULL);
            mismatches = UINT32_MAX;
            result = libmpq__file_verify(
                archive, number, LIBMPQ_VERIFY_FILE_CRC32 | LIBMPQ_VERIFY_FILE_MD5, &mismatches
            );
            if (result == 0) {
                require(mismatches == 0);
                integrity_checks++;
            } else {
                require(mismatches == 0);
                check_failure(result, mark, source, NULL);
            }
        }
    }
    clone = (mpq_archive_s *)(uintptr_t)1;
    mark = mark_faults(source, NULL);
    result = libmpq__archive_clone(&clone, archive);
    if (result != 0) {
        require(clone == NULL);
        check_failure(result, mark, source, NULL);
        return;
    }
    require(clone != NULL);
    require(clone != (mpq_archive_s *)(uintptr_t)1);
    stream = (mpq_stream_s *)(uintptr_t)1;
    mark = mark_faults(source, NULL);
    result = libmpq__stream_open_name(clone, name, &stream);
    if (result != 0) {
        require(stream == NULL);
        check_failure(result, mark, source, NULL);
        require(libmpq__archive_close(clone) == 0);
        return;
    }
    require(stream != NULL);
    require(stream != (mpq_stream_s *)(uintptr_t)1);
    require(libmpq__archive_close(clone) == 0);
    if ((options & 2U) != 0 && source->kind == 0) {
        uint32_t earlier = source->faults;

        source->kind = 2;
        source->trigger_call = source->calls;
        source->once = 1;
        selected[2]++;
        result =
            read_stream(stream, source, NULL, expected, expected_size, expected_size, &transferred);
        require(result < 0 && source->faults > earlier);
        source->kind = 0;
        source->trigger_call = 0;
        recovery_attempts++;
        result = read_stream(
            stream, source, NULL, expected, expected_size,
            expected_size - (size_t)stream_position(stream), &transferred
        );
        require(result == 0);
        recoveries++;
    } else {
        size_t requested = (options & 4U) != 0 && expected_size > 4096U ? 4128U : expected_size;

        result =
            read_stream(stream, source, NULL, expected, expected_size, requested, &transferred);
        if (result == 0 && requested < expected_size)
            result = read_stream(
                stream, source, NULL, expected, expected_size, expected_size - requested,
                &transferred
            );
    }
    if (result == 0) {
        require(stream_position(stream) == (libmpq__off_t)expected_size);
        require(read_stream(stream, source, NULL, expected, expected_size, 17U, &transferred) == 0);
        require(transferred == 0);
        require(read_stream(stream, source, NULL, expected, expected_size, 0U, &transferred) == 0);
        require(transferred == 0);
        require(read_stream(stream, source, NULL, expected, expected_size, 17U, &transferred) == 0);
        require(transferred == 0);
        check_seek(stream, 0, LIBMPQ_SEEK_SET, 0);
        check_seek(stream, 1, LIBMPQ_SEEK_CUR, 1);
        check_seek(stream, -1, LIBMPQ_SEEK_END, (libmpq__off_t)expected_size - 1);
        check_seek(stream, -1, LIBMPQ_SEEK_SET, -1);
        check_seek(stream, (libmpq__off_t)expected_size + 1, LIBMPQ_SEEK_SET, -1);
        check_seek(stream, INT64_MAX, LIBMPQ_SEEK_CUR, -1);
        check_seek(stream, INT64_MIN, LIBMPQ_SEEK_CUR, -1);
        check_seek(stream, 1, LIBMPQ_SEEK_END, -1);
        check_seek(stream, 0, 99, -1);
        if ((mode & 2U) != 0) {
            size_t middle = expected_size / 2U;

            check_seek(stream, (libmpq__off_t)middle, LIBMPQ_SEEK_SET, (libmpq__off_t)middle);
            require(
                read_stream(stream, source, NULL, expected, expected_size, 0U, &transferred) == 0
            );
            require(transferred == 0);
            result = read_stream(stream, source, NULL, expected, expected_size, 17U, &transferred);
            if (result == 0)
                (void)read_stream(
                    stream, source, NULL, expected, expected_size,
                    expected_size - middle - (size_t)transferred, &transferred
                );
        }
    }
    require(libmpq__stream_close(stream) == 0);
}

static void
read_patch(
    mpq_archive_s *base, source_context_s *base_source, source_context_s *patch_source,
    unsigned version, uint8_t mode
)
{
    static const char *results[4] = { "Patch layer one\n", "Version two patch\n",
                                      "Version three patch\n", "Version four patch\n" };
    mpq_archive_s *patch = NULL;
    mpq_archive_s *view;
    mpq_stream_s *stream;
    libmpq__off_t transferred = 0;
    uint32_t number = UINT32_MAX;
    uint8_t storage[OUTPUT_LIMIT + 2U];
    uint8_t *output = storage + 1U;
    const uint8_t *expected = (const uint8_t *)results[version];
    size_t expected_size = strlen(results[version]);
    fault_mark_s mark;
    int32_t result;

    if (open_source(&patch, patch_source, 0, 0) != 0)
        return;
    if ((mode & 1U) == 0) {
        view = (mpq_archive_s *)(uintptr_t)1;
        mark = mark_faults(base_source, patch_source);
        result = libmpq__archive_open_patch(&view, base, &patch, NULL, 1);
        if (result == 0) {
            require(view != NULL);
            require(view != (mpq_archive_s *)(uintptr_t)1);
            mark = mark_faults(base_source, patch_source);
            result = libmpq__file_number(view, "overview.txt", &number);
            if (result == 0) {
                memset(storage, 0xa5, sizeof(storage));
                transferred = 0;
                mark = mark_faults(base_source, patch_source);
                result = libmpq__file_read(view, number, output, OUTPUT_LIMIT, &transferred);
                check_buffer(output, OUTPUT_LIMIT, transferred, expected, expected_size, result);
                if (result != 0)
                    check_failure(result, mark, base_source, patch_source);
            } else
                check_failure(result, mark, base_source, patch_source);
            require(libmpq__archive_close(view) == 0);
        } else {
            require(view == NULL);
            check_failure(result, mark, base_source, patch_source);
        }
    }
    stream = (mpq_stream_s *)(uintptr_t)1;
    mark = mark_faults(base_source, patch_source);
    result = libmpq__stream_open_patch(base, &patch, NULL, 1, "overview.txt", &stream);
    if (result == 0) {
        require(stream != NULL);
        require(stream != (mpq_stream_s *)(uintptr_t)1);
        result = read_stream(
            stream, base_source, patch_source, expected, expected_size, OUTPUT_LIMIT, &transferred
        );
        if (result == 0) {
            check_seek(stream, 0, LIBMPQ_SEEK_SET, 0);
            result = read_stream(
                stream, base_source, patch_source, expected, expected_size, expected_size,
                &transferred
            );
            require(result == 0);
        }
        require(libmpq__stream_close(stream) == 0);
    } else {
        require(stream == NULL);
        check_failure(result, mark, base_source, patch_source);
    }
    if (patch_source->once && patch_source->faults != 0 && base_source->kind == 0) {
        patch_source->kind = 0;
        recovery_attempts++;
        stream = (mpq_stream_s *)(uintptr_t)1;
        require(libmpq__stream_open_patch(base, &patch, NULL, 1, "overview.txt", &stream) == 0);
        require(stream != NULL);
        require(stream != (mpq_stream_s *)(uintptr_t)1);
        require(
            read_stream(
                stream, base_source, patch_source, expected, expected_size, expected_size,
                &transferred
            ) == 0
        );
        require(libmpq__stream_close(stream) == 0);
        recoveries++;
    }
    require(libmpq__archive_close(patch) == 0);
}

/* Ordinary streams retain their own clones after the input archive closes. */
static void
read_orphan_streams(mpq_archive_s **archive, source_context_s *source, unsigned version)
{
    mpq_stream_s *first = NULL;
    mpq_stream_s *second = NULL;
    const uint8_t *expected;
    size_t expected_size;
    libmpq__off_t transferred;
    fault_mark_s mark;
    int32_t result;

    expected_overview(version, &expected, &expected_size);
    first = (mpq_stream_s *)(uintptr_t)1;
    mark = mark_faults(source, NULL);
    result = libmpq__stream_open_name(*archive, "overview.txt", &first);
    if (result != 0) {
        require(first == NULL);
        check_failure(result, mark, source, NULL);
        return;
    }
    require(first != NULL && first != (mpq_stream_s *)(uintptr_t)1);
    second = (mpq_stream_s *)(uintptr_t)1;
    mark = mark_faults(source, NULL);
    result = libmpq__stream_open_name(*archive, "overview.txt", &second);
    if (result != 0) {
        require(second == NULL);
        check_failure(result, mark, source, NULL);
    } else
        require(second != NULL && second != (mpq_stream_s *)(uintptr_t)1);
    require(libmpq__archive_close(*archive) == 0);
    *archive = NULL;
    (void)read_stream(first, source, NULL, expected, expected_size, OUTPUT_LIMIT, &transferred);
    if (second != NULL) {
        (void)read_stream(
            second, source, NULL, expected, expected_size, OUTPUT_LIMIT, &transferred
        );
        require(libmpq__stream_close(second) == 0);
    }
    require(libmpq__stream_close(first) == 0);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    source_context_s base = { 0 };
    source_context_s layer = { 0 };
    mpq_archive_s *archive = NULL;
    mpq_archive_s *independent = NULL;
    unsigned fixture;
    unsigned version;
    uint8_t mode;
    uint32_t opened_version;

    if (size < 8 || size > FRAME_LIMIT)
        return 0;
    executions++;
    fixture = data[0] % FIXTURE_COUNT;
    version = fixture < 4 ? fixture : fixture < 8 ? fixture - 4U : 0U;
    mode = data[1];
    base.bytes = fixture_bytes[fixture];
    base.size = fixture_sizes[fixture];
    base.advertised = base.size + ((data[6] & 1U) != 0 ? 128U : 0U);
    base.kind = data[2] % 7U;
    base.trigger = data[3] % 16U;
    base.region = data[4] % 16U;
    base.once = (data[5] & 1U) != 0;
    layer.bytes = patch_bytes[version];
    layer.size = patch_sizes[version];
    layer.advertised = layer.size;
    if ((data[7] & 1U) != 0) {
        layer.kind = base.kind;
        layer.trigger = base.trigger;
        layer.region = base.region;
        layer.once = base.once;
        base.kind = 0;
    }
    selected[base.kind != 0 ? base.kind : layer.kind]++;
    if (open_source(
            &archive, &base, fixture >= 4 && fixture < 8, fixture == 8 || (mode & 4U) != 0
        ) != 0)
        goto done;
    require(libmpq__archive_version(archive, &opened_version) == 0);
    require(opened_version == version + 1U);
    if ((mode & 8U) != 0 && fixture < 4)
        read_patch(archive, &base, &layer, version, mode);
    else if ((mode & 0x40U) != 0)
        read_orphan_streams(&archive, &base, version);
    else
        read_member(archive, &base, version, mode, data[7]);
    if (base.kind != 0 && base.faults != 0) {
        base.kind = 0;
        base.faults = 0;
        if (open_source(&independent, &base, fixture >= 4 && fixture < 8, fixture == 8) == 0) {
            read_member(independent, &base, version, 0, 0);
            require(libmpq__archive_close(independent) == 0);
        }
    }
    if (archive != NULL)
        require(libmpq__archive_close(archive) == 0);
done:
    return 0;
}
