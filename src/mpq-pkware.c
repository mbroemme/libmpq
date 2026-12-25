/*
 *  mpq-pkware.c -- PKWARE Data Compression Library implementation.
 *
 *  Copyright (c) 2003-2026 Maik Broemme <mbroemme@libmpq.org>
 *
 *  This source was adapted from the C++ version of pkware.cpp included
 *  in stormlib. The C++ version belongs to the following authors:
 *
 *  Ladislav Zezula <ladik@zezula.net>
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

#include "mpq-pkware.h"
#include <libmpq/mpq.h>

#include <stdlib.h>
#include <string.h>

/* Distance bit lengths used by the PKWARE explode distance decoder. */
static const uint8_t pkzip_dist_bits[] = {
    0x02, 0x04, 0x04, 0x05, 0x05, 0x05, 0x05, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06,
    0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08
};

/* Distance code lookup table used by the PKWARE explode decoder. */
static const uint8_t pkzip_dist_code[] = {
    0x03, 0x0D, 0x05, 0x19, 0x09, 0x11, 0x01, 0x3E, 0x1E, 0x2E, 0x0E, 0x36, 0x16, 0x26, 0x06, 0x3A,
    0x1A, 0x2A, 0x0A, 0x32, 0x12, 0x22, 0x42, 0x02, 0x7C, 0x3C, 0x5C, 0x1C, 0x6C, 0x2C, 0x4C, 0x0C,
    0x74, 0x34, 0x54, 0x14, 0x64, 0x24, 0x44, 0x04, 0x78, 0x38, 0x58, 0x18, 0x68, 0x28, 0x48, 0x08,
    0xF0, 0x70, 0xB0, 0x30, 0xD0, 0x50, 0x90, 0x10, 0xE0, 0x60, 0xA0, 0x20, 0xC0, 0x40, 0x80, 0x00
};

/* Extra bit counts for decoded copy lengths. */
static const uint8_t pkzip_clen_bits[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                           0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

/* Base values for decoded copy lengths. */
static const uint16_t pkzip_len_base[] = { 0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005,
                                           0x0006, 0x0007, 0x0008, 0x000A, 0x000E, 0x0016,
                                           0x0026, 0x0046, 0x0086, 0x0106 };

/* Bit lengths for the static copy-length Huffman table. */
static const uint8_t pkzip_slen_bits[] = { 0x03, 0x02, 0x03, 0x03, 0x04, 0x04, 0x04, 0x05,
                                           0x05, 0x05, 0x05, 0x06, 0x06, 0x06, 0x07, 0x07 };

/* Codes for the static copy-length Huffman table. */
static const uint8_t pkzip_len_code[] = { 0x05, 0x03, 0x01, 0x06, 0x0A, 0x02, 0x0C, 0x14,
                                          0x04, 0x18, 0x08, 0x30, 0x10, 0x20, 0x40, 0x00 };

/*
 * Append a low-bit-first PKWARE code to the output bitstream.
 * The caller provides a zeroed output buffer and a bit cursor, and this helper
 * sets only the bits represented by the requested code.
 */
static void
pkzip_put_bits(uint8_t *out, size_t *bit_pos, uint32_t value, unsigned bits)
{
    unsigned i;
    for (i = 0; i < bits; i++, (*bit_pos)++)
        if (value & (1u << i))
            out[*bit_pos >> 3] |= (uint8_t)(1u << (*bit_pos & 7));
}

/* Bit lengths for the ASCII literal table. */
static const uint8_t pkzip_bits_asc[] = {
    0x0B, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x08, 0x07, 0x0C, 0x0C, 0x07, 0x0C, 0x0C,
    0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0D, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
    0x04, 0x0A, 0x08, 0x0C, 0x0A, 0x0C, 0x0A, 0x08, 0x07, 0x07, 0x08, 0x09, 0x07, 0x06, 0x07, 0x08,
    0x07, 0x06, 0x07, 0x07, 0x07, 0x07, 0x08, 0x07, 0x07, 0x08, 0x08, 0x0C, 0x0B, 0x07, 0x09, 0x0B,
    0x0C, 0x06, 0x07, 0x06, 0x06, 0x05, 0x07, 0x08, 0x08, 0x06, 0x0B, 0x09, 0x06, 0x07, 0x06, 0x06,
    0x07, 0x0B, 0x06, 0x06, 0x06, 0x07, 0x09, 0x08, 0x09, 0x09, 0x0B, 0x08, 0x0B, 0x09, 0x0C, 0x08,
    0x0C, 0x05, 0x06, 0x06, 0x06, 0x05, 0x06, 0x06, 0x06, 0x05, 0x0B, 0x07, 0x05, 0x06, 0x05, 0x05,
    0x06, 0x0A, 0x05, 0x05, 0x05, 0x05, 0x08, 0x07, 0x08, 0x08, 0x0A, 0x0B, 0x0B, 0x0C, 0x0C, 0x0C,
    0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D,
    0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D,
    0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D,
    0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
    0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
    0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C,
    0x0D, 0x0C, 0x0D, 0x0D, 0x0D, 0x0C, 0x0D, 0x0D, 0x0D, 0x0C, 0x0D, 0x0D, 0x0D, 0x0D, 0x0C, 0x0D,
    0x0D, 0x0D, 0x0C, 0x0C, 0x0C, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D, 0x0D
};

/* Codes for the ASCII literal table. */
static const uint16_t pkzip_code_asc[] = {
    0x0490, 0x0FE0, 0x07E0, 0x0BE0, 0x03E0, 0x0DE0, 0x05E0, 0x09E0, 0x01E0, 0x00B8, 0x0062, 0x0EE0,
    0x06E0, 0x0022, 0x0AE0, 0x02E0, 0x0CE0, 0x04E0, 0x08E0, 0x00E0, 0x0F60, 0x0760, 0x0B60, 0x0360,
    0x0D60, 0x0560, 0x1240, 0x0960, 0x0160, 0x0E60, 0x0660, 0x0A60, 0x000F, 0x0250, 0x0038, 0x0260,
    0x0050, 0x0C60, 0x0390, 0x00D8, 0x0042, 0x0002, 0x0058, 0x01B0, 0x007C, 0x0029, 0x003C, 0x0098,
    0x005C, 0x0009, 0x001C, 0x006C, 0x002C, 0x004C, 0x0018, 0x000C, 0x0074, 0x00E8, 0x0068, 0x0460,
    0x0090, 0x0034, 0x00B0, 0x0710, 0x0860, 0x0031, 0x0054, 0x0011, 0x0021, 0x0017, 0x0014, 0x00A8,
    0x0028, 0x0001, 0x0310, 0x0130, 0x003E, 0x0064, 0x001E, 0x002E, 0x0024, 0x0510, 0x000E, 0x0036,
    0x0016, 0x0044, 0x0030, 0x00C8, 0x01D0, 0x00D0, 0x0110, 0x0048, 0x0610, 0x0150, 0x0060, 0x0088,
    0x0FA0, 0x0007, 0x0026, 0x0006, 0x003A, 0x001B, 0x001A, 0x002A, 0x000A, 0x000B, 0x0210, 0x0004,
    0x0013, 0x0032, 0x0003, 0x001D, 0x0012, 0x0190, 0x000D, 0x0015, 0x0005, 0x0019, 0x0008, 0x0078,
    0x00F0, 0x0070, 0x0290, 0x0410, 0x0010, 0x07A0, 0x0BA0, 0x03A0, 0x0240, 0x1C40, 0x0C40, 0x1440,
    0x0440, 0x1840, 0x0840, 0x1040, 0x0040, 0x1F80, 0x0F80, 0x1780, 0x0780, 0x1B80, 0x0B80, 0x1380,
    0x0380, 0x1D80, 0x0D80, 0x1580, 0x0580, 0x1980, 0x0980, 0x1180, 0x0180, 0x1E80, 0x0E80, 0x1680,
    0x0680, 0x1A80, 0x0A80, 0x1280, 0x0280, 0x1C80, 0x0C80, 0x1480, 0x0480, 0x1880, 0x0880, 0x1080,
    0x0080, 0x1F00, 0x0F00, 0x1700, 0x0700, 0x1B00, 0x0B00, 0x1300, 0x0DA0, 0x05A0, 0x09A0, 0x01A0,
    0x0EA0, 0x06A0, 0x0AA0, 0x02A0, 0x0CA0, 0x04A0, 0x08A0, 0x00A0, 0x0F20, 0x0720, 0x0B20, 0x0320,
    0x0D20, 0x0520, 0x0920, 0x0120, 0x0E20, 0x0620, 0x0A20, 0x0220, 0x0C20, 0x0420, 0x0820, 0x0020,
    0x0FC0, 0x07C0, 0x0BC0, 0x03C0, 0x0DC0, 0x05C0, 0x09C0, 0x01C0, 0x0EC0, 0x06C0, 0x0AC0, 0x02C0,
    0x0CC0, 0x04C0, 0x08C0, 0x00C0, 0x0F40, 0x0740, 0x0B40, 0x0340, 0x0300, 0x0D40, 0x1D00, 0x0D00,
    0x1500, 0x0540, 0x0500, 0x1900, 0x0900, 0x0940, 0x1100, 0x0100, 0x1E00, 0x0E00, 0x0140, 0x1600,
    0x0600, 0x1A00, 0x0E40, 0x0640, 0x0A40, 0x0A00, 0x1200, 0x0200, 0x1C00, 0x0C00, 0x1400, 0x0400,
    0x1800, 0x0800, 0x1000, 0x0000
};

/*
 * Consume bits from the PKWARE input accumulator.
 * It refills the eight-bit staging window through the configured callback and
 * returns a nonzero value when the compressed input ends prematurely.
 */
static int32_t
skip_bit(pkzip_cmp_s *mpq_pkzip, uint32_t bits)
{
    if (bits <= mpq_pkzip->extra_bits) {
        mpq_pkzip->extra_bits -= bits;
        mpq_pkzip->bit_buf >>= bits;
        return 0;
    }

    /* Refill the bit buffer from the input callback when the staging buffer is empty. */
    mpq_pkzip->bit_buf >>= mpq_pkzip->extra_bits;
    if (mpq_pkzip->in_pos == mpq_pkzip->in_bytes) {
        uint32_t in_size = sizeof(mpq_pkzip->in_buf);

        if ((mpq_pkzip->in_bytes =
                 mpq_pkzip->read_buf((char *)mpq_pkzip->in_buf, &in_size, mpq_pkzip->param)) == 0) {
            return 1;
        }
        mpq_pkzip->in_pos = 0;
    }

    mpq_pkzip->bit_buf |= (mpq_pkzip->in_buf[mpq_pkzip->in_pos++] << 8);
    ((pkzip_data_s *)mpq_pkzip->param)->input_consumed++;
    mpq_pkzip->bit_buf >>= (bits - mpq_pkzip->extra_bits);
    mpq_pkzip->extra_bits = (mpq_pkzip->extra_bits - bits) + 8;

    return 0;
}

/*
 * Build a decode lookup table from PKWARE canonical bit codes.
 * Each short code is expanded across all matching low-byte prefixes so the
 * decoder can resolve literals and lengths without walking a tree at runtime.
 */
static void
generate_tables_decode(int32_t count, uint8_t *bits, const uint8_t *code, uint8_t *buf2)
{

    /* Walk backwards because the original table order assigns higher codes first. */
    int32_t i;

    for (i = count - 1; i >= 0; i--) {

        /* Fill every lookup slot reachable by this code prefix. */
        uint32_t idx1 = code[i];
        uint32_t idx2 = 1 << bits[i];

        do {
            buf2[idx1] = (uint8_t)i;
            idx1 += idx2;
        } while (idx1 < 0x100);
    }
}

/*
 * Build the ASCII literal lookup tables used by the PKWARE decoder.
 * The static canonical tables are expanded into prefix tables that support
 * the variable-length ASCII mode used by DCL streams.
 */
static void
generate_tables_ascii(pkzip_cmp_s *mpq_pkzip)
{

    /* ASCII table cursor and bit expansion state. */
    const uint16_t *code_asc;
    uint32_t acc;
    uint32_t add;
    uint16_t count;

    /* Expand the static ASCII literal codes into the decoder lookup tables. */
    for (count = 0x0100; count != 0;) {
        count--;
        code_asc = &pkzip_code_asc[count];
        uint8_t *bits_asc = mpq_pkzip->bits_asc + count;
        uint8_t bits_tmp = *bits_asc;

        if (bits_tmp <= 8) {
            add = (1 << bits_tmp);
            acc = *code_asc;
            while (acc < 0x100) {
                mpq_pkzip->offs_2c34[acc] = (uint8_t)count;
                acc += add;
            }
        } else {
            if ((acc = (*code_asc & 0xFF)) != 0) {
                mpq_pkzip->offs_2c34[acc] = 0xFF;
                if (*code_asc & 0x3F) {
                    bits_tmp -= 4;
                    *bits_asc = bits_tmp;
                    add = (1 << bits_tmp);
                    acc = *code_asc >> 4;
                    do {
                        mpq_pkzip->offs_2d34[acc] = (uint8_t)count;
                        acc += add;
                    } while (acc < 0x100);
                } else {
                    bits_tmp -= 6;
                    *bits_asc = bits_tmp;
                    add = (1 << bits_tmp);
                    acc = *code_asc >> 6;
                    do {
                        mpq_pkzip->offs_2e34[acc] = (uint8_t)count;
                        acc += add;
                    } while (acc < 0x80);
                }
            } else {
                bits_tmp -= 8;
                *bits_asc = bits_tmp;
                add = (1 << bits_tmp);
                acc = *code_asc >> 8;
                do {
                    mpq_pkzip->offs_2eb4[acc] = (uint8_t)count;
                    acc += add;
                } while (acc < 0x100);
            }
        }
    }
}

/*
 * Decode one PKWARE literal or copy marker.
 * The low control bit distinguishes a length/distance match from a literal,
 * and the selected mode determines whether literals are binary or ASCII-coded.
 */
static uint32_t
decode_literal(pkzip_cmp_s *mpq_pkzip)
{
    uint32_t bits;
    uint32_t value;

    /* A set low bit marks a length code; an unset bit marks a literal code. */
    if (mpq_pkzip->bit_buf & 1) {
        if (skip_bit(mpq_pkzip, 1)) {
            return 0x306;
        }

        /* The next prefix selects a length-code table entry. */
        value = mpq_pkzip->pos2[(mpq_pkzip->bit_buf & 0xFF)];

        if (skip_bit(mpq_pkzip, mpq_pkzip->slen_bits[value])) {
            return 0x306;
        }

        if ((bits = mpq_pkzip->clen_bits[value]) != 0) {

            /* Decoded literal symbol and bit length for this table entry. */
            uint32_t val2 = mpq_pkzip->bit_buf & ((1 << bits) - 1);

            if (skip_bit(mpq_pkzip, bits)) {
                if ((value + val2) != 0x10E) {
                    return 0x306;
                }
            }

            value = mpq_pkzip->len_base[value] + val2;
        }

        return value + 0x100;
    }

    if (skip_bit(mpq_pkzip, 1)) {
        return 0x306;
    }

    /* Binary mode carries literal bytes directly after the control bit. */
    if (mpq_pkzip->cmp_type == LIBMPQ_PKZIP_CMP_BINARY) {
        value = mpq_pkzip->bit_buf & 0xFF;

        if (skip_bit(mpq_pkzip, 8)) {
            return 0x306;
        }

        return value;
    }

    /* ASCII mode resolves short prefixes through progressively wider tables. */
    if (mpq_pkzip->bit_buf & 0xFF) {
        value = mpq_pkzip->offs_2c34[mpq_pkzip->bit_buf & 0xFF];

        if (value == 0xFF) {
            if (mpq_pkzip->bit_buf & 0x3F) {
                if (skip_bit(mpq_pkzip, 4)) {
                    return 0x306;
                }

                value = mpq_pkzip->offs_2d34[mpq_pkzip->bit_buf & 0xFF];
            } else {
                if (skip_bit(mpq_pkzip, 6)) {
                    return 0x306;
                }

                value = mpq_pkzip->offs_2e34[mpq_pkzip->bit_buf & 0x7F];
            }
        }
    } else {

        /* Ensure eight bits are available before advancing the bit buffer. */
        if (skip_bit(mpq_pkzip, 8)) {
            return 0x306;
        }

        value = mpq_pkzip->offs_2eb4[mpq_pkzip->bit_buf & 0xFF];
    }

    return skip_bit(mpq_pkzip, mpq_pkzip->bits_asc[value]) ? 0x306 : value;
}

/*
 * Decode the backward distance for a PKWARE copy operation.
 * Two-byte matches use a fixed suffix width, while longer matches use the
 * dictionary-size-dependent distance width configured in the stream header.
 */
static uint32_t
decode_distance(pkzip_cmp_s *mpq_pkzip, uint32_t length)
{

    /* Distance prefix, extra bits and final byte distance. */
    uint32_t pos = mpq_pkzip->pos1[(mpq_pkzip->bit_buf & 0xFF)];

    uint32_t skip = mpq_pkzip->dist_bits[pos];

    if (skip_bit(mpq_pkzip, skip) == 1) {
        return 0;
    }

    /* Two-byte matches use a fixed two-bit distance suffix. */
    if (length == 2) {
        pos = (pos << 2) | (mpq_pkzip->bit_buf & 0x03);

        if (skip_bit(mpq_pkzip, 2) == 1) {
            return 0;
        }
    } else {
        pos = (pos << mpq_pkzip->dsize_bits) | (mpq_pkzip->bit_buf & mpq_pkzip->dsize_mask);

        if (skip_bit(mpq_pkzip, mpq_pkzip->dsize_bits) == 1) {
            return 0;
        }
    }

    return pos + 1;
}

/*
 * Supply compressed bytes to the PKWARE decoder callback.
 * The callback clamps each request to the remaining input and advances the
 * wrapper-owned cursor so the codec never reads beyond the MPQ block.
 */
static uint32_t
data_read_input(char *buf, uint32_t *size, void *param)
{

    /* Source state passed by the public decompression wrapper. */
    pkzip_data_s *info = (pkzip_data_s *)param;
    uint32_t max_avail;
    uint32_t to_read = *size;

    if (info->callback_error < 0)
        return 0;
    if (info->reader != NULL) {
        uint32_t total = 0;
        while (total < to_read) {
            size_t transferred = 0;
            int32_t status =
                info->reader(info->context, (uint8_t *)buf + total, to_read - total, &transferred);
            if (status != 0 || transferred > to_read - total) {
                info->callback_error = status < 0 ? status : LIBMPQ_ERROR_READ;
                return total;
            }
            if (transferred == 0)
                break;
            total += (uint32_t)transferred;
        }
        info->input_delivered += total;
        return total;
    }

    if (info->in_pos > info->in_bytes)
        return 0;
    max_avail = info->in_bytes - info->in_pos;
    if (to_read > max_avail) {
        to_read = max_avail;
    }
    if (to_read == 0 || info->in_buf == NULL)
        return 0;

    memcpy(buf, info->in_buf + info->in_pos, to_read);
    info->in_pos += to_read;

    return to_read;
}

/*
 * Receive expanded bytes from the PKWARE decoder callback.
 * Output is clamped to the caller's capacity and the accepted byte count is
 * recorded for the extraction wrapper after each decoder flush.
 */
static void
data_write_output(char *buf, uint32_t *size, void *param)
{

    /* Destination state passed by the public decompression wrapper. */
    pkzip_data_s *info = (pkzip_data_s *)param;
    uint32_t max_write;
    uint32_t to_write = *size;

    if (info->callback_error < 0 || to_write == 0)
        return;
    if (info->writer != NULL) {
        int32_t status;

        if (to_write > info->max_output - info->total_out) {
            info->callback_error = LIBMPQ_ERROR_UNPACK;
            return;
        }
        status = info->writer(info->context, (const uint8_t *)buf, to_write);
        if (status != 0) {
            info->callback_error = status < 0 ? status : LIBMPQ_ERROR_WRITE;
            return;
        }
        info->total_out += to_write;
        return;
    }

    if (info->out_pos > info->max_out)
        return;
    max_write = info->max_out - info->out_pos;
    if (to_write > max_write) {
        to_write = max_write;
    }

    memcpy(info->out_buf + info->out_pos, buf, to_write);
    info->out_pos += to_write;
    info->total_out += to_write;
}

/*
 * Expand one complete PKWARE stream using its configured callbacks.
 * The sliding 4 KiB window supplies LZ history while completed upper-half
 * data is flushed incrementally through the output callback.
 */
static uint32_t
expand(pkzip_cmp_s *mpq_pkzip)
{
    pkzip_data_s *info = (pkzip_data_s *)mpq_pkzip->param;
    uint32_t copy_bytes;
    uint32_t one_byte;
    uint32_t result;

    /* The lower half preserves history while the upper half is flushed to the caller. */
    mpq_pkzip->out_pos = 0x1000;

    while ((result = one_byte = decode_literal(mpq_pkzip)) < 0x305) {
        uint32_t token_bytes = one_byte >= 0x100 ? one_byte - 0xFE : 1;
        uint32_t pending = mpq_pkzip->out_pos - 0x1000;

        /* Count buffered bytes before accepting the next decoded token. */
        if (pending > info->max_output - info->total_out ||
            token_bytes > info->max_output - info->total_out - pending)
            return 0x306;

        /* Values above 0x100 are LZ matches; lower values are literal bytes. */
        if (one_byte >= 0x100) {
            uint8_t *source;
            uint8_t *target;

            /* Decoded match length and backward copy distance. */
            uint32_t copy_length = one_byte - 0xFE;
            uint32_t move_back;

            if ((move_back = decode_distance(mpq_pkzip, copy_length)) == 0) {
                result = 0x306;
                break;
            }

            /* Flush pending bytes before a match can cross the work buffer. */
            if (copy_length > sizeof(mpq_pkzip->out_buf) - mpq_pkzip->out_pos) {
                copy_bytes = mpq_pkzip->out_pos - 0x1000;
                mpq_pkzip->write_buf(
                    (char *)&mpq_pkzip->out_buf[0x1000], &copy_bytes, mpq_pkzip->param
                );
                if (info->callback_error < 0)
                    return 0x306;
                memmove(
                    mpq_pkzip->out_buf, &mpq_pkzip->out_buf[mpq_pkzip->out_pos - 0x1000], 0x1000
                );
                mpq_pkzip->out_pos = 0x1000;
            }

            /* Copy from the sliding history window, allowing overlapping matches. */
            target = &mpq_pkzip->out_buf[mpq_pkzip->out_pos];
            source = target - move_back;
            mpq_pkzip->out_pos += copy_length;

            while (copy_length-- > 0) {
                *target++ = *source++;
            }
        } else {
            mpq_pkzip->out_buf[mpq_pkzip->out_pos++] = (uint8_t)one_byte;
        }

        /* Flush half the window while retaining the other half as match history. */
        if (mpq_pkzip->out_pos >= 0x2000) {
            copy_bytes = 0x1000;
            mpq_pkzip->write_buf(
                (char *)&mpq_pkzip->out_buf[0x1000], &copy_bytes, mpq_pkzip->param
            );
            if (info->callback_error < 0)
                return 0x306;

            memmove(mpq_pkzip->out_buf, &mpq_pkzip->out_buf[0x1000], mpq_pkzip->out_pos - 0x1000);
            mpq_pkzip->out_pos -= 0x1000;
        }
    }

    copy_bytes = mpq_pkzip->out_pos - 0x1000;
    mpq_pkzip->write_buf((char *)&mpq_pkzip->out_buf[0x1000], &copy_bytes, mpq_pkzip->param);
    if (info->callback_error < 0)
        return 0x306;

    return result;
}

/* Bound match history and search work independently of the input size. */
#define PKZIP_DICTIONARY_SIZE 4096u
#define PKZIP_MATCH_MAX 516u
#define PKZIP_SEARCH_MAX 256u

/* Hash chains retain absolute positions in a circular dictionary. */
typedef struct
{
    uint32_t head[PKZIP_DICTIONARY_SIZE];
    uint32_t previous[PKZIP_DICTIONARY_SIZE];
} pkzip_match_s;

/* Hash a byte pair so two-byte matches remain discoverable. */
static uint32_t
pair_hash(const uint8_t *data)
{
    return ((uint32_t)data[0] * 251u + data[1]) & (PKZIP_DICTIONARY_SIZE - 1u);
}

/* Find the longest recent match, allowing copies to overlap their source. */
static uint32_t
find_match(
    const pkzip_match_s *history, const uint8_t *input, uint32_t size, uint32_t position,
    uint32_t *distance
)
{
    uint32_t limit = size - position;
    uint32_t best = 1;
    uint32_t candidate;
    uint32_t probes = 0;

    if (limit < 2)
        return best;
    if (limit > PKZIP_MATCH_MAX)
        limit = PKZIP_MATCH_MAX;
    candidate = history->head[pair_hash(input + position)];
    while (candidate != UINT32_MAX && position - candidate <= PKZIP_DICTIONARY_SIZE &&
           probes++ < PKZIP_SEARCH_MAX) {
        uint32_t length = 0;
        uint32_t back = position - candidate;

        while (length < limit && input[candidate + length] == input[position + length])
            ++length;

        /* Length two has only two distance suffix bits, hence a 256-byte range. */
        if (length > best && (length > 2 || back <= 256u)) {
            best = length;
            *distance = back;
            if (best == limit)
                break;
        }
        candidate = history->previous[candidate & (PKZIP_DICTIONARY_SIZE - 1u)];
    }
    return best;
}

/* Encode binary input with general dictionary matches and the DCL terminator. */
int32_t
libmpq__pkzip_compress(
    const uint8_t *in_buf, uint32_t in_size, uint8_t **out_buf, uint32_t *out_size
)
{
    uint64_t maximum_bits = (uint64_t)in_size * 9u + 16u;
    uint64_t maximum_bytes = 2u + (maximum_bits + 7u) / 8u;
    size_t bit_count = 0;
    pkzip_match_s *history;
    uint8_t *out;
    uint32_t i;

    if (out_buf == NULL || out_size == NULL || (in_size != 0 && in_buf == NULL))
        return LIBMPQ_ERROR_FORMAT;
    if (maximum_bits > SIZE_MAX || maximum_bytes > UINT32_MAX || maximum_bytes > SIZE_MAX)
        return LIBMPQ_ERROR_SIZE;
    out = calloc(1, (size_t)maximum_bytes);
    if (out == NULL)
        return LIBMPQ_ERROR_MALLOC;
    history = malloc(sizeof(*history));
    if (history == NULL) {
        free(out);
        return LIBMPQ_ERROR_MALLOC;
    }
    memset(history, 0xff, sizeof(*history));
    out[0] = LIBMPQ_PKZIP_CMP_BINARY;
    out[1] = 6;

    /* Six distance suffix bits select the full 4 KiB dictionary. */
    for (i = 0; i < in_size;) {
        uint32_t distance = 0;
        uint32_t match_length = find_match(history, in_buf, in_size, i, &distance);
        uint32_t end = i + match_length;

        if (match_length >= 2) {
            uint32_t value;
            uint32_t entry;
            uint32_t extra;
            uint32_t code;
            uint32_t suffix = match_length == 2 ? 2u : 6u;
            uint32_t encoded_distance = distance - 1u;
            uint32_t prefix = encoded_distance >> suffix;
            value = match_length - 2;
            for (entry = 0; entry < 16; entry++) {
                extra = pkzip_clen_bits[entry];
                if (value >= pkzip_len_base[entry] && value < pkzip_len_base[entry] + (1u << extra))
                    break;
            }
            if (entry == 16)
                entry = 15;
            code = ((value - pkzip_len_base[entry]) << (pkzip_slen_bits[entry] + 1)) |
                   (pkzip_len_code[entry] * 2u) | 1u;
            pkzip_put_bits(
                out + 2, &bit_count, code, pkzip_slen_bits[entry] + pkzip_clen_bits[entry] + 1
            );

            pkzip_put_bits(out + 2, &bit_count, pkzip_dist_code[prefix], pkzip_dist_bits[prefix]);
            pkzip_put_bits(out + 2, &bit_count, encoded_distance & ((1u << suffix) - 1u), suffix);
        } else {
            pkzip_put_bits(out + 2, &bit_count, 0, 1);
            pkzip_put_bits(out + 2, &bit_count, in_buf[i], 8);
        }

        /* Index every consumed position, including positions inside a match. */
        for (; i < end; ++i) {
            if (in_size - i >= 2) {
                uint32_t hash = pair_hash(in_buf + i);

                history->previous[i & (PKZIP_DICTIONARY_SIZE - 1u)] = history->head[hash];
                history->head[hash] = i;
            }
        }
    }

    /* Length table 15, extra value 255: the canonical 0x305 terminator. */
    pkzip_put_bits(out + 2, &bit_count, 0xFF01u, 16);
    free(history);
    *out_buf = out;
    *out_size = (uint32_t)(2 + (bit_count + 7) / 8);
    return 0;
}

/* PKWARE copyright banner kept for parity with the original implementation. */
char pkware_copyright[] = "PKWARE Data Compression Library for Win32\r\n"
                          "Copyright 1989-1995 PKWARE Inc.  All Rights Reserved\r\n"
                          "Patent No. 5,051,745\r\n"
                          "PKWARE Data Compression Library Reg. U.S. Pat. and Tm. Off.\r\n"
                          "Version 1.11\r\n";

/*
 * Initialize PKWARE decoder state and explode the compressed data stream.
 * The caller owns the work buffer and callback parameter; this routine fills
 * the codec state, validates the stream header, and delegates expansion.
 */
uint32_t
libmpq__pkzip_decompress(uint8_t *work_buf, void *param)
{

    /* Caller-provided work buffer interpreted as PKWARE decoder state. */
    pkzip_cmp_s *mpq_pkzip = (pkzip_cmp_s *)work_buf;
    pkzip_data_s *info = (pkzip_data_s *)param;

    if (info->reader == NULL && info->writer == NULL && info->max_output == 0)
        info->max_output = info->max_out;

    memset(mpq_pkzip, 0, sizeof(pkzip_cmp_s));

    mpq_pkzip->read_buf = data_read_input;
    mpq_pkzip->write_buf = data_write_output;
    mpq_pkzip->param = param;
    mpq_pkzip->in_pos = 0;

    uint32_t in_size = sizeof(mpq_pkzip->in_buf);
    mpq_pkzip->in_bytes =
        mpq_pkzip->read_buf((char *)mpq_pkzip->in_buf, &in_size, mpq_pkzip->param);

    /* An empty stream needs only the two-byte header and its end marker. */
    if (mpq_pkzip->in_bytes < 4) {
        return LIBMPQ_PKZIP_CMP_BAD_DATA;
    }

    /* The two-byte header selects literal mode and dictionary width. */
    mpq_pkzip->cmp_type = mpq_pkzip->in_buf[0];
    mpq_pkzip->dsize_bits = mpq_pkzip->in_buf[1];
    mpq_pkzip->bit_buf = mpq_pkzip->in_buf[2];
    mpq_pkzip->extra_bits = 0;
    mpq_pkzip->in_pos = 3;
    info->input_consumed = 3;

    if (4 > mpq_pkzip->dsize_bits || mpq_pkzip->dsize_bits > 6) {
        return LIBMPQ_PKZIP_CMP_INV_DICTSIZE;
    }

    /* Mask the variable-width distance suffix for the selected dictionary size. */
    mpq_pkzip->dsize_mask = 0xFFFF >> (0x10 - mpq_pkzip->dsize_bits);

    if (mpq_pkzip->cmp_type != LIBMPQ_PKZIP_CMP_BINARY) {
        if (mpq_pkzip->cmp_type != LIBMPQ_PKZIP_CMP_ASCII) {
            return LIBMPQ_PKZIP_CMP_INV_MODE;
        }

        memcpy(mpq_pkzip->bits_asc, pkzip_bits_asc, sizeof(mpq_pkzip->bits_asc));
        generate_tables_ascii(mpq_pkzip);
    }

    /* Build lookup tables for copy lengths, distances and optional ASCII literals. */
    memcpy(mpq_pkzip->slen_bits, pkzip_slen_bits, sizeof(mpq_pkzip->slen_bits));
    generate_tables_decode(0x10, mpq_pkzip->slen_bits, pkzip_len_code, mpq_pkzip->pos2);

    memcpy(mpq_pkzip->clen_bits, pkzip_clen_bits, sizeof(mpq_pkzip->clen_bits));
    memcpy(mpq_pkzip->len_base, pkzip_len_base, sizeof(mpq_pkzip->len_base));
    memcpy(mpq_pkzip->dist_bits, pkzip_dist_bits, sizeof(mpq_pkzip->dist_bits));
    generate_tables_decode(0x40, mpq_pkzip->dist_bits, pkzip_dist_code, mpq_pkzip->pos1);

    if (expand(mpq_pkzip) != 0x306) {
        return LIBMPQ_PKZIP_CMP_NO_ERROR;
    }

    return LIBMPQ_PKZIP_CMP_ABORT;
}

/* Reuse the native decoder with callback-backed packed input and output. */
int32_t
libmpq__pkzip_decompress_stream(
    uint8_t *work_buf, int32_t (*reader)(void *, uint8_t *, size_t, size_t *),
    int32_t (*writer)(void *, const uint8_t *, size_t), void *context, uint64_t capacity,
    uint64_t *consumed, uint64_t *produced
)
{
    pkzip_data_s info = { 0 };
    uint32_t result;

    info.reader = reader;
    info.writer = writer;
    info.context = context;
    info.max_output = capacity;
    result = libmpq__pkzip_decompress(work_buf, &info);
    if (info.callback_error < 0)
        return info.callback_error;
    if (result != LIBMPQ_PKZIP_CMP_NO_ERROR)
        return LIBMPQ_ERROR_UNPACK;
    if (info.input_consumed > info.input_delivered)
        return LIBMPQ_ERROR_UNPACK;
    *consumed = info.input_consumed;
    *produced = info.total_out;
    return 0;
}
