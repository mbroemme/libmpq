/*
 *  mpq-huffman.h -- adaptive Huffman decompression structures and helpers.
 *
 *  Copyright (c) 2003-2026 Maik Broemme <mbroemme@libmpq.org>
 *
 *  This source was adapted from the C++ version of mpq-huffman.h included
 *  in stormlib. The C++ version belongs to the following authors:
 *
 *  Ladislav Zezula <ladik@zezula.net>
 *  ShadowFlare <BlakFlare@hotmail.com>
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

#ifndef LIBMPQ_HUFFMAN_H
#define LIBMPQ_HUFFMAN_H

#include <stdint.h>

/*
 * Select the initial adaptive Huffman model. The value is passed to the tree
 * initializer and is not itself serialized as an MPQ compression mask: zero
 * selects the model used while decoding an archive stream, while one selects
 * the corresponding encoder model.
 */

/* Initialize the adaptive tree for decoding compressed input. */
#define LIBMPQ_HUFF_DECOMPRESS 0

/* Initialize the adaptive tree for encoding uncompressed input. */
#define LIBMPQ_HUFF_COMPRESS 1

/*
 * Insert before or after an item in the adaptive frequency list. These
 * internal operation codes are not part of the serialized stream.
 */

/* Insert before the specified item, or before the sentinel. */
#define INSERT_ITEM 1

/* Insert after the specified item, or after the sentinel. */
#define SWITCH_ITEMS 2

/* Bitstream cursor used by the adaptive Huffman decoder. */
struct huffman_input_stream_s
{
    const uint8_t *in_buf; /* next unread input byte. */
    const uint8_t *in_end; /* one byte past the compressed input. */
    uint32_t bit_buf;      /* pending bits. */
    uint32_t bits;         /* number of valid bits in bit_buf. */
    int failed;            /* nonzero after input exhaustion. */
};

struct huffman_output_stream_s
{
    uint8_t *out_buf;
    uint32_t out_pos;
    uint32_t bit_buf;
    uint32_t bits;
    uint32_t capacity;
};

/* Node stored in the adaptive Huffman tree and linked frequency list. */
struct huffman_tree_item_s
{
    struct huffman_tree_item_s *next;   /* Next item in frequency order. */
    struct huffman_tree_item_s *prev;   /* Previous item or implicit second child. */
    uint32_t dcmp_byte;                 /* Decoded symbol represented by this node. */
    uint32_t byte_value;                /* Adaptive symbol weight. */
    struct huffman_tree_item_s *parent; /* Parent tree node. */
    struct huffman_tree_item_s *child;  /* First child tree node. */
};

/* Cache entry for resolving short Huffman prefixes without walking the tree. */
struct huffman_decompress_s
{
    uint32_t tree_update_generation; /* Tree update generation for this entry. */
    uint32_t bits;                   /* Bits represented by this entry. */
    union huffman_decode_value_u
    {
        uint32_t dcmp_byte;                 /* Decoded short-prefix symbol. */
        struct huffman_tree_item_s *p_item; /* Resume node for longer prefixes. */
    } value;
};

/* Adaptive Huffman tree state and quick-decode cache. */
struct huffman_tree_s
{
    uint32_t compression_type_zero;                       /* True for compression type 0. */
    uint32_t tree_update_generation;                      /* Tree update generation. */
    struct huffman_tree_item_s node_pool[0x203];          /* Fixed node pool. */
    struct huffman_tree_item_s list_head;                 /* Circular list sentinel. */
    uint32_t items;                                       /* Nodes used from the pool. */
    struct huffman_tree_item_s *symbol_nodes[0x102];      /* Symbol lookup table. */
    struct huffman_decompress_s quick_decode_cache[0x80]; /* Seven-bit decode cache. */
    uint8_t huffman_initial_weights[]; /* Initial weight table appended by layout. */
};

/*
 * Insert or move item inside the adaptive Huffman frequency list. where is
 * INSERT_ITEM for a new node or SWITCH_ITEMS for an existing node; item2 is
 * the neighboring list item when required. The tree owns no heap storage for
 * item and the operation preserves the circular list links in ht.
 */
void libmpq__huffman_insert_item(
    struct huffman_tree_s *ht, struct huffman_tree_item_s *item, uint32_t where,
    struct huffman_tree_item_s *item2
);

/* Remove item from ht's frequency list without releasing its fixed-pool slot. */
void libmpq__huffman_remove_item(struct huffman_tree_s *ht, struct huffman_tree_item_s *hi);

/* Consume and return one low-order bit from the bounded input range. */
uint32_t libmpq__huffman_read_bit(struct huffman_input_stream_s *is);

/* Return the next seven low-order bits without advancing the input cursor. */
uint32_t libmpq__huffman_peek_seven_bits(struct huffman_input_stream_s *is);

/* Consume and return one low-order byte, refilling the bit accumulator as needed. */
uint32_t libmpq__huffman_read_byte(struct huffman_input_stream_s *is);

/* Acquire a bounded fixed-pool node and append it to the list. */
struct huffman_tree_item_s *libmpq__huffman_acquire_item(struct huffman_tree_s *ht);

/* Increase item and ancestor weights while restoring frequency-list order. */
void libmpq__huffman_update_weights(struct huffman_tree_s *ht, struct huffman_tree_item_s *p_item);

/* Reset tree state, list sentinel, node-pool cursor, and decoder cache. */
void libmpq__huffman_tree_init(struct huffman_tree_s *ht, uint32_t cmp);

/* Populate the adaptive tree from the initial weight table selected by cmp_type. */
int32_t libmpq__huffman_tree_build(struct huffman_tree_s *ht, uint32_t cmp_type);

/*
 * Decode input into out_buf until the requested byte count or end marker is
 * reached. Buffers remain caller-owned; the return value is bytes written, or
 * zero when the stream cannot produce a valid symbol sequence.
 */
int64_t libmpq__huffman_decode(
    struct huffman_tree_s *ht, struct huffman_input_stream_s *is, uint8_t *out_buf,
    uint32_t out_length
);

/*
 * Encode in_buf into an MPQ adaptive-Huffman stream in os. The output stream
 * must provide at least four bytes of capacity and remains caller-owned; the
 * return value is bytes produced or a negative libmpq error on invalid input
 * or insufficient capacity.
 */
int32_t libmpq__huffman_encode(
    struct huffman_tree_s *ht, struct huffman_output_stream_s *os, const uint8_t *in_buf,
    uint32_t in_length
);

#endif /* LIBMPQ_HUFFMAN_H */
