# Build opt-in libFuzzer targets. They are not installed or part of make check.
noinst_PROGRAMS = \
	fuzz-archive-open \
	fuzz-attributes \
	fuzz-bzip2-decode \
	fuzz-encrypted-archive \
	fuzz-ext-table \
	fuzz-file-read \
	fuzz-huffman-decode \
	fuzz-lzma-decode \
	fuzz-mpqe-open \
	fuzz-patch-apply \
	fuzz-patch-chain \
	fuzz-patch-writer \
	fuzz-pkware-decode \
	fuzz-sector-decode \
	fuzz-sparse-decode \
	fuzz-source-io \
	fuzz-update-transaction \
	fuzz-wave-decode \
	fuzz-writer-roundtrip \
	fuzz-zlib-decode

# Compile fuzz targets against generated configuration, public, and private headers.
AM_CPPFLAGS = -I$(top_builddir) -I$(top_srcdir)/include -I$(top_srcdir)/src

# Keep fuzz targets as ordinary local executables rather than installed programs.
AM_LDFLAGS = -no-install

fuzz_attributes_SOURCES = fuzz-attributes.c
fuzz_attributes_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_attributes_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

fuzz_ext_table_SOURCES = fuzz-ext-table.c
fuzz_ext_table_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_ext_table_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

fuzz_patch_apply_SOURCES = fuzz-patch-apply.c
fuzz_patch_apply_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_patch_apply_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

fuzz_patch_chain_SOURCES = fuzz-patch-chain.c
fuzz_patch_chain_CPPFLAGS = $(AM_CPPFLAGS) \
	-DLIBMPQ_FUZZ_FIXTURE_DIR='"$(abs_top_srcdir)/tests/fixtures"'
fuzz_patch_chain_LDADD = $(top_builddir)/src/libmpq.la
fuzz_patch_chain_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

fuzz_patch_writer_SOURCES = fuzz-patch-writer.c
fuzz_patch_writer_LDADD = $(top_builddir)/src/libmpq.la
fuzz_patch_writer_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

fuzz_source_io_SOURCES = fuzz-source-io.c
fuzz_source_io_CPPFLAGS = $(AM_CPPFLAGS) \
	-DLIBMPQ_FUZZ_FIXTURE_DIR='"$(abs_top_srcdir)/tests/fixtures"'
fuzz_source_io_LDADD = $(top_builddir)/src/libmpq.la
fuzz_source_io_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

# Link the public archive-opening API target with the normal shared library.
fuzz_archive_open_SOURCES = fuzz-archive-open.c
fuzz_archive_open_LDADD = $(top_builddir)/src/libmpq.la
fuzz_archive_open_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

# Link the caller-authenticated MPQE stream target with the normal shared library.
fuzz_mpqe_open_SOURCES = fuzz-mpqe-open.c fuzz-common.h
fuzz_mpqe_open_LDADD = $(top_builddir)/src/libmpq.la
fuzz_mpqe_open_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

# Link read-only API targets with the normal shared library.
fuzz_file_read_SOURCES = fuzz-file-read.c fuzz-common.h
fuzz_file_read_LDADD = $(top_builddir)/src/libmpq.la
fuzz_file_read_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
# The writer target also validates its PCM extent through a private parser.
fuzz_writer_roundtrip_SOURCES = fuzz-writer-roundtrip.c
fuzz_writer_roundtrip_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_writer_roundtrip_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_update_transaction_SOURCES = fuzz-update-transaction.c
fuzz_update_transaction_LDADD = $(top_builddir)/src/libmpq.la
fuzz_update_transaction_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_encrypted_archive_SOURCES = fuzz-encrypted-archive.c fuzz-common.h
fuzz_encrypted_archive_LDADD = $(top_builddir)/src/libmpq.la
fuzz_encrypted_archive_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

# Link the sector target with private codec internals without changing the public ABI.
fuzz_sector_decode_SOURCES = fuzz-sector-decode.c
fuzz_sector_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_sector_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

# Build focused codec targets from one bounded decoder harness.
fuzz_pkware_decode_SOURCES = fuzz-codec-decode.c
fuzz_pkware_decode_CPPFLAGS = $(AM_CPPFLAGS) -DLIBMPQ_FUZZ_CODEC=LIBMPQ_COMPRESSION_PKZIP
fuzz_pkware_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_pkware_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_huffman_decode_SOURCES = fuzz-codec-decode.c
fuzz_huffman_decode_CPPFLAGS = $(AM_CPPFLAGS) -DLIBMPQ_FUZZ_CODEC=LIBMPQ_COMPRESSION_HUFFMAN
fuzz_huffman_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_huffman_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_zlib_decode_SOURCES = fuzz-codec-decode.c
fuzz_zlib_decode_CPPFLAGS = $(AM_CPPFLAGS) -DLIBMPQ_FUZZ_CODEC=LIBMPQ_COMPRESSION_ZLIB
fuzz_zlib_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_zlib_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_bzip2_decode_SOURCES = fuzz-codec-decode.c
fuzz_bzip2_decode_CPPFLAGS = $(AM_CPPFLAGS) -DLIBMPQ_FUZZ_CODEC=LIBMPQ_COMPRESSION_BZIP2
fuzz_bzip2_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_bzip2_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_lzma_decode_SOURCES = fuzz-codec-decode.c
fuzz_lzma_decode_CPPFLAGS = $(AM_CPPFLAGS) -DLIBMPQ_FUZZ_CODEC=LIBMPQ_COMPRESSION_LZMA
fuzz_lzma_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_lzma_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_sparse_decode_SOURCES = fuzz-codec-decode.c
fuzz_sparse_decode_CPPFLAGS = $(AM_CPPFLAGS) -DLIBMPQ_FUZZ_CODEC=LIBMPQ_COMPRESSION_SPARSE
fuzz_sparse_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_sparse_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined
fuzz_wave_decode_SOURCES = fuzz-wave-decode.c
fuzz_wave_decode_LDADD = $(top_builddir)/src/libmpq-fuzz-internal.la $(LIBS)
fuzz_wave_decode_LDFLAGS = $(AM_LDFLAGS) -fsanitize=fuzzer,address,undefined

# Include the harness sources and usage notes in source distributions.
EXTRA_DIST = \
	README.md \
	corpus/README.md \
	corpus/writer-roundtrip/pkware-short-runs.txt \
	fuzz-archive-open.c \
	fuzz-attributes.c \
	fuzz-codec-decode.c \
	fuzz-common.h \
	fuzz-encrypted-archive.c \
	fuzz-ext-table.c \
	fuzz-file-read.c \
	fuzz-mpqe-open.c \
	fuzz-patch-apply.c \
	fuzz-patch-chain.c \
	fuzz-patch-writer.c \
	fuzz-sector-decode.c \
	fuzz-source-io.c \
	fuzz-update-transaction.c \
	fuzz-wave-decode.c \
	fuzz-writer-roundtrip.c
