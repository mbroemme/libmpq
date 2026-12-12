# Subdirectories that are built and installed.
SUBDIRS = \
	branding \
	docs/man1 \
	docs/man3 \
	include/libmpq \
	src \
	tests

# Add fuzzing targets only for explicit fuzzing configurations.
if ENABLE_FUZZING
SUBDIRS += fuzz
endif

# Subdirectories included in source distributions.
DIST_SUBDIRS = \
	bindings/d \
	bindings/java \
	bindings/python \
	branding \
	docs/man1 \
	docs/man3 \
	fuzz \
	include/libmpq \
	src \
	tests

# Install the libmpq runtime configuration script.
bin_SCRIPTS = libmpq-config

# Install the pkg-config metadata in the standard directory.
pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = libmpq.pc

# Additional files included in source distributions.
EXTRA_DIST = \
	CMakeLists.txt \
	COPYING \
	COPYING.LESSER \
	DEVELOPER.md \
	MPQ.md \
	README.md \
	RELEASING.md \
	RELICENSING.md \
	dub.sdl \
	scripts/generate-fuzz-corpus.sh \
	scripts/minimize-fuzz-crash.sh
