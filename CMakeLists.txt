# Require CMake 3.21 or newer and initialize a C-only libmpq project.
# Keep the release version synchronized with AC_INIT in configure.ac;
# it is independent of the Libtool ABI version.
cmake_minimum_required(VERSION 3.21)
project(libmpq VERSION 0.9.2 LANGUAGES C)

# Native Windows/MSVC frontend. Autotools is canonical for Unix and MinGW-w64.
if(NOT CMAKE_C_COMPILER_ID STREQUAL "MSVC")
    message(FATAL_ERROR
        "CMake requires MSVC. "
        "Use Autotools for Unix and MinGW-w64 builds."
    )
endif()

option(BUILD_SHARED_LIBS "Build the shared library" ON)

# Parse the canonical public/private source groups from Autotools. Match each
# complete continued assignment so a malformed line cannot drop a source.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/Makefile.am" source_text)
string(REPLACE "\r\n" "\n" source_text "${source_text}")

function(parse_native_sources group result)
    string(REGEX MATCHALL "(^|\n)${group}[ \t]*=" assignments "${source_text}")
    list(LENGTH assignments assignment_count)
    if(NOT assignment_count EQUAL 1)
        message(FATAL_ERROR "Expected one ${group} assignment in src/Makefile.am")
    endif()

    # A backslash continues every line except the final source entry.
    string(CONCAT source_pattern
        "(^|\n)${group}[ \t]*=[ \t]*\\\\\n"
        "([ \t]+mpq-[a-z0-9-]+\\.c[ \t]*\\\\\n)*"
        "[ \t]+mpq-[a-z0-9-]+\\.c[ \t]*(\n|$)"
    )
    string(REGEX MATCH "${source_pattern}" source_block "${source_text}")
    if(NOT source_block)
        message(FATAL_ERROR "Cannot parse ${group} in src/Makefile.am")
    endif()

    # Reject an indented orphan line after an otherwise valid prefix.
    string(FIND "${source_text}" "${source_block}" block_position)
    string(LENGTH "${source_block}" block_length)
    math(EXPR tail_position "${block_position} + ${block_length}")
    string(SUBSTRING "${source_text}" ${tail_position} -1 source_tail)
    if(source_tail MATCHES "^[ \t]+[^ \t\n]")
        message(FATAL_ERROR "Incomplete ${group} assignment in src/Makefile.am")
    endif()

    string(REGEX MATCHALL "mpq-[a-z0-9-]+\\.c" entries "${source_block}")
    set(unique_entries "${entries}")
    list(REMOVE_DUPLICATES unique_entries)
    if(NOT entries STREQUAL unique_entries)
        message(FATAL_ERROR "Duplicate source in ${group}")
    endif()
    foreach(entry IN LISTS entries)
        if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/${entry}")
            message(FATAL_ERROR "Missing native source: src/${entry}")
        endif()
    endforeach()
    list(TRANSFORM entries PREPEND "src/")
    set(${result} "${entries}" PARENT_SCOPE)
endfunction()

parse_native_sources(API_SRCS api_sources)
parse_native_sources(CORE_SRCS core_sources)
list(LENGTH api_sources api_count)
if(NOT api_count EQUAL 1)
    message(FATAL_ERROR "API_SRCS must contain one public implementation source")
endif()

set(all_sources ${api_sources} ${core_sources})
set(unique_sources ${all_sources})
list(REMOVE_DUPLICATES unique_sources)
if(NOT all_sources STREQUAL unique_sources)
    message(FATAL_ERROR "API_SRCS and CORE_SRCS overlap")
endif()

# Inventory validation only: targets still consume the explicit Makefile groups.
file(GLOB native_files RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" "src/mpq-*.c")
list(SORT native_files)
list(SORT unique_sources)
if(NOT native_files STREQUAL unique_sources)
    message(FATAL_ERROR "API_SRCS and CORE_SRCS omit a native source")
endif()

string(REGEX MATCHALL "(^|\n)GENERAL_SRCS[ \t]*=" general_assignments "${source_text}")
list(LENGTH general_assignments general_count)
if(NOT general_count EQUAL 1 OR NOT source_text MATCHES
    "(^|\n)GENERAL_SRCS[ \t]*=[ \t]*\\$\\(API_SRCS\\)[ \t]+\\$\\(CORE_SRCS\\)[ \t]*(\n|$)")
    message(FATAL_ERROR "GENERAL_SRCS must combine API_SRCS and CORE_SRCS")
endif()

# Imported targets carry codec include paths and platform-specific libraries.
find_package(ZLIB REQUIRED)
find_package(BZip2 REQUIRED)
find_package(LibLZMA REQUIRED)
set(codec_libraries
    ZLIB::ZLIB
    BZip2::BZip2
    LibLZMA::LibLZMA
)

# Compiler settings shared by the library and native regression tests.
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
add_compile_options(/utf-8)
add_compile_definitions(_CRT_SECURE_NO_WARNINGS)

# Tests reuse these production objects to reach hidden helpers without exporting
# private APIs or compiling a second implementation with test-only definitions.
add_library(mpq-core OBJECT ${core_sources})
set_target_properties(mpq-core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    C_VISIBILITY_PRESET hidden
)
target_include_directories(mpq-core PUBLIC include PRIVATE src)
target_link_libraries(mpq-core PUBLIC ${codec_libraries})

# VERSION supplies libmpq__version(), as config.h does in the Autotools build.
add_library(mpq ${api_sources} $<TARGET_OBJECTS:mpq-core>)
target_include_directories(mpq PUBLIC include PRIVATE src)
target_compile_definitions(mpq PRIVATE VERSION="${PROJECT_VERSION}")

# CMake defines DLL_EXPORT only when compiling the shared target. Public wrappers
# use it privately; neither static builds nor consumers need linkage macros.
set_target_properties(mpq PROPERTIES
    DEFINE_SYMBOL DLL_EXPORT
    C_VISIBILITY_PRESET hidden
)
target_link_libraries(mpq PRIVATE ${codec_libraries})
# Secure random filenames and owner-only temporary-file security descriptors.
target_link_libraries(mpq-core PUBLIC bcrypt advapi32)
target_link_libraries(mpq PRIVATE bcrypt advapi32)

# Link the DLL as mpq.dll while retaining the development library name.
set_target_properties(mpq PROPERTIES
    RUNTIME_OUTPUT_NAME mpq
    ARCHIVE_OUTPUT_NAME libmpq
    PDB_NAME libmpq
    PREFIX ""
    IMPORT_PREFIX ""
)

# Install only the public header; private filesystem/codec headers stay internal.
include(GNUInstallDirs)
install(TARGETS mpq
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(FILES include/libmpq/mpq.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libmpq
)

# Install the official branding assets in the documentation directory.
install(FILES
    branding/LICENSE
    branding/README.md
    branding/libmpq-logo-dark.png
    branding/libmpq-logo-dark.webp
    branding/libmpq-logo.png
    branding/libmpq-logo.webp
    DESTINATION "${CMAKE_INSTALL_DOCDIR}/branding"
)

# Keep CMake installs aligned with the section-3 API manuals shipped by Autotools.
file(GLOB man3_pages CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/docs/man3/*.3")
install(FILES ${man3_pages}
    DESTINATION ${CMAKE_INSTALL_MANDIR}/man3
)

# Release builds may provide debugging symbols without requiring them to exist.
if(BUILD_SHARED_LIBS)
    install(FILES "$<TARGET_PDB_FILE:mpq>"
        DESTINATION ${CMAKE_INSTALL_BINDIR}
        OPTIONAL
    )
endif()

# Each test has its own writable working directory, separate from the immutable
# source fixtures and other tests, allowing independent/parallel execution.
include(CTest)
if(BUILD_TESTING)
    set(test_modules
        bit
        ext-table
        ext-table-builder
        het
        bet
        file
        block
        verify
        attributes
        md5
        signature
        compression
        lzma
        sparse
        crypto
        huffman
        malformed
        mpqe
        endian
        hash
        header
        fixtures
        api
        pkware
        reader
        source
        stream
        patch-reader
        patch-writer
        update
        wave
        writer
    )

    # Archive the existing objects so the linker can extract only the modules
    # still needed after the instrumented replacements have been linked.
    add_library(mpq-fault-base STATIC $<TARGET_OBJECTS:mpq-core>)
    set_target_properties(mpq-fault-base PROPERTIES LINKER_LANGUAGE C)

    # Recompile only modules that own the tested allocations.
    add_library(mpq-fault-alloc OBJECT
        src/mpq-writer.c
        src/mpq-file.c
        src/mpq-compression.c
        src/mpq-pkware.c
        src/mpq-wave.c
        src/mpq-patch-reader.c
    )
    target_include_directories(mpq-fault-alloc PRIVATE include src)
    target_link_libraries(mpq-fault-alloc PRIVATE ${codec_libraries})
    target_compile_definitions(mpq-fault-alloc PRIVATE LIBMPQ_TEST_ALLOC_INTERCEPT)
    set_target_properties(mpq-fault-alloc PROPERTIES C_VISIBILITY_PRESET hidden)

    set(alloc_header "${CMAKE_CURRENT_SOURCE_DIR}/tests/test-mpq-helper.h")
    target_compile_options(mpq-fault-alloc PRIVATE "/FI${alloc_header}")

    # Compile plain API wrappers so calls resolve to the replacements in this
    # executable. Linking the shared library would use its ordinary wrappers
    # and owners instead. Place the replacements before the base archive.
    add_executable(test-writer-alloc
        tests/test-mpq-writer-alloc.c
        tests/test-mpq-helper.c
        ${api_sources}
        $<TARGET_OBJECTS:mpq-fault-alloc>
    )
    target_include_directories(test-writer-alloc PRIVATE include src tests)
    target_compile_definitions(test-writer-alloc PRIVATE
        VERSION="${PROJECT_VERSION}"
        FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures"
    )
    target_link_libraries(test-writer-alloc PRIVATE mpq-fault-base ${codec_libraries})
    target_link_libraries(test-writer-alloc PRIVATE bcrypt advapi32)

    set(alloc_work_dir "${CMAKE_CURRENT_BINARY_DIR}/test-work/writer-alloc")
    file(MAKE_DIRECTORY "${alloc_work_dir}")
    add_test(NAME writer-alloc COMMAND test-writer-alloc)
    set_tests_properties(writer-alloc PROPERTIES WORKING_DIRECTORY "${alloc_work_dir}")

    foreach(module IN LISTS test_modules)
        add_executable(test-${module}
            tests/test-mpq-${module}.c
            tests/test-mpq-helper.c
        )
        target_include_directories(test-${module} PRIVATE src tests)
        target_compile_definitions(test-${module} PRIVATE
            FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures"
        )
        target_link_libraries(test-${module} PRIVATE mpq mpq-core)

        set(test_work_dir "${CMAKE_CURRENT_BINARY_DIR}/test-work/${module}")
        file(MAKE_DIRECTORY "${test_work_dir}")
        add_test(NAME ${module} COMMAND test-${module})
        set_tests_properties(${module} PROPERTIES
            WORKING_DIRECTORY "${test_work_dir}"
        )
    endforeach()

endif()
