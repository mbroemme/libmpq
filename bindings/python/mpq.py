# Copyright (c) 2026 Maik Broemme <mbroemme@libmpq.org>
#
# This file is free software; you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published
# by the Free Software Foundation; either version 2.1 of the License, or
# (at your option) any later version.

"""Typed Python 3.11+ ctypes bindings for the public libmpq API."""

from __future__ import annotations

# delvewheel: patch

import ctypes
import ctypes.util
import os
import operator
import sys
import threading
from collections.abc import Sequence as _Sequence
from contextlib import contextmanager as _contextmanager
from dataclasses import dataclass

ERROR_OPEN = -1
ERROR_CLOSE = -2
ERROR_SEEK = -3
ERROR_READ = -4
ERROR_WRITE = -5
ERROR_MALLOC = -6
ERROR_FORMAT = -7
ERROR_NOT_INITIALIZED = -8
ERROR_SIZE = -9
ERROR_EXIST = -10
ERROR_DECRYPT = -11
ERROR_UNPACK = -12

ARCHIVE_VERSION_1 = 0
ARCHIVE_VERSION_2 = 1
ARCHIVE_VERSION_3 = 2
ARCHIVE_VERSION_4 = 3

# Source compatibility with the v0.8.1 selectors.
ARCHIVE_VERSION_ONE = ARCHIVE_VERSION_1
ARCHIVE_VERSION_TWO = ARCHIVE_VERSION_2

ARCHIVE_CREATE_LISTFILE = 0x00000001
ARCHIVE_CREATE_COMPRESSION_EXTENDED = 0x00000002
ATTRIBUTE_CRC32 = 0x01
ATTRIBUTE_FILETIME = 0x02
ATTRIBUTE_MD5 = 0x04
ATTRIBUTE_PATCH_BIT = 0x08

# Shared checksum request/mismatch bits, separate from attribute-presence flags.
VERIFY_SECTOR_CRC = 0x01
VERIFY_FILE_CRC32 = 0x02
VERIFY_FILE_MD5 = 0x04
VERIFY_RAW_MD5 = 0x08
VERIFY_ALL = VERIFY_SECTOR_CRC | VERIFY_FILE_CRC32 | VERIFY_FILE_MD5 | VERIFY_RAW_MD5
VERIFY_METADATA_HEADER_MD5 = 0x00000100
VERIFY_METADATA_HASH_MD5 = 0x00000200
VERIFY_METADATA_BLOCK_MD5 = 0x00000400
VERIFY_METADATA_HI_BLOCK_MD5 = 0x00000800
VERIFY_METADATA_HET_MD5 = 0x00001000
VERIFY_METADATA_BET_MD5 = 0x00002000
VERIFY_METADATA_HET_RAW_MD5 = 0x00004000
VERIFY_METADATA_BET_RAW_MD5 = 0x00008000
VERIFY_METADATA_ALL = 0x0000ff00
SIGNATURE_WEAK = 0x01
SIGNATURE_STRONG = 0x02
COMPRESSION_POLICY_STANDARD = 0
COMPRESSION_POLICY_EXTENDED = 1
FILE_FLAG_IMPLODE = 0x00000100
FILE_FLAG_COMPRESS = 0x00000200
FILE_FLAG_ENCRYPTED = 0x00010000
FILE_FLAG_KEY = 0x00020000
FILE_FLAG_PATCH_FILE = 0x00100000
FILE_FLAG_SINGLE = 0x01000000
FILE_FLAG_DELETE_MARKER = 0x02000000
FILE_FLAG_SECTOR_CRC = 0x04000000
COMPRESSION_HUFFMAN = 0x01
COMPRESSION_ZLIB = 0x02
COMPRESSION_PKZIP = 0x08
COMPRESSION_BZIP2 = 0x10
COMPRESSION_SPARSE = 0x20
COMPRESSION_WAVE_MONO = 0x40
COMPRESSION_WAVE_STEREO = 0x80

# Exclusive MPQ v2+ LZMA selector; it is not a chainable compression mask bit.
COMPRESSION_LZMA = 0x00000100

_OFF_T = ctypes.c_int64
_BYTE_PTR = ctypes.POINTER(ctypes.c_uint8)
_VOID_PTR = ctypes.c_void_p
_READ_AT_FN = ctypes.CFUNCTYPE(
    ctypes.c_int32, _VOID_PTR, _OFF_T, _BYTE_PTR, ctypes.c_size_t
)
_WRITE_AT_FN = _READ_AT_FN
_FLUSH_FN = ctypes.CFUNCTYPE(ctypes.c_int32, _VOID_PTR)


class _FileAttributes(ctypes.Structure):
    """40-byte native result with explicit reserved bytes, not the disk layout."""

    _fields_ = [("flags", ctypes.c_uint32), ("crc32", ctypes.c_uint32),
                ("filetime", ctypes.c_uint64), ("md5", ctypes.c_uint8 * 16),
                ("patch_bit", ctypes.c_int32), ("reserved", ctypes.c_uint8 * 4)]


def _native_buffer(size):
    """Allocate a writable uint8 array accepted by ctypes pointer arguments."""
    return (_BYTE_PTR._type_ * max(1, int(size)))()


def _candidate_library_names():
    """Return platform shared-library names in preferred loading order."""
    if os.name == "nt":
        return ("mpq.dll",)
    if os.uname().sysname == "Darwin":
        return ("libmpq.dylib", "libmpq.so")
    return ("libmpq.so", "libmpq.so.4")


def _load_library():
    """Load libmpq from an override, wheel, system, or source-tree path."""
    explicit = os.environ.get("LIBMPQ_LIBRARY")
    candidates = [explicit] if explicit else []
    module_dir = os.path.dirname(os.path.abspath(__file__))
    candidates.extend(os.path.join(module_dir, "mpq_libs", name)
                      for name in _candidate_library_names())
    discovered = ctypes.util.find_library("mpq")
    if discovered:
        candidates.append(discovered)
    candidates.extend(_candidate_library_names())
    source_dir = os.path.abspath(os.path.join(module_dir, "..", "..", "src", ".libs"))
    candidates.extend(os.path.join(source_dir, name) for name in _candidate_library_names())

    failures = []
    seen = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        try:
            return ctypes.CDLL(candidate)
        except OSError as error:
            failures.append("{}: {}".format(candidate, error))
    message = "could not find libmpq; set LIBMPQ_LIBRARY or install libmpq"
    if failures:
        message += " ({} )".format("; ".join(failures))
    raise ImportError(message)


libmpq = _load_library()


def _decode(value):
    """Decode a native byte string for Python callers."""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


class LibmpqError(Exception):
    """Base exception preserving a negative native status and its message."""

    def __init__(self, code, message):
        self.code = int(code)
        self.message = str(message)
        super().__init__("{} ({})".format(self.message, self.code))


class LibmpqCallbackError(LibmpqError):
    """Report a documented negative ERROR_* status from a positioned I/O callback."""

    def __init__(self, code):
        code = operator.index(code)
        if code not in _ERROR_TYPES:
            raise ValueError("callback status must be a documented negative libmpq error")
        super().__init__(code, strerror(code))


class LibmpqIOError(LibmpqError, OSError):
    """Native open, close, seek, read, or write failure."""


class LibmpqNotFoundError(LibmpqError, IndexError):
    """Archive or file lookup failure compatible with ``IndexError``."""


class LibmpqMemoryError(LibmpqError, MemoryError):
    """Native allocation failure."""


class LibmpqFormatError(LibmpqError):
    """Invalid or unsupported archive format."""


class LibmpqStateError(LibmpqError):
    """Operation attempted with an invalid or closed native handle."""


class LibmpqSizeError(LibmpqError):
    """Caller-provided size or output buffer is invalid."""


class LibmpqDecryptError(LibmpqError):
    """Encrypted data could not be decrypted."""


class LibmpqUnpackError(LibmpqError):
    """Compressed data could not be unpacked."""


Error = LibmpqError
_ERROR_TYPES = {
    ERROR_OPEN: LibmpqIOError, ERROR_CLOSE: LibmpqIOError,
    ERROR_SEEK: LibmpqIOError, ERROR_READ: LibmpqIOError,
    ERROR_WRITE: LibmpqIOError, ERROR_MALLOC: LibmpqMemoryError,
    ERROR_FORMAT: LibmpqFormatError, ERROR_NOT_INITIALIZED: LibmpqStateError,
    ERROR_SIZE: LibmpqSizeError, ERROR_EXIST: LibmpqNotFoundError,
    ERROR_DECRYPT: LibmpqDecryptError, ERROR_UNPACK: LibmpqUnpackError,
}


_INTEGER_RANGES = {
    _OFF_T: (-(1 << 63), (1 << 63) - 1),
    ctypes.c_int32: (-(1 << 31), (1 << 31) - 1),
    ctypes.c_uint16: (0, (1 << 16) - 1),
    ctypes.c_uint32: (0, (1 << 32) - 1),
    ctypes.c_uint64: (0, (1 << 64) - 1),
}
# size_t may alias one of the unsigned integer types above.
_INTEGER_RANGES[ctypes.c_size_t] = (0, (1 << (8 * ctypes.sizeof(ctypes.c_size_t))) - 1)


def _checked_int(value, ctype, name, *, minimum=None, error=ValueError):
    """Convert an integer argument without allowing ctypes to narrow it."""
    value = operator.index(value)
    lower, upper = _INTEGER_RANGES[ctype]
    if minimum is not None:
        lower = minimum
    if not lower <= value <= upper:
        raise error("{} must be in native integer range".format(name))
    return value


@_contextmanager
def _writable_buffer(buffer):
    """Borrow the actual address and byte capacity of a writable C-contiguous view."""
    with memoryview(buffer) as view:
        if view.readonly or not view.c_contiguous:
            raise TypeError("buffer must be writable and C-contiguous")
        size = _checked_int(view.nbytes, _OFF_T, "buffer capacity", minimum=0)
        # A zero-element export also supplies the address of an empty view.
        anchor = (ctypes.c_uint8 * min(1, size)).from_buffer(view)
        try:
            # Keep the export local so the pointer can survive in a traceback
            # without keeping the caller's buffer pinned after the call.
            yield ctypes.cast(ctypes.addressof(anchor), _BYTE_PTR), size
        finally:
            del anchor


def _callback_status(error, fallback):
    """Validate the callback signal again because exception attributes are writable."""
    try:
        code = error.code
        if type(code) is int and code in _ERROR_TYPES:
            return code
    except BaseException:
        pass
    return fallback


def _callback_range(offset, size, extent):
    """Check a native callback range before touching a Python buffer or source."""
    return 0 <= offset <= extent and 0 <= size <= min(sys.maxsize, extent - offset)


def _as_bytes(value):
    """Encode text and preserve native bytes, rejecting embedded NUL."""
    value = os.fspath(value)
    if isinstance(value, str):
        value = value.encode("utf-8")
    if bytes.__contains__(value, b"\0"):
        raise ValueError("native string must not contain NUL")
    return value


def _auth_code_bytes(value):
    """Return an owned byte copy of a bytes-like MPQE authentication code."""
    try:
        return memoryview(value).tobytes()
    except TypeError as error:
        raise TypeError("auth_code must be bytes-like") from error


def strerror(code):
    """Return libmpq's static diagnostic text for a native return code."""
    return _decode(libmpq.libmpq__strerror(_checked_int(code, ctypes.c_int32, "status code")))


def _check_error(result, function, arguments):
    """Translate a negative ctypes result into a typed ``LibmpqError``."""
    result = int(result)
    if result >= 0:
        return result
    error_type = _ERROR_TYPES.get(result, LibmpqError)
    raise error_type(result, strerror(result))


def _configure(name, restype, *argtypes):
    """Declare one public C function's ABI and install status checking."""
    function = getattr(libmpq, name)
    function.restype = restype
    function.argtypes = list(argtypes)
    if restype is ctypes.c_int32:
        function.errcheck = _check_error
    return function


_configure("libmpq__version", ctypes.c_char_p)
_configure("libmpq__strerror", ctypes.c_char_p, ctypes.c_int32)
_configure("libmpq__archive_compression_allowed", ctypes.c_int32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32)
_configure("libmpq__archive_open", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p, _OFF_T)
_configure("libmpq__archive_open_mpqe", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p, _OFF_T, _BYTE_PTR, ctypes.c_size_t)
_configure("libmpq__archive_open_io", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), _VOID_PTR,
           _READ_AT_FN, _OFF_T, _OFF_T, ctypes.c_char_p)
_configure("libmpq__archive_open_mpqe_io", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), _VOID_PTR,
           _READ_AT_FN, _OFF_T, _OFF_T, _BYTE_PTR, ctypes.c_size_t, ctypes.c_char_p)
_configure("libmpq__archive_create", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p, _VOID_PTR)
_configure("libmpq__archive_create_io", ctypes.c_int32, ctypes.POINTER(_VOID_PTR),
           _VOID_PTR, _READ_AT_FN, _WRITE_AT_FN, _FLUSH_FN, _VOID_PTR)
_configure("libmpq__archive_create_mpqe_io", ctypes.c_int32, ctypes.POINTER(_VOID_PTR),
           _VOID_PTR, _READ_AT_FN, _WRITE_AT_FN, _FLUSH_FN, _BYTE_PTR, ctypes.c_size_t, _VOID_PTR)
_configure("libmpq__archive_create_mpqe", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p, _BYTE_PTR, ctypes.c_size_t, _VOID_PTR)
_configure("libmpq__writer_begin", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, _OFF_T, _VOID_PTR, ctypes.POINTER(_VOID_PTR))
_configure("libmpq__writer_write", ctypes.c_int32, _VOID_PTR, _BYTE_PTR, _OFF_T)
_configure("libmpq__writer_finish", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__archive_add_data", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, _BYTE_PTR, _OFF_T, _VOID_PTR)
_configure("libmpq__archive_add_path", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.c_char_p, _VOID_PTR)
_configure("libmpq__archive_open_patch", ctypes.c_int32, ctypes.POINTER(_VOID_PTR),
           _VOID_PTR, ctypes.POINTER(_VOID_PTR), ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t)
_configure("libmpq__archive_raw_chunk_size_set", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32)
_configure("libmpq__patch_raw_chunk_size_set", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32)
_configure("libmpq__patch_raw_chunk_size_get", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__archive_raw_chunk_size_get", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__archive_clone", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), _VOID_PTR)
_configure("libmpq__archive_close", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__update_begin", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p)
_configure("libmpq__update_begin_mpqe", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p,
           _BYTE_PTR, ctypes.c_size_t)
class _ReplaceRange(ctypes.Structure):
    _fields_ = [("offset", _OFF_T), ("data", _BYTE_PTR), ("size", ctypes.c_size_t)]


_configure("libmpq__update_replace_ranges", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.POINTER(_ReplaceRange), ctypes.c_size_t)
_configure("libmpq__update_replace_ranges_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, ctypes.POINTER(_ReplaceRange), ctypes.c_size_t)
_configure("libmpq__update_replace_data", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, _BYTE_PTR, _OFF_T, _VOID_PTR)
_configure("libmpq__update_replace_data_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, _BYTE_PTR, _OFF_T, _VOID_PTR)
_configure("libmpq__update_add_data", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, _BYTE_PTR, _OFF_T, _VOID_PTR)
_configure("libmpq__update_add_path", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.c_char_p, _VOID_PTR)
_configure("libmpq__update_replace_path", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.c_char_p, _VOID_PTR)
_configure("libmpq__update_replace_path_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, ctypes.c_char_p, _VOID_PTR)
_configure("libmpq__update_remove", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p)
_configure("libmpq__update_remove_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16)
_configure("libmpq__update_rename", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.c_char_p)
_configure("libmpq__update_rename_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint16)
_configure("libmpq__update_change_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, ctypes.c_uint16, ctypes.c_uint16)
_configure("libmpq__update_sign", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, _BYTE_PTR, ctypes.c_size_t)
_configure("libmpq__update_compact", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__update_compact_ex", ctypes.c_int32, _VOID_PTR,
           ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t)
_configure("libmpq__update_timestamp", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.c_uint64)
_configure("libmpq__update_timestamp_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, ctypes.c_uint64)
_configure("libmpq__update_commit", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__update_abort", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__patch_begin", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p, ctypes.c_char_p)
_configure("libmpq__patch_begin_mpqe", ctypes.c_int32, ctypes.POINTER(_VOID_PTR), ctypes.c_char_p,
           ctypes.c_char_p, _BYTE_PTR, ctypes.c_size_t)
_configure("libmpq__patch_sign", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, _BYTE_PTR,
           ctypes.c_size_t)
_configure("libmpq__patch_add_data", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, _BYTE_PTR, _OFF_T, _VOID_PTR)
_configure("libmpq__patch_add_path", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.c_char_p, _VOID_PTR)
_configure("libmpq__patch_replace_data", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, _BYTE_PTR, _OFF_T, _VOID_PTR)
_configure("libmpq__patch_replace_path", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.c_char_p, _VOID_PTR)
_configure("libmpq__patch_remove", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p)
_configure("libmpq__patch_finish", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__patch_abort", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__archive_attributes", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__archive_signatures", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__archive_verify", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, _BYTE_PTR,
           ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__archive_verify_ex", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32,
           ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__archive_sign", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, _BYTE_PTR, ctypes.c_size_t)
_configure("libmpq__file_attributes", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.POINTER(_FileAttributes))
_configure("libmpq__file_verify", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__file_verify_ex", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__block_verify", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__writer_timestamp", ctypes.c_int32, _VOID_PTR, ctypes.c_uint64)
for _name in ("packed", "unpacked"):
    _configure("libmpq__archive_size_" + _name, ctypes.c_int32, _VOID_PTR, ctypes.POINTER(_OFF_T))
_configure("libmpq__archive_offset", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(_OFF_T))
_configure("libmpq__archive_version", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__archive_files", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__file_size_packed", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.POINTER(_OFF_T))
_configure("libmpq__file_size_unpacked", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.POINTER(_OFF_T))
_configure("libmpq__patch_payload_size", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.POINTER(_OFF_T))
_configure("libmpq__patch_payload_read", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_char_p, _BYTE_PTR, _OFF_T, ctypes.POINTER(_OFF_T))
_configure("libmpq__file_offset", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.POINTER(_OFF_T))
for _name in ("blocks", "flags"):
    _configure("libmpq__file_" + _name, ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__file_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint32, _VOID_PTR)
_configure("libmpq__file_number", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__file_number_from_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__file_hash", None, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__file_number_from_hash", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__file_read", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, _BYTE_PTR, _OFF_T, ctypes.POINTER(_OFF_T))
_configure("libmpq__stream_open", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.POINTER(_VOID_PTR))
_configure("libmpq__stream_open_name", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p, ctypes.POINTER(_VOID_PTR))
_configure("libmpq__stream_open_name_identity", ctypes.c_int32, _VOID_PTR, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, ctypes.POINTER(_VOID_PTR))
_configure("libmpq__stream_open_patch", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(_VOID_PTR),
           ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t, ctypes.c_char_p, ctypes.POINTER(_VOID_PTR))
_configure("libmpq__stream_open_patch_identity", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(_VOID_PTR),
           ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t, ctypes.c_char_p,
           ctypes.c_uint16, ctypes.c_uint16, ctypes.POINTER(_VOID_PTR))
_configure("libmpq__stream_read", ctypes.c_int32, _VOID_PTR, _BYTE_PTR, _OFF_T, ctypes.POINTER(_OFF_T))
_configure("libmpq__stream_seek", ctypes.c_int32, _VOID_PTR, _OFF_T, ctypes.c_int32)
_configure("libmpq__stream_tell", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(_OFF_T))
_configure("libmpq__stream_size", ctypes.c_int32, _VOID_PTR, ctypes.POINTER(_OFF_T))
_configure("libmpq__stream_close", ctypes.c_int32, _VOID_PTR)
_configure("libmpq__block_size_unpacked", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(_OFF_T))
_configure("libmpq__block_size_packed", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(_OFF_T))
_configure("libmpq__block_compression", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
_configure("libmpq__block_read", ctypes.c_int32, _VOID_PTR, ctypes.c_uint32, ctypes.c_uint32, _BYTE_PTR, _OFF_T, ctypes.POINTER(_OFF_T))


def _sign_with_key(native_function, handle, signature_type, private_key):
    """Pass a temporary raw key to the existing native signer."""
    signature_type = _checked_int(signature_type, ctypes.c_uint32, "signature type")
    key = bytes(private_key)
    size = _checked_int(len(key), ctypes.c_size_t, "private key size")
    pointer = (ctypes.c_uint8 * size).from_buffer_copy(key)
    try:
        native_function(handle, signature_type, pointer, size)
    finally:
        ctypes.memset(pointer, 0, size)


def archive_compression_allowed(archive_version, compression_mask, policy=COMPRESSION_POLICY_STANDARD):
    """Query whether writer compression is allowed using zero-based version and policy selectors."""
    return bool(libmpq.libmpq__archive_compression_allowed(
        _checked_int(archive_version, ctypes.c_uint32, "archive version"),
        _checked_int(compression_mask, ctypes.c_uint32, "compression mask"),
        _checked_int(policy, ctypes.c_int32, "compression policy")))


def version():
    """Return the version string compiled into the loaded native library."""
    return _decode(libmpq.libmpq__version())


__version__ = version()


def file_hash(filename):
    """Return the three unsigned Storm hashes used for classic MPQ lookup."""
    hash1, hash2, hash3 = ctypes.c_uint32(), ctypes.c_uint32(), ctypes.c_uint32()
    libmpq.libmpq__file_hash(_as_bytes(filename), ctypes.byref(hash1), ctypes.byref(hash2), ctypes.byref(hash3))
    return hash1.value, hash2.value, hash3.value


class ArchiveCreateOptions(ctypes.Structure):
    """Native creation options.

    version uses ARCHIVE_VERSION_* selectors 0 through 3 for MPQ v1 through v4.
    Nonzero attributes reserve one internal file slot.
    """

    _fields_ = [("version", ctypes.c_uint32), ("max_files", ctypes.c_uint32), ("sector_size", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("attributes", ctypes.c_uint32)]

    def __setattr__(self, name, value):
        if name in ("version", "max_files", "sector_size", "flags", "attributes"):
            value = _checked_int(value, ctypes.c_uint32, name)
        super().__setattr__(name, value)

    @classmethod
    def defaults(cls):
        """Return options selecting libmpq's documented defaults."""
        return cls(ARCHIVE_VERSION_1, 0, 0, 0)

    @classmethod
    def v1(cls):
        """Return options for a default v1 archive."""
        return cls.defaults()

    @classmethod
    def v2(cls):
        """Return options for a default v2 archive."""
        return cls(ARCHIVE_VERSION_2, 0, 0, 0)


IDENTITY_CLASSIC = 0x00000001
IDENTITY_BET = 0x00000002


class _FileIdentity(ctypes.Structure):
    _fields_ = [("file_number", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("locale", ctypes.c_uint16), ("platform", ctypes.c_uint16),
                ("reserved", ctypes.c_uint32)]


@dataclass(frozen=True)
class FileIdentity:
    """Immutable stored identity; flags report provenance, not storage flags."""
    file_number: int
    flags: int
    locale: int
    platform: int


def _identity_selector(value):
    return _checked_int(value, ctypes.c_uint16, "identity selector")


class FileCreateOptions(ctypes.Structure):
    """Native options controlling file flags, codecs, locale, and platform."""

    _fields_ = [("flags", ctypes.c_uint32), ("compression_first", ctypes.c_uint32), ("compression_next", ctypes.c_uint32), ("locale", ctypes.c_uint16), ("platform", ctypes.c_uint16)]

    def __setattr__(self, name, value):
        if name in ("flags", "compression_first", "compression_next"):
            value = _checked_int(value, ctypes.c_uint32, name)
        elif name in ("locale", "platform"):
            value = _checked_int(value, ctypes.c_uint16, name)
        super().__setattr__(name, value)

    @classmethod
    def raw(cls):
        """Return options for raw unencrypted storage."""
        return cls(0, 0, 0, 0, 0)

    @classmethod
    def compressed(cls, first_mask, next_mask):
        """Return options requesting the supplied MPQ compression masks."""
        return cls(FILE_FLAG_COMPRESS, first_mask, next_mask, 0, 0)

    def encrypted(self):
        """Return a copy of these options with encryption enabled."""
        return type(self)(self.flags | FILE_FLAG_ENCRYPTED, self.compression_first, self.compression_next, self.locale, self.platform)



def _identity_selection(locale, platform):
    """Validate optional exact selectors while retaining default name behavior."""
    if locale is None and platform is None:
        return None
    if locale is None or platform is None:
        raise ValueError("locale and platform must be supplied together")
    return (_identity_selector(locale), _identity_selector(platform))


def _identity_call(operation, selection, *arguments):
    """Dispatch a unified Python operation to ordinary or exact native APIs."""
    if selection is None:
        return getattr(libmpq, operation)(*arguments)
    if operation == "libmpq__update_rename":
        return getattr(libmpq, operation + "_identity")(*arguments, *selection)
    native_name = (
        operation + "_from_identity" if operation == "libmpq__file_number"
        else operation + "_identity"
    )
    return getattr(libmpq, native_name)(
        *arguments[:2], *selection, *arguments[2:])


class _NativeHandleOwner:
    """Prevent Python copies from sharing ownership of one native handle."""

    def __copy__(self):
        raise TypeError("native handle owners cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("native handle owners cannot be copied")


class Update(_NativeHandleOwner):
    """Transactional edits to one filesystem MPQ; uncommitted changes abort."""

    def __init__(self, path):
        self._update = _VOID_PTR()
        libmpq.libmpq__update_begin(ctypes.byref(self._update), _as_bytes(path))

    @classmethod
    def begin(cls, path):
        """Begin an isolated update for an existing filesystem archive."""
        return cls(path)

    @classmethod
    def begin_mpqe(cls, path, auth_code):
        """Begin an MPQE transport update.

        Transport decoding/encryption does not independently authenticate an
        archive or guarantee detection of an incorrect authentication code.
        """
        code = _auth_code_bytes(auth_code)
        code_size = _checked_int(len(code), ctypes.c_size_t, "authentication code size")
        pointer = (ctypes.c_uint8 * code_size).from_buffer_copy(code) if code else None
        update = cls.__new__(cls)
        update._update = _VOID_PTR()
        libmpq.libmpq__update_begin_mpqe(
            ctypes.byref(update._update), _as_bytes(path), pointer, code_size
        )
        return update

    def _ensure_open(self):
        if not self._update:
            raise LibmpqStateError(ERROR_NOT_INITIALIZED, "update is closed")

    @staticmethod
    def _options(options):
        if options is None:
            return None
        if not isinstance(options, FileCreateOptions):
            raise TypeError("options must be FileCreateOptions")
        return ctypes.byref(options)

    def replace_data(self, name, data, options=None, *, locale=None, platform=None):
        """Stage bytes-like replacement; None uses native storage defaults."""
        selected = _identity_selection(locale, platform)
        self._stage_data(name, data, options,
                         lambda update, name, data, size, options:
                             _identity_call("libmpq__update_replace_data", selected, update, name, data, size, options))

    def replace_ranges(self, name, ranges, *, locale=None, platform=None):
        """Replace fixed-size plaintext ranges in order, with later ranges winning."""
        self._ensure_open()
        selected = _identity_selection(locale, platform)
        entries = tuple(ranges)
        count = _checked_int(len(entries), ctypes.c_size_t, "range count")
        native = (_ReplaceRange * count)()
        buffers = []
        for index, (offset, data) in enumerate(entries):
            offset = _checked_int(offset, _OFF_T, "range offset", error=OverflowError)
            with memoryview(data) as view:
                size = _checked_int(view.nbytes, ctypes.c_size_t, "range size")
                if size:
                    data = view if view.c_contiguous else view.tobytes()
                    buffer = (ctypes.c_uint8 * size).from_buffer_copy(data)
                    buffers.append(buffer)
                    native[index] = _ReplaceRange(offset, buffer, size)
                else:
                    native[index] = _ReplaceRange(offset, None, 0)
        _identity_call("libmpq__update_replace_ranges", selected, self._update,
                       _as_bytes(name), native if entries else None, count)

    def add_data(self, name, data, options=None):
        """Stage a new member; duplicate names fail without changing the transaction."""
        self._stage_data(name, data, options, libmpq.libmpq__update_add_data)

    def _stage_data(self, name, data, options, operation):
        self._ensure_open()
        native_options = self._options(options)
        view = memoryview(data)
        try:
            view = view.cast("B")
            size = _checked_int(len(view), _OFF_T, "data size")
            if view.readonly:
                buffer = (ctypes.c_uint8 * size).from_buffer_copy(view)
            else:
                buffer = (ctypes.c_uint8 * size).from_buffer(view)
            operation(
                self._update, _as_bytes(name), buffer if size else None,
                size, native_options
            )
        finally:
            view.release()

    def replace_path(self, name, source_path, options=None, *, locale=None, platform=None):
        """Stage path replacement; None uses native storage defaults."""
        self._ensure_open()
        native_options = self._options(options)
        _identity_call("libmpq__update_replace_path", _identity_selection(locale, platform), self._update, _as_bytes(name), _as_bytes(source_path), native_options)

    def add_path(self, name, source_path, options=None):
        """Stage a new member from a caller-owned source path."""
        self._ensure_open()
        libmpq.libmpq__update_add_path(
            self._update, _as_bytes(name), _as_bytes(source_path), self._options(options)
        )

    def sign(self, private_key, signature_type=SIGNATURE_WEAK):
        """Immediately sign the private stage; independent verification needs a public key."""
        self._ensure_open()
        _sign_with_key(libmpq.libmpq__update_sign, self._update, signature_type, private_key)

    def compact(self, filenames=None):
        """Stage compaction with optional strictly validated filename spellings.

        Names are copied only after actual candidate adoption, never on a no-op.
        Commit alone publishes the result. Names do not guarantee eligibility.
        """
        self._ensure_open()
        if filenames is None:
            libmpq.libmpq__update_compact(self._update)
            return
        if isinstance(filenames, (str, bytes, os.PathLike)):
            raise TypeError("filenames must be an iterable of filenames")
        values = tuple(filenames)
        count = _checked_int(len(values), ctypes.c_size_t, "filename count")
        pointer_limit = _INTEGER_RANGES[ctypes.c_size_t][1] // ctypes.sizeof(ctypes.c_char_p)
        if count > min(0xffffffff, pointer_limit):
            raise ValueError("filename count is not representable")
        encoded = []
        for value in values:
            if value is None:
                raise ValueError("filenames must not contain None")
            name = _as_bytes(value)
            if not name:
                raise ValueError("filenames must be nonempty")
            encoded.append(name)
        names = (ctypes.c_char_p * count)(*encoded) if encoded else None
        libmpq.libmpq__update_compact_ex(self._update, names, count)

    def timestamp(self, name, filetime, *, locale=None, platform=None):
        """Set an existing unsigned Windows FILETIME without changing the payload."""
        self._ensure_open()
        filetime = _checked_int(filetime, ctypes.c_uint64, "filetime")
        _identity_call("libmpq__update_timestamp", _identity_selection(locale, platform),
                       self._update, _as_bytes(name), filetime)

    def remove(self, name, *, locale=None, platform=None):
        """Stage removal of an existing member."""
        self._ensure_open()
        _identity_call("libmpq__update_remove", _identity_selection(locale, platform), self._update, _as_bytes(name))

    def rename(self, old_name, new_name, *, locale=None, platform=None):
        """Stage a filename change that preserves the selected locale/platform tuple."""
        self._ensure_open()
        _identity_call("libmpq__update_rename", _identity_selection(locale, platform), self._update, _as_bytes(old_name), _as_bytes(new_name))

    def change_identity(self, name, locale, platform, new_locale, new_platform):
        """Change the staged identity from (locale, platform) to the new tuple.

        The exact selector can be (0, 0). The filename and payload stay
        unchanged. An occupied destination raises LibmpqNotFoundError
        (ERROR_EXIST), leaving the prior valid stage intact.
        """
        self._ensure_open()
        libmpq.libmpq__update_change_identity(
            self._update, _as_bytes(name), _identity_selector(locale),
            _identity_selector(platform), _identity_selector(new_locale),
            _identity_selector(new_platform))

    def commit(self):
        """Publish staged changes and consume this handle, even on error."""
        self._ensure_open()
        handle, self._update = self._update, _VOID_PTR()
        libmpq.libmpq__update_commit(handle)

    def abort(self):
        """Discard staged changes and consume this handle, even on error."""
        self._ensure_open()
        handle, self._update = self._update, _VOID_PTR()
        libmpq.libmpq__update_abort(handle)

    def close(self):
        """Abort an active update; repeated closes are harmless."""
        if self._update:
            self.abort()

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            try:
                self.close()
            except BaseException:
                pass
        else:
            self.close()

    def __del__(self):
        try:
            self.close()
        except BaseException:
            pass


class Patch(_NativeHandleOwner):
    """Staged patch artifact; unfinished work is aborted on cleanup."""

    def __init__(self, base_archive, output_patch):
        self._patch = _VOID_PTR()
        libmpq.libmpq__patch_begin(
            ctypes.byref(self._patch), _as_bytes(base_archive), _as_bytes(output_patch)
        )

    @classmethod
    def begin(cls, base_archive, output_patch):
        """Begin creating a patch without modifying the base archive."""
        return cls(base_archive, output_patch)

    @classmethod
    def begin_mpqe(cls, base_archive, output_patch, auth_code):
        """Begin creating an MPQE-wrapped patch with caller-supplied authentication."""
        code = _auth_code_bytes(auth_code)
        code_size = _checked_int(len(code), ctypes.c_size_t, "authentication code size")
        pointer = (ctypes.c_uint8 * code_size).from_buffer_copy(code) if code else None
        patch = cls.__new__(cls)
        patch._patch = _VOID_PTR()
        libmpq.libmpq__patch_begin_mpqe(
            ctypes.byref(patch._patch), _as_bytes(base_archive), _as_bytes(output_patch),
            pointer, code_size
        )
        return patch

    def _ensure_open(self):
        if not self._patch:
            raise LibmpqStateError(ERROR_NOT_INITIALIZED, "patch is closed")

    def add_data(self, name, data, options=None):
        """Stage bytes-like addition; None passes ordinary writer defaults."""
        self._ensure_open()
        encoded_name = _as_bytes(name)
        native_options = Update._options(options)
        view = memoryview(data)
        try:
            view = view.cast("B")
            size = _checked_int(len(view), _OFF_T, "data size")
            if view.readonly:
                buffer = (ctypes.c_uint8 * size).from_buffer_copy(view)
            else:
                buffer = (ctypes.c_uint8 * size).from_buffer(view)
            libmpq.libmpq__patch_add_data(
                self._patch, encoded_name, buffer if size else None,
                size, native_options
            )
        finally:
            view.release()

    def add_path(self, name, source_path, options=None):
        """Stage path addition; None passes ordinary writer defaults."""
        self._ensure_open()
        encoded_name, encoded_path = _as_bytes(name), _as_bytes(source_path)
        libmpq.libmpq__patch_add_path(
            self._patch, encoded_name, encoded_path, Update._options(options)
        )

    def replace_data(self, name, data, options=None):
        """Stage bytes-like replacement; None passes native NULL options."""
        self._ensure_open()
        native_options = Update._options(options)
        view = memoryview(data)
        try:
            view = view.cast("B")
            size = _checked_int(len(view), _OFF_T, "data size")
            if view.readonly:
                buffer = (ctypes.c_uint8 * size).from_buffer_copy(view)
            else:
                buffer = (ctypes.c_uint8 * size).from_buffer(view)
            libmpq.libmpq__patch_replace_data(
                self._patch, _as_bytes(name), buffer if size else None,
                size, native_options
            )
        finally:
            view.release()

    def replace_path(self, name, source_path, options=None):
        """Stage path replacement; None passes native NULL options."""
        self._ensure_open()
        libmpq.libmpq__patch_replace_path(
            self._patch, _as_bytes(name), _as_bytes(source_path), Update._options(options)
        )

    def remove(self, name):
        """Stage a delete marker for an existing member."""
        self._ensure_open()
        libmpq.libmpq__patch_remove(self._patch, _as_bytes(name))

    @property
    def raw_chunk_size(self):
        """Return this patch writer's configured raw size without locking it."""
        self._ensure_open()
        size = ctypes.c_uint32()
        libmpq.libmpq__patch_raw_chunk_size_get(self._patch, ctypes.byref(size))
        return size.value

    @raw_chunk_size.setter
    def raw_chunk_size(self, size):
        """Configure the patch's v4 writer before any member begins or signing succeeds."""
        self._ensure_open()
        libmpq.libmpq__patch_raw_chunk_size_set(self._patch, _checked_int(size, ctypes.c_uint32, "raw chunk size"))

    def sign(self, private_key, signature_type=SIGNATURE_WEAK):
        """Configure weak or strong signing without consuming the patch."""
        self._ensure_open()
        _sign_with_key(libmpq.libmpq__patch_sign, self._patch, signature_type, private_key)

    def finish(self):
        """Publish the patch and consume this handle, even on native error."""
        self._ensure_open()
        handle, self._patch = self._patch, _VOID_PTR()
        libmpq.libmpq__patch_finish(handle)

    def abort(self):
        """Discard the patch and consume this handle, even on native error."""
        self._ensure_open()
        handle, self._patch = self._patch, _VOID_PTR()
        libmpq.libmpq__patch_abort(handle)

    def close(self):
        """Abort an active patch; repeated closes are harmless."""
        if self._patch:
            self.abort()

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            try:
                self.close()
            except BaseException:
                pass
        else:
            self.close()

    def __del__(self):
        try:
            self.close()
        except BaseException:
            pass


@dataclass(frozen=True)
class VerificationResult:
    """Member checksum coverage and mismatches, not whole-archive integrity."""

    checked: int
    unavailable: int
    mismatches: int


@dataclass(frozen=True)
class ArchiveMetadata:
    """Immutable archive metadata snapshot.

    version is the MPQ generation (1 through 4). files counts live canonical
    entries, including stored internal members where present. offset is the
    archive origin in the backing source. packed_size and unpacked_size sum
    stored and logical entry sizes, respectively.
    """

    packed_size: int
    unpacked_size: int
    offset: int
    version: int
    files: int


@dataclass(frozen=True)
class FileMetadata:
    """Immutable metadata snapshot for one MPQ file entry.

    offset is relative to the start of the MPQ archive. packed_size is the
    stored size and unpacked_size is the logical size.
    """

    packed_size: int
    unpacked_size: int
    offset: int
    blocks: int
    encrypted: bool
    compressed: bool
    imploded: bool


def _read_value(function, pointer_type, *arguments):
    """Call an output-parameter function and return its scalar value."""
    value = pointer_type()
    function(*arguments, ctypes.byref(value))
    return value.value


@dataclass(frozen=True)
class FileAttributes:
    """Stored compatibility metadata; flags distinguish missing fields from zero."""

    flags: int
    crc32: int
    filetime: int
    md5: bytes
    patch_bit: bool


class WriterFile(_NativeHandleOwner):
    """Explicitly closeable stream for one file being added to an archive."""

    def __init__(self, archive, name, size, options):
        """Begin a fixed-size file stream using copied storage options."""
        size = _checked_int(size, _OFF_T, "member size", minimum=0)
        self._archive, self._writer = archive, _VOID_PTR()
        self.expected_size, self.written_size = size, 0
        libmpq.libmpq__writer_begin(archive._mpq, _as_bytes(name), size, ctypes.byref(options), ctypes.byref(self._writer))

    def timestamp(self, filetime):
        """Set unsigned Windows FILETIME, not Unix time; generation must be enabled."""
        self._ensure_open()
        filetime = _checked_int(filetime, ctypes.c_uint64, "filetime")
        libmpq.libmpq__writer_timestamp(self._writer, filetime)

    def write(self, data):
        """Append bytes and reject writes beyond the declared logical size."""
        self._ensure_open()
        data = bytes(data)
        size = _checked_int(len(data), _OFF_T, "write size")
        if size > self.expected_size - self.written_size:
            raise ValueError("write exceeds declared file size")
        pointer = None if not data else (ctypes.c_uint8 * size).from_buffer_copy(data)
        libmpq.libmpq__writer_write(self._writer, pointer, size)
        self.written_size += size

    def finish(self):
        """Finalize the stream; native state becomes invalid even on failure."""
        if self._writer:
            writer, self._writer = self._writer, None
            if self._archive._opened:
                libmpq.libmpq__writer_finish(writer)

    def close(self):
        """Finish the stream and report native errors for incomplete streams."""
        self.finish()

    def _ensure_open(self):
        """Reject writes after native finalization."""
        if not self._writer or not self._archive._opened:
            raise LibmpqStateError(ERROR_NOT_INITIALIZED, "writer is closed")

    def __enter__(self):
        """Return this writer for a context-managed operation."""
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Finalize the writer when leaving its context."""
        try:
            self.close()
        except LibmpqError:
            if exc_type is None:
                raise


class _SinkState:
    """Retain caller-owned output and the synchronous ctypes thunks."""

    def __init__(self, sink):
        if not callable(getattr(sink, "write_at", None)):
            raise TypeError("sink must provide write_at(offset, data)")
        self.sink = sink
        self.abandoned = False
        self.write = _WRITE_AT_FN(self._write_at)
        self.read = (_READ_AT_FN(self._read_at) if callable(getattr(sink, "read_at", None))
                     else _READ_AT_FN())
        self.flush = (_FLUSH_FN(self._flush) if callable(getattr(sink, "flush", None))
                      else _FLUSH_FN())

    def release(self):
        self.sink = self.read = self.write = self.flush = None

    def _write_at(self, context, offset, buffer, size):
        try:
            if not self.abandoned and _callback_range(offset, size, _INTEGER_RANGES[_OFF_T][1]):
                # ctypes.string_at() takes C int and can narrow a size_t request.
                data = b""
                if size:
                    address = ctypes.addressof(buffer.contents)
                    data = bytes((ctypes.c_uint8 * size).from_address(address))
                written = self.sink.write_at(offset, data)
                if operator.index(written) == size:
                    return 0
        except LibmpqCallbackError as error:
            return _callback_status(error, ERROR_WRITE)
        except BaseException:
            pass
        return ERROR_WRITE

    def _read_at(self, context, offset, buffer, size):
        try:
            if not self.abandoned and _callback_range(offset, size, _INTEGER_RANGES[_OFF_T][1]):
                data = memoryview(self.sink.read_at(offset, size)).tobytes()
                if len(data) == size:
                    ctypes.memmove(buffer, data, size)
                    return 0
        except LibmpqCallbackError as error:
            return _callback_status(error, ERROR_READ)
        except BaseException:
            pass
        return ERROR_READ

    def _flush(self, context):
        try:
            if not self.abandoned:
                self.sink.flush()
                return 0
        except LibmpqCallbackError as error:
            return _callback_status(error, ERROR_CLOSE)
        except BaseException:
            pass
        return ERROR_CLOSE


class Writer(_NativeHandleOwner):
    """Closeable seekable archive creator."""

    def __init__(self, filename, version=ARCHIVE_VERSION_1, max_files=0, sector_size=0, flags=0, attributes=0):
        """Create an archive; nonzero ATTRIBUTE_* bits reserve one attributes file slot."""
        options = ArchiveCreateOptions(version, max_files, sector_size, flags, attributes)
        self._mpq = _VOID_PTR()
        libmpq.libmpq__archive_create(ctypes.byref(self._mpq), _as_bytes(filename), ctypes.byref(options))
        self.filename, self._opened = filename, True

    @classmethod
    def create_io(cls, sink, version=ARCHIVE_VERSION_1, max_files=0, sector_size=0,
                  flags=0, attributes=0):
        """Create in an empty borrowed sink with positioned writes and optional reads/flush.

        Raise LibmpqCallbackError in a callback to report a native error code.
        """
        options = ArchiveCreateOptions(version, max_files, sector_size, flags, attributes)
        return cls._create_sink(sink, options)

    @classmethod
    def create_mpqe_io(cls, sink, auth_code, version=ARCHIVE_VERSION_1, max_files=0,
                       sector_size=0, flags=0, attributes=0):
        """Emit an MPQE transport to a borrowed sink at close. Read-back is unnecessary."""
        options = ArchiveCreateOptions(version, max_files, sector_size, flags, attributes)
        return cls._create_sink(sink, options, _auth_code_bytes(auth_code))

    @classmethod
    def _create_sink(cls, sink, options, code=None):
        writer = cls.__new__(cls)
        writer._mpq, writer._opened = _VOID_PTR(), False
        writer.filename = None
        state = _SinkState(sink)
        try:
            if code is None:
                libmpq.libmpq__archive_create_io(
                    ctypes.byref(writer._mpq), None, state.read, state.write, state.flush,
                    ctypes.byref(options),
                )
            else:
                code_size = _checked_int(len(code), ctypes.c_size_t, "authentication code size")
                pointer = (ctypes.c_uint8 * code_size).from_buffer_copy(code) if code else None
                libmpq.libmpq__archive_create_mpqe_io(
                    ctypes.byref(writer._mpq), None, state.read, state.write, state.flush,
                    pointer, code_size, ctypes.byref(options),
                )
        except BaseException:
            state.release()
            raise
        writer._sink_state, writer._opened = state, True
        return writer

    @classmethod
    def create_mpqe(cls, filename, auth_code, version=ARCHIVE_VERSION_1,
                    max_files=0, sector_size=0, flags=0, attributes=0):
        """Create an MPQE-wrapped archive using caller-supplied authentication bytes."""
        code = _auth_code_bytes(auth_code)
        code_size = _checked_int(len(code), ctypes.c_size_t, "authentication code size")
        options = ArchiveCreateOptions(version, max_files, sector_size, flags, attributes)
        writer = cls.__new__(cls)
        writer._mpq = _VOID_PTR()
        pointer = (ctypes.c_uint8 * code_size).from_buffer_copy(code) if code else None
        libmpq.libmpq__archive_create_mpqe(
            ctypes.byref(writer._mpq), _as_bytes(filename), pointer, code_size, ctypes.byref(options)
        )
        writer.filename, writer._opened = filename, True
        return writer

    @property
    def raw_chunk_size(self):
        """Return the configured raw size; zero also describes older formats."""
        self._ensure_open()
        size = ctypes.c_uint32()
        libmpq.libmpq__archive_raw_chunk_size_get(self._mpq, ctypes.byref(size))
        return size.value

    @raw_chunk_size.setter
    def raw_chunk_size(self, size):
        """Configure v4 raw MD5 before member begin or successful signing."""
        self._ensure_open()
        libmpq.libmpq__archive_raw_chunk_size_set(self._mpq, _checked_int(size, ctypes.c_uint32, "raw chunk size"))

    def add(self, name, data, options=None):
        """Compatibility alias for :meth:`add_data`."""
        return self.add_data(name, data, options)

    def add_data(self, name, data, options=None):
        """Add complete bytes using raw storage or supplied options."""
        self._ensure_open()
        options, data = options or FileCreateOptions.raw(), bytes(data)
        size = _checked_int(len(data), _OFF_T, "data size")
        pointer = None if not data else (ctypes.c_uint8 * size).from_buffer_copy(data)
        return libmpq.libmpq__archive_add_data(self._mpq, _as_bytes(name), pointer, size, ctypes.byref(options))

    def sign(self, private_key, signature_type=SIGNATURE_WEAK):
        """Configure weak or plain strong signing at close using a raw private key."""
        self._ensure_open()
        _sign_with_key(libmpq.libmpq__archive_sign, self._mpq, signature_type, private_key)

    def begin(self, name, size, options=None):
        """Begin a streaming entry with a nonnegative signed 64-bit size."""
        self._ensure_open()
        return WriterFile(self, name, size, options or FileCreateOptions.raw())

    def add_path(self, name, source, options=None):
        """Add a filesystem file under an archive name."""
        self._ensure_open()
        options = options or FileCreateOptions.raw()
        return libmpq.libmpq__archive_add_path(self._mpq, _as_bytes(name), _as_bytes(source), ctypes.byref(options))

    def close(self):
        """Finalize and close the archive; repeated calls are harmless."""
        if self._opened:
            archive, self._mpq, self._opened = self._mpq, _VOID_PTR(), False
            try:
                libmpq.libmpq__archive_close(archive)
            finally:
                state = getattr(self, "_sink_state", None)
                if state is not None:
                    state.release()
                self._sink_state = None

    def _ensure_open(self):
        """Reject archive writes after close."""
        if not self._opened:
            raise LibmpqStateError(ERROR_NOT_INITIALIZED, "archive is closed")

    def __enter__(self):
        """Return this writer for context-managed archive creation."""
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Finalize the archive when leaving its context."""
        self.close()

    def __del__(self):
        """Best-effort cleanup that never raises during garbage collection."""
        try:
            state = getattr(self, "_sink_state", None)
            if state is not None:
                state.abandoned = True
            self.close()
        except Exception:
            pass


class Reader:
    """Buffered decoded reader over one file's MPQ sectors."""

    def __init__(self, file):
        """Initialize buffered access; native reads manage their own offset cache."""
        self._file, self._pos, self._buf, self._cur_block = file, 0, [], 0
        self._closed = False

    def close(self):
        """Close buffered access without retaining native cache references."""
        if not self._closed:
            self._closed = True

    def __enter__(self):
        """Return this reader for context-managed block access."""
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Close this reader on context exit."""
        self.close()

    def __iter__(self):
        """Return this reader as its own line iterator."""
        return self

    def __next__(self):
        """Return the next line or raise StopIteration at end of file."""
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    next = __next__

    def __repr__(self):
        """Return a concise debugging representation."""
        return "iter(%r)" % self._file

    def seek(self, offset, whence=os.SEEK_SET):
        """Move through decoded bytes, replaying sectors when rewinding."""
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._pos + offset
        elif whence == os.SEEK_END:
            target = self._file.unpacked_size + offset
        else:
            raise ValueError("invalid whence")
        if target < 0:
            raise ValueError("negative seek position")
        if target < self._pos:
            self._pos, self._buf, self._cur_block = 0, [], 0
        self.read(target - self._pos)

    def tell(self):
        """Return the current decoded byte position."""
        return self._pos

    def _read_block(self):
        """Decode the next sector and append it to the local queue."""
        size = _OFF_T()
        number = self._file._native_number
        block = _checked_int(self._cur_block, ctypes.c_uint32, "block index")
        libmpq.libmpq__block_size_unpacked(self._file._archive._mpq, number, block, ctypes.byref(size))
        buffer = _native_buffer(size.value)
        transferred = _OFF_T()
        libmpq.libmpq__block_read(self._file._archive._mpq, number, block, buffer, size.value, ctypes.byref(transferred))
        self._buf.append(bytes(buffer[:transferred.value]))
        self._cur_block += 1

    def read(self, size=-1):
        """Read up to ``size`` decoded bytes, or all remaining bytes for -1."""
        if size < -1:
            raise ValueError("size must be -1 or nonnegative")
        while (size < 0 or sum(map(len, self._buf)) < size) and self._cur_block < self._file.blocks:
            self._read_block()
        data = b"".join(self._buf)
        if size < 0:
            result, self._buf = data, []
        else:
            result, self._buf = data[:size], [data[size:]]
        self._pos += len(result)
        return result

    def readline(self):
        """Read one line, retaining its newline bytes when present."""
        result = bytearray()
        while True:
            value = self.read(1)
            if not value:
                return bytes(result)
            result.extend(value)
            if value == b"\n":
                return bytes(result)

    def readlines(self, sizehint=-1):
        """Read lines until EOF or the accumulated size hint."""
        lines = []
        while sizehint < 0 or sum(map(len, lines)) < sizehint:
            line = self.readline()
            if not line:
                break
            lines.append(line)
        return lines

    xreadlines = __iter__

    def __del__(self):
        """Best-effort reader cleanup that never raises during GC."""
        try:
            self.close()
        except Exception:
            pass


class _SourceState:
    """Keep a borrowed seek/read source and its native callback alive."""

    def __init__(self, source, size):
        size = _checked_int(size, _OFF_T, "source size", minimum=0)
        if not callable(getattr(source, "seek", None)) or not callable(getattr(source, "read", None)):
            raise TypeError("source must provide seek(offset) and read(size)")
        self.source = source
        self.size = size
        self._references = 0
        self._lock = threading.RLock()
        self._context = ctypes.py_object(self)
        self._callback = _READ_AT_FN(self._read_at)

    @property
    def context(self):
        return ctypes.cast(ctypes.pointer(self._context), _VOID_PTR)

    def acquire(self):
        self._references += 1
        return self

    def release(self):
        self._references -= 1
        if self._references == 0:
            self.source = None
            self._callback = None

    @staticmethod
    def _read_at(context, offset, buffer, size):
        """Satisfy one exact native random-access read without leaking exceptions."""
        try:
            state = ctypes.cast(context, ctypes.POINTER(ctypes.py_object)).contents.value
            if not _callback_range(offset, size, state.size):
                return ERROR_READ
            source = state.source
            if source is None:
                return ERROR_READ
            with state._lock:
                position = source.tell() if callable(getattr(source, "tell", None)) else None
                status = None
                try:
                    source.seek(offset)
                    data = source.read(size)
                except LibmpqCallbackError as error:
                    status = _callback_status(error, ERROR_READ)
                    return status
                finally:
                    if position is not None:
                        try:
                            source.seek(position)
                        except BaseException:
                            if status is None:
                                raise
            data = memoryview(data).tobytes()
            if len(data) != size:
                return ERROR_READ
            if size:
                ctypes.memmove(buffer, data, size)
            return 0
        except LibmpqCallbackError as error:
            return _callback_status(error, ERROR_READ)
        except BaseException:
            return ERROR_READ


class MpqStream(_NativeHandleOwner):
    """Closeable, seekable stream over a decoded MPQ member."""

    def __init__(self, native, source_state=None):
        self._stream = native
        self._source_state = source_state.acquire() if source_state is not None else None

    def _ensure_open(self):
        if not self._stream:
            raise LibmpqStateError(ERROR_NOT_INITIALIZED, "stream is closed")

    @property
    def size(self):
        """Return the immutable logical member size."""
        self._ensure_open()
        return _read_value(libmpq.libmpq__stream_size, _OFF_T, self._stream)

    def tell(self):
        """Return the current logical stream position."""
        self._ensure_open()
        return _read_value(libmpq.libmpq__stream_tell, _OFF_T, self._stream)

    def seek(self, offset, whence=os.SEEK_SET):
        """Seek with a signed 64-bit offset; the result must be within the member."""
        self._ensure_open()
        whence = _checked_int(whence, ctypes.c_int32, "whence")
        if whence not in (os.SEEK_SET, os.SEEK_CUR, os.SEEK_END):
            raise ValueError("invalid whence")
        libmpq.libmpq__stream_seek(self._stream, _checked_int(offset, _OFF_T, "seek offset"), whence)
        return self.tell()

    def read(self, size=-1):
        """Read decoded bytes; an omitted or negative size reads through EOF.

        A native read error raises LibmpqError with partial_data (bytes) and
        transferred (its length). tell() includes this progress. At EOF a
        successful read returns empty bytes.
        """
        self._ensure_open()
        if size is None:
            size = -1
        size = operator.index(size)
        if size < 0:
            size = self.size - self.tell()
        size = _checked_int(size, _OFF_T, "read size", minimum=0)
        if size == 0:
            return b""
        buffer = _native_buffer(size)
        transferred = _OFF_T()
        try:
            libmpq.libmpq__stream_read(
                self._stream, buffer, size, ctypes.byref(transferred)
            )
        except LibmpqError as error:
            error.partial_data = bytes(buffer[:transferred.value])
            error.transferred = transferred.value
            raise
        return bytes(buffer[:transferred.value])

    def read_into(self, buffer):
        """Read once into writable C-contiguous storage and return the byte count.

        EOF and empty buffers return zero. On a native error, transferred
        identifies the valid prefix in buffer and the cursor includes those
        bytes. The exception has no partial_data copy.
        """
        self._ensure_open()
        transferred = _OFF_T()
        with _writable_buffer(buffer) as (pointer, size):
            try:
                libmpq.libmpq__stream_read(self._stream, pointer, size, ctypes.byref(transferred))
            except LibmpqError as error:
                error.transferred = transferred.value
                raise
        return transferred.value

    def close(self):
        """Consume the native handle once; repeated Python closes are harmless."""
        if self._stream:
            stream, self._stream = self._stream, _VOID_PTR()
            try:
                libmpq.libmpq__stream_close(stream)
            finally:
                if self._source_state is not None:
                    self._source_state.release()
                    self._source_state = None

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class File:
    """Metadata and complete/block access wrapper for one MPQ entry.

    offset is the stored member position relative to the start of the MPQ.
    """

    def verify_block(self, block):
        """Return (stored Adler-32, mismatches), with zero or VERIFY_SECTOR_CRC bits.

        Unavailable/unused checksums raise LibmpqNotFoundError. Other native
        errors also raise. Complete lossless reads automatically verify available
        stored CRC32 and MD5 metadata.
        """
        self._archive._ensure_open()
        block = _checked_int(block, ctypes.c_uint32, "block index")
        checksum, mismatches = ctypes.c_uint32(), ctypes.c_uint32()
        libmpq.libmpq__block_verify(self._archive._mpq, self._native_number, block,
                                  ctypes.byref(checksum), ctypes.byref(mismatches))
        return checksum.value, mismatches.value

    def verify(self, flags=VERIFY_ALL):
        """Return mismatches as a subset of the requested VERIFY_* flags.

        The default VERIFY_ALL includes v4 member RAW MD5. Logical checksum
        requests require attributes; sector/raw-only checks do not.
        Unavailable checksums are skipped, so zero does not prove availability.
        Operation errors raise instead of returning a mismatch mask.
        """
        self._archive._ensure_open()
        flags = _checked_int(flags, ctypes.c_uint32, "verify flags")
        return _read_value(libmpq.libmpq__file_verify, ctypes.c_uint32,
                           self._archive._mpq, self._native_number, flags)

    def verify_result(self, flags=VERIFY_ALL, *, filename=None):
        """Return checked, unavailable and mismatch masks, defaulting to VERIFY_ALL.

        The optional filename supplies key context.
        """
        self._archive._ensure_open()
        flags = _checked_int(flags, ctypes.c_uint32, "verify flags")
        name = None if filename is None else _as_bytes(filename)
        checked, unavailable, mismatches = (ctypes.c_uint32() for _ in range(3))
        libmpq.libmpq__file_verify_ex(
            self._archive._mpq, self._native_number, name, flags,
            ctypes.byref(checked), ctypes.byref(unavailable), ctypes.byref(mismatches))
        return VerificationResult(checked.value, unavailable.value, mismatches.value)

    def attributes(self):
        """Return stored member attributes without performing verification.

        A valid classic block-table row is required. A readable BET-only
        member can raise LibmpqFormatError (ERROR_FORMAT) here. With a
        valid classic row, an absent attributes file raises LibmpqNotFoundError.
        """
        self._archive._ensure_open()
        value = _FileAttributes()
        libmpq.libmpq__file_attributes(self._archive._mpq, self._native_number, ctypes.byref(value))
        return FileAttributes(value.flags, value.crc32, value.filetime,
                              bytes(value.md5), bool(value.patch_bit))

    def __init__(self, archive, number):
        """Load metadata for one public numeric file number."""
        self._archive = archive
        self.number = _checked_int(number, ctypes.c_uint32, "file number")
        self.packed_size = _read_value(libmpq.libmpq__file_size_packed, _OFF_T, archive._mpq, self.number)
        self.unpacked_size = _read_value(libmpq.libmpq__file_size_unpacked, _OFF_T, archive._mpq, self.number)
        self.offset = _read_value(libmpq.libmpq__file_offset, _OFF_T, archive._mpq, self.number)
        self.blocks = _read_value(libmpq.libmpq__file_blocks, ctypes.c_uint32, archive._mpq, self.number)
        self.flags = _read_value(libmpq.libmpq__file_flags, ctypes.c_uint32, archive._mpq, self.number)
        self.encrypted = bool(self.flags & FILE_FLAG_ENCRYPTED)
        self.compressed = bool(self.flags & FILE_FLAG_COMPRESS)
        self.imploded = bool(self.flags & FILE_FLAG_IMPLODE)

    @property
    def _native_number(self):
        return _checked_int(self.number, ctypes.c_uint32, "file number")

    def metadata(self):
        """Return an immutable metadata snapshot for this entry."""
        return FileMetadata(self.packed_size, self.unpacked_size, self.offset, self.blocks, self.encrypted, self.compressed, self.imploded)

    def read(self):
        """Read and decode the complete entry into Python bytes."""
        number = self._native_number
        size = _checked_int(self.unpacked_size, _OFF_T, "read size", minimum=0)
        buffer = _native_buffer(size)
        transferred = _OFF_T()
        libmpq.libmpq__file_read(self._archive._mpq, number, buffer if size else None,
                                size, ctypes.byref(transferred))
        return bytes(buffer[:transferred.value])

    def read_into(self, buffer):
        """Read and verify the whole member into writable C-contiguous storage.

        Return the number of bytes written on success. A native error may
        leave bytes in buffer, but it does not report a valid prefix.
        """
        self._archive._ensure_open()
        transferred = _OFF_T()
        with _writable_buffer(buffer) as (pointer, size):
            libmpq.libmpq__file_read(self._archive._mpq, self._native_number,
                                    pointer, size, ctypes.byref(transferred))
        return transferred.value

    @property
    def patch_payload_size(self):
        """Decoded PTCH size, not the final patched target size."""
        self._archive._ensure_open()
        return _read_value(libmpq.libmpq__patch_payload_size, _OFF_T,
                           self._archive._mpq, self._native_number)

    def read_patch_payload(self, filename=None):
        """Return validated PTCH bytes without applying the patch or its prefix.

        Pass the physical member filename when encryption requires a named key.
        The filename must not contain NUL. The returned bytes are caller-owned.
        """
        self._archive._ensure_open()
        name = None if filename is None else _as_bytes(filename)
        size = self.patch_payload_size
        if size < 0 or size > sys.maxsize:
            raise LibmpqSizeError(ERROR_SIZE, "PTCH payload size cannot fit in Python memory")
        buffer = _native_buffer(size)
        transferred = _OFF_T()
        libmpq.libmpq__patch_payload_read(
            self._archive._mpq, self._native_number, name,
            None if size == 0 else buffer, size, ctypes.byref(transferred))
        if transferred.value < 0 or transferred.value > size:
            raise LibmpqSizeError(ERROR_SIZE, "Invalid native PTCH byte count")
        return bytes(buffer[:transferred.value])

    def read_patch_payload_into(self, buffer, filename=None):
        """Read validated physical PTCH bytes into writable C-contiguous storage.

        Return the decoded payload byte count. filename supplies the optional
        physical member name for key derivation.
        """
        self._archive._ensure_open()
        name = None if filename is None else _as_bytes(filename)
        transferred = _OFF_T()
        with _writable_buffer(buffer) as (pointer, size):
            libmpq.libmpq__patch_payload_read(self._archive._mpq, self._native_number, name,
                                             pointer, size, ctypes.byref(transferred))
        return transferred.value

    def read_block(self, block):
        """Decode one block with native offset-cache management."""
        block = operator.index(block)
        if block < 0 or block >= self.blocks:
            raise IndexError("block not in file")
        with self.open_reader() as reader:
            reader._cur_block = block
            reader._read_block()
            return reader._buf.pop()

    def read_block_into(self, block, buffer):
        """Decode a block into writable C-contiguous storage and return its byte count.

        The capacity must cover the nominal unpacked block size. The returned
        count can be smaller. This operation performs block decoding.
        """
        self._archive._ensure_open()
        block = _checked_int(block, ctypes.c_uint32, "block index")
        transferred = _OFF_T()
        with _writable_buffer(buffer) as (pointer, size):
            libmpq.libmpq__block_read(self._archive._mpq, self._native_number, block,
                                     pointer, size, ctypes.byref(transferred))
        return transferred.value

    def block_size(self, block):
        """Compatibility alias for block_size_unpacked()."""
        return self.block_size_unpacked(block)

    def block_size_unpacked(self, block):
        """Return one block's expected logical size from archive metadata."""
        block = _checked_int(block, ctypes.c_uint32, "block index")
        with self.open_reader():
            size = _OFF_T()
            libmpq.libmpq__block_size_unpacked(self._archive._mpq, self._native_number, block, ctypes.byref(size))
            return size.value

    def block_size_packed(self, block):
        """Return stored block bytes, excluding offset/checksum tables."""
        self._archive._ensure_open()
        block = _checked_int(block, ctypes.c_uint32, "block index")
        return _read_value(libmpq.libmpq__block_size_packed, _OFF_T,
                           self._archive._mpq, self._native_number, block)

    def block_compression(self, block):
        """Return the stored method byte, not a writer selector; zero means raw."""
        self._archive._ensure_open()
        block = _checked_int(block, ctypes.c_uint32, "block index")
        return _read_value(libmpq.libmpq__block_compression, ctypes.c_uint32,
                           self._archive._mpq, self._native_number, block)

    def open_reader(self):
        """Return a context-managed buffered reader over this entry."""
        return Reader(self)

    def __bytes__(self):
        """Return the complete unpacked payload as bytes."""
        return self.read()

    def __repr__(self):
        """Return a debugging representation containing archive and number."""
        return "%r[%i]" % (self._archive, self.number)

    def __iter__(self):
        """Return a buffered reader over this entry."""
        return self.open_reader()


class Archive(_NativeHandleOwner):
    """Opened MPQ archive with metadata, lookup, extraction, and clone support.

    version reports the MPQ generation (1 through 4). files counts live
    canonical entries, including stored internal members where present.
    offset is the archive origin in the backing source and can be nonzero
    for embedded archives. See ArchiveMetadata for the snapshot fields.
    """

    # Only the plain path opener establishes a host path for embedded members.
    _host_path = None

    def __init__(self, source, offset=-1):
        """Open a NUL-free path or a raw embedded File from a live plain MPQ."""
        self._source = source
        if isinstance(source, File):
            parent = source._archive
            parent._ensure_open()
            host_path = parent._host_path
            if host_path is None:
                raise ValueError("embedded path reopening requires a path-backed plain MPQ parent")
            if (source.encrypted or source.compressed or source.imploded
                    or source.flags & (FILE_FLAG_PATCH_FILE | FILE_FLAG_DELETE_MARKER)
                    or source.packed_size < source.unpacked_size):
                raise ValueError("embedded archives must be stored raw")
            offset = _checked_int(parent.offset + source.offset, _OFF_T, "embedded offset", minimum=0)
            self.filename = parent.filename
        else:
            offset = _checked_int(offset, _OFF_T, "archive offset")
            self.filename = os.fspath(source)
            host_path = _as_bytes(self.filename)
            if host_path and not os.path.isabs(host_path):
                # Pin the working directory without collapsing symlink/.. on POSIX.
                host_path = (os.path.abspath(host_path) if os.name == "nt"
                             else os.path.join(os.getcwdb(), host_path))
        self._mpq = _VOID_PTR()
        self._source_state = None
        libmpq.libmpq__archive_open(ctypes.byref(self._mpq), host_path, offset)
        self._host_path = host_path
        self._opened = True
        self._load_metadata()

    @classmethod
    def open(cls, source, offset=-1):
        """Open a path at a signed 64-bit offset; -1 scans for an MPQ header."""
        return cls(source, offset)

    @classmethod
    def open_mpqe(cls, path, auth_code, offset=-1):
        """Open a caller-authenticated MPQE stream containing an MPQ archive."""
        offset = _checked_int(offset, _OFF_T, "archive offset")
        code = _auth_code_bytes(auth_code)
        code_size = _checked_int(len(code), ctypes.c_size_t, "authentication code size")
        archive = object.__new__(cls)
        archive._source = path
        archive.filename = os.fspath(path)
        archive._mpq = _VOID_PTR()
        archive._source_state = None
        buffer = None if not code else (ctypes.c_uint8 * code_size).from_buffer_copy(code)
        pointer = None if buffer is None else ctypes.cast(buffer, _BYTE_PTR)
        libmpq.libmpq__archive_open_mpqe(
            ctypes.byref(archive._mpq), _as_bytes(archive.filename), offset, pointer, code_size
        )
        archive._opened = True
        archive._load_metadata()
        return archive

    @classmethod
    def open_io(cls, source, size, offset=-1, source_name=None):
        """Open a borrowed seekable source using exact random-access callbacks.

        Raise LibmpqCallbackError in a callback to report a native error code.
        """
        offset = _checked_int(offset, _OFF_T, "archive offset")
        state = _SourceState(source, size)
        archive = object.__new__(cls)
        archive._source = source_name if source_name is not None else "<custom source>"
        archive.filename, archive._mpq = source_name, _VOID_PTR()
        archive._source_state = state.acquire()
        try:
            libmpq.libmpq__archive_open_io(
                ctypes.byref(archive._mpq), state.context, state._callback, state.size,
                offset, None if source_name is None else _as_bytes(source_name)
            )
            archive._opened = True
            archive._load_metadata()
            return archive
        except Exception:
            archive._source_state.release()
            archive._source_state = None
            raise

    @classmethod
    def open_mpqe_io(cls, source, size, auth_code, offset=-1, source_name=None):
        """Open a borrowed seekable MPQE source using an exact-read callback."""
        offset = _checked_int(offset, _OFF_T, "archive offset")
        code = _auth_code_bytes(auth_code)
        code_size = _checked_int(len(code), ctypes.c_size_t, "authentication code size")
        state = _SourceState(source, size)
        archive = object.__new__(cls)
        archive._source = source_name if source_name is not None else "<custom source>"
        archive.filename, archive._mpq = source_name, _VOID_PTR()
        archive._source_state = state.acquire()
        buffer = None if not code else (ctypes.c_uint8 * code_size).from_buffer_copy(code)
        try:
            libmpq.libmpq__archive_open_mpqe_io(
                ctypes.byref(archive._mpq), state.context, state._callback, state.size, offset,
                None if buffer is None else ctypes.cast(buffer, _BYTE_PTR), code_size,
                None if source_name is None else _as_bytes(source_name)
            )
            archive._opened = True
            archive._load_metadata()
            return archive
        except Exception:
            archive._source_state.release()
            archive._source_state = None
            raise

    def attributes(self):
        """Return archive-wide flags or None if absent. Malformed metadata raises."""
        self._ensure_open()
        try:
            return _read_value(libmpq.libmpq__archive_attributes, ctypes.c_uint32, self._mpq)
        except LibmpqNotFoundError:
            return None

    def signatures(self):
        """Return signature type bits; malformed internal files raise."""
        self._ensure_open()
        return _read_value(libmpq.libmpq__archive_signatures, ctypes.c_uint32, self._mpq)

    def file_number(self, name, *, locale=None, platform=None):
        """Resolve a filename, optionally selecting an exact locale/platform tuple.

        Ordinary lookup tries HET/BET when present and falls back to classic
        lookup on a miss. Exact lookup can use supported HET/BET identities.
        A HET/BET-only identity accepts only (0, 0), with no selector fallback.
        """
        self._ensure_open()
        number = ctypes.c_uint32()
        _identity_call("libmpq__file_number", _identity_selection(locale, platform), self._mpq, _as_bytes(name), ctypes.byref(number))
        return number.value

    def file_number_from_hash(self, hashes):
        """Return a canonical file number using the classic hash table.

        Supply a sequence of three unsigned 32-bit integers in file_hash() order.
        Missing classic entries or tables raise LibmpqNotFoundError.
        Use file_number() for filename-based HET/BET lookup.
        """
        self._ensure_open()
        if not isinstance(hashes, _Sequence) or isinstance(hashes, (str, bytes, bytearray)):
            raise TypeError("hashes must be a sequence of integers")
        if len(hashes) != 3:
            raise ValueError("hashes must contain exactly three values")
        values = tuple(_checked_int(hashes[index], ctypes.c_uint32, "hash value")
                       for index in range(3))
        return _read_value(libmpq.libmpq__file_number_from_hash, ctypes.c_uint32,
                           self._mpq, *values)

    def _file_identity(self, encoded, ordinal):
        native = _FileIdentity()
        libmpq.libmpq__file_identity(self._mpq, encoded, ordinal, ctypes.byref(native))
        return FileIdentity(native.file_number, native.flags, native.locale, native.platform)

    def file_identity(self, name, identity_index):
        """Return one FileIdentity at a zero-based ordinal in native slot order.

        The order is independent of locale priority. An absent ordinal raises
        LibmpqNotFoundError with ERROR_EXIST. Use variants() to enumerate them all.
        """
        self._ensure_open()
        encoded = _as_bytes(name)
        ordinal = _checked_int(identity_index, ctypes.c_uint32, "identity index")
        return self._file_identity(encoded, ordinal)

    def variants(self, name):
        """Return immutable identities in native slot order, without fallback."""
        self._ensure_open()
        encoded, result = _as_bytes(name), []
        for ordinal in range(0x100000000):
            try:
                identity = self._file_identity(encoded, ordinal)
            except LibmpqNotFoundError:
                return tuple(result)
            result.append(identity)
        raise OverflowError("too many identities")

    def open_stream(self, member, *, locale=None, platform=None):
        """Open an ordinary incremental member stream by filename or number.

        Supply both selectors for an exact filename identity, including
        (0, 0). The stream owns a clone that can outlive this archive but
        still depends on any caller-owned callback source.
        """
        self._ensure_open()
        selected = _identity_selection(locale, platform)
        stream = _VOID_PTR()
        if isinstance(member, (str, bytes, os.PathLike)):
            _identity_call("libmpq__stream_open_name", selected, self._mpq, _as_bytes(member), ctypes.byref(stream))
        else:
            if selected is not None:
                raise ValueError("numeric streams do not accept identity selectors")
            number = _checked_int(member, ctypes.c_uint32, "file number", error=IndexError)
            libmpq.libmpq__stream_open(self._mpq, number, ctypes.byref(stream))
        return MpqStream(stream, self._source_state)

    def verify_ex(self, flags=VERIFY_METADATA_ALL):
        """Verify archive structural and RAW metadata, defaulting to VERIFY_METADATA_ALL."""
        self._ensure_open()
        flags = _checked_int(flags, ctypes.c_uint32, "verify flags")
        checked, unavailable, mismatches = (ctypes.c_uint32() for _ in range(3))
        libmpq.libmpq__archive_verify_ex(
            self._mpq, flags, ctypes.byref(checked), ctypes.byref(unavailable),
            ctypes.byref(mismatches))
        return VerificationResult(checked.value, unavailable.value, mismatches.value)

    def verify(self, public_key, signature_type=SIGNATURE_WEAK):
        """Return mismatch bits using a weak 128-byte or strong 512-byte public key."""
        self._ensure_open()
        signature_type = _checked_int(signature_type, ctypes.c_uint32, "signature type")
        key = bytes(public_key)
        size = _checked_int(len(key), ctypes.c_size_t, "public key size")
        pointer = (ctypes.c_uint8 * size).from_buffer_copy(key)
        return _read_value(libmpq.libmpq__archive_verify, ctypes.c_uint32,
                           self._mpq, signature_type, pointer, size)

    def _load_metadata(self):
        """Populate archive metadata from native queries."""
        packed, unpacked, offset = _OFF_T(), _OFF_T(), _OFF_T()
        version, files = ctypes.c_uint32(), ctypes.c_uint32()
        libmpq.libmpq__archive_size_packed(self._mpq, ctypes.byref(packed))
        libmpq.libmpq__archive_size_unpacked(self._mpq, ctypes.byref(unpacked))
        libmpq.libmpq__archive_offset(self._mpq, ctypes.byref(offset))
        libmpq.libmpq__archive_version(self._mpq, ctypes.byref(version))
        libmpq.libmpq__archive_files(self._mpq, ctypes.byref(files))
        self.packed_size, self.unpacked_size = packed.value, unpacked.value
        self.offset, self.version, self.files = offset.value, version.value, files.value

    @property
    def raw_chunk_size(self):
        """Return loaded v4 raw policy, or zero for older archive generations."""
        self._ensure_open()
        size = ctypes.c_uint32()
        libmpq.libmpq__archive_raw_chunk_size_get(self._mpq, ctypes.byref(size))
        return size.value

    def metadata(self):
        """Return an ArchiveMetadata snapshot of sizes, origin, generation and entry count."""
        return ArchiveMetadata(self.packed_size, self.unpacked_size, self.offset, self.version, self.files)

    @classmethod
    def open_patch(cls, base, patches, prefixes=None):
        """Materialize ordered borrowed inputs as an independent read-only archive.

        Pass one prefix per layer when supplying prefixes. None or a None
        entry requests inference; "" selects root. After success the result
        retains no inputs. Keep callback resources alive for any other
        archives, clones or ordinary streams still using them.
        """
        if not isinstance(base, Archive):
            raise TypeError("base must be an Archive")
        layers, handles, names, count = base._patch_inputs(patches, prefixes)
        result = object.__new__(cls)
        result._source = result.filename = "<patch composition>"
        result._mpq, result._source_state, result._opened = _VOID_PTR(), None, False
        libmpq.libmpq__archive_open_patch(ctypes.byref(result._mpq), base._mpq,
                                        handles, names, count)
        result._opened = True
        try:
            result._load_metadata()
        except BaseException:
            try:
                result.close()
            except LibmpqError:
                pass
            raise
        return result

    def _patch_inputs(self, patches, prefixes):
        """Marshal borrowed inputs and keep the archive objects alive."""
        layers = tuple(patches)
        count = _checked_int(len(layers), ctypes.c_size_t, "patch count")
        self._ensure_open()
        for layer in layers:
            if not isinstance(layer, Archive):
                raise TypeError("patches must contain Archive objects")
            layer._ensure_open()
        encoded = None
        if prefixes is not None:
            values = tuple(prefixes)
            if len(values) != count:
                raise ValueError("prefix count must match patch count")
            encoded = tuple(None if value is None else _as_bytes(value) for value in values)
        handles = (_VOID_PTR * count)(*(layer._mpq for layer in layers))
        names = None if encoded is None else (ctypes.c_char_p * count)(*encoded)
        return layers, handles, names, count

    def open_patch_stream(self, filename, patches, prefixes=None, *, locale=None, platform=None):
        """Open a verified seekable member stream detached from all input archives.

        Layers apply in order with the same prefixes as open_patch().
        Omit both selectors for ordinary lookup in the final view, or pass
        both for an exact tuple, including (0, 0). Opening reconstructs and
        verifies the selected payload in private scratch storage. The caller
        may close the inputs after success. Closing the stream releases its
        scratch resources.
        """
        selected = _identity_selection(locale, platform)
        name = _as_bytes(filename)
        if not name:
            raise ValueError("filename must be nonempty")
        layers, handles, names, count = self._patch_inputs(patches, prefixes)
        native = _VOID_PTR()
        arguments = (self._mpq, handles, names, count, name)
        if selected is None:
            libmpq.libmpq__stream_open_patch(*arguments, ctypes.byref(native))
        else:
            libmpq.libmpq__stream_open_patch_identity(*arguments, *selected, ctypes.byref(native))
        try:
            return MpqStream(native)
        except BaseException:
            try:
                libmpq.libmpq__stream_close(native)
            except LibmpqError:
                pass
            raise

    def clone(self):
        """Return an independently closable native handle sharing any callback source."""
        self._ensure_open()
        clone = object.__new__(type(self))
        clone._source, clone.filename, clone._mpq = self._source, self.filename, _VOID_PTR()
        clone._host_path = self._host_path
        libmpq.libmpq__archive_clone(ctypes.byref(clone._mpq), self._mpq)
        clone._source_state = (self._source_state.acquire()
                               if self._source_state is not None else None)
        clone._opened = True
        clone._load_metadata()
        return clone

    def close(self):
        """Close the native archive handle; repeated calls are harmless."""
        if self._opened:
            archive, self._mpq, self._opened = self._mpq, _VOID_PTR(), False
            self._host_path = None
            try:
                libmpq.libmpq__archive_close(archive)
            finally:
                if self._source_state is not None:
                    self._source_state.release()
                    self._source_state = None

    def _ensure_open(self):
        """Reject operations after archive close."""
        if not self._opened:
            raise LibmpqStateError(ERROR_NOT_INITIALIZED, "archive is closed")

    def __enter__(self):
        """Return this archive for context-managed reading."""
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Close the native archive on context exit."""
        self.close()

    def __len__(self):
        """Return the number of public file entries."""
        return self.files

    def __contains__(self, item):
        """Return whether a filename or numeric file number is present."""
        self._ensure_open()
        if isinstance(item, (str, bytes, os.PathLike)):
            number = ctypes.c_uint32()
            try:
                libmpq.libmpq__file_number(self._mpq, _as_bytes(item), ctypes.byref(number))
            except LibmpqNotFoundError:
                return False
            return True
        return isinstance(item, int) and 0 <= item < self.files

    def __getitem__(self, item):
        """Return a :class:`File` selected by name or public numeric number."""
        self._ensure_open()
        if isinstance(item, (str, bytes, os.PathLike)):
            number = ctypes.c_uint32()
            libmpq.libmpq__file_number(self._mpq, _as_bytes(item), ctypes.byref(number))
            item = number.value
        if not isinstance(item, int) or not 0 <= item < self.files:
            raise IndexError("file not in archive")
        return File(self, item)

    def __iter__(self):
        """Iterate over public file wrappers in numeric order."""
        for number in range(self.files):
            yield File(self, number)

    def __repr__(self):
        """Return a debugging representation containing the source path."""
        return "mpq.Archive(%r)" % self._source

    def __del__(self):
        """Best-effort archive cleanup that never raises during garbage collection."""
        try:
            self.close()
        except Exception:
            pass


if __name__ == "__main__":
    import sys
    with Archive(sys.argv[1]) as archive:
        print(repr(archive))
        for file in archive:
            print(file, file.metadata())
