/*
 * Copyright (c) 2026 Maik Broemme <mbroemme@libmpq.org>
 *
 * This file is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation; either version 2.1 of the License, or
 * (at your option) any later version.
 */

/** Staged patch archive creation. */
module libmpq.patch;

import libmpq.errors : MPQException, checkStatus, checkedStringz;
import libmpq.native;
import libmpq.options : FileOptions;

/** A patch artifact whose unpublished changes are aborted on destruction. */
final class Patch {
    private mpq_patch_s* handle;

    private this(mpq_patch_s* handle) { this.handle = handle; }

    /** Begin a patch without changing its base archive. */
    static Patch begin(string baseArchive, string outputPatch) {
        auto patch = new Patch(null);
        checkStatus(libmpq__patch_begin(&patch.handle, checkedStringz(baseArchive),
                    checkedStringz(outputPatch)), "libmpq__patch_begin");
        return patch;
    }

    /** Begin an MPQE-wrapped patch using borrowed authentication bytes. */
    static Patch beginMpqe(string baseArchive, string outputPatch,
                           const(ubyte)[] authCode) {
        auto patch = new Patch(null);
        checkStatus(libmpq__patch_begin_mpqe(&patch.handle, checkedStringz(baseArchive),
                    checkedStringz(outputPatch), authCode.length == 0 ? null : authCode.ptr,
                    authCode.length), "libmpq__patch_begin_mpqe");
        return patch;
    }

    /** Stage ordinary addition using native ordinary writer defaults. */
    void addData(string name, const(ubyte)[] data) {
        addDataImpl(name, data, null);
    }

    /** Stage ordinary addition with explicit ordinary-member storage options. */
    void addData(string name, const(ubyte)[] data, FileOptions options) {
        auto nativeOptions = options.nativeOptions();
        addDataImpl(name, data, &nativeOptions);
    }

    private void addDataImpl(string name, const(ubyte)[] data,
                                 const(mpq_file_options_s)* options) {
        ensureOpen();
        auto encoded = checkedStringz(name);
        if (data.length > cast(size_t)long.max)
            throw new MPQException("Patch.addData", ERROR_SIZE);
        checkStatus(libmpq__patch_add_data(handle, encoded,
                    data.length == 0 ? null : data.ptr, cast(off_t)data.length,
                    options), "libmpq__patch_add_data");
    }

    /** Stage path ordinary addition using native ordinary writer defaults. */
    void addPath(string name, string sourcePath) {
        addPathImpl(name, sourcePath, null);
    }

    /** Stage path ordinary addition with explicit ordinary-member storage options. */
    void addPath(string name, string sourcePath, FileOptions options) {
        auto nativeOptions = options.nativeOptions();
        addPathImpl(name, sourcePath, &nativeOptions);
    }

    private void addPathImpl(string name, string sourcePath,
                                 const(mpq_file_options_s)* options) {
        ensureOpen();
        checkStatus(libmpq__patch_add_path(handle, checkedStringz(name),
                    checkedStringz(sourcePath), options),
                    "libmpq__patch_add_path");
    }

    /** Stage replacement using native patch storage defaults. */
    void replaceData(string name, const(ubyte)[] data) {
        replaceDataImpl(name, data, null);
    }

    /** Stage replacement with explicit patch-member storage options. */
    void replaceData(string name, const(ubyte)[] data, FileOptions options) {
        auto nativeOptions = options.nativeOptions();
        replaceDataImpl(name, data, &nativeOptions);
    }

    private void replaceDataImpl(string name, const(ubyte)[] data,
                                 const(mpq_file_options_s)* options) {
        ensureOpen();
        if (data.length > cast(size_t)long.max)
            throw new MPQException("Patch.replaceData", ERROR_SIZE);
        checkStatus(libmpq__patch_replace_data(handle, checkedStringz(name),
                    data.length == 0 ? null : data.ptr, cast(off_t)data.length,
                    options), "libmpq__patch_replace_data");
    }

    /** Stage path replacement using native patch storage defaults. */
    void replacePath(string name, string sourcePath) {
        replacePathImpl(name, sourcePath, null);
    }

    /** Stage path replacement with explicit patch-member storage options. */
    void replacePath(string name, string sourcePath, FileOptions options) {
        auto nativeOptions = options.nativeOptions();
        replacePathImpl(name, sourcePath, &nativeOptions);
    }

    private void replacePathImpl(string name, string sourcePath,
                                 const(mpq_file_options_s)* options) {
        ensureOpen();
        checkStatus(libmpq__patch_replace_path(handle, checkedStringz(name),
                    checkedStringz(sourcePath), options),
                    "libmpq__patch_replace_path");
    }

    /** Stage a delete marker for an existing named member. */
    void remove(string name) {
        ensureOpen();
        checkStatus(libmpq__patch_remove(handle, checkedStringz(name)),
                    "libmpq__patch_remove");
    }

    /** Query configured policy without changing it or locking configuration. */
    uint getRawChunkSize() {
        ensureOpen();
        uint result;
        checkStatus(libmpq__patch_raw_chunk_size_get(handle, &result),
                    "libmpq__patch_raw_chunk_size_get");
        return result;
    }

    /** Configure v4 raw MD5 before any member begins or signing succeeds. */
    void setRawChunkSize(uint size) {
        ensureOpen();
        checkStatus(libmpq__patch_raw_chunk_size_set(handle, size),
                    "libmpq__patch_raw_chunk_size_set");
    }

    /** Configure weak signing with the existing raw private-key convention. */
    void sign(const(ubyte)[] privateKey) {
        sign(privateKey, SIGNATURE_WEAK);
    }

    /** Configure weak or strong signing without consuming the patch. */
    void sign(const(ubyte)[] privateKey, uint signatureType) {
        ensureOpen();
        checkStatus(libmpq__patch_sign(handle, signatureType, privateKey.ptr,
                    privateKey.length), "libmpq__patch_sign");
    }

    /** Publish this patch; the handle is consumed even on native error. */
    void finish() {
        auto current = take();
        checkStatus(libmpq__patch_finish(current), "libmpq__patch_finish");
    }

    /** Discard this patch; the handle is consumed even on native error. */
    void abort() {
        auto current = take();
        checkStatus(libmpq__patch_abort(current), "libmpq__patch_abort");
    }

    /** Abort an active patch; repeated wrapper closes are harmless. */
    void close() {
        if (handle !is null) abort();
    }

    /** Best-effort abort of an unfinished patch. */
    ~this() {
        if (handle !is null) {
            auto current = handle;
            handle = null;
            libmpq__patch_abort(current);
        }
    }

    private mpq_patch_s* take() {
        ensureOpen();
        auto current = handle;
        handle = null;
        return current;
    }

    private void ensureOpen() {
        if (handle is null)
            throw new MPQException("Patch", ERROR_NOT_INITIALIZED);
    }
}
