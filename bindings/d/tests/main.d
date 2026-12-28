/*
 * Copyright (c) 2026 Maik Broemme <mbroemme@libmpq.org>
 *
 * This file is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation; either version 2.1 of the License, or
 * (at your option) any later version.
 */

/** End-to-end D binding tests using deterministic native archives. */
module libmpq.d_tests;

import std.file : exists, mkdir, read, remove, rename, rmdir, write;
import std.path : buildPath;
import std.process : environment;
import std.conv : hexString;
import libmpq.mpq;
import facade = libmpq.mpq;

static assert(__traits(compiles, &libmpq__writer_begin));
static assert(__traits(compiles, &libmpq__writer_write));
static assert(__traits(compiles, &libmpq__writer_finish));
static assert(__traits(compiles, &libmpq__writer_timestamp));

static foreach (name; ["libversion", "archive_open", "writer_begin", "writer_write",
                      "writer_finish", "writer_timestamp", "file_unpacked_size",
                      "MPQ_FUNC", "MPQ_CHECKERR", "FileWriter"]) {
    static assert(!__traits(hasMember, facade, name));
}
static foreach (name; ["cloneArchive", "files", "packed_size", "unpacked_size",
                      "archive", "filelist"]) {
    static assert(!__traits(hasMember, Archive, name));
}
static foreach (name; ["packed_size", "unpacked_size", "blocks", "fileno"]) {
    static assert(!__traits(hasMember, File, name));
}

private string temporaryArchive(string suffix) {
    auto root = environment.get("TMPDIR", "/tmp");
    auto path = buildPath(root, "libmpq-d-binding-" ~ suffix ~ ".mpq");
    try { remove(path); } catch (Exception) { }
    return path;
}

private class MemorySource : MpqSource {
    private ubyte[] data;
    private bool fail;
    private int callbackStatus;
    private bool collectOnRead;
    private size_t readCalls;
    private ulong readFault = ulong.max;

    this(ubyte[] data, bool fail = false, bool collectOnRead = false) {
        this.data = data;
        this.fail = fail;
        this.collectOnRead = collectOnRead;
    }

    ulong size() { return data.length; }

    void readAt(ulong offset, ubyte[] buffer) {
        import core.memory : GC;
        ++readCalls;
        if (collectOnRead) GC.collect();
        if (callbackStatus != 0)
            throw new MPQCallbackException(callbackStatus);
        if (fail || offset == readFault || offset > data.length ||
            buffer.length > data.length - offset)
            throw new Exception("source read failure");
        const start = cast(size_t)offset;
        buffer[] = data[start .. start + buffer.length];
    }
}

private const(ubyte)[] weakPublicKey() {
    return cast(const(ubyte)[]) x"a13dab4de25f08acc393e15923b73aed2554013742f1079c1f1e6011c566948e5f0267ddf51175169e7bbeed8efe9ee8b6f63c4602f5089e97b02e1fe00ce8a700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010001";
}

private const(ubyte)[] weakPrivateKey() {
    return cast(const(ubyte)[]) x"a13dab4de25f08acc393e15923b73aed2554013742f1079c1f1e6011c566948e5f0267ddf51175169e7bbeed8efe9ee8b6f63c4602f5089e97b02e1fe00ce8a748315364c0c92a1a284b2ae77d5d49adea3bad7bafa639710661d443c0ad882f6c8d6787affd7f68145217cde42cf4dc2acb0ca2aeca535baf894084e590d719";
}

private void testArchiveAddData() {
    static assert(__traits(isVirtualMethod, Archive.add));
    static assert(!__traits(isVirtualMethod, Archive.addData));
    foreach (legacy; [false, true]) {
        auto path = temporaryArchive(legacy ? "add-legacy" : "add-data");
        auto source = path ~ ".source";
        scope(exit) { remove(path); remove(source); }
        auto writer = Archive.create(path);
        scope(exit) writer.close();
        void delegate(string, const(ubyte)[], FileOptions) add =
            legacy ? &writer.add : &writer.addData;
        const(ubyte)[] payload = cast(const(ubyte)[]) "archive data";
        if (legacy)
            writer.add("default", payload);
        else
            writer.addData("default", payload);
        auto options = FileOptions.raw();
        options.flags = FILE_FLAG_SINGLE;
        options.locale = 1033;
        options.platform = 2;
        add("custom", payload, options);
        add("empty", null, FileOptions.raw());
        bool missing;
        try { add("", payload, options); }
        catch (MPQException error) {
            assert(error.code == ERROR_EXIST && error.functionName == "libmpq__archive_add_data");
            missing = true;
        }
        assert(missing);
        bool rejected;
        try { add("bad\0name", payload, options); }
        catch (MPQException error) {
            assert(error.code == ERROR_FORMAT && error.functionName == "native string");
            rejected = true;
        }
        assert(rejected);
        write(source, "path payload");
        writer.addPath("from-path", source);
        writer.close();
        bool closed;
        try { add("closed", payload, options); }
        catch (MPQException error) { closed = error.code == ERROR_NOT_INITIALIZED; }
        assert(closed);
        auto archive = Archive.open(path);
        scope(exit) archive.close();
        assert(archive.file("default").read() == payload);
        assert((archive.file("default").flags() & FILE_FLAG_SINGLE) == 0);
        auto custom = archive.file(archive.fileNumber("custom", 1033, 2));
        assert(custom.read() == payload && (custom.flags() & FILE_FLAG_SINGLE) != 0);
        assert(archive.file("empty").read().length == 0);
        assert(archive.file("from-path").read() == cast(const(ubyte)[]) "path payload");
    }
}

private void testVersionAndErrors() {
    auto publicKey = weakPublicKey();
    auto privateKey = weakPrivateKey();
    auto signaturePath = temporaryArchive("signature");
    scope(exit) remove(signaturePath);
    auto signedArchive = Archive.create(signaturePath, ArchiveCreateOptions.v1());
    signedArchive.sign(privateKey);
    signedArchive.close();
    auto verifiedArchive = new Archive(signaturePath);
    scope(exit) verifiedArchive.close();
    assert(verifiedArchive.signatures() == SIGNATURE_WEAK);
    assert(verifiedArchive.verify(publicKey) == 0);
    static assert(mpq_archive_create_options_s.sizeof == 20);
    assert(Mpq.version_().length > 0);
    assert(Mpq.strerror(ERROR_OPEN).length > 0);
    assert(Mpq.strerror(-999).length > 0);
    assert(!Mpq.archiveCompressionAllowed(ARCHIVE_VERSION_2, COMPRESSION_HUFFMAN));
    assert(Mpq.archiveCompressionAllowed(ARCHIVE_VERSION_2, COMPRESSION_HUFFMAN,
                                   COMPRESSION_POLICY_EXTENDED));
}

private void testCreateReadAndMetadata(uint archiveVersion) {
    static assert(FILE_FLAG_KEY == 0x00020000);
    auto path = temporaryArchive(archiveVersion == ARCHIVE_VERSION_1 ? "v1" : "v2");
    auto options = archiveVersion == ARCHIVE_VERSION_1 ?
        ArchiveCreateOptions.v1() : ArchiveCreateOptions.v2();
    options.version_ = archiveVersion;
    options.sectorSize = 4096;
    options.maxFiles = 16;
    options.attributes = ATTRIBUTE_CRC32 | ATTRIBUTE_FILETIME |
                     ATTRIBUTE_MD5 | ATTRIBUTE_PATCH_BIT;
    auto archive = Archive.create(path, options);
    scope(exit) archive.close();

    const(ubyte)[] payload = cast(const(ubyte)[])"D binding regression\n";
    archive.add("hello.txt", payload);
    ubyte[64] keyPayload;
    foreach (i, ref value; keyPayload) value = cast(ubyte)(i * 71 + i / 3);
    auto secureStorage = FileOptions.raw();
    secureStorage.flags = FILE_FLAG_SINGLE | FILE_FLAG_ENCRYPTED | FILE_FLAG_KEY;
    secureStorage.locale = 1033;
    secureStorage.platform = 2;
    archive.add("voice.bin", keyPayload, secureStorage);
    ubyte[] repetitive = new ubyte[](12000);
    repetitive[] = cast(ubyte) 'D';
    auto checksummed = FileOptions.compressed(COMPRESSION_ZLIB, COMPRESSION_ZLIB);
    checksummed.flags |= FILE_FLAG_SECTOR_CRC;
    archive.add("compressed.txt", repetitive, checksummed);
    if (archiveVersion >= ARCHIVE_VERSION_2) {
        archive.add("lzma.txt", repetitive,
                    FileOptions.compressed(COMPRESSION_LZMA, COMPRESSION_LZMA));
    }
    auto sourcePath = path ~ ".source";
    write(sourcePath, cast(const(ubyte)[])"path payload");
    scope(exit) remove(sourcePath);
    archive.addPath("source.txt", sourcePath);
    auto writer = archive.begin("stream.bin", 6);
    writer.timestamp(0xfedcba9876543210UL);
    writer.write(cast(const(ubyte)[])"abc");
    writer.write(cast(const(ubyte)[])"def");
    writer.finish();
    assert(writer.finished());

    archive.close();
    auto reopened = Archive.open(path);
    scope(exit) { reopened.close(); remove(path); }
    auto hello = reopened.file("hello.txt");
    auto secureNumber = reopened.fileNumber(Mpq.fileHash("voice.bin"));
    auto secureEntry = reopened.file(secureNumber);
    bool missingKey;
    try { secureEntry.verifyResult(6); }
    catch (MPQException error) { missingKey = error.code == ERROR_DECRYPT; }
    assert(missingKey);
    auto coverage = secureEntry.verifyResult(6, "voice.bin");
    assert(coverage.checked == 6 && coverage.unavailable == 0 && coverage.mismatches == 0);
    missingKey = false;
    try { secureEntry.verify(6); }
    catch (MPQException error) { missingKey = error.code == ERROR_DECRYPT; }
    assert(missingKey);
    assert(reopened.fileNumber("voice.bin", 1033, 2) == secureNumber);
    coverage = secureEntry.verifyResult(6);
    assert(coverage.checked == 6 && coverage.unavailable == 0 && coverage.mismatches == 0);
    assert(secureEntry.verify(6) == 0);
    assert(hello.read() == payload);
    assert(hello.unpackedSize() == payload.length);
    assert(hello.blockCount() > 0);
    auto hash = Mpq.fileHash("hello.txt");
    assert(reopened.fileNumber(hash) == hello.no());
    assert(reopened.metadata().version_ == (archiveVersion + 1));
    assert(reopened.fileCount() >= 4);
    assert(reopened.file("stream.bin").read() == cast(const(ubyte)[])"abcdef");
    assert(reopened.attributes().get() == 15);
    assert(reopened.file("stream.bin").verify() == 0);
    assert(reopened.file("stream.bin").verify(VERIFY_FILE_CRC32) == 0);
    assert(reopened.file("stream.bin").verify(VERIFY_SECTOR_CRC) == 0);
    assert(reopened.file("compressed.txt").verify(VERIFY_SECTOR_CRC) == 0);
    assert(reopened.file("compressed.txt").verify() == 0);
    assert((reopened.file("compressed.txt").flags() &
            (FILE_FLAG_COMPRESS | FILE_FLAG_SECTOR_CRC)) ==
           (FILE_FLAG_COMPRESS | FILE_FLAG_SECTOR_CRC));
    auto blockResult = reopened.file("compressed.txt").verifyBlock(0);
    assert(blockResult.checksum != 0 && blockResult.checksum != uint.max);
    assert(blockResult.mismatches == 0);
    assert(reopened.file("compressed.txt").blockSizePacked(0) > 0);
    assert(reopened.file("compressed.txt").blockSizePacked(0) <
           reopened.file("compressed.txt").readBlock(0).length);
    assert(reopened.file("hello.txt").blockSizePacked(0) == payload.length);
    assert(reopened.file("hello.txt").blockCompression(0) == 0);
    assert(reopened.file("compressed.txt").blockCompression(0) == 0x02);
    bool invalidCompression = false;
    try { reopened.file("compressed.txt").blockCompression(uint.max); }
    catch (MPQException error) { invalidCompression = error.code == ERROR_EXIST; }
    assert(invalidCompression);
    bool noChecksum;
    try { reopened.file("hello.txt").verifyBlock(0); }
    catch (MPQException error) { noChecksum = error.code == ERROR_EXIST; }
    assert(noChecksum);
    noChecksum = false;
    try { reopened.file("compressed.txt").blockSizePacked(uint.max); }
    catch (MPQException error) { noChecksum = error.code == ERROR_EXIST; }
    assert(noChecksum);
    noChecksum = false;
    try { reopened.file("compressed.txt").verifyBlock(uint.max); }
    catch (MPQException error) { noChecksum = error.code == ERROR_EXIST; }
    assert(noChecksum);
    static assert(VERIFY_SECTOR_CRC == 1 && VERIFY_FILE_CRC32 == 2 && VERIFY_FILE_MD5 == 4);
    static assert(VERIFY_RAW_MD5 == 8 && LIBMPQ_VERIFY_RAW_MD5 == 8);
    static assert(VERIFY_ALL == 15);
    assert(reopened.file("stream.bin").verify(VERIFY_RAW_MD5) == 0);
    static assert(FILE_FLAG_SECTOR_CRC == 0x04000000u);
    auto attributes = reopened.file("stream.bin").attributes();
    assert(attributes.flags == 15);
    assert(attributes.crc32 == 0x4b8e39ef);
    assert(attributes.filetime == 0xfedcba9876543210UL);
    assert(attributes.md5 == [0xe8, 0x0b, 0x50, 0x17, 0x09, 0x89, 0x50, 0xfc,
                              0x58, 0xaa, 0xd8, 0x3c, 0x8c, 0x14, 0x97, 0x8e]);
    assert(!attributes.patchBit);
    assert(reopened.file("compressed.txt").read() == repetitive);
    auto streamArchive = Archive.open(path);
    auto memberStream = streamArchive.openStream("hello.txt");
    assert(memberStream.size() == payload.length);
    ubyte[4] first;
    assert(memberStream.read(first[]) == first.length);
    assert(first[] == payload[0 .. first.length]);
    memberStream.seek(-1, SeekOrigin.end);
    assert(memberStream.tell() == payload.length - 1);
    streamArchive.close();
    ubyte[1] last;
    assert(memberStream.read(last[]) == 1 && last[0] == payload[$ - 1]);
    memberStream.close();
    memberStream.close();
    if (archiveVersion == ARCHIVE_VERSION_2)
        assert(reopened.file("lzma.txt").read() == repetitive);
    assert(reopened.file("source.txt").read() == cast(const(ubyte)[])"path payload");
    auto clone = reopened.clone();
    scope(exit) clone.close();
    reopened.close();
    assert(clone.file("hello.txt").read() == payload);
}

private void testFailures() {
    bool failed;
    try { auto unused = Archive.open("/definitely/missing/libmpq.mpq"); }
    catch (MPQException error) { failed = error.code == ERROR_EXIST; }
    assert(failed);

    auto path = temporaryArchive("incomplete");
    auto archive = Archive.create(path, ArchiveCreateOptions.v1());
    auto writer = archive.begin("incomplete.bin", 6);
    writer.write(cast(const(ubyte)[])"abc");
    failed = false;
    try { writer.finish(); }
    catch (MPQException) { failed = true; }
    assert(failed);
    assert(writer.finished());
    writer.close();
    archive.close();
    remove(path);
}

private void testFactoryFailures() {
    auto path = temporaryArchive("factory-failures");
    scope(exit) if (exists(path)) remove(path);
    auto options = ArchiveCreateOptions.v1();
    options.version_ = uint.max;
    bool failed;
    try { auto unused = Archive.create(path, options); }
    catch (MPQException error) { failed = error.code == ERROR_FORMAT; }
    assert(failed && !exists(path));

    auto writer = Archive.create(path);
    writer.addData("present", cast(const(ubyte)[])"ok");
    writer.close();
    auto archive = Archive.open(path);
    scope(exit) archive.close();
    failed = false;
    try { auto unused = archive.openStream("missing"); }
    catch (MPQException error) { failed = error.code == ERROR_EXIST; }
    assert(failed && archive.file("present").read() == cast(ubyte[])"ok");

    failed = false;
    try { auto unused = Archive.openMpqe(path, new ubyte[1]); }
    catch (MPQException error) { failed = error.code == ERROR_DECRYPT; }
    assert(failed && exists(path));

    auto absent = temporaryArchive("factory-absent");
    auto output = temporaryArchive("factory-output");
    failed = false;
    try { auto unused = Update.begin(absent); }
    catch (MPQException) { failed = true; }
    assert(failed && !exists(absent));
    failed = false;
    try { auto unused = Patch.begin(absent, output); }
    catch (MPQException) { failed = true; }
    assert(failed && !exists(absent) && !exists(output));
}

private ubyte[] strongPublicKey() {
    enum modulus = "b76f7dc7cdd3a083b2e52f39a5b7d58f181ab7bc03c1eaa0931744f0218bf74397b68481776a3f49f7b9a7ea08abf1c3a9802b54ee75661190e521453f6e125cdaca5d4b5cb52c84a158f1bb1b51bb9138acc55b45a083d3dde6e9e9cc4cb03adf4dda27a4a673993ebddfefd06e7c8c976387df92ba92d6392b9baf1a40f7b39d3c0ad1a4e2d685b46caea30863c9055d8e0a151d2e5adf5b79c69cc849c8b879ecc53be1207334d60b4194583b44129f272fe4790570ba530df485e2188932d79abb5b3b8713fd2d16de821048328e9ae93da8de983519033806fbd55591ebf5542641af669ad73e7c0f01b2dea45040f6658d2c6ca0f55f8d91c482f81617";
    auto result = new ubyte[](512);
    foreach (i; 0 .. 256) {
        immutable high = modulus[i * 2] <= '9' ? modulus[i * 2] - '0' : modulus[i * 2] - 'a' + 10;
        immutable low = modulus[i * 2 + 1] <= '9' ? modulus[i * 2 + 1] - '0' : modulus[i * 2 + 1] - 'a' + 10;
        result[i] = cast(ubyte)((high << 4) | low);
    }
    result[509] = 1;
    result[510] = 0;
    result[511] = 1;
    return result;
}

private ubyte[] strongPrivateKey() {
    enum exponent = "14c9759f7c1ba1f24ab0de0bd253bac7b470e7fbf911088844783bea5a62da150c24356fd670712b98a9aea03ecb52b7b18597637b2cf7f16afcb6d5cf67a727b9437abf078a75b907450fb4fc56396dd8d650a71484d4163641eca554997c29afbf201c4df444354c29882ef797b85580f259260f77efc686eeacd31da3d9c337897433f8ef833890a04d55cbfc53f2dd8f96bd9b93e28fc6f022786b36e51de38ec0d5d41aba3eed9647831fb16fcbc3b16eaca91e60894aa772b02b22a3ffb7042e52531163d089209df6412098613ef59664ed70884e33f3e3056ccfb911bcc04d2c73142996946d88be0daa29aafa1bab3d10ff4d52295880c8fad6d641";
    auto result = strongPublicKey();
    foreach (i; 0 .. 256) {
        immutable high = exponent[i * 2] <= '9' ? exponent[i * 2] - '0' : exponent[i * 2] - 'a' + 10;
        immutable low = exponent[i * 2 + 1] <= '9' ? exponent[i * 2 + 1] - '0' : exponent[i * 2 + 1] - 'a' + 10;
        result[256 + i] = cast(ubyte)((high << 4) | low);
    }
    return result;
}

/** Exercise the strong selector with the canonical feature fixture and test key. */
private void testStrongSignature() {
    auto root = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    auto publicKey = strongPublicKey();
    assert(publicKey.length == 512);
    auto archive = Archive.open(buildPath(root, "mpq-v1-features.mpq"));
    scope(exit) archive.close();
    assert(archive.signatures() == (SIGNATURE_WEAK | SIGNATURE_STRONG),
           "canonical strong fixture detection");
    assert(archive.verify(publicKey, SIGNATURE_STRONG) == 0,
           "canonical strong fixture verification");
}

private void testStrongSigning() {
    auto path = temporaryArchive("strong-writer");
    scope(exit) remove(path);
    auto archive = Archive.create(path, ArchiveCreateOptions.v2());
    archive.sign(strongPrivateKey(), SIGNATURE_STRONG);
    archive.add("payload", cast(const(ubyte)[])"D strong signing");
    archive.close();
    auto reopened = Archive.open(path);
    scope(exit) reopened.close();
    assert(reopened.signatures() == SIGNATURE_STRONG);
    assert(reopened.verify(strongPublicKey(), SIGNATURE_STRONG) == 0);
}

private void testFixture() {
    auto root = environment.get("LIBMPQ_SOURCE_DIR", ".");
    auto path = buildPath(root, "tests", "fixtures", "mpq-v1-features.mpq");
    auto archive = Archive.open(path);
    scope(exit) archive.close();
    auto listfile = archive.file("(listfile)");
    assert(listfile.read().length > 0);
    assert(archive.file("overview.txt").verify() == 0);
    foreach (uint flags; 0 .. 16) {
        auto coverage = archive.file("overview.txt").verifyResult(flags, "overview.txt");
        assert(coverage.checked == (flags & 6));
        assert(coverage.unavailable == (flags & 9));
        assert(coverage.mismatches == 0);
    }
    auto metadataCoverage = archive.verifyEx();
    assert(metadataCoverage.checked == 0);
    assert(metadataCoverage.unavailable == VERIFY_METADATA_ALL);
    assert(metadataCoverage.mismatches == 0);
    assert(archive.verifyEx(0) == VerificationResult(0, 0, 0));
    bool metadataRejected;
    try { archive.verifyEx(VERIFY_ALL); }
    catch (MPQException error) { metadataRejected = true; }
    assert(metadataRejected);
    auto selfCoverage = archive.file("(attributes)").verifyResult(6);
    assert(selfCoverage.checked == 0 && selfCoverage.unavailable == 6 && selfCoverage.mismatches == 0);
    // The (attributes) self-MD5 is an absent, all-zero placeholder.
    assert(archive.file("(attributes)").verify(VERIFY_FILE_MD5) == 0);
    assert(archive.fileNumber(Mpq.fileHash("(listfile)")) == listfile.no());
    auto encryptedExpected = archive.file("encrypted-compress.txt").read();
    auto encrypted = archive.openStream("encrypted-compress.txt");
    ubyte[] encryptedActual = new ubyte[](encryptedExpected.length);
    assert(encrypted.read(encryptedActual) == encryptedActual.length);
    assert(encryptedActual == encryptedExpected);
    encrypted.close();
    auto numeric = archive.openStream(archive.fileNumber("overview.txt"));
    assert(numeric.read(new ubyte[](64)) > 0);
    numeric.close();
}

private void testBlockSizeUnpacked() {
    import std.exception : collectException;

    auto root = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    auto source = new MemorySource(cast(ubyte[]) read(buildPath(root, "mpq-v1-features.mpq")));
    auto archive = Archive.openSource(source);
    scope(exit) archive.close();

    auto file = archive.file("encrypted-compress.txt");
    assert(file.encrypted() && file.compressed() && file.blockCount() == 2);
    const reads = source.readCalls;
    source.fail = true;
    assert(file.blockSizeUnpacked(0) == 4096);
    assert(file.blockSizeUnpacked(1) == 1760);
    assert(source.readCalls == reads);
    source.fail = false;

    foreach (uint block; 0 .. 2) {
        const size = file.blockSizeUnpacked(block);
        assert(file.blockSizePacked(block) < size);
        assert(file.readBlock(block).length == size);
    }
    auto single = archive.file("(listfile)");
    assert(single.flags() & FILE_FLAG_SINGLE);
    assert(single.blockCount() == 1);
    assert(single.blockSizeUnpacked(0) == single.unpackedSize());
    assert(single.readBlock(0).length == single.blockSizeUnpacked(0));

    auto v3 = Archive.open(buildPath(root, "mpq-v3-features.mpq"));
    scope(exit) v3.close();
    auto empty = v3.file("zero.bin");
    assert(empty.unpackedSize() == 0 && empty.blockCount() == 0);

    foreach (entry; [file, single, empty]) {
        const invalid = entry.blockCount();
        auto error = collectException!MPQException(entry.blockSizeUnpacked(invalid));
        assert(error !is null && error.code == ERROR_EXIST);
        assert(error.functionName == "libmpq__block_size_unpacked");
    }
    archive.close();
    auto closed = collectException!MPQException(file.blockSizeUnpacked(0));
    assert(closed !is null && closed.code == ERROR_NOT_INITIALIZED);
    assert(closed.functionName == "Archive");
}

private void testMpqeFixture() {
    auto root = environment.get("LIBMPQ_SOURCE_DIR", ".");
    auto path = buildPath(root, "tests", "fixtures", "mpq-v1-features.mpqe");
    immutable ubyte[] authCode =
        cast(immutable(ubyte)[])"LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    auto archive = Archive.openMpqe(path, authCode, 0);
    scope(exit) archive.close();
    assert(archive.version_() == 1);
    assert(archive.file("overview.txt").read().length > 0);
    assert(archive.file("overview.txt").verify() == 0);
    foreach (uint flags; 0 .. 16) {
        auto coverage = archive.file("overview.txt").verifyResult(flags, "overview.txt");
        assert(coverage.checked == (flags & 6));
        assert(coverage.unavailable == (flags & 9));
        assert(coverage.mismatches == 0);
    }
    auto selfCoverage = archive.file("(attributes)").verifyResult(6);
    assert(selfCoverage.checked == 0 && selfCoverage.unavailable == 6 && selfCoverage.mismatches == 0);
    auto stream = archive.openStream("overview.txt");
    auto expected = archive.file("overview.txt").read();
    archive.close();
    ubyte[] output = new ubyte[](expected.length);
    assert(stream.read(output) == output.length && output == expected);
    stream.close();

    bool failed;
    try {
        auto unused = Archive.openMpqe(path, authCode[0 .. $ - 1], 0);
    } catch (MPQException error) {
        failed = error.code == ERROR_DECRYPT;
    }
    assert(failed);
}

private void testCustomSources() {
    auto root = environment.get("LIBMPQ_SOURCE_DIR", ".");
    auto fixtureRoot = buildPath(root, "tests", "fixtures");
    auto raw = cast(ubyte[]) read(buildPath(fixtureRoot, "mpq-v1-features.mpq"));
    auto archive = Archive.openSource(new MemorySource(raw), "fixture.mpq");
    auto expected = archive.file("overview.txt").read();
    auto stream = archive.openStream("overview.txt");
    archive.close();
    ubyte[] actual = new ubyte[](expected.length);
    assert(stream.read(actual) == actual.length && actual == expected);
    stream.close();

    bool failed;
    try {
        Archive.openSource(new MemorySource(raw, true));
    } catch (MPQException error) {
        failed = error.code == ERROR_READ;
    }
    assert(failed);

    auto mpqe = cast(ubyte[]) read(buildPath(fixtureRoot, "mpq-v1-features.mpqe"));
    auto mpqeArchive = Archive.openMpqeSource(
        new MemorySource(mpqe), cast(const(ubyte)[])"LIBMPQ-MPQE-TEST-AUTH-CODE-00001",
        "fixture.mpqe"
    );
    auto mpqeExpected = mpqeArchive.file("overview.txt").read();
    auto mpqeStream = mpqeArchive.openStream("overview.txt");
    mpqeArchive.close();
    ubyte[] mpqeActual = new ubyte[](mpqeExpected.length);
    assert(mpqeStream.read(mpqeActual) == mpqeActual.length && mpqeActual == mpqeExpected);
    mpqeStream.close();
}

private void testStreamReadPreservesPartialResult() {
    import std.exception : collectException;

    enum sector = 4096;
    enum length = 3 * sector + 23;
    ubyte[length] payload;
    foreach (i, ref value; payload) value = cast(ubyte)(i / sector + 1);
    auto path = temporaryArchive("partial-stream");
    scope(exit) remove(path);
    auto writer = Archive.create(path, ArchiveCreateOptions.v1());
    writer.add("payload", payload[]);
    writer.close();
    auto source = new MemorySource(cast(ubyte[]) read(path));

    foreach (size_t block; 0 .. 3) {
        auto archive = Archive.openSource(source);
        scope(exit) archive.close();
        const expected = block * sector;
        const fault = cast(ulong) archive.file("payload").offset() + expected;
        auto stream = archive.openStream("payload");
        scope(exit) stream.close();
        archive.close();
        source.readFault = fault;

        enum offset = 3;
        ubyte[length + 8] buffer;
        ubyte[length + 8] expectedBuffer;
        buffer[] = 0x7e;
        expectedBuffer[] = 0x7e;
        expectedBuffer[offset .. offset + expected] = payload[0 .. expected];
        auto destination = buffer[offset .. offset + length];
        const calls = source.readCalls;
        assert(stream.read(destination[0 .. 0]) == 0);
        assert(stream.tell() == 0 && source.readCalls == calls);
        auto error = collectException!StreamReadException(stream.read(destination));
        assert(error !is null && error.code == ERROR_READ);
        assert(error.functionName == "libmpq__stream_read");
        assert(error.transferred == expected && stream.tell() == expected);
        assert(buffer[] == expectedBuffer[]);

        source.readFault = ulong.max;
        auto rest = destination[0 .. length - expected];
        assert(stream.read(rest) == rest.length && rest == payload[expected .. $]);
        assert(stream.read(destination) == 0);
        stream.seek(-11, SeekOrigin.end);
        assert(stream.read(destination[0 .. 32]) == 11);
        assert(destination[0 .. 11] == payload[$ - 11 .. $]);
        assert(stream.read(destination) == 0);
        stream.seek(0);
        assert(stream.read(destination) == length && destination == payload[]);
    }
}

/** Verify UTF-32LE fixture bytes without using host-native character encoding. */
private void testSparseFixtures() {
    enum sentence = "This text uses SPARSE compression and decompression.\n";
    ubyte[] expected = [0xff, 0xfe, 0, 0];
    foreach (repetition; 0 .. 16)
        foreach (character; sentence)
            expected ~= [cast(ubyte) character, cast(ubyte) 0, cast(ubyte) 0, cast(ubyte) 0];
    auto root = environment.get("LIBMPQ_SOURCE_DIR", ".");
    immutable ubyte[] code = cast(immutable(ubyte)[])"LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    foreach (archiveVersion; ["1", "2"]) {
        auto raw = Archive.open(buildPath(root, "tests", "fixtures",
                                         "mpq-v" ~ archiveVersion ~ "-features.mpq"));
        scope(exit) raw.close();
        auto encrypted = Archive.openMpqe(buildPath(root, "tests", "fixtures",
                                                   "mpq-v" ~ archiveVersion ~ "-features.mpqe"), code);
        scope(exit) encrypted.close();
        foreach (name; ["sparse.txt", "sparse-zlib.txt", "sparse-bzip2.txt"]) {
            assert(raw.file(name).read() == expected);
            assert(encrypted.file(name).read() == expected);
        }
    }
    foreach (archiveVersion; [ARCHIVE_VERSION_1, ARCHIVE_VERSION_2])
        foreach (policy; [COMPRESSION_POLICY_STANDARD, COMPRESSION_POLICY_EXTENDED]) {
            foreach (method; [COMPRESSION_SPARSE, COMPRESSION_SPARSE | COMPRESSION_ZLIB,
                              COMPRESSION_SPARSE | COMPRESSION_BZIP2])
                assert(Mpq.archiveCompressionAllowed(archiveVersion, method, policy));
            assert(!Mpq.archiveCompressionAllowed(archiveVersion,
                COMPRESSION_SPARSE | COMPRESSION_WAVE_MONO, policy));
        }
}

private void testMpqeCreate(uint archiveVersion = ARCHIVE_VERSION_2) {
    auto path = temporaryArchive("created.mpqe");
    immutable ubyte[] authCode =
        cast(immutable(ubyte)[])"LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    write(path, cast(const(ubyte)[])"previous destination");
    auto options = ArchiveCreateOptions.v2();
    options.version_ = archiveVersion;
    options.attributes = ATTRIBUTE_CRC32;
    auto archive = Archive.createMpqe(path, authCode, options);
    archive.add("payload.txt", cast(const(ubyte)[])"D MPQE writer regression\n");
    archive.close();
    auto reopened = Archive.openMpqe(path, authCode, 0);
    scope(exit) { reopened.close(); remove(path); }
    assert(reopened.version_() == archiveVersion + 1);
    assert(reopened.attributes().get() == ATTRIBUTE_CRC32);
    assert(reopened.file("payload.txt").verify(VERIFY_RAW_MD5) == 0);
    assert(reopened.file("payload.txt").read() ==
           cast(const(ubyte)[])"D MPQE writer regression\n");
}

private void testUpdate() {
    auto path = temporaryArchive("update");
    auto source = path ~ ".source";
    scope(exit) { remove(path); remove(source); }
    write(source, cast(const(ubyte)[])"path replacement");
    auto archive = Archive.create(path, ArchiveCreateOptions.v1());
    archive.add("data", cast(const(ubyte)[])"original");
    archive.add("path", cast(const(ubyte)[])"old path");
    archive.add("remove", cast(const(ubyte)[])"remove me");
    archive.add("rename", cast(const(ubyte)[])"rename me");
    archive.add("secret", cast(const(ubyte)[])"encrypted payload",
                FileOptions.raw().encrypted());
    archive.close();

    auto update = Update.begin(path);
    ubyte[] replacement = new ubyte[](9000);
    replacement[] = cast(ubyte)'R';
    update.replaceData("data", replacement,
                       FileOptions.compressed(COMPRESSION_ZLIB, COMPRESSION_BZIP2));
    update.replacePath("path", source, FileOptions.raw().encrypted());
    update.remove("remove");
    update.rename("rename", "renamed");
    update.rename("secret", "secret-new");
    auto before = Archive.open(path);
    assert(before.file("data").read() == cast(const(ubyte)[])"original");
    before.close();
    update.commit();
    auto after = Archive.open(path);
    assert(after.file("data").read() == replacement);
    assert(after.file("data").blockCompression(0) == COMPRESSION_ZLIB);
    assert(after.file("data").blockCompression(1) == COMPRESSION_BZIP2);
    auto pathStream = after.openStream("path");
    ubyte[] pathBytes = new ubyte[](16);
    assert(pathStream.read(pathBytes) == pathBytes.length);
    assert(pathBytes == cast(const(ubyte)[])"path replacement");
    pathStream.close();
    assert(after.file("renamed").read() == cast(const(ubyte)[])"rename me");
    auto secret = after.openStream("secret-new");
    ubyte[] secretBytes = new ubyte[](17);
    assert(secret.read(secretBytes) == secretBytes.length);
    assert(secretBytes == cast(const(ubyte)[])"encrypted payload");
    secret.close();
    bool missing;
    try { after.file("remove"); } catch (MPQException) { missing = true; }
    assert(missing);
    after.close();

    bool closed;
    try { update.abort(); } catch (MPQException error) {
        closed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(closed);
    update = Update.begin(path);
    auto mismatched = FileOptions.raw();
    mismatched.locale = 1;
    bool rejected;
    try { update.replaceData("data", cast(const(ubyte)[])"invalid", mismatched); }
    catch (MPQException) { rejected = true; }
    assert(rejected);
    update.abort();
    update = Update.begin(path);
    update.replaceData("data", cast(const(ubyte)[])"rollback");
    update.remove("path");
    update.rename("renamed", "rollback-name");
    update.close();
    after = Archive.open(path);
    assert(after.file("data").read() == replacement);
    pathStream = after.openStream("path");
    assert(pathStream.read(pathBytes) == pathBytes.length);
    assert(pathBytes == cast(const(ubyte)[])"path replacement");
    pathStream.close();
    assert(after.file("renamed").read() == cast(const(ubyte)[])"rename me");
    after.close();
    update = Update.begin(path);
    update.replaceData("data", cast(const(ubyte)[])"destructor rollback");
    destroy(update);
    after = Archive.open(path);
    assert(after.file("data").read() == replacement);
    after.close();
    update = Update.begin(path);
    auto external = path ~ ".external";
    write(external, read(path));
    rename(external, path);
    bool conflict;
    try { update.commit(); } catch (MPQException) { conflict = true; }
    assert(conflict);
    closed = false;
    try { update.abort(); } catch (MPQException error) {
        closed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(closed);
}

private void testMpqeUpdate() {
    auto path = temporaryArchive("update.mpqe");
    auto source = path ~ ".source";
    scope(exit) { remove(path); remove(source); }
    immutable ubyte[] authCode =
        cast(immutable(ubyte)[])"LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    write(source, cast(const(ubyte)[])"from path");
    auto archive = Archive.createMpqe(path, authCode, ArchiveCreateOptions.v1());
    archive.add("data", cast(const(ubyte)[])"original");
    archive.add("path", cast(const(ubyte)[])"old path");
    archive.add("remove", cast(const(ubyte)[])"remove me");
    archive.add("secret", cast(const(ubyte)[])"encrypted payload",
                FileOptions.raw().encrypted());
    archive.close();
    auto original = read(path);

    bool rejected;
    try { auto unused = Update.begin(path); } catch (MPQException) { rejected = true; }
    assert(rejected);
    foreach (code; [cast(const(ubyte)[])null, authCode[0 .. 31],
                    cast(const(ubyte)[])"XIBMPQ-MPQE-TEST-AUTH-CODE-00001"]) {
        rejected = false;
        try { auto unused = Update.beginMpqe(path, code); }
        catch (MPQException) { rejected = true; }
        assert(rejected);
    }
    assert(read(path) == original);

    auto update = Update.beginMpqe(path, authCode);
    update.replaceData("data", cast(const(ubyte)[])"rollback");
    update.close();
    assert(read(path) == original);
    update = Update.beginMpqe(path, authCode);
    update.remove("path");
    destroy(update);
    assert(read(path) == original);

    ubyte[] borrowed = authCode.dup;
    update = Update.beginMpqe(path, borrowed);
    borrowed[] = 0;
    update.replaceData("data", cast(const(ubyte)[])"new data");
    update.replacePath("path", source);
    update.remove("remove");
    update.rename("secret", "secret-new");
    auto before = Archive.openMpqe(path, authCode, 0);
    assert(before.file("data").read() == cast(const(ubyte)[])"original");
    before.close();
    update.commit();
    bool consumed;
    try { update.abort(); } catch (MPQException error) {
        consumed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(consumed);
    auto after = Archive.openMpqe(path, authCode, 0);
    assert(after.file("data").read() == cast(const(ubyte)[])"new data");
    assert(after.file("path").read() == cast(const(ubyte)[])"from path");
    auto secret = after.openStream("secret-new");
    ubyte[] secretBytes = new ubyte[](17);
    assert(secret.read(secretBytes) == secretBytes.length);
    assert(secretBytes == cast(const(ubyte)[])"encrypted payload");
    secret.close();
    bool missing;
    try { after.file("remove"); } catch (MPQException) { missing = true; }
    assert(missing);
    after.close();
}

private void testExtendedAddUpdate(bool encrypted, uint archiveVersion = ARCHIVE_VERSION_3) {
    auto path = temporaryArchive("v3-update");
    auto source = path ~ ".source";
    scope(exit) { remove(path); remove(source); }
    immutable ubyte[] code = cast(immutable(ubyte)[])"LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    write(source, cast(const(ubyte)[])"path");
    auto options = ArchiveCreateOptions.v2();
    options.version_ = archiveVersion;
    options.flags = ARCHIVE_CREATE_LISTFILE;
    auto archive = encrypted ? Archive.createMpqe(path, code, options) : Archive.create(path, options);
    archive.add("keep", cast(const(ubyte)[])"keep");
    archive.close();
    auto update = encrypted ? Update.beginMpqe(path, code) : Update.begin(path);
    update.addData("added", cast(const(ubyte)[])"added");
    bool duplicate;
    try { update.addData("ADDED", cast(const(ubyte)[])"duplicate"); }
    catch (MPQException error) { duplicate = error.code == ERROR_EXIST; }
    assert(duplicate);
    update.addPath("from-path", source);
    update.remove("added");
    update.addData("added", cast(const(ubyte)[])"new");
    update.replaceData("from-path", cast(const(ubyte)[])"replaced");
    update.rename("keep", "renamed");
    update.commit();
    archive = encrypted ? Archive.openMpqe(path, code, 0) : Archive.open(path);
    assert(archive.version_() == archiveVersion + 1);
    assert(archive.file("renamed").read() == cast(const(ubyte)[])"keep");
    assert(archive.file("added").read() == cast(const(ubyte)[])"new");
    assert(archive.file("from-path").read() == cast(const(ubyte)[])"replaced");
    archive.close();
    auto original = read(path);
    update = encrypted ? Update.beginMpqe(path, code) : Update.begin(path);
    update.remove("added");
    update.abort();
    assert(read(path) == original);
}

private void testUpdateLocalizedDefaults() {
    auto path = temporaryArchive("localized");
    auto source = path ~ ".source";
    scope(exit) { remove(path); remove(source); }
    write(source, cast(const(ubyte)[])"from path");
    auto createOptions = ArchiveCreateOptions.v1();
    createOptions.maxFiles = 8;
    auto identity = FileOptions.raw();
    identity.locale = 0x409;
    identity.platform = 1;
    auto archive = Archive.create(path, createOptions);
    archive.add("localized", cast(const(ubyte)[])"original", identity);
    archive.close();

    auto update = Update.begin(path);
    update.replaceData("localized", cast(const(ubyte)[])"new data");
    update.commit();
    archive = Archive.open(path);
    assert(archive.file("localized").read() == cast(const(ubyte)[])"new data");
    archive.close();

    update = Update.begin(path);
    bool mismatch;
    try { update.replaceData("localized", cast(const(ubyte)[])"wrong", FileOptions.raw()); }
    catch (MPQException error) { mismatch = error.code == ERROR_FORMAT; }
    assert(mismatch);
    mismatch = false;
    try { update.replacePath("localized", source, FileOptions.raw()); }
    catch (MPQException error) { mismatch = error.code == ERROR_FORMAT; }
    assert(mismatch);
    update.replaceData("localized", cast(const(ubyte)[])"matching", identity);
    update.commit();

    update = Update.begin(path);
    update.replacePath("localized", source);
    update.commit();
    archive = Archive.open(path);
    assert(archive.file("localized").read() == cast(const(ubyte)[])"from path");
    archive.close();
    update = Update.begin(path);
    update.replacePath("localized", source, identity);
    update.abort();
}

private void testPatchCreation(uint archiveVersion = ARCHIVE_VERSION_1) {
    auto base = temporaryArchive("patch-base");
    auto output = temporaryArchive("patch-output");
    auto source = base ~ ".source";
    scope(exit) {
        remove(base);
        remove(source);
        if (exists(output)) remove(output);
    }
    write(source, cast(const(ubyte)[])"from path");
    auto identity = FileOptions.raw();
    identity.locale = 0x409;
    identity.platform = 1;
    auto options = ArchiveCreateOptions.v1();
    options.version_ = archiveVersion;
    auto archive = Archive.create(base, options);
    archive.add("data", cast(const(ubyte)[])"original", identity);
    archive.add("path", cast(const(ubyte)[])"old path", identity);
    archive.add("remove", cast(const(ubyte)[])"remove me");
    archive.close();

    auto patch = Patch.begin(base, output);
    bool mismatch;
    try { patch.replaceData("data", cast(const(ubyte)[])"wrong", FileOptions.raw()); }
    catch (MPQException error) { mismatch = error.code == ERROR_FORMAT; }
    assert(mismatch);
    mismatch = false;
    try { patch.replacePath("path", source, FileOptions.raw()); }
    catch (MPQException error) { mismatch = error.code == ERROR_FORMAT; }
    assert(mismatch);
    bool missing;
    try { patch.remove("missing"); } catch (MPQException) { missing = true; }
    assert(missing);
    patch.replaceData("data", cast(const(ubyte)[])"replacement");
    auto encryptedIdentity = identity;
    encryptedIdentity.encrypted();
    patch.replacePath("path", source, encryptedIdentity);
    patch.remove("remove");
    assert(!exists(output));
    patch.finish();
    assert(exists(output));
    archive = Archive.open(base);
    assert(archive.file("data").read() == cast(const(ubyte)[])"original");
    archive.close();
    auto generated = Archive.open(output);
    assert(generated.version_() == archiveVersion + 1);
    auto encryptedEntry = generated.file("path");
    assert((encryptedEntry.flags() & FILE_FLAG_ENCRYPTED) != 0);
    auto payload = encryptedEntry.readPatchPayload("path");
    assert(payload.length == encryptedEntry.patchPayloadSize());
    assert(payload[0 .. 4] == cast(const(ubyte)[]) "PTCH");
    assert(payload[64 .. 68] == cast(const(ubyte)[]) "BSD0");
    bool wrongName;
    try { encryptedEntry.readPatchPayload("wrong-name"); }
    catch (MPQException) { wrongName = true; }
    assert(wrongName);
    assert(generated.file("data").no() >= 0);
    assert(generated.file("path").no() >= 0);
    assert(generated.file("remove").no() >= 0);
    generated.close();
    bool consumed;
    try { patch.abort(); } catch (MPQException error) {
        consumed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(consumed);

    remove(output);
    patch = Patch.begin(base, output);
    patch.replacePath("path", source);
    patch.close();
    assert(!exists(output));
    patch = Patch.begin(base, output);
    patch.replaceData("data", cast(const(ubyte)[])"explicit abort");
    patch.abort();
    assert(!exists(output));
    consumed = false;
    try { patch.finish(); } catch (MPQException error) {
        consumed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(consumed);
    patch = Patch.begin(base, output);
    patch.replaceData("data", cast(const(ubyte)[])"aborted");
    destroy(patch);
    assert(!exists(output));
    patch = Patch.begin(base, output);
    mkdir(output);
    bool failed;
    try { patch.finish(); } catch (MPQException) { failed = true; }
    assert(failed);
    consumed = false;
    try { patch.remove("data"); } catch (MPQException error) {
        consumed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(consumed);
    rmdir(output);
}

private void testMpqePatchCreation(uint archiveVersion = ARCHIVE_VERSION_1) {
    auto base = temporaryArchive("mpqe-patch-base");
    auto output = temporaryArchive("mpqe-patch-output");
    immutable ubyte[] authCode =
        cast(immutable(ubyte)[])"LIBMPQ-MPQE-PATCH-AUTH-CODE-00002";
    scope(exit) {
        remove(base);
        if (exists(output)) remove(output);
    }
    auto options = ArchiveCreateOptions.v1();
    options.version_ = archiveVersion;
    auto archive = Archive.create(base, options);
    archive.add("replace", cast(const(ubyte)[])"old");
    archive.add("remove", cast(const(ubyte)[])"old");
    archive.close();

    bool invalid;
    try { Patch.beginMpqe(base, output, null); }
    catch (MPQException error) { invalid = error.code == ERROR_DECRYPT; }
    assert(invalid);
    invalid = false;
    try { Patch.beginMpqe(base, output, authCode[0 .. 31]); }
    catch (MPQException error) { invalid = error.code == ERROR_DECRYPT; }
    assert(invalid && !exists(output));

    auto patch = Patch.beginMpqe(base, output, authCode);
    patch.replaceData("replace", cast(const(ubyte)[])"new");
    patch.remove("remove");
    assert(!exists(output));
    patch.finish();
    assert(exists(output));
    bool consumed;
    try { patch.abort(); } catch (MPQException error) {
        consumed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(consumed);
    bool ordinaryOpened;
    try { auto ordinary = Archive.open(output); ordinaryOpened = true; ordinary.close(); }
    catch (MPQException) { }
    assert(!ordinaryOpened);
    ubyte[] wrong = authCode.dup;
    wrong[0] ^= 1;
    bool wrongOpened;
    try { auto incorrect = Archive.openMpqe(output, wrong, 0);
          wrongOpened = true; incorrect.close(); }
    catch (MPQException) { }
    assert(!wrongOpened);
    auto stored = Archive.openMpqe(output, authCode, 0);
    assert(stored.file("replace").no() >= 0);
    assert(stored.file("remove").no() >= 0);
    stored.close();

    remove(output);
    patch = Patch.beginMpqe(base, output, authCode);
    patch.replaceData("replace", cast(const(ubyte)[])"discarded");
    destroy(patch);
    assert(!exists(output));
    patch = Patch.beginMpqe(base, output, authCode);
    patch.remove("remove");
    patch.abort();
    assert(!exists(output));
    consumed = false;
    try { patch.finish(); } catch (MPQException error) {
        consumed = error.code == ERROR_NOT_INITIALIZED;
    }
    assert(consumed);
}

private void testPatchSigning() {
    auto base = temporaryArchive("signed-patch-base");
    auto output = temporaryArchive("signed-patch-output");
    immutable ubyte[] authCode =
        cast(immutable(ubyte)[])"LIBMPQ-MPQE-PATCH-AUTH-CODE-00002";
    scope(exit) {
        remove(base);
        if (exists(output)) remove(output);
    }
    auto archive = Archive.create(base, ArchiveCreateOptions.v1());
    archive.add("data", cast(const(ubyte)[])"original");
    archive.close();

    foreach (types; [SIGNATURE_WEAK, SIGNATURE_STRONG,
                     SIGNATURE_WEAK | SIGNATURE_STRONG]) {
        auto patch = Patch.begin(base, output);
        bool invalid;
        try { patch.sign(cast(const(ubyte)[])"invalid"); }
        catch (MPQException error) { invalid = error.code == ERROR_FORMAT; }
        assert(invalid);
        if (types & SIGNATURE_WEAK) {
            patch.sign(weakPrivateKey());
            bool duplicate;
            try { patch.sign(weakPrivateKey()); }
            catch (MPQException error) { duplicate = error.code == ERROR_FORMAT; }
            assert(duplicate);
        }
        if (types & SIGNATURE_STRONG)
            patch.sign(strongPrivateKey(), SIGNATURE_STRONG);
        patch.replaceData("data", cast(const(ubyte)[])"replacement");
        assert(!exists(output));
        patch.finish();
        auto stored = Archive.open(output);
        assert(stored.signatures() == types);
        if (types & SIGNATURE_WEAK)
            assert(stored.verify(weakPublicKey()) == 0);
        if (types & SIGNATURE_STRONG)
            assert(stored.verify(strongPublicKey(), SIGNATURE_STRONG) == 0);
        stored.close();
        bool consumed;
        try { patch.sign(weakPrivateKey()); }
        catch (MPQException error) { consumed = error.code == ERROR_NOT_INITIALIZED; }
        assert(consumed);
        remove(output);
    }

    auto patch = Patch.beginMpqe(base, output, authCode);
    bool rejected;
    try { patch.sign(strongPrivateKey(), SIGNATURE_STRONG); }
    catch (MPQException error) { rejected = error.code == ERROR_FORMAT; }
    assert(rejected);
    patch.sign(weakPrivateKey());
    patch.replaceData("data", cast(const(ubyte)[])"replacement");
    patch.finish();
    auto stored = Archive.openMpqe(output, authCode, 0);
    assert(stored.signatures() == SIGNATURE_WEAK);
    assert(stored.verify(weakPublicKey()) == 0);
    stored.close();
    remove(output);

    patch = Patch.begin(base, output);
    patch.sign(weakPrivateKey());
    patch.abort();
    assert(!exists(output));
}

private void testPatchPayloadFixtures() {
    const vectors = [
        hexString!"505443488000000088010000100000004d44355f28000000f5e506c1646586cd587606b06204f1edbd9130574d913d6ccec47d341a29d0625846524d3600000042534430000000008842534449464634300c0680100680100680100a88fcf90bf048ae07fa070085ffad06fff7ea",
        hexString!"505443488200000088010000120000004d44355f28000000f5e506c1646586cd587606b06204f1ed78a901df03758fa62e8d0471968d79345846524d3800000042534430000000008842534449464634300c0680120680120680120a8202fd09008d49fd09b90212fcad07f206430798"
    ];
    auto root = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    assert(FILE_FLAG_PATCH_FILE == 0x00100000u);
    assert(FILE_FLAG_DELETE_MARKER == 0x02000000u);
    assert(LIBMPQ_FILE_FLAG_PATCH_FILE == FILE_FLAG_PATCH_FILE);
    assert(LIBMPQ_FILE_FLAG_DELETE_MARKER == FILE_FLAG_DELETE_MARKER);
    foreach (index, name; ["mpq-v1-features-patch.mpq", "mpq-v2-features-patch.mpq"]) {
        auto archive = Archive.open(buildPath(root, name));
        scope(exit) archive.close();
        auto entry = archive.file("overview.txt");
        auto expected = cast(const(ubyte)[]) vectors[index];
        assert((entry.flags() & FILE_FLAG_PATCH_FILE) != 0);
        assert((archive.file("pkware.txt").flags() & FILE_FLAG_DELETE_MARKER) != 0);
        assert(entry.patchPayloadSize() == expected.length);
        assert(entry.patchPayloadSize() != entry.unpackedSize());
        assert(entry.readPatchPayload() == expected);
        assert(entry.readPatchPayload("overview.txt") == expected);
        assert(entry.readPatchPayload()[0 .. 4] == cast(const(ubyte)[]) "PTCH");
        bool rejected;
        try { archive.file("patch-only.txt").patchPayloadSize(); }
        catch (MPQException error) { rejected = error.code == ERROR_EXIST; }
        assert(rejected);
        rejected = false;
        try { archive.file("patch-only.txt").readPatchPayload(); }
        catch (MPQException error) { rejected = error.code == ERROR_EXIST; }
        assert(rejected);
    }
}

/** Read and update copies of the committed v4 plain and MPQE fixtures. */
private void testV4FeatureFixtures() {
    auto root = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    auto code = cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    auto expected = new ubyte[16421];
    foreach (i, ref value; expected) value = cast(ubyte)(i * 37 + 11);
    foreach (encrypted; [false, true]) {
        auto source = buildPath(root, encrypted ? "mpq-v4-features.mpqe" : "mpq-v4-features.mpq");
        auto path = temporaryArchive("v4-fixture");
        scope(exit) remove(path);
        write(path, read(source));
        auto archive = encrypted ? Archive.openMpqe(path, code, 0) : Archive.open(path);
        assert(archive.version_() == 4 && archive.fileCount() == 7);
        {
            auto stream = archive.openStream("large.bin");
            scope(exit) stream.close();
            auto actual = new ubyte[expected.length];
            assert(stream.read(actual) == actual.length && actual == expected);
        }
        assert(archive.file("large.bin").verify(VERIFY_RAW_MD5) == 0);
        archive.close();
        auto update = encrypted ? Update.beginMpqe(path, code) : Update.begin(path);
        update.remove("large.bin");
        update.abort();
        assert(read(path) == read(source));
        update = encrypted ? Update.beginMpqe(path, code) : Update.begin(path);
        update.replaceData("overview.txt", cast(const(ubyte)[]) "updated\n");
        update.commit();
        archive = encrypted ? Archive.openMpqe(path, code, 0) : Archive.open(path);
        assert(archive.version_() == 4);
        assert(archive.file("overview.txt").read() == cast(const(ubyte)[]) "updated\n");
        {
            auto stream = archive.openStream("large.bin");
            scope(exit) stream.close();
            auto actual = new ubyte[expected.length];
            assert(stream.read(actual) == actual.length && actual == expected);
        }
        archive.close();
    }
}

private void testOpenPatch() {
    import core.memory : GC;
    auto root = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    auto addition = temporaryArchive("patch-addition");
    scope(exit) remove(addition);
    auto options = ArchiveCreateOptions.v1();
    options.version_ = ARCHIVE_VERSION_4;
    options.flags = ARCHIVE_CREATE_LISTFILE;
    auto writer = Archive.create(addition, options);
    writer.add("added.txt", cast(const(ubyte)[]) "ordinary addition");
    writer.close();
    foreach (mode; 0 .. 3) {
        auto source = new MemorySource(
            cast(ubyte[]) read(buildPath(root, "mpq-v4-features.mpq")), false, true);
        auto base = mode == 0 ? Archive.openSource(source, "base.mpq")
            : mode == 1 ? Archive.open(buildPath(root, "mpq-v4-features.mpq"))
            : Archive.openMpqe(buildPath(root, "mpq-v4-features.mpqe"),
                cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001");
        auto patch = Archive.open(buildPath(root, "mpq-v4-features-patch.mpq"));
        auto overlay = Archive.open(addition);
        auto snapshot = Archive.openPatch(base, []);
        assert(snapshot.version_() == 4);
        snapshot.close();
        bool failed;
        try { Archive.openPatch(base, [], [""]); }
        catch (MPQException) { failed = true; }
        assert(failed);
        failed = false;
        try { Archive.openPatch(null, []); }
        catch (MPQException) { failed = true; }
        assert(failed);
        failed = false;
        try { Archive.openPatch(base, [cast(Archive) null]); }
        catch (MPQException) { failed = true; }
        assert(failed);
        failed = false;
        try { Archive.openPatch(base, [patch], ["bad\0prefix"]); }
        catch (MPQException) { failed = true; }
        assert(failed);
        failed = false;
        try { Archive.openPatch(base, [patch, patch]); }
        catch (MPQException) { failed = true; }
        assert(failed);
        string[] prefixes = mode == 0 ? null : mode == 1 ? [cast(string) null, cast(string) null] : [cast(string)(new char[1])[0 .. 0], cast(string)(new char[1])[0 .. 0]];
        auto result = Archive.openPatch(base, [patch, overlay], prefixes);
        base.close();
        patch.close();
        overlay.close();
        source = null;
        GC.collect();
        assert(result.file("overview.txt").read() == cast(const(ubyte)[]) "Version four patch\n");
        assert(result.file("added.txt").read() == cast(const(ubyte)[]) "ordinary addition");
        auto clone = result.clone();
        auto stream = result.openStream("overview.txt");
        result.close();
        assert(clone.version_() == 3);
        clone.close();
        ubyte[19] output;
        assert(stream.read(output[]) == output.length);
        assert(output[] == cast(const(ubyte)[]) "Version four patch\n");
        stream.close();
    }
}

private void testSelectedPatchStreams() {
    import core.memory : GC;

    auto root = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    auto middle = temporaryArchive("selected-middle");
    auto lastPath = temporaryArchive("selected-last");
    scope(exit) {
        remove(middle);
        if (exists(lastPath)) remove(lastPath);
    }
    enum name = "folder/sector.txt";
    auto options = ArchiveCreateOptions.v1();
    options.version_ = ARCHIVE_VERSION_2;
    options.flags = ARCHIVE_CREATE_LISTFILE;
    auto writer = Archive.create(middle, options);
    ubyte[8192] intermediate;
    foreach (i, ref value; intermediate) value = cast(ubyte)(65 + i % 23);
    intermediate[17] ^= 0x5a;
    writer.add(name, intermediate[]);
    writer.add("empty", []);
    auto localizedOptions = FileOptions.raw();
    localizedOptions.locale = 1033;
    localizedOptions.platform = 2;
    writer.add("voice", [cast(ubyte)1], localizedOptions);
    writer.add("voice", [cast(ubyte)2]);
    writer.close();

    auto patch = Patch.begin(middle, lastPath);
    patch.replaceData(name, cast(const(ubyte)[]) "done");
    patch.finish();
    auto archive = Archive.open(middle);
    auto empty = archive.openPatchStream("empty", []);
    auto localized = archive.openPatchStream("voice", 1033, 2, []);
    auto neutral = archive.openPatchStream("voice", 0, 0, []);
    scope(exit) {
        empty.close();
        localized.close();
        neutral.close();
    }
    archive.close();
    ubyte[1] one;
    assert(empty.size() == 0 && empty.read(one[]) == 0);
    assert(localized.read(one[]) == 1 && one[0] == 1);
    assert(neutral.read(one[]) == 1 && one[0] == 2);

    auto baseSource = new MemorySource(cast(ubyte[]) read(buildPath(root, "mpq-v4-features.mpq")), false, true);
    auto firstSource = new MemorySource(cast(ubyte[]) read(buildPath(root, "mpq-v4-features-patch.mpq")), false, true);
    auto lastSource = new MemorySource(cast(ubyte[]) read(lastPath), false, true);
    auto base = Archive.openSource(baseSource, "base");
    auto first = Archive.openSource(firstSource, "first");
    auto last = Archive.openSource(lastSource, "last");
    auto layers = [first, last];
    scope(exit) {
        base.close();
        first.close();
        last.close();
    }
    assert(first.file(name).readPatchPayload()[64 .. 68] == cast(const(ubyte)[]) "BSD0");
    assert(last.file(name).readPatchPayload()[64 .. 68] == cast(const(ubyte)[]) "BSD0");
    bool failed;
    try { base.openPatchStream(name, layers, [""]); }
    catch (MPQException) { failed = true; }
    assert(failed);
    failed = false;
    try { base.openPatchStream(name, layers, ["bad\0prefix", null]); }
    catch (MPQException) { failed = true; }
    assert(failed);
    foreach (absent; ["remove.txt", "missing"]) {
        failed = false;
        try { base.openPatchStream(absent, layers); }
        catch (MPQException error) { failed = error.code == ERROR_EXIST; }
        assert(failed);
    }

    auto interrupted = base.openPatchStream(name, layers);
    failed = false;
    try {
        scope(exit) interrupted.close();
        throw new Exception("consumer failed");
    } catch (Exception error) {
        failed = error.msg == "consumer failed";
    }
    assert(failed);
    failed = false;
    try { interrupted.read(one[]); }
    catch (MPQException error) { failed = error.code == ERROR_NOT_INITIALIZED; }
    assert(failed);

    string rootPrefix = cast(string)(new char[1])[0 .. 0];
    auto regular = base.openPatchStream(name, layers, [cast(string) null, rootPrefix]);
    scope(exit) regular.close();
    auto exact = base.openPatchStream(name, 0, 0, layers);
    scope(exit) exact.close();
    base.close();
    first.close();
    last.close();
    baseSource = firstSource = lastSource = null;
    GC.collect();
    ubyte[4] output;
    assert(exact.size() == 4);
    assert(regular.read(output[0 .. 2]) == 2);
    assert(exact.tell() == 0);
    exact.seek(-2, SeekOrigin.end);
    assert(exact.read(output[2 .. 4]) == 2);
    assert(output[] == cast(const(ubyte)[]) "done");
    assert(exact.read(output[]) == 0);
    exact.seek(0);
    assert(exact.read(output[]) == 4 && output[] == cast(const(ubyte)[]) "done");
    assert(regular.tell() == 2);
}

private void testOpenPatchNamespaces() {
    auto root = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    auto path = temporaryArchive("patch-namespace");
    scope(exit) remove(path);
    auto options = ArchiveCreateOptions.v1();
    options.version_ = ARCHIVE_VERSION_4;
    options.flags = ARCHIVE_CREATE_LISTFILE;
    auto writer = Archive.create(path, options);
    writer.add("Base\\extra.txt", cast(const(ubyte)[]) "prefix payload");
    writer.add("Base\\(patch_metadata)", cast(const(ubyte)[]) "namespace marker");
    writer.close();
    auto base = Archive.open(buildPath(root, "mpq-v4-features.mpq"));
    scope(exit) base.close();
    auto patch = Archive.open(path);
    scope(exit) patch.close();
    foreach (string[] prefixes; [null, [cast(string) null], ["Base"]]) {
        auto result = Archive.openPatch(base, [patch], prefixes);
        assert(result.file("extra.txt").read() == cast(const(ubyte)[]) "prefix payload");
        result.close();
    }
    foreach (prefix; [cast(string)(new char[1])[0 .. 0], "Other"]) {
        assert(prefix.ptr !is null);
        bool failed;
        try { Archive.openPatch(base, [patch], [prefix]); }
        catch (MPQException) { failed = true; }
        assert(failed);
    }
}

private void testPatchAdditions() {
    foreach (archiveVersion; [ARCHIVE_VERSION_1, ARCHIVE_VERSION_4]) {
        auto basePath = temporaryArchive("patch-add-base");
        auto output = temporaryArchive("patch-add-output");
        auto source = basePath ~ ".source";
        scope(exit) {
            remove(basePath);
            remove(source);
            if (exists(output)) remove(output);
        }
        auto payload = new ubyte[17003];
        foreach (i, ref value; payload) value = cast(ubyte)(i * 37 + 11);
        write(source, payload);
        auto create = ArchiveCreateOptions.v1();
        create.version_ = archiveVersion;
        create.flags = ARCHIVE_CREATE_LISTFILE;
        auto base = Archive.create(basePath, create);
        base.add("existing.txt", cast(const(ubyte)[]) "before");
        base.add("remove.txt", cast(const(ubyte)[]) "remove");
        base.close();
        auto original = read(basePath);
        foreach (wrapped; [false, true]) foreach (mixed; [false, true]) {
            auto code = cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
            auto patch = wrapped ? Patch.beginMpqe(basePath, output, code) : Patch.begin(basePath, output);
            scope(exit) patch.close();
            bool failed;
            try { patch.addData("existing.txt", payload); }
            catch (MPQException) { failed = true; }
            assert(failed);
            failed = false;
            try { patch.addData("bad\0name", payload); }
            catch (MPQException) { failed = true; }
            assert(failed);
            patch.addData("new.bin", payload);
            patch.addData("empty.bin", null);
            auto secure = FileOptions.compressed(COMPRESSION_ZLIB, COMPRESSION_ZLIB);
            secure.flags |= FILE_FLAG_ENCRYPTED | FILE_FLAG_KEY;
            patch.addPath("path.bin", source, secure);
            failed = false;
            try { patch.addData("NEW.BIN", payload); }
            catch (MPQException) { failed = true; }
            assert(failed);
            if (mixed) {
                patch.replaceData("existing.txt", cast(const(ubyte)[]) "after");
                patch.remove("remove.txt");
            }
            patch.finish();
            assert(read(basePath) == original);
            base = Archive.open(basePath);
            auto layer = wrapped ? Archive.openMpqe(output, code) : Archive.open(output);
            auto result = Archive.openPatch(base, [layer]);
            base.close();
            layer.close();
            assert(result.file("new.bin").read() == payload);
            assert(result.file("empty.bin").read().length == 0);
            auto stream = result.openStream("path.bin");
            auto actual = new ubyte[payload.length];
            assert(stream.read(actual) == actual.length && actual == payload);
            stream.close();
            assert(result.file("existing.txt").read() == cast(const(ubyte)[])(mixed ? "after" : "before"));
            result.close();
        }
    }
}

private void testRawChunkConfiguration() {
    auto path = temporaryArchive("raw-policy");
    auto output = temporaryArchive("raw-patch");
    scope(exit) {
        remove(path);
        if (exists(output)) remove(output);
    }
    auto options = ArchiveCreateOptions.v1();
    options.version_ = ARCHIVE_VERSION_4;
    options.flags = ARCHIVE_CREATE_LISTFILE;
    auto code = cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    foreach (wrapped; [false, true]) foreach (uint chunk; [0u, 1u, 17u, 0x4000u, uint.max]) {
        auto archive = wrapped ? Archive.createMpqe(path, code, options) : Archive.create(path, options);
        assert(archive.getRawChunkSize() == 0x4000);
        archive.setRawChunkSize(1);
        archive.setRawChunkSize(chunk);
        auto writer = archive.begin("data", 3);
        bool failed;
        try { archive.setRawChunkSize(0); }
        catch (MPQException) { failed = true; }
        assert(failed);
        writer.write(cast(const(ubyte)[]) "abc");
        writer.finish();
        assert(archive.getRawChunkSize() == chunk);
        archive.close();
        archive = wrapped ? Archive.openMpqe(path, code) : Archive.open(path);
        assert(archive.getRawChunkSize() == chunk);
        assert(archive.file("data").read() == cast(const(ubyte)[]) "abc");
        archive.close();
    }
    auto archive = Archive.create(path, options);
    bool failed;
    try { archive.sign(weakPrivateKey()); }
    catch (MPQException) { failed = true; }
    assert(failed);
    archive.setRawChunkSize(0);
    failed = false;
    try { archive.sign(null); }
    catch (MPQException) { failed = true; }
    assert(failed);
    archive.setRawChunkSize(17);
    archive.setRawChunkSize(0);
    archive.sign(weakPrivateKey());
    failed = false;
    try { archive.setRawChunkSize(17); }
    catch (MPQException) { failed = true; }
    assert(failed);
    archive.close();
    foreach (wrapped; [false, true]) foreach (uint chunk; [0u, 1u, 17u, 0x4000u, uint.max]) {
        auto patch = wrapped ? Patch.beginMpqe(path, output, code) : Patch.begin(path, output);
        assert(patch.getRawChunkSize() == 0x4000);
        patch.setRawChunkSize(1);
        assert(patch.getRawChunkSize() == 1);
        patch.setRawChunkSize(chunk);
        assert(patch.getRawChunkSize() == chunk);
        patch.addData("new", null);
        failed = false;
        try { patch.setRawChunkSize(0); }
        catch (MPQException) { failed = true; }
        assert(failed);
        assert(patch.getRawChunkSize() == chunk);
        patch.finish();
        archive = wrapped ? Archive.openMpqe(output, code) : Archive.open(output);
        assert(archive.getRawChunkSize() == chunk);
        archive.close();
    }
}

private void testExactIdentities() {
    string path = temporaryArchive("identities");
    scope(exit) remove(path);
    foreach (version_; [ARCHIVE_VERSION_1, ARCHIVE_VERSION_2]) {
        auto options = ArchiveCreateOptions.v1();
        options.version_ = version_;
        auto writer = Archive.create(path, options);
        auto fileOptions = FileOptions.raw();
        fileOptions.flags = FILE_FLAG_ENCRYPTED;
        writer.add("voice", cast(const(ubyte)[])"neutral", fileOptions);
        fileOptions.flags |= FILE_FLAG_KEY;
        fileOptions.locale = 0x409;
        fileOptions.platform = 1;
        writer.add("voice", cast(const(ubyte)[])"localized", fileOptions);
        writer.close();
        auto archive = Archive.open(path);
        auto identities = archive.variants("voice");
        assert(identities.length == 2 && identities[0].flags == IDENTITY_CLASSIC);
        assert(archive.variants("absent").length == 0);
        assert(archive.fileNumber("voice") == archive.fileNumber("voice", 0, 0));
        auto neutral = archive.openStream("voice", 0, 0);
        ubyte[7] neutralBytes;
        assert(neutral.read(neutralBytes[]) == 7);
        assert(neutralBytes[] == cast(const(ubyte)[])"neutral");
        neutral.close();
        auto number = archive.fileNumber("voice", 0x409, 1);
        assert(number == identities[1].fileNumber || number == identities[0].fileNumber);
        bool failed;
        try { archive.fileNumber("voice", 0x409, 0); }
        catch (MPQException e) {
            failed = e.code == ERROR_EXIST && e.functionName == "libmpq__file_number_from_identity";
        }
        assert(failed);
        failed = false;
        try { archive.openStream("voice", 0x409, 0).close(); }
        catch (MPQException e) {
            failed = e.code == ERROR_EXIST && e.functionName == "libmpq__stream_open_name_identity";
        }
        assert(failed);
        auto stream = archive.openStream("voice", 0x409, 1);
        archive.close();
        ubyte[9] bytes;
        assert(stream.read(bytes[]) == 9);
        assert(bytes[] == cast(const(ubyte)[])"localized");
        stream.close();
    }
}

private void testExactUpdateStages() {
    auto path = temporaryArchive("exact-update");
    auto source = path ~ ".source";
    scope(exit) { if (exists(path)) remove(path); remove(source); }
    write(source, "path bytes");
    foreach (version_; [ARCHIVE_VERSION_1, ARCHIVE_VERSION_2,
                       ARCHIVE_VERSION_3, ARCHIVE_VERSION_4]) {
        auto create = ArchiveCreateOptions.v1();
        create.version_ = version_;
        create.attributes = ATTRIBUTE_FILETIME;
        auto writer = Archive.create(path, create);
        bool classic = version_ <= ARCHIVE_VERSION_2;
        ushort locale = classic ? 0x409 : 0;
        ushort platform = classic ? 1 : 0;
        auto options = FileOptions.raw();
        options.locale = locale;
        options.platform = platform;
        writer.add("voice", cast(const(ubyte)[])"selected", options);
        if (classic) writer.add("voice", cast(const(ubyte)[])"neutral");
        writer.close();
        auto original = read(path);
        auto update = Update.begin(path);
        const missingPlatform = cast(ushort)(platform + 1);
        bool renameMissing;
        try { update.rename("voice", locale, missingPlatform, "invalid"); }
        catch (MPQException e) {
            renameMissing = e.code == ERROR_EXIST && e.functionName == "libmpq__update_rename_identity";
        }
        assert(renameMissing);
        bool failed;
        try { update.replaceData("voice", locale, missingPlatform, cast(const(ubyte)[])"bytes"); }
        catch (MPQException e) {
            failed = e.code == ERROR_EXIST && e.functionName == "libmpq__update_replace_data_identity";
        }
        assert(failed);
        failed = false;
        try { update.replacePath("voice", locale, missingPlatform, source); }
        catch (MPQException e) {
            failed = e.code == ERROR_EXIST && e.functionName == "libmpq__update_replace_path_identity";
        }
        assert(failed);
        update.timestamp("voice", locale, platform, 0xfedcba9876543210UL);
        update.replaceData("voice", locale, platform, cast(const(ubyte)[])"bytes");
        failed = false;
        try { update.remove("voice", locale, missingPlatform); }
        catch (MPQException e) {
            failed = e.code == ERROR_EXIST && e.functionName == "libmpq__update_remove_identity";
        }
        assert(failed);
        update.rename("voice", locale, platform, "renamed");
        failed = false;
        try { update.remove("voice", locale, platform); }
        catch (MPQException e) { failed = e.code == ERROR_EXIST; }
        assert(failed);
        update.replacePath("renamed", locale, platform, source);
        update.replaceRanges("renamed", [ReplaceRange(0, cast(const(ubyte)[])"XY")]);
        update.replaceRanges("renamed", locale, platform,
                             [ReplaceRange(0, cast(const(ubyte)[])"pa")]);
        failed = false;
        try { update.replaceRanges("renamed", [ReplaceRange(-1, cast(const(ubyte)[])"Z")]); }
        catch (MPQException e) { failed = e.code == ERROR_SEEK; }
        assert(failed);
        assert(read(path) == original);
        update.commit();
        auto archive = Archive.open(path);
        auto stream = archive.openStream("renamed", locale, platform);
        ubyte[10] bytes;
        assert(stream.read(bytes[]) == 10);
        assert(bytes[] == cast(const(ubyte)[])"path bytes");
        stream.close();
        assert(archive.file(archive.fileNumber("renamed", locale, platform)).attributes().filetime ==
            0xfedcba9876543210UL);
        if (classic) {
            assert(archive.variants("voice").length == 1);
            auto neutral = archive.file(archive.fileNumber("voice", 0, 0));
            assert(neutral.read() == cast(const(ubyte)[])"neutral");
            assert(neutral.attributes().filetime == 0);
        }
        archive.close();
        auto committed = read(path);
        update = Update.begin(path);
        update.remove("renamed", locale, platform);
        update.abort();
        assert(read(path) == committed);
        update = Update.begin(path);
        update.remove("renamed", locale, platform);
        update.commit();
        archive = Archive.open(path);
        assert(archive.variants("renamed").length == 0);
        archive.close();
    }
}

private void testChangeIdentity() {
    auto path = temporaryArchive("change-identity");
    scope(exit) if (exists(path)) remove(path);
    foreach (version_; [ARCHIVE_VERSION_1, ARCHIVE_VERSION_2,
                       ARCHIVE_VERSION_3, ARCHIVE_VERSION_4]) {
        auto create = ArchiveCreateOptions.v1();
        create.version_ = version_;
        auto writer = Archive.create(path, create);
        bool classic = version_ <= ARCHIVE_VERSION_2;
        auto options = FileOptions.raw();
        options.flags = FILE_FLAG_ENCRYPTED | FILE_FLAG_KEY;
        writer.add("voice", cast(const(ubyte)[])"neutral", options);
        writer.add("other", cast(const(ubyte)[])"other");
        if (classic) {
            options.locale = 0x411;
            options.platform = 2;
            writer.add("voice", cast(const(ubyte)[])"localized", options);
        }
        writer.close();
        auto original = read(path);
        auto update = Update.begin(path);
        update.changeIdentity("voice", 0, 0, 0, 0);
        update.commit();
        assert(read(path) == original);
        update = Update.begin(path);
        bool failed;
        try { update.changeIdentity("voice", 0, 1, 0, 1); }
        catch (MPQException e) { failed = e.code == ERROR_EXIST; }
        assert(failed);
        if (classic) {
            failed = false;
            try { update.changeIdentity("voice", 0, 0, 0x411, 2); }
            catch (MPQException e) { failed = e.code == ERROR_EXIST; }
            assert(failed);
        }
        update.changeIdentity("voice", 0, 0, 0x409, 0);
        failed = false;
        try { update.changeIdentity("voice", 0, 0, 0, 0); }
        catch (MPQException e) { failed = e.code == ERROR_EXIST; }
        assert(failed);
        update.changeIdentity("voice", 0x409, 0, 0x409, 3);
        update.rename("voice", 0x409, 3, "renamed");
        update.changeIdentity("renamed", 0x409, 3, 0, 0);
        update.replaceData("renamed", 0, 0, cast(const(ubyte)[])"updated");
        update.remove("other", 0, 0);
        update.changeIdentity("renamed", 0, 0, ushort.max, ushort.max);
        assert(read(path) == original);
        update.commit();
        auto archive = Archive.open(path);
        auto stream = archive.openStream("renamed", ushort.max, ushort.max);
        ubyte[7] bytes;
        assert(stream.read(bytes[]) == 7 && bytes[] == cast(const(ubyte)[])"updated");
        stream.close();
        if (classic) assert(archive.variants("voice").length == 1);
        assert(archive.variants("other").length == 0);
        archive.close();
        auto committed = read(path);
        update = Update.begin(path);
        update.changeIdentity("renamed", ushort.max, ushort.max, 0, 0);
        update.abort();
        assert(read(path) == committed);
    }
}

private void testTransactionalSigning() {
    auto path = temporaryArchive("sign");
    scope(exit) if (exists(path)) remove(path);
    foreach (version_; 0u .. 4u) {
        auto writer = Archive.create(path, ArchiveCreateOptions(version_, 8, 512, 0, ATTRIBUTE_FILETIME));
        if (version_ == ARCHIVE_VERSION_4) writer.setRawChunkSize(0);
        writer.add("voice", cast(const(ubyte)[]) "payload");
        writer.close();
        write(path, new ubyte[512] ~ cast(ubyte[]) read(path));
        auto original = read(path);
        auto update = Update.begin(path);
        update.replaceData("voice", cast(const(ubyte)[]) "changed");
        update.rename("voice", "renamed");
        update.changeIdentity("renamed", 0, 0, 1033, 2);
        update.timestamp("renamed", 1033, 2, 17UL);
        update.compact();
        auto key = weakPrivateKey();
        update.sign(key);
        assert(key == weakPrivateKey());
        update.sign(strongPrivateKey(), SIGNATURE_STRONG);
        assert(read(path) == original);
        update.commit();
        auto archive = Archive.open(path);
        assert(archive.signatures() == (SIGNATURE_WEAK | SIGNATURE_STRONG));
        assert(archive.verify(weakPublicKey()) == 0);
        assert(archive.verify(strongPublicKey(), SIGNATURE_STRONG) == 0);
        assert(archive.file(archive.fileNumber("renamed", 1033, 2)).attributes().filetime == 17);
        archive.close();
        auto committed = read(path);
        update = Update.begin(path);
        update.sign(key);
        update.abort();
        assert(read(path) == committed);
    }
}

private void testTransactionalCompaction() {
    auto path = temporaryArchive("compact");
    scope(exit) if (exists(path)) remove(path);
    foreach (version_; 0u .. 4u) {
        foreach (embedded; [false, true]) {
            auto writer = Archive.create(path, ArchiveCreateOptions(version_, 8, 512, 0, ATTRIBUTE_FILETIME));
            writer.add("voice", cast(const(ubyte)[]) "payload");
            writer.add("discard", new ubyte[32768]);
            writer.close();
            if (embedded) write(path, new ubyte[512] ~ cast(ubyte[]) read(path));
            auto before = read(path);
            auto update = Update.begin(path);
            update.remove("discard");
            update.replaceData("voice", cast(const(ubyte)[]) "new");
            update.rename("voice", "renamed");
            update.changeIdentity("renamed", 0, 0, 1033, 2);
            update.timestamp("renamed", 1033, 2, 17UL);
            update.compact();
            update.compact();
            assert(read(path) == before);
            update.commit();
            if (embedded) assert((cast(ubyte[]) read(path))[0 .. 512] == new ubyte[512]);
            auto archive = Archive.open(path);
            assert(archive.file("renamed").attributes().filetime == 17);
            archive.close();
        }
    }
}

private void testTransactionalTimestamps() {
    auto path = temporaryArchive("timestamp");
    scope(exit) if (exists(path)) remove(path);
    foreach (version_; [ARCHIVE_VERSION_1, ARCHIVE_VERSION_2,
                       ARCHIVE_VERSION_3, ARCHIVE_VERSION_4]) {
        auto create = ArchiveCreateOptions.v1();
        create.version_ = version_;
        create.attributes = ATTRIBUTE_FILETIME;
        auto writer = Archive.create(path, create);
        writer.add("voice", cast(const(ubyte)[])"payload");
        writer.add("other", cast(const(ubyte)[])"other");
        writer.close();
        auto original = read(path);
        auto update = Update.begin(path);
        update.timestamp("voice", 0);
        bool failed;
        try { update.timestamp("voice", 1, 0, 1UL); }
        catch (MPQException e) { failed = e.code == ERROR_EXIST; }
        assert(failed);
        update.timestamp("other", 0x8000000000000000UL);
        update.timestamp("voice", 0x8000000000000000UL);
        update.timestamp("voice", 0, 0, ulong.max);
        update.replaceData("voice", 0, 0, cast(const(ubyte)[])"new");
        assert(read(path) == original);
        update.commit();
        auto archive = Archive.open(path);
        assert(archive.file("voice").attributes().filetime == ulong.max);
        assert(archive.file("other").attributes().filetime == 0x8000000000000000UL);
        archive.close();
        auto committed = read(path);
        update = Update.begin(path);
        update.timestamp("voice", 0);
        update.abort();
        assert(read(path) == committed);
    }
}

private void testCompactExternalFilenames() {
    import core.memory : GC;
    foreach (version_; 0u .. 4u) foreach (wrapped; [false, true]) {
        auto path = temporaryArchive("compact-names");
        scope(exit) if (exists(path)) remove(path);
        auto code = cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
        auto options = ArchiveCreateOptions(version_, 8, 512, 0, ATTRIBUTE_FILETIME);
        auto writer = wrapped ? Archive.createMpqe(path, code, options) : Archive.create(path, options);
        ubyte[403] payload;
        foreach (i, ref value; payload) value = cast(ubyte)(i * 71 + i / 3);
        writer.add("obsolete", new ubyte[32768]);
        auto storage = FileOptions.raw();
        storage.flags = FILE_FLAG_SINGLE | FILE_FLAG_ENCRYPTED | FILE_FLAG_KEY;
        storage.locale = 1033;
        storage.platform = 2;
        writer.add("voice", payload, storage);
        writer.close();
        auto preparation = wrapped ? Update.beginMpqe(path, code) : Update.begin(path);
        preparation.remove("obsolete");
        preparation.commit();
        auto before = read(path);
        auto update = wrapped ? Update.beginMpqe(path, code) : Update.begin(path);
        scope(exit) update.close();
        bool failed;
        try { update.compact(); }
        catch (MPQException e) { failed = e.code == ERROR_DECRYPT; }
        assert(failed);
        failed = false;
        try { update.compact(cast(string[]) null); }
        catch (MPQException e) { failed = e.code == ERROR_DECRYPT; }
        assert(failed);
        foreach (bad; ["", "bad\0name", "missing"]) {
            failed = false;
            try { update.compact(["voice", bad]); }
            catch (MPQException e) {
                failed = e.code == (bad.length == 0 || bad == "missing" ? ERROR_EXIST : ERROR_FORMAT);
            }
            assert(failed);
        }
        failed = false;
        try { update.compact(); }
        catch (MPQException e) { failed = e.code == ERROR_DECRYPT; }
        assert(failed);
        string[] names = ["voice".idup, "VOICE".idup, "voice".idup];
        update.compact(names);
        names[] = "discarded";
        GC.collect();
        update.compact([]);
        update.compact();
        assert(read(path) == before);
        update.commit();
        failed = false;
        try { update.compact(["voice"]); }
        catch (MPQException e) { failed = e.code == ERROR_NOT_INITIALIZED; }
        assert(failed);
        auto archive = wrapped ? Archive.openMpqe(path, code) : Archive.open(path);
        auto stream = archive.openStream("voice", 1033, 2);
        ubyte[403] actual;
        assert(stream.read(actual) == actual.length && actual == payload);
        stream.close();
        archive.close();
    }
}

private void testOversizedSingleWriter() {
    auto input = temporaryArchive("single-input");
    ubyte[] payload = new ubyte[9001];
    foreach (i, ref value; payload) value = cast(ubyte) (i * 71 + i / 3);
    write(input, payload);
    scope(exit) if (exists(input)) remove(input);
    foreach (version_; 0u .. 4u) {
        auto path = temporaryArchive("single-writer");
        auto options = FileOptions(FILE_FLAG_SINGLE | FILE_FLAG_ENCRYPTED | FILE_FLAG_KEY |
            FILE_FLAG_COMPRESS, COMPRESSION_ZLIB, COMPRESSION_ZLIB, 0, 0);
        auto writer = Archive.create(path, ArchiveCreateOptions(version_, 8, 4096, 0, 0));
        writer.add("data", payload, options);
        writer.addPath("path", input, options);
        auto stream = writer.begin("incremental", payload.length, options);
        for (size_t at = 0; at < payload.length; at += 3)
            stream.write(payload[at .. (at + 3 < payload.length ? at + 3 : payload.length)]);
        bool failed;
        try { stream.write([cast(ubyte) 1]); } catch (MPQException e) { failed = e.code == ERROR_SIZE; }
        assert(failed);
        stream.finish();
        writer.close();
        auto archive = Archive.open(path);
        foreach (name; ["data", "path", "incremental"]) {
            auto source = archive.openStream(name);
            ubyte[] actual = new ubyte[payload.length];
            assert(source.read(actual) == actual.length && actual == payload);
            source.close();
        }
        archive.close();
        remove(path);
    }
}

private void testCreateSink() {
    ubyte[] output;
    uint flushes;
    auto writer = Archive.createSink((off_t offset, scope const(ubyte)[] data) {
        const auto end = cast(size_t) offset + data.length;
        if (output.length < end)
            output.length = end;
        output[cast(size_t) offset .. end] = data;
    }, ArchiveCreateOptions(ARCHIVE_VERSION_4), (off_t offset, scope ubyte[] data) {
        data[] = output[cast(size_t) offset .. cast(size_t) offset + data.length];
    }, () { ++flushes; });
    const ubyte[] data = [3, 8, 4, 7];
    auto member = writer.begin("output", data.length);
    member.write(data[0 .. 2]);
    member.write(data[2 .. $]);
    member.finish();
    writer.close();
    assert(flushes == 1);
    auto reader = Archive.openSource(new MemorySource(output));
    assert(reader.file("output").read() == data);
    reader.close();

    bool failed;
    try {
        Archive.createSink((off_t offset, scope const(ubyte)[] bytes) {
            throw new Exception("controlled callback failure");
        });
    } catch (MPQException) {
        failed = true;
    }
    assert(failed);
}

private void testCreateMpqeSink() {
    const code = cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    const ubyte[] payload = [3, 8, 4, 7];
    ubyte[] output;
    uint writes;
    uint flushes;
    auto writer = Archive.createMpqeSink((off_t offset, scope const(ubyte)[] bytes) {
        assert(offset == output.length);
        output ~= bytes;
        ++writes;
    }, code, ArchiveCreateOptions(ARCHIVE_VERSION_4), () { ++flushes; });
    writer.add("output", payload);
    assert(writes == 0 && flushes == 0);
    writer.close();
    assert(writes > 0 && flushes == 1);
    const count = writes;
    writer.close();
    assert(writes == count && flushes == 1);
    auto reader = Archive.openMpqeSource(new MemorySource(output), code);
    assert(reader.file("output").read() == payload);
    reader.close();

    writer = Archive.createMpqeSink((off_t offset, scope const(ubyte)[] bytes) {
        throw new Exception("controlled transport failure");
    }, code);
    bool failed;
    try { writer.close(); } catch (MPQException error) { failed = error.code == ERROR_WRITE; }
    assert(failed);
    writer.close();
}

private void expectWriterError(void delegate() operation, int code, string context) {
    try {
        operation();
    } catch (MPQException error) {
        assert(error.code == code && error.functionName == context, error.msg);
        return;
    }
    assert(false, "expected " ~ context ~ " to fail");
}

private void testCallbackStatuses() {
    foreach (status; ERROR_UNPACK .. ERROR_OPEN + 1)
        assert((new MPQCallbackException(status)).code == status);
    foreach (status; [0, 1, ERROR_UNPACK - 1, int.min]) {
        bool rejected;
        try { auto error = new MPQCallbackException(status); }
        catch (MPQCallbackException) { assert(false, "constructed invalid callback status"); }
        catch (Exception) { rejected = true; }
        assert(rejected);
    }

    const code = cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    auto fixtureRoot = buildPath(environment.get("LIBMPQ_SOURCE_DIR", "."), "tests", "fixtures");
    foreach (wrapped; [false, true]) {
        auto wire = cast(ubyte[]) read(buildPath(fixtureRoot,
            wrapped ? "mpq-v1-features.mpqe" : "mpq-v1-features.mpq"));
        auto source = new MemorySource(wire);
        source.callbackStatus = ERROR_MALLOC;
        expectWriterError(() {
            auto archive = wrapped ? Archive.openMpqeSource(source, code)
                                   : Archive.openSource(source);
            archive.close();
        }, ERROR_MALLOC, wrapped ? "libmpq__archive_open_mpqe_io" : "libmpq__archive_open_io");
        assert(source.readCalls == 1);

        foreach (phase; ["write", "read", "flush", "ordinary-flush"]) {
            if (wrapped && phase == "read") continue;
            ubyte[] output;
            uint writes, reads, flushes;
            int writeStatus;
            bool active;
            MpqWriteAt writeAt = (off_t offset, scope const(ubyte)[] bytes) {
                ++writes;
                if (writeStatus != 0)
                    throw new MPQCallbackException(writeStatus);
                auto end = cast(size_t) offset + bytes.length;
                if (output.length < end)
                    output.length = end;
                output[cast(size_t) offset .. end] = bytes;
            };
            MpqReadAt readAt = (off_t offset, scope ubyte[] bytes) {
                ++reads;
                if (active && phase == "read")
                    throw new MPQCallbackException(ERROR_MALLOC);
                bytes[] = output[cast(size_t) offset .. cast(size_t) offset + bytes.length];
            };
            MpqFlushSink flush = () {
                ++flushes;
                if (phase == "ordinary-flush")
                    throw new Exception("ordinary flush failure");
                throw new MPQCallbackException(ERROR_MALLOC);
            };
            auto writer = wrapped ? Archive.createMpqeSink(writeAt, code, ArchiveCreateOptions.v1(), flush)
                                  : Archive.createSink(writeAt, ArchiveCreateOptions.v1(), readAt, flush);
            scope(exit) writer.close();
            const ubyte[] payload = [1, 2, 3];
            writer.add("payload", payload);
            if (phase == "read") writer.sign(weakPrivateKey());
            if (wrapped) assert(writes == 0 && reads == 0 && flushes == 0);
            active = true;
            if (phase == "write") {
                writeStatus = ERROR_MALLOC;
                if (!wrapped) {
                    expectWriterError(() { writer.add("failed", payload); }, ERROR_MALLOC,
                                      "libmpq__archive_add_data");
                    const count = writes;
                    writeStatus = ERROR_WRITE;
                    expectWriterError(() { writer.add("retry", payload); }, ERROR_MALLOC,
                                      "libmpq__archive_add_data");
                    assert(writes == count);
                }
            }
            expectWriterError(() { writer.close(); },
                              phase == "ordinary-flush" ? ERROR_CLOSE : ERROR_MALLOC,
                              "libmpq__archive_close");
            assert((reads > 0) == (phase == "read"));
            assert(flushes == (phase == "flush" || phase == "ordinary-flush" ? 1 : 0));
            const count = writes + reads + flushes;
            writer.close();
            assert(writes + reads + flushes == count);
        }
    }
}

private void assertInactiveWriter(MpqFileWriter member) {
    expectWriterError(() { member.write([cast(ubyte) 1]); }, ERROR_NOT_INITIALIZED, "MpqFileWriter");
    expectWriterError(() { member.timestamp(0); }, ERROR_NOT_INITIALIZED, "MpqFileWriter");
    expectWriterError(() { member.finish(); }, ERROR_NOT_INITIALIZED, "MpqFileWriter");
    member.close();
    member.close();
}

private void testMemberWriterLifetime() {
    const code = cast(const(ubyte)[]) "LIBMPQ-MPQE-TEST-AUTH-CODE-00001";
    const ubyte[] payload = [3, 8, 4, 7];
    foreach (wrapped; [false, true]) {
        foreach (callback; [false, true]) {
            auto path = temporaryArchive(wrapped ? "member-lifetime.mpqe" : "member-lifetime");
            scope(exit) if (exists(path)) remove(path);
            ubyte[] output;
            uint writes, flushes;
            MpqWriteAt writeAt = (off_t offset, scope const(ubyte)[] bytes) {
                const start = cast(size_t) offset;
                const end = start + bytes.length;
                if (output.length < end)
                    output.length = end;
                output[start .. end] = bytes;
                ++writes;
            };
            MpqFlushSink flush = () { ++flushes; };
            Archive create() {
                if (exists(path))
                    remove(path);
                output = null;
                writes = flushes = 0;
                if (!callback)
                    return wrapped ? Archive.createMpqe(path, code) : Archive.create(path);
                return wrapped ? Archive.createMpqeSink(writeAt, code, ArchiveCreateOptions.v1(), flush)
                               : Archive.createSink(writeAt, ArchiveCreateOptions.v1(), null, flush);
            }

            // An unfinished member prevents publication, but native close consumes it.
            auto archive = create();
            auto member = archive.begin("unfinished", payload.length);
            member.write(payload[0 .. 2]);
            expectWriterError(() { archive.close(); }, ERROR_SIZE, "libmpq__archive_close");
            assert(archive.isClosed());
            const writesAtClose = writes;
            assertInactiveWriter(member);
            destroy(member);
            archive.close();
            assert(writes == writesAtClose && flushes == 0);

            // Parent-first destruction must invalidate the token before native cleanup.
            archive = create();
            member = archive.begin("unfinished", payload.length);
            member.write(payload[0 .. 2]);
            destroy(archive);
            assertInactiveWriter(member);
            destroy(member);
            assert(flushes == 0);

            // Path writers can finish in the member destructor. Callback writers
            // still require explicit member close to avoid calling delegates in GC.
            archive = create();
            member = archive.begin("member-first", payload.length);
            member.write(payload);
            destroy(member);
            if (callback)
                expectWriterError(() { archive.close(); }, ERROR_SIZE, "libmpq__archive_close");
            else
                archive.close();
            assert(archive.isClosed() && flushes == 0);

            // A rejected second begin must leave the original writer attached.
            archive = create();
            member = archive.begin("first", payload.length);
            expectWriterError(() { archive.begin("busy", 0); }, ERROR_FORMAT,
                              "libmpq__writer_begin");
            member.write(payload);
            member.finish();
            auto last = archive.begin("last", payload.length);
            assertInactiveWriter(member);
            last.write(payload);
            last.close();
            archive.close();
            assert(archive.isClosed());
            const completedWrites = writes;
            assertInactiveWriter(last);
            assert(writes == completedWrites && flushes == (callback ? 1 : 0));
            auto reader = callback
                ? (wrapped ? Archive.openMpqeSource(new MemorySource(output), code)
                           : Archive.openSource(new MemorySource(output)))
                : (wrapped ? Archive.openMpqe(path, code) : Archive.open(path));
            scope(exit) reader.close();
            assert(reader.file("first").read() == payload);
            assert(reader.file("last").read() == payload);
        }
    }
}

private void testNativeStringBoundaries() {
    import std.algorithm.searching : canFind;

    void requireNul(scope void delegate() action) {
        bool rejected;
        try { action(); }
        catch (MPQException error) {
            assert(error.code == ERROR_FORMAT && error.functionName == "native string");
            assert(error.msg.canFind("NUL"));
            rejected = true;
        }
        assert(rejected);
    }

    auto path = temporaryArchive("native-string");
    auto output = temporaryArchive("native-string-output");
    scope(exit) remove(path);
    scope(exit) remove(output);
    enum name = "raw-\xFF";
    enum badName = name ~ "\0ignored";
    auto writer = Archive.create(path);
    requireNul(() { writer.begin(badName, 0).close(); });
    writer.add(name, cast(const(ubyte)[]) "original");
    writer.close();

    auto original = cast(ubyte[]) read(path);
    write(output, original);
    auto badPath = path ~ "\0ignored";
    auto badOutput = output ~ "\0ignored";
    auto code = new ubyte[32];
    requireNul(() { Archive.open(badPath).close(); });
    requireNul(() { Archive.openMpqe(badPath, code).close(); });
    requireNul(() { Archive.create(badPath).close(); });
    requireNul(() { Archive.createMpqe(badPath, code).close(); });
    requireNul(() { Update.begin(badPath).abort(); });
    requireNul(() { Patch.begin(path, badOutput).abort(); });
    requireNul(() { Patch.beginMpqe(path, badOutput, code).abort(); });

    auto update = Update.begin(path);
    scope(exit) update.abort();
    requireNul(() { update.replacePath(name, 0, 0, badPath); });
    requireNul(() { update.rename(badName, "other"); });
    requireNul(() { update.rename(name, 0, 0, badName); });
    requireNul(() { update.compact([name, badName]); });
    auto patch = Patch.begin(path, output);
    scope(exit) patch.abort();
    requireNul(() { patch.addPath("added", badPath); });
    requireNul(() { patch.replacePath(name, badPath); });
    assert(read(path) == original && read(output) == original);

    auto archive = Archive.open(path);
    scope(exit) archive.close();
    auto number = archive.fileNumber(name, 0, 0);
    auto member = archive.file(number);
    assert(member.read() == cast(const(ubyte)[]) "original");
    assert(member.verifyResult(VERIFY_ALL, null).mismatches == 0);
    requireNul(() { Mpq.fileHash(badName); });
    requireNul(() { archive.file(badName); });
    requireNul(() { archive.fileNumber(badName, 0, 0); });
    requireNul(() { archive.openStream(badName, 0, 0).close(); });
    requireNul(() { member.verifyResult(VERIFY_ALL, badName); });
    requireNul(() { member.readPatchPayload(badName); });
    requireNul(() { Archive.openPatch(archive, [archive], [badName]).close(); });
    requireNul(() { archive.openPatchStream(name, [archive], [badName]).close(); });
    requireNul(() { archive.openPatchStream(badName, 0, 0, []).close(); });

    auto source = new MemorySource(original);
    requireNul(() { Archive.openSource(source, badName).close(); });
    requireNul(() { Archive.openMpqeSource(source, code, badName).close(); });
    assert(source.readCalls == 0);
}

void main() {
    testArchiveAddData();
    testNativeStringBoundaries();
    testMemberWriterLifetime();
    testCreateSink();
    testCreateMpqeSink();
    testCallbackStatuses();
    testOversizedSingleWriter();
    {
        auto root = environment.get("LIBMPQ_SOURCE_DIR", ".");
        auto source = new MemorySource(cast(ubyte[]) read(buildPath(root, "tests", "fixtures", "mpq-v4-features.mpq")));
        auto archive = Archive.openSource(source, "metadata.mpq");
        auto coverage = archive.verifyEx();
        assert((coverage.checked | coverage.unavailable) == VERIFY_METADATA_ALL);
        assert((coverage.checked & coverage.unavailable) == 0 && coverage.mismatches == 0);
        source.data[192] ^= 1;
        assert(archive.verifyEx(VERIFY_METADATA_HEADER_MD5) == VerificationResult(0x100, 0, 0x100));
        source.data[192] ^= 1;
        source.fail = true;
        bool rejected;
        try { archive.verifyEx(); }
        catch (MPQException error) { rejected = error.code == ERROR_READ; }
        assert(rejected);
        source.fail = false;
        archive.close();
    }
    testTransactionalSigning();
    testTransactionalCompaction();
    testCompactExternalFilenames();
    testTransactionalTimestamps();
    testChangeIdentity();
    testExactUpdateStages();
    testExactIdentities();
    testRawChunkConfiguration();
    testPatchAdditions();
    testOpenPatch();
    testOpenPatchNamespaces();
    testSelectedPatchStreams();
    testV4FeatureFixtures();
    testPatchPayloadFixtures();
    testVersionAndErrors();
    testCreateReadAndMetadata(ARCHIVE_VERSION_1);
    testCreateReadAndMetadata(ARCHIVE_VERSION_2);
    testCreateReadAndMetadata(ARCHIVE_VERSION_3);
    testCreateReadAndMetadata(ARCHIVE_VERSION_4);
    testMpqeCreate(ARCHIVE_VERSION_3);
    testMpqeCreate(ARCHIVE_VERSION_4);
    testFixture();
    testBlockSizeUnpacked();
    testStrongSignature();
    testStrongSigning();
    testMpqeFixture();
    testCustomSources();
    testStreamReadPreservesPartialResult();
    testSparseFixtures();
    testMpqeCreate();
    testUpdate();
    testMpqeUpdate();
    testUpdateLocalizedDefaults();
    testExtendedAddUpdate(false);
    testExtendedAddUpdate(true);
    testExtendedAddUpdate(false, ARCHIVE_VERSION_4);
    testExtendedAddUpdate(true, ARCHIVE_VERSION_4);
    testPatchCreation();
    testPatchCreation(ARCHIVE_VERSION_4);
    testMpqePatchCreation();
    testMpqePatchCreation(ARCHIVE_VERSION_4);
    testPatchSigning();
    testFailures();
    testFactoryFailures();
}
