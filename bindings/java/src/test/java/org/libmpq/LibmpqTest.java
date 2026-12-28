/*
 * Copyright (c) 2026 Maik Broemme <mbroemme@libmpq.org>
 *
 * This file is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation; either version 2.1 of the License, or
 * (at your option) any later version.
 */
package org.libmpq;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HexFormat;
import java.util.List;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.zip.Deflater;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.libmpq.ffi.LibmpqNative;

/**
 * End-to-end integration coverage for the public Java binding and native ABI.
 * Each test loads the freshly built shared library and exercises native file
 * creation or fixture reading rather than mocking the FFM calls.
 */
class LibmpqTest {
    @Test
    void byteExactPosixPaths(@TempDir Path directory) throws Exception {
        Assumptions.assumeTrue(System.getProperty("os.name").equals("Linux"));
        Path rawPath = Path.of(URI.create(directory.toUri() + "raw-%FF.mpq"));
        Path decoy = directory.resolve("raw-\uFFFD.mpq");
        assertEquals(decoy.toString(), rawPath.toString());
        assertFalse(decoy.equals(rawPath));

        byte[] directoryBytes = (directory + "/raw-").getBytes(StandardCharsets.UTF_8);
        byte[] raw = Arrays.copyOf(directoryBytes, directoryBytes.length + 5);
        raw[directoryBytes.length] = (byte) 0xff;
        System.arraycopy(new byte[] {'.', 'm', 'p', 'q'}, 0, raw, directoryBytes.length + 1, 4);
        NativePath nativePath = NativePath.ofBytes(raw);
        Arrays.fill(raw, (byte) 0);
        MpqName member = MpqName.ofUtf8("member");
        try (Archive writer = Archive.create(decoy, null)) {
            writer.add("member", new byte[] {42}, null);
        }
        byte[] before = Files.readAllBytes(decoy);

        assertThrows(IllegalArgumentException.class, () -> Archive.open(rawPath));
        assertThrows(IllegalArgumentException.class, () -> Archive.create(rawPath, null));
        assertThrows(IllegalArgumentException.class, () -> MpqUpdate.begin(rawPath));
        assertThrows(IllegalArgumentException.class, () -> NativePath.ofBytes(new byte[] {'a', 0}));
        try (Archive writer = Archive.createBytes(nativePath, null)) {
            writer.addBytes(member, new byte[] {7}, null);
        }
        assertTrue(Files.exists(rawPath));
        try (MpqUpdate update = MpqUpdate.beginBytes(nativePath)) {
            assertThrows(IllegalArgumentException.class,
                () -> update.replacePath("member", rawPath, null));
            update.replacePathBytes(member, 0, 0, NativePath.of(decoy), null);
            update.commit();
        }
        try (Archive archive = Archive.openBytes(nativePath, 0)) {
            assertArrayEquals(before, archive.readFile(archive.fileNumberBytes(member)));
        }
        assertArrayEquals(before, Files.readAllBytes(decoy));

        byte[] auth = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        Path wrapped = Path.of(URI.create(directory.toUri() + "raw-%FE.mpqe"));
        byte[] wrappedBytes = (directory + "/raw-?.mpqe").getBytes(StandardCharsets.UTF_8);
        wrappedBytes[wrappedBytes.length - 6] = (byte) 0xfe;
        NativePath wrappedPath = NativePath.ofBytes(wrappedBytes);
        try (Archive writer = Archive.createMpqeBytes(wrappedPath, auth, null)) {
            writer.addBytes(member, new byte[] {55}, null);
        }
        assertThrows(IllegalArgumentException.class, () -> Archive.openMpqe(wrapped, auth));
        try (MpqUpdate update = MpqUpdate.beginMpqeBytes(wrappedPath, auth)) {
            update.replaceDataBytes(member, new byte[] {71}, null);
            update.commit();
        }
        try (Archive input = Archive.openMpqeBytes(wrappedPath, auth, 0);
             SeekableByteChannel channel = Files.newByteChannel(wrapped);
             Archive source = Archive.openMpqeSourceBytes(channel, auth,
                 MpqName.ofBytes(new byte[] {(byte) 0xfe}), 0)) {
            for (Archive archive : List.of(input, source)) {
                assertArrayEquals(new byte[] {71}, archive.readFile(archive.fileNumberBytes(member)));
            }
        }

        Path unicode = directory.resolve("space % e\u0301.mpq");
        Path relative = Path.of("").toAbsolutePath().relativize(unicode);
        try (Archive writer = Archive.create(relative, null)) {
            writer.add("member", new byte[] {13}, null);
        }
        byte[] plain = Files.readAllBytes(unicode);
        byte[] embedded = new byte[512 + plain.length];
        System.arraycopy(plain, 0, embedded, 512, plain.length);
        Files.write(unicode, embedded);
        try (Archive archive = Archive.open(relative, 512)) {
            assertEquals(512, archive.offset());
            assertArrayEquals(new byte[] {13}, archive.readFile(archive.fileNumber("member")));
        }
    }

    @Test
    void byteExactMemberNames(@TempDir Path directory) throws Exception {
        byte[] nameBytes = {'r', (byte) 0xff, '.', 'b'};
        MpqName first = MpqName.ofBytes(nameBytes);
        MpqName second = MpqName.ofBytes(new byte[] {'r', (byte) 0xfe, '.', 'b'});
        nameBytes[1] = (byte) 0xfe;
        assertFalse(Mpq.fileHashBytes(first).equals(Mpq.fileHashBytes(second)));
        assertThrows(IllegalArgumentException.class, () -> Mpq.fileHash("bad\uD800"));
        assertThrows(IllegalArgumentException.class, () -> Mpq.fileHash("bad\0name"));
        assertThrows(IllegalArgumentException.class, () -> MpqName.ofBytes(new byte[] {'r', 0}));
        assertEquals(Mpq.fileHash("caf\u00e9"), Mpq.fileHashBytes(MpqName.ofUtf8("caf\u00e9")));

        for (int version : new int[] {Mpq.ARCHIVE_VERSION_1, Mpq.ARCHIVE_VERSION_4}) {
            Path path = directory.resolve("names-" + version + ".mpq");
            boolean classic = version == Mpq.ARCHIVE_VERSION_1;
            int locale = classic ? 1033 : 0;
            int platform = classic ? 2 : 0;
            FileOptions encrypted = new FileOptions(
                Mpq.FILE_FLAG_SINGLE | Mpq.FILE_FLAG_ENCRYPTED | Mpq.FILE_FLAG_KEY,
                0, 0, locale, platform);
            byte[] payload = {1, 2, 3, 4, 5, 6, 7, 8};
            try (Archive writer = Archive.create(path,
                    new ArchiveCreateOptions(version, 16, 512, 0, Mpq.ATTRIBUTE_MD5))) {
                writer.addBytes(first, payload, encrypted);
                try (MpqFileWriter member = writer.beginBytes(second, 1, FileOptions.raw())) {
                    member.write(new byte[] {99});
                }
                writer.add("caf\u00e9", new byte[] {5}, null);
                assertThrows(IllegalArgumentException.class, () -> writer.add("bad\uDC00", payload, null));
            }
            try (SeekableByteChannel channel = Files.newByteChannel(path);
                 Archive archive = Archive.openSourceBytes(channel, first, 0)) {
                int number = archive.fileNumberBytes(first);
                assertEquals(number, archive.fileNumber(Mpq.fileHashBytes(first)));
                assertEquals(number, archive.fileNumberBytes(first, locale, platform));
                List<FileIdentity> identities = archive.variantsBytes(first);
                assertEquals(1, identities.size());
                if (!classic) {
                    assertTrue((identities.getFirst().flags() & Mpq.IDENTITY_BET) != 0);
                }
                assertArrayEquals(new byte[] {99}, archive.readFile(archive.fileNumberBytes(second)));
                assertArrayEquals(new byte[] {5}, archive.readFile(archive.fileNumber("caf\u00e9")));
                assertEquals(Mpq.VERIFY_FILE_MD5,
                    archive.verifyFileResultBytes(number, Mpq.VERIFY_FILE_MD5, first).checked());
                assertEquals(Mpq.ERROR_EXIST,
                    assertThrows(LibmpqException.class, () -> archive.fileNumber("r\uFFFD.b")).code());
            }
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                update.removeBytes(second);
                update.compactBytes(List.of(first));
                update.replaceDataBytes(first, locale, platform, new byte[] {8, 6}, encrypted);
                update.commit();
            }
            try (Archive archive = Archive.open(path);
                 MpqStream stream = archive.openStreamBytes(first, locale, platform)) {
                byte[] actual = new byte[2];
                assertEquals(2, stream.read(actual));
                assertArrayEquals(new byte[] {8, 6}, actual);
                assertEquals(-1, stream.read(actual));
            }
        }
    }

    @Test
    void byteExactPatchNamesAndPrefixes(@TempDir Path directory) throws Exception {
        Path basePath = directory.resolve("base.mpq");
        Path patchPath = directory.resolve("patch.mpq");
        MpqName member = MpqName.ofBytes(new byte[] {'m', (byte) 0xff});
        byte[] before = {1, 2};
        byte[] after = {3, 4, 5};
        ArchiveCreateOptions options = new ArchiveCreateOptions(
            Mpq.ARCHIVE_VERSION_4, 16, 512, Mpq.ARCHIVE_CREATE_LISTFILE);
        try (Archive writer = Archive.create(basePath, options)) {
            writer.addBytes(member, before, null);
        }
        try (MpqPatch author = MpqPatch.beginBytes(NativePath.of(basePath), NativePath.of(patchPath))) {
            author.replaceDataBytes(member, after, null);
            author.finish();
        }
        try (Archive base = Archive.open(basePath); Archive patch = Archive.open(patchPath);
             MpqStream stream = base.openPatchStreamBytes(member, 0, 0, List.of(patch),
                 List.of(MpqName.ofBytes(new byte[0])))) {
            assertTrue(patch.readPatchPayloadBytes(patch.fileNumberBytes(member), member).length > after.length);
            byte[] actual = new byte[3];
            assertEquals(3, stream.read(actual));
            assertArrayEquals(after, actual);
        }
        MpqName prefix = MpqName.ofBytes(new byte[] {'p', (byte) 0xfe});
        MpqName prefixed = MpqName.ofBytes(new byte[] {'p', (byte) 0xfe, '\\', 'm', (byte) 0xff});
        byte[] marker = "p-\\(patch_metadata)".getBytes(StandardCharsets.US_ASCII);
        marker[1] = (byte) 0xfe;
        try (Archive writer = Archive.create(patchPath, options)) {
            writer.addBytes(prefixed, after, null);
            writer.addBytes(MpqName.ofBytes(marker), new byte[] {7}, null);
        }
        try (Archive base = Archive.open(basePath); Archive patch = Archive.open(patchPath)) {
            for (List<MpqName> prefixes : Arrays.asList(Arrays.asList((MpqName) null), List.of(prefix))) {
                try (Archive view = Archive.openPatchBytes(base, List.of(patch), prefixes);
                     MpqStream stream = base.openPatchStreamBytes(member, List.of(patch), prefixes)) {
                    assertArrayEquals(after, view.readFile(view.fileNumberBytes(member)));
                    byte[] actual = new byte[after.length];
                    assertEquals(after.length, stream.read(actual));
                    assertArrayEquals(after, actual);
                }
            }
            assertThrows(LibmpqException.class,
                () -> Archive.openPatchBytes(base, List.of(patch), List.of(MpqName.ofUtf8(""))));
        }
    }

    @Test
    void createSinkOwnership(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("sink.mpq");
        byte[] payload = "positioned output".repeat(800).getBytes(StandardCharsets.US_ASCII);
        try (SeekableByteChannel channel = Files.newByteChannel(path,
                java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE,
                java.nio.file.StandardOpenOption.READ)) {
            try (Archive writer = Archive.createSink(channel, true,
                    new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_4, 32, 4096, 0, 0))) {
                try (MpqFileWriter member = writer.begin("output", payload.length, FileOptions.raw())) {
                    member.write(payload);
                }
            }
            assertTrue(channel.isOpen());
            try (Archive reader = Archive.openSource(channel, null)) {
                assertArrayEquals(payload, reader.readFile(reader.fileNumber("output")));
            }
        }
        Path aborted = directory.resolve("aborted.mpq");
        try (SeekableByteChannel channel = Files.newByteChannel(aborted,
                java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE)) {
            Archive writer = Archive.createSink(channel, false, null);
            MpqFileWriter member = writer.begin("unfinished", 15, FileOptions.raw());
            assertThrows(LibmpqException.class, writer::close);
            assertTrue(channel.isOpen());
            assertThrows(IllegalStateException.class, () -> member.write(new byte[1]));
            member.close();
            writer.close();
        }
    }

    @Test void createMpqeSinkOwnership(@TempDir Path directory) throws Exception
    {
        Path path = directory.resolve("sink.mpqe");
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        byte[] payload = "wrapped output".repeat(6400).getBytes(StandardCharsets.US_ASCII);
        try (
            var channel = new FailingChannel(Files.newByteChannel(
                path, java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE
            ))
        ) {
            assertThrows(
                LibmpqException.class,
                () -> Archive.createMpqeSink(channel, Arrays.copyOf(code, 31), null)
            );
            assertEquals(0, channel.size());
            try (
                Archive writer = Archive.createMpqeSink(
                    channel, code,
                    new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_4, 32, 4096, 0, 0)
                )
            ) {
                try (
                    MpqFileWriter member = writer.begin("output", payload.length, FileOptions.raw())
                ) {
                    member.write(payload);
                }
                assertEquals(0, channel.size());
            }
            assertTrue(channel.isOpen());
            assertTrue(channel.size() > 0);
            assertEquals(16 * 1024, channel.largestWrite);
            assertTrue(channel.writeCalls < channel.size() / 1024);
        }
        try (SeekableByteChannel channel = Files.newByteChannel(path);
             Archive reader = Archive.openMpqeSource(channel, code, null, 0)) {
            assertArrayEquals(payload, reader.readFile(reader.fileNumber("output")));
        }

        try (SeekableByteChannel channel = Files.newByteChannel(path)) {
            Archive writer = Archive.createMpqeSink(channel, code, null);
            assertThrows(LibmpqException.class, writer::close);
            assertTrue(channel.isOpen());
            writer.close();
        }
    }

    private static Archive createFlushTestSink(SeekableByteChannel channel, byte[] code,
                                               Archive.FlushCallback flush) throws LibmpqException {
        var options = new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_4, 32, 4096, 0, 0);
        return code == null ? Archive.createSink(channel, true, options, flush)
                            : Archive.createMpqeSink(channel, code, options, flush);
    }

    @Test
    void sinkFlushRunsAfterNativeWrites(@TempDir Path directory) throws Exception {
        byte[] payload = "flush ordering".repeat(6400).getBytes(StandardCharsets.US_ASCII);
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        for (boolean wrapped : new boolean[] {false, true}) {
            Path path = directory.resolve(wrapped ? "flush.mpqe" : "flush.mpq");
            try (var channel = new FailingChannel(wrapped
                    ? Files.newByteChannel(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
                    : Files.newByteChannel(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
                                           StandardOpenOption.READ))) {
                channel.fail = wrapped;
                channel.position(7);
                int[] observed = new int[2];
                long[] positionAtFlush = {-1};
                Archive writer = createFlushTestSink(channel, wrapped ? code : null, () -> {
                    observed[0]++;
                    observed[1] = channel.writeCalls;
                    positionAtFlush[0] = channel.position();
                });
                int writesBeforeClose;
                try (writer) {
                    writer.setRawChunkSize(4096);
                    writer.add("payload", payload, FileOptions.raw());
                    writesBeforeClose = channel.writeCalls;
                    if (wrapped) assertEquals(0, writesBeforeClose);
                    assertEquals(0, observed[0]);
                    assertEquals(7, channel.position());
                }
                assertEquals(1, observed[0]);
                assertTrue(observed[1] > writesBeforeClose);
                assertEquals(channel.writeCalls, observed[1]);
                assertEquals(7, positionAtFlush[0]);
                assertEquals(7, channel.position());
                assertTrue(channel.isOpen());
                assertEquals(wrapped, channel.readCalls == 0);
                writer.close();
                assertEquals(1, observed[0]);
                assertEquals(observed[1], channel.writeCalls);
            }
            try (Archive reader = wrapped ? Archive.openMpqe(path, code) : Archive.open(path)) {
                assertArrayEquals(payload, reader.readFile(reader.fileNumber("payload")));
            }
        }
    }

    @Test
    void sinkFlushErrorsAndEarlierWriteFailure(@TempDir Path directory) throws Exception {
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        for (boolean wrapped : new boolean[] {false, true}) {
            for (boolean failWrites : new boolean[] {false, true}) {
                Path path = directory.resolve("failed-flush-" + wrapped + "-" + failWrites);
                try (var channel = new FailingChannel(Files.newByteChannel(path,
                        StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, StandardOpenOption.READ))) {
                    channel.fail = false;
                    channel.position(7);
                    int[] flushes = new int[1];
                    Archive writer = createFlushTestSink(channel, wrapped ? code : null, () -> {
                        flushes[0]++;
                        throw new IOException("controlled flush failure");
                    });
                    try (writer) {
                        writer.add("payload", new byte[] {1, 2, 3}, FileOptions.raw());
                        channel.failWrites = failWrites;
                        LibmpqException error = assertThrows(LibmpqException.class, writer::close);
                        assertEquals(failWrites ? Mpq.ERROR_WRITE : Mpq.ERROR_CLOSE, error.code());
                        assertEquals(failWrites ? 0 : 1, flushes[0]);
                        int writes = channel.writeCalls;
                        writer.close();
                        assertEquals(failWrites ? 0 : 1, flushes[0]);
                        assertEquals(writes, channel.writeCalls);
                        assertEquals(7, channel.position());
                        assertTrue(channel.isOpen());
                    }
                }
            }
        }
    }

    @Test
    void oversizedSingleWriter(@TempDir Path directory) throws Exception {
        byte[] payload = new byte[9001];
        for (int i = 0; i < payload.length; i++) payload[i] = (byte) (i * 71 + i / 3);
        Path source = directory.resolve("input.bin");
        Files.write(source, payload);
        FileOptions options = new FileOptions(Mpq.FILE_FLAG_SINGLE | Mpq.FILE_FLAG_ENCRYPTED |
            Mpq.FILE_FLAG_KEY | Mpq.FILE_FLAG_COMPRESS, Mpq.COMPRESSION_ZLIB, Mpq.COMPRESSION_ZLIB, 0, 0);
        for (int version = 0; version < 4; version++) {
            Path path = directory.resolve("single-" + version + ".mpq");
            try (Archive writer = Archive.create(path, new ArchiveCreateOptions(version, 8, 4096, 0, 0))) {
                writer.add("data", payload, options);
                writer.addPath("path", source, options);
                try (MpqFileWriter stream = writer.begin("incremental", payload.length, options)) {
                    for (int at = 0; at < payload.length; at += 3)
                        stream.write(Arrays.copyOfRange(payload, at, Math.min(at + 3, payload.length)));
                    assertThrows(IllegalArgumentException.class, () -> stream.write(new byte[] {1}));
                }
            }
            try (Archive archive = Archive.open(path)) {
                for (String name : List.of("data", "path", "incremental")) {
                    try (MpqStream stream = archive.openStream(name)) {
                        byte[] actual = new byte[payload.length];
                        assertEquals(actual.length, stream.read(actual));
                        assertArrayEquals(payload, actual);
                    }
                }
            }
        }
    }

    @Test
    void compactExternalFilenames(@TempDir Path directory) throws Exception {
        byte[] payload = new byte[403];
        for (int i = 0; i < payload.length; i++) payload[i] = (byte) (i * 71 + i / 3);
        for (int version = 0; version < 4; version++) {
            Path path = directory.resolve("compact-names.mpq");
            try (Archive writer = Archive.create(path,
                    new ArchiveCreateOptions(version, 8, 512, 0, Mpq.ATTRIBUTE_FILETIME))) {
                writer.add("obsolete", new byte[32768], null);
                writer.add("voice", payload, new FileOptions(
                    Mpq.FILE_FLAG_SINGLE | Mpq.FILE_FLAG_ENCRYPTED | Mpq.FILE_FLAG_KEY,
                    0, 0, 1033, 2));
            }
            try (MpqUpdate preparation = MpqUpdate.begin(path)) {
                preparation.remove("obsolete");
                preparation.commit();
            }
            byte[] before = Files.readAllBytes(path);
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                assertEquals(Mpq.ERROR_DECRYPT,
                    assertThrows(LibmpqException.class, update::compact).code());
                assertEquals(Mpq.ERROR_DECRYPT,
                    assertThrows(LibmpqException.class, () -> update.compact(List.of())).code());
                assertThrows(NullPointerException.class, () -> update.compact(null));
                assertThrows(NullPointerException.class,
                    () -> update.compact(Arrays.asList("voice", null)));
                assertThrows(IllegalArgumentException.class,
                    () -> update.compact(List.of("voice", "")));
                assertThrows(IllegalArgumentException.class,
                    () -> update.compact(List.of("voice", "bad\0name")));
                assertEquals(Mpq.ERROR_EXIST,
                    assertThrows(LibmpqException.class,
                        () -> update.compact(List.of("voice", "missing"))).code());
                assertEquals(Mpq.ERROR_DECRYPT,
                    assertThrows(LibmpqException.class, update::compact).code());
                java.util.ArrayList<String> names = new java.util.ArrayList<>(List.of("voice", "VOICE", "voice"));
                update.compact(names);
                names.clear();
                System.gc();
                update.compact(List.of());
                update.compact();
                assertArrayEquals(before, Files.readAllBytes(path));
                update.commit();
                assertThrows(IllegalStateException.class, () -> update.compact(List.of("voice")));
            }
            try (Archive archive = Archive.open(path);
                    MpqStream stream = archive.openStream("voice", 1033, 2)) {
                byte[] actual = new byte[payload.length];
                assertEquals(actual.length, stream.read(actual));
                assertArrayEquals(payload, actual);
            }
        }
    }

    @Test
    void keyFlagConstant() {
        assertEquals(0x00020000, Mpq.FILE_FLAG_KEY);
    }

    @Test
    void memberVerificationKeyContext(@TempDir Path directory) throws Exception {
        byte[] payload = new byte[64];
        for (int i = 0; i < payload.length; i++) payload[i] = (byte) (i * 71 + i / 3);
        for (int version = 0; version < 4; version++) {
            Path path = directory.resolve("verification.mpq");
            try (Archive writer = Archive.create(path,
                    new ArchiveCreateOptions(version, 4, 512, 0,
                        Mpq.ATTRIBUTE_CRC32 | Mpq.ATTRIBUTE_MD5))) {
                writer.add("voice.bin", payload,
                    new FileOptions(Mpq.FILE_FLAG_SINGLE | Mpq.FILE_FLAG_ENCRYPTED | Mpq.FILE_FLAG_KEY,
                                    0, 0, 1033, 2));
            }
            try (Archive archive = Archive.open(path)) {
                int number = archive.fileNumber(Mpq.fileHash("voice.bin"));
                assertEquals(Mpq.ERROR_DECRYPT,
                    assertThrows(LibmpqException.class, () -> archive.verifyFileResult(number, 6)).code());
                assertEquals(new Archive.VerificationResult(6, 0, 0),
                    archive.verifyFileResult(number, 6, "voice.bin"));
                assertEquals(Mpq.ERROR_DECRYPT,
                    assertThrows(LibmpqException.class, () -> archive.verify(number, 6)).code());
                assertEquals(number, archive.fileNumber("voice.bin", 1033, 2));
                assertEquals(new Archive.VerificationResult(6, 0, 0),
                    archive.verifyFileResult(number, 6));
                assertEquals(0, archive.verify(number, 6));
            }
        }
    }

    @Test
    void transactionalSigning(@TempDir Path directory) throws Exception {
        for (int version = 0; version < 4; ++version) {
            for (boolean embedded : new boolean[] {false, true}) {
                Path path = directory.resolve("sign.mpq");
                try (Archive writer = Archive.create(path,
                        new ArchiveCreateOptions(version, 8, 512, 0, Mpq.ATTRIBUTE_FILETIME))) {
                    if (version == Mpq.ARCHIVE_VERSION_4) writer.setRawChunkSize(0);
                    writer.add("voice", new byte[] {1, 2, 3}, null);
                }
                if (embedded) {
                    byte[] mpq = Files.readAllBytes(path);
                    byte[] bytes = new byte[512 + mpq.length];
                    System.arraycopy(mpq, 0, bytes, 512, mpq.length);
                    Files.write(path, bytes);
                }
                byte[] before = Files.readAllBytes(path);
                byte[] key = weakPrivateKey();
                try (MpqUpdate update = MpqUpdate.begin(path)) {
                    update.replaceData("voice", new byte[] {4, 5, 6}, null);
                    update.rename("voice", "renamed");
                    update.changeIdentity("renamed", 0, 0, 1033, 2);
                    update.timestamp("renamed", 1033, 2, 17L);
                    update.compact();
                    assertThrows(LibmpqException.class, () -> update.sign(new byte[127]));
                    update.sign(key);
                    assertArrayEquals(weakPrivateKey(), key);
                    update.sign(Mpq.SIGNATURE_STRONG, strongPrivateKey());
                    assertArrayEquals(before, Files.readAllBytes(path));
                    update.commit();
                }
                try (Archive archive = Archive.open(path, -1)) {
                    assertEquals(Mpq.SIGNATURE_WEAK | Mpq.SIGNATURE_STRONG, archive.signatures());
                    assertEquals(0, archive.verify(weakPublicKey()));
                    assertEquals(0, archive.verify(Mpq.SIGNATURE_STRONG, strongPublicKey()));
                    assertEquals(17L, archive.attributes(archive.fileNumber("renamed", 1033, 2)).filetime());
                }
                byte[] committed = Files.readAllBytes(path);
                try (MpqUpdate update = MpqUpdate.begin(path)) { update.sign(key); }
                assertArrayEquals(committed, Files.readAllBytes(path));
            }
        }
    }

    @Test
    void transactionalCompaction(@TempDir Path directory) throws Exception {
        for (int version = 0; version < 4; ++version) {
            for (boolean embedded : new boolean[] {false, true}) {
                Path path = directory.resolve("compact.mpq");
                try (Archive writer = Archive.create(path,
                        new ArchiveCreateOptions(version, 8, 512, 0, Mpq.ATTRIBUTE_FILETIME))) {
                    writer.add("voice", new byte[] {1, 2, 3}, null);
                    writer.add("discard", new byte[32768], null);
                }
                if (embedded) {
                    byte[] mpq = Files.readAllBytes(path);
                    byte[] container = new byte[512 + mpq.length];
                    System.arraycopy(mpq, 0, container, 512, mpq.length);
                    Files.write(path, container);
                }
                byte[] original = Files.readAllBytes(path);
                try (MpqUpdate update = MpqUpdate.begin(path)) {
                    update.remove("discard");
                    update.replaceData("voice", new byte[] {4, 5, 6}, null);
                    update.rename("voice", "renamed");
                    update.changeIdentity("renamed", 0, 0, 1033, 2);
                    update.timestamp("renamed", 1033, 2, 17L);
                    update.compact();
                    update.compact();
                    assertArrayEquals(original, Files.readAllBytes(path));
                    update.commit();
                }
                if (embedded) {
                    assertArrayEquals(new byte[512], java.util.Arrays.copyOf(Files.readAllBytes(path), 512));
                }
                try (Archive archive = Archive.open(path, -1)) {
                    assertEquals(17L, archive.attributes(archive.fileNumber("renamed", 1033, 2)).filetime());
                    assertThrows(LibmpqException.class, () -> archive.fileNumber("discard"));
                }
            }
        }
    }

    @Test
    void transactionalTimestamps(@TempDir Path directory) throws Exception {
        for (int version : new int[] {Mpq.ARCHIVE_VERSION_1, Mpq.ARCHIVE_VERSION_2,
                                     Mpq.ARCHIVE_VERSION_3, Mpq.ARCHIVE_VERSION_4}) {
            Path path = directory.resolve("timestamp.mpq");
            try (Archive writer = Archive.create(path,
                    new ArchiveCreateOptions(version, 8, 512, 0, Mpq.ATTRIBUTE_FILETIME))) {
                writer.add("voice", new byte[] {1}, null);
                writer.add("other", new byte[] {2}, null);
            }
            byte[] original = Files.readAllBytes(path);
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                update.timestamp("voice", 0L);
                assertThrows(IllegalArgumentException.class, () -> update.timestamp("voice", -1, 0, 1L));
                assertThrows(IllegalArgumentException.class, () -> update.timestamp("voice", 0, 65536, 1L));
                assertThrows(LibmpqException.class, () -> update.timestamp("voice", 1, 0, 1L));
                update.timestamp("other", Long.MIN_VALUE);
                update.timestamp("voice", Long.MIN_VALUE);
                update.timestamp("voice", 0, 0, -1L);
                update.replaceData("voice", 0, 0, new byte[] {3}, null);
                assertArrayEquals(original, Files.readAllBytes(path));
                update.commit();
            }
            try (Archive archive = Archive.open(path)) {
                assertEquals(-1L, archive.attributes(archive.fileNumber("voice")).filetime());
                assertEquals(Long.MIN_VALUE, archive.attributes(archive.fileNumber("other")).filetime());
            }
            byte[] committed = Files.readAllBytes(path);
            try (MpqUpdate update = MpqUpdate.begin(path)) { update.timestamp("voice", 0); }
            assertArrayEquals(committed, Files.readAllBytes(path));
        }
    }

    @Test
    void changeIdentity(@TempDir Path directory) throws Exception {

        for (int version : new int[] {Mpq.ARCHIVE_VERSION_1, Mpq.ARCHIVE_VERSION_2,
                                     Mpq.ARCHIVE_VERSION_3, Mpq.ARCHIVE_VERSION_4}) {
            Path path = directory.resolve("change-identity.mpq");
            boolean classic = version <= Mpq.ARCHIVE_VERSION_2;
            try (Archive writer = Archive.create(path, new ArchiveCreateOptions(version, 8, 4096, 0))) {
                writer.add("voice", "neutral".getBytes(StandardCharsets.UTF_8),
                        new FileOptions(Mpq.FILE_FLAG_ENCRYPTED | Mpq.FILE_FLAG_KEY, 0, 0, 0, 0));
                writer.add("other", "other".getBytes(StandardCharsets.UTF_8), null);
                if (classic) writer.add("voice", "localized".getBytes(StandardCharsets.UTF_8),
                        new FileOptions(0, 0, 0, 0x411, 2));
            }
            byte[] original = Files.readAllBytes(path);
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                update.changeIdentity("voice", 0, 0, 0, 0);
                update.commit();
            }
            assertArrayEquals(original, Files.readAllBytes(path));
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                assertThrows(IllegalArgumentException.class, () -> update.changeIdentity("voice", -1, 0, 0, 0));
                assertThrows(IllegalArgumentException.class, () -> update.changeIdentity("voice", 0, -1, 0, 0));
                assertThrows(IllegalArgumentException.class, () -> update.changeIdentity("voice", 0, 0, 65536, 0));
                assertThrows(IllegalArgumentException.class, () -> update.changeIdentity("voice", 0, 0, 0, 65536));
                assertThrows(LibmpqException.class, () -> update.changeIdentity("voice", 0, 1, 0, 1));
                if (classic) assertThrows(LibmpqException.class, () -> update.changeIdentity("voice", 0, 0, 0x411, 2));
                update.changeIdentity("voice", 0, 0, 0x409, 0);
                assertThrows(LibmpqException.class, () -> update.changeIdentity("voice", 0, 0, 0, 0));
                update.changeIdentity("voice", 0x409, 0, 0x409, 3);
                update.rename("voice", 0x409, 3, "renamed");
                update.changeIdentity("renamed", 0x409, 3, 0, 0);
                update.replaceData("renamed", 0, 0, "updated".getBytes(StandardCharsets.UTF_8), null);
                update.remove("other", 0, 0);
                update.changeIdentity("renamed", 0, 0, 65535, 65535);
                assertArrayEquals(original, Files.readAllBytes(path));
                update.commit();
            }
            try (Archive archive = Archive.open(path);
                 MpqStream stream = archive.openStream("renamed", 65535, 65535)) {
                byte[] bytes = new byte[7];
                assertEquals(7, stream.read(bytes));
                assertArrayEquals("updated".getBytes(StandardCharsets.UTF_8), bytes);
                if (classic) assertEquals(1, archive.variants("voice").size());
                assertTrue(archive.variants("other").isEmpty());
            }
            byte[] committed = Files.readAllBytes(path);
            try (MpqUpdate update = MpqUpdate.begin(path)) { update.changeIdentity("renamed", 65535, 65535, 0, 0); }
            assertArrayEquals(committed, Files.readAllBytes(path));
        }
    }

    @Test
    void exactUpdateStages(@TempDir Path directory) throws Exception {
        Path source = directory.resolve("replacement.bin");
        Files.write(source, "path bytes".getBytes(StandardCharsets.UTF_8));
        for (int version : new int[] {Mpq.ARCHIVE_VERSION_1, Mpq.ARCHIVE_VERSION_2,
                                     Mpq.ARCHIVE_VERSION_3, Mpq.ARCHIVE_VERSION_4}) {
            Path path = directory.resolve("exact.mpq");
            boolean classic = version <= Mpq.ARCHIVE_VERSION_2;
            int locale = classic ? 0x409 : 0;
            int platform = classic ? 1 : 0;
            try (Archive writer = Archive.create(path,
                    new ArchiveCreateOptions(version, 8, 4096, 0, Mpq.ATTRIBUTE_FILETIME))) {
                writer.add("voice", "selected".getBytes(StandardCharsets.UTF_8),
                        new FileOptions(0, 0, 0, locale, platform));
                if (classic) writer.add("voice", "neutral".getBytes(StandardCharsets.UTF_8), null);
            }
            byte[] original = Files.readAllBytes(path);
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                assertThrows(IllegalArgumentException.class,
                        () -> update.rename("voice", -1, platform, "invalid"));
                assertThrows(IllegalArgumentException.class,
                        () -> update.rename("voice", locale, 65536, "invalid"));
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                        () -> update.rename("voice", locale, platform + 1, "invalid")).code());
                update.timestamp("voice", locale, platform, 0xfedcba9876543210L);
                update.replaceData("voice", locale, platform, new byte[0], null);
                assertThrows(IllegalArgumentException.class, () -> update.remove("voice", -1, 0));
                assertThrows(LibmpqException.class, () -> update.remove("voice", locale, platform + 1));
                update.rename("voice", locale, platform, "renamed");
                assertThrows(LibmpqException.class, () -> update.remove("voice", locale, platform));
                update.replacePath("renamed", locale, platform, source, null);
                update.replaceRanges("renamed", List.of(new MpqUpdate.ReplaceRange(0, new byte[] {'X'})));
                update.replaceRanges("renamed", locale, platform,
                        List.of(new MpqUpdate.ReplaceRange(0, new byte[] {'p'})));
                assertThrows(LibmpqException.class, () -> update.replaceRanges("renamed",
                        List.of(new MpqUpdate.ReplaceRange(-1, new byte[] {'q'}))));
                assertArrayEquals(original, Files.readAllBytes(path));
                update.commit();
            }
            try (Archive archive = Archive.open(path);
                 MpqStream stream = archive.openStream("renamed", locale, platform)) {
                byte[] bytes = new byte[10];
                assertEquals(10, stream.read(bytes));
                assertArrayEquals("path bytes".getBytes(StandardCharsets.UTF_8), bytes);
                assertEquals(0xfedcba9876543210L,
                        archive.attributes(archive.fileNumber("renamed", locale, platform)).filetime());
                if (classic) {
                    assertEquals(1, archive.variants("voice").size());
                    int neutral = archive.fileNumber("voice", 0, 0);
                    assertArrayEquals("neutral".getBytes(StandardCharsets.UTF_8), archive.readFile(neutral));
                    assertEquals(0L, archive.attributes(neutral).filetime());
                }
            }
            byte[] committed = Files.readAllBytes(path);
            try (MpqUpdate update = MpqUpdate.begin(path)) { update.remove("renamed", locale, platform); }
            assertArrayEquals(committed, Files.readAllBytes(path));
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                update.remove("renamed", locale, platform);
                update.commit();
            }
            try (Archive archive = Archive.open(path)) { assertTrue(archive.variants("renamed").isEmpty()); }
        }
    }

    @Test
    void exactIdentities(@TempDir Path directory) throws Exception {
        assertEquals(16, LibmpqNative.FILE_IDENTITY.byteSize());
        assertEquals(8, LibmpqNative.FILE_IDENTITY.byteOffset(java.lang.foreign.MemoryLayout.PathElement.groupElement("locale")));
        Path path = directory.resolve("identities.mpq");
        for (int version : new int[] {Mpq.ARCHIVE_VERSION_1, Mpq.ARCHIVE_VERSION_2}) {
            var options = new ArchiveCreateOptions(version, 8, 4096, 0);
            try (Archive writer = Archive.create(path, options)) {
                writer.add("voice", "neutral".getBytes(), new FileOptions(Mpq.FILE_FLAG_ENCRYPTED, 0, 0, 0, 0));
                writer.add("voice", "localized".getBytes(), new FileOptions(Mpq.FILE_FLAG_ENCRYPTED | Mpq.FILE_FLAG_KEY, 0, 0, 0x409, 1));
            }
            Archive archive = Archive.open(path);
            var variants = archive.variants("voice");
            assertEquals(2, variants.size());
            assertEquals(Mpq.IDENTITY_CLASSIC, variants.get(0).flags());
            assertTrue(archive.variants("absent").isEmpty());
            assertThrows(UnsupportedOperationException.class, () -> variants.clear());
            assertThrows(LibmpqException.class, () -> archive.fileNumber("voice", 0x409, 0));
            assertThrows(IllegalArgumentException.class, () -> archive.fileNumber("voice", -1, 0));
            assertThrows(IllegalArgumentException.class, () -> archive.openStream("voice", 0, 65536));
            assertEquals(archive.fileNumber("voice"), archive.fileNumber("voice", 0, 0));
            try (MpqStream neutral = archive.openStream("voice", 0, 0)) {
                byte[] data = new byte[7];
                assertEquals(7, neutral.read(data));
                assertArrayEquals("neutral".getBytes(), data);
            }
            int number = archive.fileNumber("voice", 0x409, 1);
            assertTrue(variants.stream().anyMatch(v -> v.fileNumber() == number && v.locale() == 0x409 && v.platform() == 1));
            try (MpqStream stream = archive.openStream("voice", 0x409, 1)) {
                archive.close();
                byte[] data = new byte[9];
                assertEquals(9, stream.read(data));
                assertArrayEquals("localized".getBytes(), data);
            }
        }
    }

    @Test
    void rawChunkConfiguration(@TempDir Path directory) throws Exception {
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.UTF_8);
        Path path = directory.resolve("raw.mpq");
        ArchiveCreateOptions options = new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_4, 8, 512, Mpq.ARCHIVE_CREATE_LISTFILE);
        for (boolean wrapped : new boolean[] {false, true}) {
            for (long chunk : new long[] {0, 1, 17, 0x4000, 0xffffffffL}) {
                try (Archive archive = wrapped ? Archive.createMpqe(path, code, options) : Archive.create(path, options)) {
                    assertEquals(0x4000, archive.getRawChunkSize());
                    assertThrows(IllegalArgumentException.class, () -> archive.setRawChunkSize(-1));
                    assertThrows(IllegalArgumentException.class, () -> archive.setRawChunkSize(0x100000000L));
                    archive.setRawChunkSize(1);
                    archive.setRawChunkSize(chunk);
                    try (MpqFileWriter writer = archive.begin("data", 3, null)) {
                        assertThrows(LibmpqException.class, () -> archive.setRawChunkSize(0));
                        writer.write("abc".getBytes(StandardCharsets.UTF_8));
                        writer.finish();
                    }
                    assertThrows(LibmpqException.class, () -> archive.setRawChunkSize(0));
                    assertEquals(chunk, archive.getRawChunkSize());
                }
                try (Archive archive = wrapped ? Archive.openMpqe(path, code) : Archive.open(path)) {
                    assertEquals(chunk, archive.getRawChunkSize());
                    assertThrows(LibmpqException.class, () -> archive.setRawChunkSize(17));
                }
            }
        }
        try (Archive archive = Archive.create(path, options)) {
            assertThrows(LibmpqException.class, () -> archive.sign(weakPrivateKey()));
            archive.setRawChunkSize(0);
            assertThrows(LibmpqException.class, () -> archive.sign(new byte[0]));
            archive.setRawChunkSize(17);
            archive.setRawChunkSize(0);
            archive.sign(weakPrivateKey());
            assertThrows(LibmpqException.class, () -> archive.setRawChunkSize(17));
        }
        Path output = directory.resolve("patch.mpq");
        for (boolean wrapped : new boolean[] {false, true}) {
            for (long chunk : new long[] {0, 1, 17, 0x4000, 0xffffffffL}) {
                try (MpqPatch patch = wrapped ? MpqPatch.beginMpqe(path, output, code) : MpqPatch.begin(path, output)) {
                    assertEquals(0x4000, patch.getRawChunkSize());
                    patch.setRawChunkSize(1);
                    assertEquals(1, patch.getRawChunkSize());
                    patch.setRawChunkSize(chunk);
                    assertEquals(chunk, patch.getRawChunkSize());
                    patch.addData("new", new byte[0]);
                    assertThrows(LibmpqException.class, () -> patch.setRawChunkSize(0));
                    assertEquals(chunk, patch.getRawChunkSize());
                    patch.finish();
                }
                try (Archive archive = wrapped ? Archive.openMpqe(output, code) : Archive.open(output)) {
                    assertEquals(chunk, archive.getRawChunkSize());
                }
            }
        }
    }

    @Test
    void ordinaryPatchAdditions(@TempDir Path directory) throws Exception {
        byte[] payload = new byte[17003];
        for (int i = 0; i < payload.length; i++) payload[i] = (byte) (i * 37 + 11);
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.UTF_8);
        for (int version : new int[] {Mpq.ARCHIVE_VERSION_1, Mpq.ARCHIVE_VERSION_4}) {
            Path basePath = directory.resolve("base.mpq");
            Path output = directory.resolve("patch.mpq");
            Path source = directory.resolve("source.bin");
            Files.write(source, payload);
            try (Archive base = Archive.create(basePath,
                    new ArchiveCreateOptions(version, 8, 4096, Mpq.ARCHIVE_CREATE_LISTFILE))) {
                base.add("existing.txt", "before".getBytes(StandardCharsets.UTF_8), null);
                base.add("remove.txt", "remove".getBytes(StandardCharsets.UTF_8), null);
            }
            byte[] original = Files.readAllBytes(basePath);
            for (boolean wrapped : new boolean[] {false, true}) {
                for (boolean mixed : new boolean[] {false, true}) {
                    try (MpqPatch patch = wrapped ? MpqPatch.beginMpqe(basePath, output, code)
                                                  : MpqPatch.begin(basePath, output)) {
                        assertThrows(LibmpqException.class, () -> patch.addData("existing.txt", payload));
                        assertThrows(IllegalArgumentException.class, () -> patch.addData("bad\0name", payload));
                        patch.addData("new.bin", payload);
                        patch.addData("empty.bin", new byte[0]);
                        patch.addPath("path.bin", source, new FileOptions(
                            Mpq.FILE_FLAG_COMPRESS | Mpq.FILE_FLAG_ENCRYPTED | Mpq.FILE_FLAG_KEY,
                            Mpq.COMPRESSION_ZLIB, Mpq.COMPRESSION_ZLIB, 0, 0));
                        assertThrows(LibmpqException.class, () -> patch.addData("NEW.BIN", payload));
                        assertThrows(LibmpqException.class, () -> patch.remove("new.bin"));
                        if (mixed) {
                            patch.replaceData("existing.txt", "after".getBytes(StandardCharsets.UTF_8));
                            patch.remove("remove.txt");
                        }
                        patch.finish();
                    }
                    assertArrayEquals(original, Files.readAllBytes(basePath));
                    try (Archive base = Archive.open(basePath);
                         Archive layer = wrapped ? Archive.openMpqe(output, code) : Archive.open(output);
                         Archive result = Archive.openPatch(base, List.of(layer))) {
                        assertArrayEquals(payload, result.readFile(result.fileNumber("new.bin")));
                        try (MpqStream stream = result.openStream("path.bin")) {
                            byte[] actual = new byte[payload.length];
                            assertEquals(actual.length, stream.read(actual));
                            assertArrayEquals(payload, actual);
                        }
                        assertEquals(0, result.readFile(result.fileNumber("empty.bin")).length);
                        assertEquals(mixed ? "after" : "before", new String(
                            result.readFile(result.fileNumber("existing.txt")), StandardCharsets.UTF_8));
                    }
                }
            }
        }
    }

    @Test
    void ownedPatchComposition(@TempDir Path directory) throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        Path addition = directory.resolve("addition.mpq");
        try (Archive writer = Archive.create(addition, new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_4, 8, 4096, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.add("added.txt", "ordinary addition".getBytes(StandardCharsets.UTF_8), null);
        }
        for (int mode = 0; mode < 3; ++mode) {
            try (SeekableByteChannel source = Files.newByteChannel(root.resolve("mpq-v4-features.mpq"))) {
                Archive base = mode == 0 ? Archive.openSource(source, "base.mpq")
                    : mode == 1 ? Archive.open(root.resolve("mpq-v4-features.mpq"))
                    : Archive.openMpqe(root.resolve("mpq-v4-features.mpqe"),
                        "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.UTF_8));
                Archive patch = Archive.open(root.resolve("mpq-v4-features-patch.mpq"));
                Archive overlay = Archive.open(addition);
                try (base; patch; overlay) {
                    assertThrows(IllegalArgumentException.class,
                        () -> Archive.openPatch(base, List.of(), List.of("")));
                    assertThrows(IllegalArgumentException.class,
                        () -> Archive.openPatch(base, List.of(patch), List.of("bad\0prefix")));
                    assertThrows(LibmpqException.class,
                        () -> Archive.openPatch(base, List.of(patch, patch)));
                    try (Archive snapshot = Archive.openPatch(base, List.of())) {
                        assertEquals(4, snapshot.version());
                    }
                    Archive result = Archive.openPatch(base, List.of(patch, overlay),
                        mode == 0 ? null : mode == 1 ? Arrays.asList(null, null) : List.of("", ""));
                    base.close();
                    patch.close();
                    overlay.close();
                    source.close();
                    try (result) {
                        assertEquals("Version four patch\n", new String(
                            result.readFile(result.fileNumber("overview.txt")), StandardCharsets.UTF_8));
                        assertEquals("ordinary addition", new String(
                            result.readFile(result.fileNumber("added.txt")), StandardCharsets.UTF_8));
                        assertThrows(LibmpqException.class, () -> result.fileNumber("remove.txt"));
                        try (Archive clone = result.cloneArchive();
                             MpqStream stream = result.openStream("overview.txt")) {
                            result.close();
                            assertEquals(3, clone.version());
                            byte[] bytes = new byte[19];
                            assertEquals(19, stream.read(bytes));
                            assertArrayEquals("Version four patch\n".getBytes(StandardCharsets.UTF_8), bytes);
                        }
                    }
                }
                assertThrows(LibmpqException.class, () -> Archive.openPatch(base, List.of()));
            }
        }
        assertThrows(NullPointerException.class, () -> Archive.openPatch(null, List.of()));
    }

    @Test
    void selectedPatchStreamsDetachFromCallbackSources(@TempDir Path directory) throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        Path middle = directory.resolve("middle.mpq");
        Path lastPath = directory.resolve("last.mpq");
        String name = "folder/sector.txt";
        byte[] intermediate = new byte[8192];
        for (int i = 0; i < intermediate.length; i++) {
            intermediate[i] = (byte) (65 + i % 23);
        }
        intermediate[17] ^= 0x5a;
        try (Archive writer = Archive.create(middle,
                new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_2, 8, 4096, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.add(name, intermediate, null);
            writer.add("empty", new byte[0], null);
            writer.add("voice", new byte[] {1}, new FileOptions(0, 0, 0, 1033, 2));
            writer.add("voice", new byte[] {2}, null);
        }
        byte[] expected = "done".getBytes(StandardCharsets.US_ASCII);
        try (MpqPatch patch = MpqPatch.begin(middle, lastPath)) {
            patch.replaceData(name, expected);
            patch.finish();
        }
        try (Archive archive = Archive.open(middle);
             MpqStream empty = archive.openPatchStream("empty", List.of(), null);
             MpqStream localized = archive.openPatchStream("voice", 1033, 2, List.of(), null);
             MpqStream neutral = archive.openPatchStream("voice", 0, 0, List.of(), null)) {
            byte[] one = new byte[1];
            assertEquals(0, empty.size());
            assertEquals(-1, empty.read(one));
            assertEquals(1, localized.read(one));
            assertEquals(1, one[0]);
            assertEquals(1, neutral.read(one));
            assertEquals(2, one[0]);
        }
        try (SeekableByteChannel baseSource = Files.newByteChannel(root.resolve("mpq-v4-features.mpq"));
             SeekableByteChannel firstSource = Files.newByteChannel(root.resolve("mpq-v4-features-patch.mpq"));
             SeekableByteChannel lastSource = Files.newByteChannel(lastPath);
             Archive base = Archive.openSource(baseSource, "base");
             Archive first = Archive.openSource(firstSource, "first");
             Archive last = Archive.openSource(lastSource, "last")) {
            List<Archive> layers = List.of(first, last);
            assertEquals("BSD0", new String(first.readPatchPayload(first.fileNumber(name), name),
                64, 4, StandardCharsets.US_ASCII));
            assertEquals("BSD0", new String(last.readPatchPayload(last.fileNumber(name), name),
                64, 4, StandardCharsets.US_ASCII));
            assertThrows(IllegalArgumentException.class, () -> base.openPatchStream(name, layers, List.of("")));
            assertThrows(IllegalArgumentException.class, () -> base.openPatchStream(name, layers, List.of("bad\0prefix", "")));
            assertThrows(IllegalArgumentException.class, () -> base.openPatchStream(name, 65536, 0, layers, null));
            assertThrows(LibmpqException.class, () -> base.openPatchStream("remove.txt", layers, null));
            assertThrows(LibmpqException.class, () -> base.openPatchStream("missing", layers, null));
            MpqStream interrupted = base.openPatchStream(name, layers, null);
            assertThrows(IllegalStateException.class, () -> {
                try (interrupted) {
                    throw new IllegalStateException("consumer failed");
                }
            });
            assertThrows(IllegalStateException.class, () -> interrupted.read(new byte[1]));
            try (MpqStream regular = base.openPatchStream(name, layers, Arrays.asList(null, ""));
                 MpqStream exact = base.openPatchStream(name, 0, 0, layers, null)) {
                base.close();
                first.close();
                last.close();
                assertTrue(baseSource.isOpen() && firstSource.isOpen() && lastSource.isOpen());
                baseSource.close();
                firstSource.close();
                lastSource.close();
                assertThrows(LibmpqException.class, () -> base.openPatchStream(name, layers, null));
                byte[] output = new byte[4];
                assertEquals(4, exact.size());
                assertEquals(2, regular.read(output, 0, 2));
                assertEquals(0, exact.position());
                exact.seek(-2, Mpq.SEEK_END);
                assertEquals(2, exact.read(output, 2, 2));
                assertArrayEquals(expected, output);
                assertEquals(-1, exact.read(output));
                exact.seek(0, Mpq.SEEK_SET);
                assertEquals(4, exact.read(output));
                assertArrayEquals(expected, output);
                assertEquals(2, regular.position());
            }
        }
    }

    @Test
    void patchPrefixNamespaces(@TempDir Path directory) throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        Path path = directory.resolve("namespaced.mpq");
        try (Archive writer = Archive.create(path,
                new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_4, 8, 4096, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.add("Base\\extra.txt", "prefix payload".getBytes(StandardCharsets.UTF_8), null);
            writer.add("Base\\(patch_metadata)", "namespace marker".getBytes(StandardCharsets.UTF_8), null);
        }
        try (Archive base = Archive.open(root.resolve("mpq-v4-features.mpq"));
             Archive patch = Archive.open(path)) {
            for (List<String> prefixes : Arrays.asList(null, Arrays.asList((String) null), List.of("Base"))) {
                try (Archive result = Archive.openPatch(base, List.of(patch), prefixes)) {
                    assertArrayEquals("prefix payload".getBytes(StandardCharsets.UTF_8),
                        result.readFile(result.fileNumber("extra.txt")));
                }
            }
            for (String prefix : List.of("", "Other")) {
                assertThrows(LibmpqException.class,
                    () -> Archive.openPatch(base, List.of(patch), List.of(prefix)));
            }
        }
    }

    @Test
    void v4FeatureFixtures(@TempDir Path directory) throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        byte[] large = new byte[16421];
        for (int i = 0; i < large.length; ++i) large[i] = (byte) (i * 37 + 11);
        for (boolean encrypted : new boolean[] {false, true}) {
            Path source = root.resolve(encrypted ? "mpq-v4-features.mpqe" : "mpq-v4-features.mpq");
            Path path = directory.resolve(source.getFileName());
            Files.copy(source, path);
            try (Archive archive = encrypted ? Archive.openMpqe(path, code) : Archive.open(path)) {
                assertEquals(4, archive.version());
                assertEquals(7, archive.fileCount());
                try (MpqStream stream = archive.openStream("large.bin")) {
                    byte[] actual = new byte[large.length];
                    assertEquals(actual.length, stream.read(actual));
                    assertArrayEquals(large, actual);
                }
                assertEquals(0, archive.verify(archive.fileNumber("large.bin"), Mpq.VERIFY_RAW_MD5));
            }
            try (MpqUpdate update = encrypted ? MpqUpdate.beginMpqe(path, code) : MpqUpdate.begin(path)) {
                update.remove("large.bin");
                update.abort();
            }
            assertArrayEquals(Files.readAllBytes(source), Files.readAllBytes(path));
            try (MpqUpdate update = encrypted ? MpqUpdate.beginMpqe(path, code) : MpqUpdate.begin(path)) {
                update.replaceData("overview.txt", "updated\n".getBytes(StandardCharsets.US_ASCII), null);
                update.commit();
            }
            try (Archive archive = encrypted ? Archive.openMpqe(path, code) : Archive.open(path)) {
                assertEquals(4, archive.version());
                assertArrayEquals("updated\n".getBytes(StandardCharsets.US_ASCII), archive.readFile(archive.fileNumber("overview.txt")));
                try (MpqStream stream = archive.openStream("large.bin")) {
                    byte[] actual = new byte[large.length];
                    assertEquals(actual.length, stream.read(actual));
                    assertArrayEquals(large, actual);
                }
            }
        }
    }

    @Test
    void wholeFileSegmentReads(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("segment-read.mpq");
        byte[] payload = {4, 8, 15, 16, 23, 42};
        try (Archive writer = Archive.create(path, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_1, 16, 512, 0, Mpq.ATTRIBUTE_MD5))) {
            writer.add("payload", payload, null);
            writer.add("empty", new byte[0], new FileOptions(Mpq.FILE_FLAG_SINGLE, 0, 0, 0, 0));
        }

        long offset;
        try (Archive archive = Archive.open(path); Arena arena = Arena.ofConfined()) {
            int number = archive.fileNumber("payload");
            offset = archive.offset() + archive.fileOffset(number);
            MemorySegment exact = arena.allocate(payload.length);
            MemorySegment larger = arena.allocate(payload.length + 7).fill((byte) 99);
            assertEquals(payload.length, archive.readFile(number, exact));
            assertEquals(payload.length, archive.readFile(number, larger));
            assertArrayEquals(payload, exact.toArray(ValueLayout.JAVA_BYTE));
            assertArrayEquals(payload, larger.asSlice(0, payload.length).toArray(ValueLayout.JAVA_BYTE));
            assertEquals(99, larger.get(ValueLayout.JAVA_BYTE, payload.length));
            assertArrayEquals(payload, archive.readFile(number));
            assertEquals(0, archive.readFile(archive.fileNumber("empty"), MemorySegment.NULL));
            assertEquals(Mpq.ERROR_SIZE, assertThrows(LibmpqException.class,
                () -> archive.readFile(number, exact.asSlice(0, 2))).code());
            assertThrows(IllegalArgumentException.class, () -> archive.readFile(number, exact.asReadOnly()));
            assertThrows(IllegalArgumentException.class, () -> archive.readFile(number, MemorySegment.ofArray(payload)));
            MemorySegment closed;
            try (Arena temporary = Arena.ofConfined()) {
                closed = temporary.allocate(payload.length);
            }
            assertThrows(IllegalArgumentException.class, () -> archive.readFile(number, closed));
            Throwable[] failure = {null};
            Thread other = new Thread(() -> {
                try {
                    archive.readFile(number, exact);
                } catch (Exception error) {
                    failure[0] = error;
                }
            });
            other.start();
            other.join();
            assertTrue(failure[0] instanceof IllegalArgumentException);
            assertThrows(IllegalArgumentException.class,
                () -> Support.checkNativeBuffer(MemorySegment.ofAddress(-1L).reinterpret(2), true));
            assertThrows(IllegalArgumentException.class,
                () -> Support.checkNativeBuffer(MemorySegment.NULL.reinterpret(1), false));
        }
        byte[] corrupted = Files.readAllBytes(path);
        corrupted[Math.toIntExact(offset)] ^= 1;
        Files.write(path, corrupted);
        try (Archive archive = Archive.open(path); Arena arena = Arena.ofConfined()) {
            int number = archive.fileNumber("payload");
            assertEquals(Mpq.ERROR_READ, assertThrows(LibmpqException.class,
                () -> archive.readFile(number, arena.allocate(payload.length))).code());
        }
    }

    @Test
    void nativeSegmentArchiveAndWriter(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("native-buffers.mpq");
        MpqName raw = MpqName.ofBytes(new byte[] {'n', (byte) 0xff});
        MpqName rawArray = MpqName.ofBytes(new byte[] {'a', (byte) 0xff});
        byte[] payload = new byte[1031];
        for (int i = 0; i < payload.length; i++) payload[i] = (byte) i;
        var closedArena = Arena.ofConfined();
        var closed = closedArena.allocate(1);
        closedArena.close();
        try (Archive archive = Archive.create(path, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_2, 16, 512, Mpq.ARCHIVE_CREATE_LISTFILE));
             Arena arena = Arena.ofConfined()) {
            MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, payload);
            assertThrows(IllegalArgumentException.class, () -> archive.addDataSegment("array",
                    MemorySegment.ofArray(payload), null));
            assertThrows(IllegalArgumentException.class, () -> archive.addDataSegment("array", closed, null));
            assertThrows(NullPointerException.class, () -> archive.add("array", null, null));
            assertThrows(NullPointerException.class, () -> archive.addBytes(raw, null, null));
            archive.addData("array", new byte[] {21}, null);
            archive.addDataBytes(rawArray, new byte[] {22}, null);
            archive.addData("empty-array", new byte[0], null);
            archive.add("old-array", new byte[] {23}, null);
            archive.addBytes(MpqName.ofUtf8("old-bytes"), new byte[] {24}, null);
            archive.addDataSegmentBytes(raw, input.asReadOnly(), null);
            archive.addDataSegment("empty", MemorySegment.NULL, null);
            try (MpqFileWriter writer = archive.begin("streamed", payload.length, FileOptions.raw())) {
                writer.writeSegment(MemorySegment.NULL);
                writer.writeSegment(input.asSlice(0, 512));
                assertThrows(IllegalArgumentException.class, () -> writer.writeSegment(input));
                assertEquals(512, writer.writtenSize());
                assertThrows(IllegalArgumentException.class, () -> writer.writeSegment(closed));
                writer.writeSegment(input.asSlice(512, 512).asReadOnly());
                writer.writeSegment(input.asSlice(1024));
                assertEquals(payload.length, writer.writtenSize());
            }
        }
        try (Archive archive = Archive.open(path); Arena arena = Arena.ofConfined()) {
            assertArrayEquals(payload, archive.readFile(archive.fileNumberBytes(raw)));
            assertEquals(0, archive.fileUnpackedSize(archive.fileNumber("empty")));
            assertEquals(0, archive.fileUnpackedSize(archive.fileNumber("empty-array")));
            assertArrayEquals(new byte[] {21}, archive.readFile(archive.fileNumber("array")));
            assertArrayEquals(new byte[] {22}, archive.readFile(archive.fileNumberBytes(rawArray)));
            assertArrayEquals(new byte[] {23}, archive.readFile(archive.fileNumber("old-array")));
            assertArrayEquals(new byte[] {24}, archive.readFile(archive.fileNumber("old-bytes")));
            try (MpqStream stream = archive.openStream("streamed")) {
                var destination = arena.allocate(payload.length);
                assertThrows(IllegalArgumentException.class, () -> stream.readSegment(destination.asReadOnly()));
                assertThrows(IllegalArgumentException.class, () -> stream.readSegment(MemorySegment.ofArray(payload)));
                assertThrows(IllegalArgumentException.class, () -> stream.readSegment(closed));
                assertEquals(0, stream.readSegment(MemorySegment.NULL));
                assertEquals(payload.length, stream.readSegment(destination));
                assertArrayEquals(payload, destination.toArray(ValueLayout.JAVA_BYTE));
                assertEquals(0, stream.readSegment(destination));
                assertEquals(-1, stream.read(new byte[1]));
            }
        }
    }

    @Test
    void nativeSegmentWriterTerminalFailure(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("failed-segment-writer.mpq");
        try (var channel = new FailingChannel(Files.newByteChannel(path,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.READ, StandardOpenOption.WRITE));
             Arena arena = Arena.ofConfined()) {
            Archive archive = Archive.createSink(channel, true,
                    new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_1, 8, 512, 0));
            try (archive; MpqFileWriter writer = archive.begin("member", 1024, FileOptions.raw())) {
                channel.writeStatus = Mpq.ERROR_MALLOC;
                var payload = arena.allocate(1024);
                assertEquals(Mpq.ERROR_MALLOC,
                        assertThrows(LibmpqException.class, () -> writer.writeSegment(payload)).code());
                channel.writeStatus = 0;
                int calls = channel.writeCalls;
                assertEquals(Mpq.ERROR_MALLOC, assertThrows(LibmpqException.class,
                        () -> writer.writeSegment(MemorySegment.NULL)).code());
                assertEquals(Mpq.ERROR_MALLOC, assertThrows(LibmpqException.class, writer::finish).code());
                assertEquals(Mpq.ERROR_MALLOC, assertThrows(LibmpqException.class, archive::close).code());
                assertThrows(IllegalStateException.class, () -> writer.writeSegment(payload));
                assertEquals(calls, channel.writeCalls);
            }
            assertTrue(channel.isOpen());
        }
    }

    @Test
    void nativeSegmentReplaceRanges(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("ranges.mpq");
        MpqName raw = MpqName.ofBytes(new byte[] {'r', (byte) 0xff});
        try (Archive writer = Archive.create(path, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_2, 16, 512, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.add("member", new byte[] {1, 2, 3, 4}, null);
            writer.addBytes(raw, new byte[] {1, 2, 3, 4}, null);
            writer.addBytes(raw, new byte[] {5, 6, 7, 8}, new FileOptions(0, 0, 0, 1033, 1));
        }
        byte[] original = Files.readAllBytes(path);
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            MpqUpdate.SegmentReplaceRange dead;
            try (Arena arena = Arena.ofConfined()) {
                var data = arena.allocateFrom(ValueLayout.JAVA_BYTE, (byte) 9, (byte) 10);
                var range = new MpqUpdate.SegmentReplaceRange(1, data.asReadOnly());
                var overlap = new MpqUpdate.SegmentReplaceRange(2, data.asSlice(0, 1));
                var empty = new MpqUpdate.SegmentReplaceRange(4, MemorySegment.NULL);
                assertThrows(IllegalArgumentException.class, () -> new MpqUpdate.SegmentReplaceRange(-1, data));
                assertThrows(IllegalArgumentException.class,
                        () -> new MpqUpdate.SegmentReplaceRange(0, MemorySegment.ofArray(new byte[1])));
                update.replaceRangesSegment("member", List.of(range, overlap, empty));
                update.replaceRangesSegment("member", 0, 0, List.of(empty));
                update.replaceRangesSegmentBytes(raw, List.of());
                update.replaceRangesSegmentBytes(raw, 1033, 1, List.of(range));
                assertEquals(Mpq.ERROR_SIZE, assertThrows(LibmpqException.class,
                        () -> update.replaceRangesSegment("member", List.of(range,
                                new MpqUpdate.SegmentReplaceRange(4, data)))).code());
                dead = range;
            }
            assertThrows(IllegalArgumentException.class,
                    () -> update.replaceRangesSegment("member", List.of(dead)));
            update.replaceRanges("member", List.of(new MpqUpdate.ReplaceRange(0, new byte[] {42})));
            assertArrayEquals(original, Files.readAllBytes(path));
            update.commit();
        }
        try (Archive archive = Archive.open(path)) {
            assertArrayEquals(new byte[] {42, 9, 9, 4}, archive.readFile(archive.fileNumber("member")));
            assertArrayEquals(new byte[] {1, 2, 3, 4}, archive.readFile(archive.fileNumberBytes(raw, 0, 0)));
            assertArrayEquals(new byte[] {5, 9, 10, 8}, archive.readFile(archive.fileNumberBytes(raw, 1033, 1)));
        }
    }

    @Test
    void nativeDescriptorReplaceRanges(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("native-ranges.mpq");
        MpqName raw = MpqName.ofBytes(new byte[] {'r', (byte) 0xff});
        byte[] initial = {1, 2, 3, 4};
        try (Archive writer = Archive.create(path, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_2, 16, 512, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.add("member", initial, null);
            writer.addBytes(raw, initial, null);
            writer.addBytes(raw, new byte[] {5, 6, 7, 8}, new FileOptions(0, 0, 0, 1033, 1));
        }
        byte[] original = Files.readAllBytes(path);
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            try (Arena arena = Arena.ofConfined()) {
                var first = arena.allocateFrom(ValueLayout.JAVA_BYTE, (byte) 7, (byte) 8, (byte) 9);
                var later = arena.allocateFrom(ValueLayout.JAVA_BYTE, (byte) 6, (byte) 5);
                long stride = LibmpqNative.replaceRangeLayout().byteSize();
                var ranges = LibmpqNative.allocateReplaceRanges(arena, 4).asSlice(stride);
                LibmpqNative.setReplaceRange(ranges, 0, 1, first.asReadOnly(), first.byteSize());
                LibmpqNative.setReplaceRange(ranges, 1, 0, later, later.byteSize());
                LibmpqNative.setReplaceRange(ranges, 2, 4, MemorySegment.NULL, 0L);

                update.replaceRangesNative("member", ranges.asReadOnly(), 3L);
                update.replaceRangesNativeBytes(raw, 1033, 1, ranges, 3L);
                update.replaceRangesNative("member", 0, 0, ranges.asSlice(0, 0), 0L);
                update.replaceRangesNativeBytes(raw, MemorySegment.NULL, 0L);

                LibmpqNative.setReplaceRange(ranges, 0, -1, first, 1L);
                assertEquals(Mpq.ERROR_SEEK, assertThrows(LibmpqException.class,
                    () -> update.replaceRangesNative("member", ranges, 1L)).code());
                LibmpqNative.setReplaceRange(ranges, 0, 4, first, 1L);
                assertEquals(Mpq.ERROR_SIZE, assertThrows(LibmpqException.class,
                    () -> update.replaceRangesNativeBytes(raw, 1033, 1, ranges, 1L)).code());
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> update.replaceRangesNative("missing", ranges, 1L)).code());
                assertTrue(ranges.scope().isAlive());
                assertTrue(first.scope().isAlive() && later.scope().isAlive());
            }
            assertArrayEquals(original, Files.readAllBytes(path));
            update.commit();
        }
        try (Archive archive = Archive.open(path)) {
            byte[] expected = {6, 5, 8, 9};
            assertArrayEquals(expected, archive.readFile(archive.fileNumber("member")));
            assertArrayEquals(expected, archive.readFile(archive.fileNumberBytes(raw, 1033, 1)));
            assertArrayEquals(initial, archive.readFile(archive.fileNumberBytes(raw, 0, 0)));
        }
    }

    @Test
    void nativeDescriptorRangeValidation(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("invalid-native-ranges.mpq");
        try (Archive writer = Archive.create(path, null)) {
            writer.add("member", new byte[] {1}, null);
        }
        try (MpqUpdate update = MpqUpdate.begin(path); Arena arena = Arena.ofConfined()) {
            var layout = LibmpqNative.replaceRangeLayout();
            var vector = arena.allocate(layout.byteSize() + 1, layout.byteAlignment());
            var descriptor = vector.asSlice(0, layout.byteSize());
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", descriptor, -1L));
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", descriptor, Long.MAX_VALUE));
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", descriptor, 2L));
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", vector.asSlice(1), 1L));
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", MemorySegment.NULL, 1L));
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", MemorySegment.ofArray(new byte[0]), 0L));
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", 65536, 0, MemorySegment.NULL, 0L));
            CompletableFuture.runAsync(() -> assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", descriptor, 1L))).get();

            MemorySegment closed;
            try (Arena temporary = Arena.ofConfined()) {
                closed = temporary.allocate(layout);
            }
            assertThrows(IllegalArgumentException.class,
                () -> update.replaceRangesNative("member", closed, 1L));
            update.close();
            assertThrows(IllegalStateException.class,
                () -> update.replaceRangesNative("member", MemorySegment.NULL, 0L));
        }
    }

    @Test
    void nativeSegmentCapacityBeyondArrayLimit(@TempDir Path directory) throws Exception {
        Assumptions.assumeTrue(System.getProperty("os.name").equals("Linux"));
        Path path = directory.resolve("large-capacity.mpq");
        try (Archive archive = Archive.create(path, ArchiveCreateOptions.v2())) {
            archive.add("member", new byte[] {7, 13}, null);
        }
        try (Arena arena = Arena.ofConfined();
             FileChannel sparse = FileChannel.open(directory.resolve("sparse"), StandardOpenOption.CREATE_NEW,
                     StandardOpenOption.READ, StandardOpenOption.WRITE, StandardOpenOption.SPARSE);
             Archive archive = Archive.open(path);
             MpqStream stream = archive.openStream("member")) {
            long capacity = (1L << 31) + 1;
            MemorySegment output = sparse.map(FileChannel.MapMode.READ_WRITE, 0, capacity, arena);
            assertEquals(2, stream.readSegment(output));
            assertEquals(2, archive.readBlock(archive.fileNumber("member"), 0, output));
            assertArrayEquals(new byte[] {7, 13}, output.asSlice(0, 2).toArray(ValueLayout.JAVA_BYTE));
            assertEquals(0, stream.readSegment(output));
            try (MpqUpdate update = MpqUpdate.begin(path)) {
                assertEquals(Mpq.ERROR_SIZE, assertThrows(LibmpqException.class,
                        () -> update.replaceRangesSegment("member",
                                List.of(new MpqUpdate.SegmentReplaceRange(0, output)))).code());
            }
            try (Archive writer = Archive.create(directory.resolve("large-rejection.mpq"),
                         ArchiveCreateOptions.v2())) {
                FileOptions single = new FileOptions(Mpq.FILE_FLAG_SINGLE, 0, 0, 0, 0);
                assertEquals(Mpq.ERROR_SIZE, assertThrows(LibmpqException.class,
                        () -> writer.addDataSegment("too-large", output, single)).code());
                try (MpqFileWriter member = writer.begin("valid", 2, FileOptions.raw())) {
                    assertThrows(IllegalArgumentException.class, () -> member.writeSegment(output));
                    assertEquals(0, member.writtenSize());
                    member.writeSegment(output.asSlice(0, 2));
                }
            }
            LibmpqException error = new LibmpqException(Mpq.ERROR_READ, "read", capacity);
            assertEquals(capacity, error.transferredLong());
            assertThrows(ArithmeticException.class, error::transferred);
        }
    }

    @Test
    void updateFromNativeSegments(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("segment-update.mpq");
        MpqName rawName = MpqName.ofBytes(new byte[] {'v', (byte) 0xff});
        try (Archive writer = Archive.create(path, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_2, 16, 512, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.addBytes(rawName, new byte[] {1}, null);
            writer.addBytes(rawName, new byte[] {2}, new FileOptions(0, 0, 0, 1033, 1));
            writer.add("ordinary", new byte[] {3}, null);
        }
        byte[] original = Files.readAllBytes(path);
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, (byte) 9, (byte) 10);
                update.addDataSegment("added", input.asReadOnly(), null);
                update.addDataSegmentBytes(MpqName.ofUtf8("empty"), MemorySegment.NULL, null);
                update.replaceDataSegment("ordinary", input.asSlice(1), null);
                update.replaceDataSegmentBytes(rawName, 1033, 1, input, null);
                assertThrows(IllegalArgumentException.class, () -> update.replaceDataSegment(
                    "ordinary", MemorySegment.ofArray(new byte[] {0}), null));
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> update.addDataSegment("added", input.asSlice(1), null)).code());
            }
            assertArrayEquals(original, Files.readAllBytes(path));
            update.commit();
        }
        try (Archive archive = Archive.open(path)) {
            assertArrayEquals(new byte[] {9, 10}, archive.readFile(archive.fileNumber("added")));
            assertArrayEquals(new byte[0], archive.readFile(archive.fileNumber("empty")));
            assertArrayEquals(new byte[] {10}, archive.readFile(archive.fileNumber("ordinary")));
            assertArrayEquals(new byte[] {1}, archive.readFile(archive.fileNumberBytes(rawName, 0, 0)));
            assertArrayEquals(new byte[] {9, 10}, archive.readFile(archive.fileNumberBytes(rawName, 1033, 1)));
        }
    }

    @Test
    void physicalPatchNativeSegments(@TempDir Path directory) throws Exception {
        Path basePath = directory.resolve("segment-base.mpq");
        Path patchPath = directory.resolve("segment-patch.mpq");
        MpqName rawName = MpqName.ofBytes(new byte[] {'m', (byte) 0xff});
        byte[] replacement = {11, 12, 13};
        try (Archive writer = Archive.create(basePath, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_4, 16, 512, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.addBytes(rawName, new byte[] {1, 2}, null);
        }
        FileOptions encrypted = new FileOptions(
            Mpq.FILE_FLAG_SINGLE | Mpq.FILE_FLAG_ENCRYPTED | Mpq.FILE_FLAG_KEY, 0, 0, 0, 0);
        try (MpqPatch patch = MpqPatch.begin(basePath, patchPath)) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment data = arena.allocateFrom(ValueLayout.JAVA_BYTE, replacement);
                patch.addDataSegment("added", data.asSlice(1), null);
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> patch.addDataSegmentBytes(rawName, data, null)).code());
                patch.replaceDataSegmentBytes(rawName, data, encrypted);
            }
            assertFalse(Files.exists(patchPath));
            patch.finish();
        }
        int position;
        try (Archive base = Archive.open(basePath); Archive patch = Archive.open(patchPath);
             Arena arena = Arena.ofConfined(); Archive result = Archive.openPatch(base, List.of(patch))) {
            int number = patch.fileNumberBytes(rawName);
            position = Math.toIntExact(patch.offset() + patch.fileOffset(number));
            byte[] expected = patch.readPatchPayloadBytes(number, rawName);
            assertArrayEquals(new byte[] {'P', 'T', 'C', 'H'}, Arrays.copyOf(expected, 4));
            assertEquals(expected.length, patch.patchPayloadSize(number));
            MemorySegment larger = arena.allocate(expected.length + 3).fill((byte) 99);
            MemorySegment exact = larger.asSlice(0, expected.length);
            assertEquals(expected.length, patch.readPatchPayloadBytes(number, rawName, exact));
            assertEquals(expected.length, patch.readPatchPayloadBytes(number, rawName, larger));
            assertArrayEquals(expected, exact.toArray(ValueLayout.JAVA_BYTE));
            assertEquals(99, larger.get(ValueLayout.JAVA_BYTE, expected.length));
            assertEquals(Mpq.ERROR_SIZE, assertThrows(LibmpqException.class,
                () -> patch.readPatchPayloadBytes(number, rawName, MemorySegment.NULL)).code());
            assertThrows(IllegalArgumentException.class,
                () -> patch.readPatchPayloadBytes(number, rawName, exact.asReadOnly()));
            assertArrayEquals(replacement, result.readFile(result.fileNumberBytes(rawName)));
            assertArrayEquals(new byte[] {12, 13}, result.readFile(result.fileNumber("added")));
        }

        // A CLASSIC fixture also checks the String and optional-null spelling routes.
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        try (Archive patch = Archive.open(root.resolve("mpq-v1-features-patch.mpq")); Arena arena = Arena.ofConfined()) {
            int number = patch.fileNumber("overview.txt");
            MemorySegment data = arena.allocate(patch.patchPayloadSize(number));
            assertEquals(data.byteSize(), patch.readPatchPayload(number, "overview.txt", data));
            assertEquals(data.byteSize(), patch.readPatchPayload(number, null, data));
            assertArrayEquals(patch.readPatchPayload(number, null), data.toArray(ValueLayout.JAVA_BYTE));
        }

        byte[] malformed = Files.readAllBytes(patchPath);
        Arrays.fill(malformed, position, position + 4, (byte) 0);
        Files.write(patchPath, malformed);
        try (Archive patch = Archive.open(patchPath); Arena arena = Arena.ofConfined()) {
            int number = patch.fileNumberBytes(rawName);
            assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                () -> patch.readPatchPayloadBytes(number, rawName, arena.allocate(1024))).code());
        }
    }

    @Test
    void patchPayloadFixtures() throws Exception {
        String[] vectors = {
            "505443488000000088010000100000004d44355f28000000f5e506c1646586cd587606b06204f1edbd9130574d913d6ccec47d341a29d0625846524d3600000042534430000000008842534449464634300c0680100680100680100a88fcf90bf048ae07fa070085ffad06fff7ea",
            "505443488200000088010000120000004d44355f28000000f5e506c1646586cd587606b06204f1ed78a901df03758fa62e8d0471968d79345846524d3800000042534430000000008842534449464634300c0680120680120680120a8202fd09008d49fd09b90212fcad07f206430798"
        };
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        assertEquals(0x00100000, Mpq.FILE_FLAG_PATCH_FILE);
        assertEquals(0x02000000, Mpq.FILE_FLAG_DELETE_MARKER);
        for (int version = 1; version <= 2; ++version) {
            try (Archive archive = Archive.open(root.resolve("mpq-v" + version + "-features-patch.mpq"))) {
                int number = archive.fileNumber("overview.txt");
                byte[] expected = HexFormat.of().parseHex(vectors[version - 1]);
                assertTrue((archive.fileFlags(number) & Mpq.FILE_FLAG_PATCH_FILE) != 0);
                assertTrue((archive.fileFlags(archive.fileNumber("pkware.txt"))
                        & Mpq.FILE_FLAG_DELETE_MARKER) != 0);
                assertEquals(expected.length, archive.patchPayloadSize(number));
                assertTrue(archive.patchPayloadSize(number) != archive.fileUnpackedSize(number));
                assertArrayEquals(expected, archive.readPatchPayload(number));
                assertArrayEquals(expected, archive.readPatchPayload(number, "overview.txt"));
                assertEquals(expected.length, archive.readPatchPayload(number).length);
                assertEquals("PTCH", new String(expected, 0, 4, StandardCharsets.US_ASCII));
                int ordinary = archive.fileNumber("patch-only.txt");
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                        () -> archive.patchPayloadSize(ordinary)).code());
                assertThrows(LibmpqException.class, () -> archive.readPatchPayload(ordinary));
                assertThrows(LibmpqException.class, () -> archive.patchPayloadSize(-1));
                assertThrows(LibmpqException.class, () -> archive.readPatchPayload(-1));
            }
        }
        assertEquals(0, Support.checkedArraySize(0));
        assertThrows(IllegalArgumentException.class, () -> Support.checkedArraySize(-1));
        assertThrows(IllegalArgumentException.class,
                () -> Support.checkedArraySize((long) Integer.MAX_VALUE + 1));
    }

    @Test
    void patchCreation(@TempDir Path directory) throws Exception {
        Path base = directory.resolve("base.mpq");
        Path output = directory.resolve("changes.mpq");
        Path source = directory.resolve("replacement.bin");
        Files.write(source, "from path".getBytes(StandardCharsets.UTF_8));
        FileOptions identity = new FileOptions(0, 0, 0, 0x409, 1);
        try (Archive archive = Archive.create(base, ArchiveCreateOptions.v1())) {
            archive.add("data", "original".getBytes(StandardCharsets.UTF_8), identity);
            archive.add("path", "old path".getBytes(StandardCharsets.UTF_8), identity);
            archive.add("remove", "remove me".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
        }

        try (MpqPatch patch = MpqPatch.begin(base, output)) {
            assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                    () -> patch.replaceData("data", "wrong".getBytes(StandardCharsets.UTF_8),
                                            FileOptions.raw())).code());
            assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                    () -> patch.replacePath("path", source, FileOptions.raw())).code());
            assertThrows(LibmpqException.class, () -> patch.remove("missing"));
            patch.replaceData("data", "replacement".getBytes(StandardCharsets.UTF_8));
            patch.replacePath("path", source, identity.encrypted());
            patch.remove("remove");
            assertFalse(Files.exists(output));
            patch.finish();
            assertThrows(IllegalStateException.class, () -> patch.remove("data"));
            assertThrows(IllegalStateException.class, patch::abort);
        }
        assertTrue(Files.isRegularFile(output));
        try (Archive archive = Archive.open(base)) {
            assertArrayEquals("original".getBytes(StandardCharsets.UTF_8),
                              archive.readFile(archive.fileNumber("data")));
        }
        try (Archive archive = Archive.open(output)) {
            int number = archive.fileNumber("path");
            assertTrue((archive.fileFlags(number) & Mpq.FILE_FLAG_ENCRYPTED) != 0);
            byte[] payload = archive.readPatchPayload(number, "path");
            assertEquals(archive.patchPayloadSize(number), payload.length);
            assertEquals("PTCH", new String(payload, 0, 4, StandardCharsets.US_ASCII));
            assertEquals("BSD0", new String(payload, 64, 4, StandardCharsets.US_ASCII));
            assertThrows(LibmpqException.class, () -> archive.readPatchPayload(number, "wrong-name"));
            archive.fileNumber("data");
            archive.fileNumber("path");
            archive.fileNumber("remove");
        }
        Files.delete(output);
        try (MpqPatch patch = MpqPatch.begin(base, output)) {
            patch.replacePath("path", source);
        }
        assertFalse(Files.exists(output));
        try (MpqPatch patch = MpqPatch.begin(base, output)) {
            patch.replaceData("data", "aborted".getBytes(StandardCharsets.UTF_8));
            patch.abort();
            assertThrows(IllegalStateException.class, patch::finish);
        }
        assertFalse(Files.exists(output));

        MpqPatch failed = MpqPatch.begin(base, output);
        Files.createDirectory(output);
        assertThrows(LibmpqException.class, failed::finish);
        assertThrows(IllegalStateException.class, () -> failed.remove("data"));
    }

    @Test
    void mpqePatchCreation(@TempDir Path directory) throws Exception {
        Path base = directory.resolve("base.mpq");
        Path output = directory.resolve("changes.mpqe");
        byte[] code = "LIBMPQ-MPQE-PATCH-AUTH-CODE-00002".getBytes(StandardCharsets.US_ASCII);
        try (Archive archive = Archive.create(base, ArchiveCreateOptions.v1())) {
            archive.add("replace", "old".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("remove", "old".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
        }
        assertEquals(Mpq.ERROR_DECRYPT, assertThrows(LibmpqException.class,
                () -> MpqPatch.beginMpqe(base, output, new byte[0])).code());
        assertEquals(Mpq.ERROR_DECRYPT, assertThrows(LibmpqException.class,
                () -> MpqPatch.beginMpqe(base, output,
                        java.util.Arrays.copyOf(code, 31))).code());
        assertThrows(NullPointerException.class, () -> MpqPatch.beginMpqe(base, output, null));
        assertFalse(Files.exists(output));

        try (MpqPatch patch = MpqPatch.beginMpqe(base, output, code)) {
            patch.replaceData("replace", "new".getBytes(StandardCharsets.UTF_8));
            patch.remove("remove");
            assertFalse(Files.exists(output));
            patch.finish();
            assertThrows(IllegalStateException.class, patch::abort);
        }
        assertTrue(Files.isRegularFile(output));
        assertThrows(LibmpqException.class, () -> Archive.open(output));
        byte[] wrong = code.clone();
        wrong[0] ^= 1;
        assertThrows(LibmpqException.class, () -> Archive.openMpqe(output, wrong));
        try (Archive archive = Archive.openMpqe(output, code)) {
            archive.fileNumber("replace");
            archive.fileNumber("remove");
        }

        Files.delete(output);
        try (MpqPatch patch = MpqPatch.beginMpqe(base, output, code)) {
            patch.replaceData("replace", "discarded".getBytes(StandardCharsets.UTF_8));
        }
        assertFalse(Files.exists(output));
        try (MpqPatch patch = MpqPatch.beginMpqe(base, output, code)) {
            patch.remove("remove");
            patch.abort();
            assertThrows(IllegalStateException.class, patch::finish);
        }
        assertFalse(Files.exists(output));
    }

    @Test
    void patchSigning(@TempDir Path directory) throws Exception {
        Path base = directory.resolve("base.mpq");
        Path output = directory.resolve("signed-patch.mpq");
        byte[] weakPrivate = weakPrivateKey();
        byte[] strongPrivate = strongPrivateKey();
        try (Archive archive = Archive.create(base, ArchiveCreateOptions.v1())) {
            archive.add("data", "original".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
        }
        for (int types : new int[] {Mpq.SIGNATURE_WEAK, Mpq.SIGNATURE_STRONG,
                                    Mpq.SIGNATURE_WEAK | Mpq.SIGNATURE_STRONG}) {
            try (MpqPatch patch = MpqPatch.begin(base, output)) {
                assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                        () -> patch.sign(new byte[1])).code());
                if ((types & Mpq.SIGNATURE_WEAK) != 0) {
                    patch.sign(weakPrivate);
                    assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                            () -> patch.sign(weakPrivate)).code());
                }
                if ((types & Mpq.SIGNATURE_STRONG) != 0) {
                    patch.sign(Mpq.SIGNATURE_STRONG, strongPrivate);
                }
                patch.replaceData("data", "replacement".getBytes(StandardCharsets.UTF_8));
                assertFalse(Files.exists(output));
                patch.finish();
                assertThrows(IllegalStateException.class, () -> patch.sign(weakPrivate));
            }
            try (Archive archive = Archive.open(output)) {
                assertEquals(types, archive.signatures());
                if ((types & Mpq.SIGNATURE_WEAK) != 0) {
                    assertEquals(0, archive.verify(weakPublicKey()));
                }
                if ((types & Mpq.SIGNATURE_STRONG) != 0) {
                    assertEquals(0, archive.verify(Mpq.SIGNATURE_STRONG, strongPublicKey()));
                }
            }
            Files.delete(output);
        }

        byte[] code = "LIBMPQ-MPQE-PATCH-AUTH-CODE-00002".getBytes(StandardCharsets.US_ASCII);
        try (MpqPatch patch = MpqPatch.beginMpqe(base, output, code)) {
            assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                    () -> patch.sign(Mpq.SIGNATURE_STRONG, strongPrivate)).code());
            patch.sign(weakPrivate);
            patch.replaceData("data", "replacement".getBytes(StandardCharsets.UTF_8));
            patch.finish();
        }
        try (Archive archive = Archive.openMpqe(output, code)) {
            assertEquals(Mpq.SIGNATURE_WEAK, archive.signatures());
            assertEquals(0, archive.verify(weakPublicKey()));
        }
        Files.delete(output);
        try (MpqPatch patch = MpqPatch.begin(base, output)) {
            patch.sign(weakPrivate);
            patch.abort();
        }
        assertFalse(Files.exists(output));
    }

    @Test
    void localizedUpdateDefaults(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("localized.mpq");
        Path source = directory.resolve("source.bin");
        Files.write(source, "from path".getBytes(StandardCharsets.UTF_8));
        FileOptions identity = new FileOptions(0, 0, 0, 0x409, 1);
        ArchiveCreateOptions creation = new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_1, 8, 0, 0, 0);
        try (Archive archive = Archive.create(path, creation)) {
            archive.add("localized", "original".getBytes(StandardCharsets.UTF_8), identity);
        }

        try (MpqUpdate update = MpqUpdate.begin(path)) {
            update.replaceData("localized", "new data".getBytes(StandardCharsets.UTF_8), null);
            update.commit();
        }
        try (Archive archive = Archive.open(path)) {
            assertArrayEquals("new data".getBytes(StandardCharsets.UTF_8),
                              archive.readFile(archive.fileNumber("localized")));
        }

        try (MpqUpdate update = MpqUpdate.begin(path)) {
            LibmpqException dataError = assertThrows(LibmpqException.class,
                () -> update.replaceData("localized", "wrong".getBytes(StandardCharsets.UTF_8),
                                         FileOptions.raw()));
            assertEquals(Mpq.ERROR_FORMAT, dataError.code());
            LibmpqException pathError = assertThrows(LibmpqException.class,
                () -> update.replacePath("localized", source, FileOptions.raw()));
            assertEquals(Mpq.ERROR_FORMAT, pathError.code());
            update.replaceData("localized", "matching".getBytes(StandardCharsets.UTF_8), identity);
            update.commit();
        }

        try (MpqUpdate update = MpqUpdate.begin(path)) {
            update.replacePath("localized", source, null);
            update.commit();
        }
        try (Archive archive = Archive.open(path)) {
            assertArrayEquals("from path".getBytes(StandardCharsets.UTF_8),
                              archive.readFile(archive.fileNumber("localized")));
        }
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            update.replacePath("localized", source, identity);
            update.abort();
        }
    }

    @Test
    void transactionalUpdate(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("update.mpq");
        Path source = directory.resolve("source.bin");
        Files.write(source, "from path".getBytes(StandardCharsets.UTF_8));
        try (Archive archive = Archive.create(path, ArchiveCreateOptions.v1())) {
            archive.add("data", "original".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("path", "old path".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("remove", "remove me".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("rename", "rename me".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("secret", "encrypted payload".getBytes(StandardCharsets.UTF_8),
                        FileOptions.raw().encrypted());
        }
        byte[] replacement = new byte[9000];
        java.util.Arrays.fill(replacement, (byte) 'R');
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            update.replaceData("data", replacement,
                    FileOptions.compressed(Mpq.COMPRESSION_ZLIB, Mpq.COMPRESSION_BZIP2));
            update.replacePath("path", source, FileOptions.raw().encrypted());
            update.remove("remove");
            update.rename("rename", "renamed");
            update.rename("secret", "secret-new");
            try (Archive original = Archive.open(path)) {
                assertArrayEquals("original".getBytes(StandardCharsets.UTF_8),
                                  original.readFile(original.fileNumber("data")));
            }
            update.commit();
            assertThrows(IllegalStateException.class, () -> update.remove("data"));
        }
        try (Archive archive = Archive.open(path)) {
            assertArrayEquals(replacement,
                              archive.readFile(archive.fileNumber("data")));
            assertEquals(Mpq.COMPRESSION_ZLIB,
                         archive.blockCompression(archive.fileNumber("data"), 0));
            assertEquals(Mpq.COMPRESSION_BZIP2,
                         archive.blockCompression(archive.fileNumber("data"), 1));
            try (MpqStream stream = archive.openStream("path")) {
                byte[] pathBytes = new byte["from path".length()];
                assertEquals(pathBytes.length, stream.read(pathBytes));
                assertArrayEquals("from path".getBytes(StandardCharsets.UTF_8), pathBytes);
            }
            assertArrayEquals("rename me".getBytes(StandardCharsets.UTF_8),
                              archive.readFile(archive.fileNumber("renamed")));
            assertThrows(LibmpqException.class, () -> archive.fileNumber("remove"));
            try (MpqStream stream = archive.openStream("secret-new")) {
                byte[] secret = new byte[17];
                assertEquals(secret.length, stream.read(secret));
                assertArrayEquals("encrypted payload".getBytes(StandardCharsets.UTF_8), secret);
            }
        }
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            update.replaceData("data", "rollback".getBytes(StandardCharsets.UTF_8), null);
            update.remove("path");
            update.rename("renamed", "rollback-name");
        }
        try (Archive archive = Archive.open(path)) {
            assertArrayEquals(replacement,
                              archive.readFile(archive.fileNumber("data")));
            try (MpqStream stream = archive.openStream("path")) {
                byte[] pathBytes = new byte["from path".length()];
                assertEquals(pathBytes.length, stream.read(pathBytes));
                assertArrayEquals("from path".getBytes(StandardCharsets.UTF_8), pathBytes);
            }
            assertArrayEquals("rename me".getBytes(StandardCharsets.UTF_8),
                              archive.readFile(archive.fileNumber("renamed")));
        }
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            assertThrows(LibmpqException.class, () -> update.remove("missing"));
            FileOptions mismatch = new FileOptions(0, 0, 0, 1, 0);
            assertThrows(LibmpqException.class, () -> update.replaceData("data",
                "invalid".getBytes(StandardCharsets.UTF_8), mismatch));
            update.abort();
            assertThrows(IllegalStateException.class, update::commit);
        }
        try (MpqUpdate update = MpqUpdate.begin(path)) {
            Path external = directory.resolve("external.mpq");
            Files.copy(path, external);
            Files.move(external, path, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            assertThrows(LibmpqException.class, update::commit);
            assertThrows(IllegalStateException.class, update::abort);
        }
    }

    @Test
    void authenticatedMpqeUpdate(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("update.mpqe");
        Path source = directory.resolve("replacement.bin");
        Files.write(source, "from path".getBytes(StandardCharsets.UTF_8));
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        try (Archive archive = Archive.createMpqe(path, code, ArchiveCreateOptions.v1())) {
            archive.add("data", "original".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("path", "old path".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("remove", "remove me".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
            archive.add("secret", "encrypted payload".getBytes(StandardCharsets.UTF_8),
                        FileOptions.raw().encrypted());
        }
        byte[] original = Files.readAllBytes(path);
        assertThrows(LibmpqException.class, () -> MpqUpdate.begin(path));
        assertThrows(NullPointerException.class, () -> MpqUpdate.beginMpqe(path, null));
        assertEquals(Mpq.ERROR_DECRYPT, assertThrows(LibmpqException.class,
                () -> MpqUpdate.beginMpqe(path, new byte[0])).code());
        assertEquals(Mpq.ERROR_DECRYPT, assertThrows(LibmpqException.class,
                () -> MpqUpdate.beginMpqe(path, java.util.Arrays.copyOf(code, 31))).code());
        byte[] wrong = code.clone();
        wrong[0] ^= 1;
        assertThrows(LibmpqException.class, () -> MpqUpdate.beginMpqe(path, wrong));
        assertArrayEquals(original, Files.readAllBytes(path));

        try (MpqUpdate update = MpqUpdate.beginMpqe(path, code)) {
            update.replaceData("data", "rollback".getBytes(StandardCharsets.UTF_8), null);
        }
        assertArrayEquals(original, Files.readAllBytes(path));
        MpqUpdate aborted = MpqUpdate.beginMpqe(path, code);
        aborted.remove("path");
        aborted.abort();
        assertThrows(IllegalStateException.class, aborted::commit);
        assertArrayEquals(original, Files.readAllBytes(path));

        byte[] borrowed = code.clone();
        try (MpqUpdate update = MpqUpdate.beginMpqe(path, borrowed)) {
            java.util.Arrays.fill(borrowed, (byte) 0);
            update.replaceData("data", "new data".getBytes(StandardCharsets.UTF_8), null);
            update.replacePath("path", source, null);
            update.remove("remove");
            update.rename("secret", "secret-new");
            try (Archive before = Archive.openMpqe(path, code)) {
                assertArrayEquals("original".getBytes(StandardCharsets.UTF_8),
                                  before.readFile(before.fileNumber("data")));
            }
            update.commit();
            assertThrows(IllegalStateException.class, () -> update.remove("data"));
        }
        try (Archive after = Archive.openMpqe(path, code)) {
            assertArrayEquals("new data".getBytes(StandardCharsets.UTF_8),
                              after.readFile(after.fileNumber("data")));
            assertArrayEquals("from path".getBytes(StandardCharsets.UTF_8),
                              after.readFile(after.fileNumber("path")));
            try (MpqStream stream = after.openStream("secret-new")) {
                byte[] secret = new byte[17];
                assertEquals(secret.length, stream.read(secret));
                assertArrayEquals("encrypted payload".getBytes(StandardCharsets.UTF_8), secret);
            }
            assertThrows(LibmpqException.class, () -> after.fileNumber("remove"));
            assertThrows(LibmpqException.class, () -> after.fileNumber("secret"));
        }
    }

    /** Skips integration tests when no native library path was configured. */
    @BeforeAll
    static void requireNativeLibrary() {
        boolean explicitLibrary = System.getProperty("org.libmpq.library") != null;
        boolean loaderPathTest = Boolean.getBoolean("org.libmpq.test.loaderPath");
        Assumptions.assumeTrue(explicitLibrary || loaderPathTest,
                               "configure org.libmpq.library or "
                               + "org.libmpq.test.loaderPath to run native integration tests");
    }

    /** Verifies version reporting and translation of a documented error code. */
    @Test
    void exposesVersionAndErrorText() {
        assertTrue(!Mpq.version().isBlank());
        assertTrue(Mpq.strerror(Mpq.ERROR_FORMAT).contains("format"));
    }

    @Test
    void weakSignatureRoundTrip() throws Exception {
        byte[] publicKey = weakPublicKey();
        byte[] privateKey = weakPrivateKey();
        Path path = java.nio.file.Files.createTempFile("libmpq-signature", ".mpq");
        try {
            try (Archive archive = Archive.create(path, ArchiveCreateOptions.v1())) {
                archive.sign(privateKey);
            }
            try (Archive archive = Archive.open(path)) {
                assertEquals(Mpq.SIGNATURE_WEAK, archive.signatures());
                assertEquals(0, archive.verify(publicKey));
            }
        } finally {
            java.nio.file.Files.deleteIfExists(path);
        }
    }

    /** Verifies independently signed data through the existing native entry point. */
    @Test
    void strongSignatureFixture() throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        byte[] publicKey = HexFormat.of().parseHex(
            "b76f7dc7cdd3a083b2e52f39a5b7d58f181ab7bc03c1eaa0931744f0218bf74397b68481776a3f49f7b9a7ea08abf1c3a9802b54ee75661190e521453f6e125cdaca5d4b5cb52c84a158f1bb1b51bb9138acc55b45a083d3dde6e9e9cc4cb03adf4dda27a4a673993ebddfefd06e7c8c976387df92ba92d6392b9baf1a40f7b39d3c0ad1a4e2d685b46caea30863c9055d8e0a151d2e5adf5b79c69cc849c8b879ecc53be1207334d60b4194583b44129f272fe4790570ba530df485e2188932d79abb5b3b8713fd2d16de821048328e9ae93da8de983519033806fbd55591ebf5542641af669ad73e7c0f01b2dea45040f6658d2c6ca0f55f8d91c482f81617" + "00".repeat(253) + "010001");
        assertEquals(512, publicKey.length);
        try (Archive archive = Archive.open(root.resolve("mpq-v1-features.mpq"))) {
            assertEquals(Mpq.SIGNATURE_WEAK | Mpq.SIGNATURE_STRONG, archive.signatures());
            assertEquals(0, archive.verify(Mpq.SIGNATURE_STRONG, publicKey));
        }
    }

    @Test
    void strongSignatureRoundTrip(@TempDir Path directory) throws Exception {
        byte[] publicKey = strongPublicKey();
        byte[] privateKey = strongPrivateKey();
        Path path = directory.resolve("strong.mpq");
        try (Archive archive = Archive.create(path, ArchiveCreateOptions.v2())) {
            archive.sign(Mpq.SIGNATURE_STRONG, privateKey);
            archive.add("payload", "Java strong signing".getBytes(StandardCharsets.UTF_8), FileOptions.raw());
        }
        try (Archive archive = Archive.open(path)) {
            assertEquals(Mpq.SIGNATURE_STRONG, archive.signatures());
            assertEquals(0, archive.verify(Mpq.SIGNATURE_STRONG, publicKey));
        }
    }

    private static byte[] weakPublicKey() {
        return java.util.HexFormat.of().parseHex("a13dab4de25f08acc393e15923b73aed2554013742f1079c1f1e6011c566948e5f0267ddf51175169e7bbeed8efe9ee8b6f63c4602f5089e97b02e1fe00ce8a700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010001");
    }

    private static byte[] weakPrivateKey() {
        return java.util.HexFormat.of().parseHex("a13dab4de25f08acc393e15923b73aed2554013742f1079c1f1e6011c566948e5f0267ddf51175169e7bbeed8efe9ee8b6f63c4602f5089e97b02e1fe00ce8a748315364c0c92a1a284b2ae77d5d49adea3bad7bafa639710661d443c0ad882f6c8d6787affd7f68145217cde42cf4dc2acb0ca2aeca535baf894084e590d719");
    }

    private static byte[] strongPrivateKey() {
        byte[] publicKey = strongPublicKey();
        byte[] privateKey = java.util.Arrays.copyOf(publicKey, 512);
        byte[] exponent = HexFormat.of().parseHex(
            "14c9759f7c1ba1f24ab0de0bd253bac7b470e7fbf911088844783bea5a62da15"
            + "0c24356fd670712b98a9aea03ecb52b7b18597637b2cf7f16afcb6d5cf67a727"
            + "b9437abf078a75b907450fb4fc56396dd8d650a71484d4163641eca554997c29"
            + "afbf201c4df444354c29882ef797b85580f259260f77efc686eeacd31da3d9c3"
            + "37897433f8ef833890a04d55cbfc53f2dd8f96bd9b93e28fc6f022786b36e51d"
            + "e38ec0d5d41aba3eed9647831fb16fcbc3b16eaca91e60894aa772b02b22a3ff"
            + "b7042e52531163d089209df6412098613ef59664ed70884e33f3e3056ccfb911"
            + "bcc04d2c73142996946d88be0daa29aafa1bab3d10ff4d52295880c8fad6d641");
        System.arraycopy(exponent, 0, privateKey, 256, 256);
        return privateKey;
    }

    private static byte[] strongPublicKey() {
        return HexFormat.of().parseHex(
            "b76f7dc7cdd3a083b2e52f39a5b7d58f181ab7bc03c1eaa0931744f0218bf743"
            + "97b68481776a3f49f7b9a7ea08abf1c3a9802b54ee75661190e521453f6e125c"
            + "daca5d4b5cb52c84a158f1bb1b51bb9138acc55b45a083d3dde6e9e9cc4cb03a"
            + "df4dda27a4a673993ebddfefd06e7c8c976387df92ba92d6392b9baf1a40f7b3"
            + "9d3c0ad1a4e2d685b46caea30863c9055d8e0a151d2e5adf5b79c69cc849c8b8"
            + "79ecc53be1207334d60b4194583b44129f272fe4790570ba530df485e2188932"
            + "d79abb5b3b8713fd2d16de821048328e9ae93da8de983519033806fbd55591eb"
            + "f5542641af669ad73e7c0f01b2dea45040f6658d2c6ca0f55f8d91c482f81617"
            + "00".repeat(253) + "010001");
    }

    /** Ensures Java's native struct layouts match the C ABI sizes. */
    @Test
    void preservesNativeStructLayouts() {
        assertEquals(20, LibmpqNative.ARCHIVE_OPTIONS.byteSize());
        assertEquals(16, LibmpqNative.FILE_OPTIONS.byteSize());
        assertEquals(40, LibmpqNative.FILE_ATTRIBUTES_LAYOUT.byteSize());
        assertLayoutFields(LibmpqNative.ARCHIVE_OPTIONS,
            new String[] {"version", "max_files", "sector_size", "flags", "attributes"},
            new long[] {0, 4, 8, 12, 16}, new long[] {4, 4, 4, 4, 4});
        assertLayoutFields(LibmpqNative.FILE_OPTIONS,
            new String[] {"flags", "compression_first", "compression_next", "locale", "platform"},
            new long[] {0, 4, 8, 12, 14}, new long[] {4, 4, 4, 2, 2});
        assertLayoutFields(LibmpqNative.FILE_ATTRIBUTES_LAYOUT,
            new String[] {"flags", "crc32", "filetime", "md5", "patch_bit", "reserved"},
            new long[] {0, 4, 8, 16, 32, 36}, new long[] {4, 4, 8, 16, 4, 4});
        assertFalse(Mpq.archiveCompressionAllowed(Mpq.ARCHIVE_VERSION_2,
            Mpq.COMPRESSION_HUFFMAN, Mpq.COMPRESSION_POLICY_STANDARD));
        assertTrue(Mpq.archiveCompressionAllowed(Mpq.ARCHIVE_VERSION_2,
            Mpq.COMPRESSION_HUFFMAN, Mpq.COMPRESSION_POLICY_EXTENDED));
        for (int version : new int[] {Mpq.ARCHIVE_VERSION_1, Mpq.ARCHIVE_VERSION_2}) {
            for (int policy : new int[] {Mpq.COMPRESSION_POLICY_STANDARD, Mpq.COMPRESSION_POLICY_EXTENDED}) {
                for (int method : new int[] {0x20, 0x22, 0x30}) {
                    assertTrue(Mpq.archiveCompressionAllowed(version, method, policy));
                }
                assertFalse(Mpq.archiveCompressionAllowed(version,
                    Mpq.COMPRESSION_SPARSE | Mpq.COMPRESSION_WAVE_STEREO, policy));
            }
        }
    }

    /** Checks each field against the fixed native offsets and widths. */
    private static void assertLayoutFields(java.lang.foreign.MemoryLayout layout,
                                           String[] names, long[] offsets, long[] sizes) {
        for (int i = 0; i < names.length; ++i) {
            var field = java.lang.foreign.MemoryLayout.PathElement.groupElement(names[i]);
            assertEquals(offsets[i], layout.byteOffset(field), names[i]);
            assertEquals(sizes[i], layout.select(field).byteSize(), names[i]);
            assertEquals(0, offsets[i] % layout.select(field).byteAlignment(), names[i]);
        }
    }

    /** Extracts the same UTF-32LE bytes from every shared MPQ and MPQE fixture. */
    @Test
    void readsSparseFixtures() throws Exception {
        String text = "This text uses SPARSE compression and decompression.\n".repeat(16);
        byte[] body = text.getBytes(java.nio.charset.Charset.forName("UTF-32LE"));
        byte[] expected = new byte[body.length + 4];
        expected[0] = (byte) 0xff;
        expected[1] = (byte) 0xfe;
        System.arraycopy(body, 0, expected, 4, body.length);
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        for (int version : new int[] {1, 2}) {
            try (Archive raw = Archive.open(root.resolve("mpq-v" + version + "-features.mpq"));
                 Archive mpqe = Archive.openMpqe(root.resolve("mpq-v" + version + "-features.mpqe"), code)) {
                for (String member : new String[] {"sparse.txt", "sparse-zlib.txt", "sparse-bzip2.txt"}) {
                    assertArrayEquals(expected, raw.readFile(raw.fileNumber(member)));
                    assertEquals(raw.fileFlags(raw.fileNumber(member)),
                                 mpqe.fileFlags(mpqe.fileNumber(member)));
                    assertTrue((raw.fileFlags(raw.fileNumber(member)) & Mpq.FILE_FLAG_SECTOR_CRC) != 0);
                    assertArrayEquals(expected, mpqe.readFile(mpqe.fileNumber(member)));
                    Archive.BlockVerification sector = raw.verifyBlock(raw.fileNumber(member), 0);
                    assertTrue(sector.checksum() > 0 && sector.checksum() < 0xffffffffL);
                    assertEquals(0, sector.mismatches());
                    assertEquals(sector, mpqe.verifyBlock(mpqe.fileNumber(member), 0));
                    long packed = raw.blockSizePacked(raw.fileNumber(member), 0);
                    assertTrue(packed > 0 && packed < raw.blockSizeUnpacked(raw.fileNumber(member), 0));
                    assertEquals(packed, mpqe.blockSizePacked(mpqe.fileNumber(member), 0));
                    int method = member.equals("sparse.txt") ? 0x20 :
                                 member.equals("sparse-zlib.txt") ? 0x22 : 0x30;
                    assertEquals(method, raw.blockCompression(raw.fileNumber(member), 0));
                    assertEquals(method, mpqe.blockCompression(mpqe.fileNumber(member), 0));
                }
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> raw.verifyBlock(raw.fileNumber("overview.txt"), 0)).code());
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> raw.verifyBlock(raw.fileNumber("sparse.txt"), -1)).code());
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> raw.blockSizePacked(raw.fileNumber("sparse.txt"), -1)).code());
                assertEquals(raw.blockSizeUnpacked(raw.fileNumber("overview.txt"), 0),
                             raw.blockSizePacked(raw.fileNumber("overview.txt"), 0));
                assertEquals(0, raw.blockCompression(raw.fileNumber("overview.txt"), 0));
                assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> raw.blockCompression(raw.fileNumber("sparse.txt"), -1)).code());
                if (version == 2)
                    assertEquals(0x12, mpqe.blockCompression(mpqe.fileNumber("lzma.txt"), 0));
            }
        }
    }

    @Test
    void archiveMetadataCoverage() throws Exception {
        for (int version = 1; version <= 4; ++version) {
            Path fixture = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures",
                                   "mpq-v" + version + "-features.mpq");
            try (Archive archive = Archive.open(fixture)) {
                var result = archive.verifyEx();
                assertEquals(Mpq.VERIFY_METADATA_ALL, result.checked() | result.unavailable());
                assertEquals(0, result.checked() & result.unavailable());
                assertEquals(0, result.mismatches());
                if (version < 4) assertEquals(0, result.checked());
                else assertTrue((result.checked() & Mpq.VERIFY_METADATA_HEADER_MD5) != 0);
                assertEquals(new Archive.VerificationResult(0, 0, 0), archive.verifyEx(0));
                assertThrows(LibmpqException.class, () -> archive.verifyEx(Mpq.VERIFY_ALL));
            }
        }
    }

    @Test
    void archiveMetadataSourceFailures(@TempDir Path directory) throws Exception {
        Path fixture = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures",
                               "mpq-v4-features.mpq");
        Path working = directory.resolve("metadata.mpq");
        Files.copy(fixture, working);
        try (var channel = new FailingChannel(Files.newByteChannel(working,
                java.nio.file.StandardOpenOption.READ, java.nio.file.StandardOpenOption.WRITE))) {
            channel.fail = false;
            try (Archive archive = Archive.openSource(channel, "metadata.mpq")) {
                channel.position(192);
                byte[] original = new byte[1];
                channel.read(ByteBuffer.wrap(original));
                channel.position(192);
                channel.write(ByteBuffer.wrap(new byte[] { (byte)(original[0] ^ 1) }));
                assertEquals(new Archive.VerificationResult(0x100, 0, 0x100),
                             archive.verifyEx(Mpq.VERIFY_METADATA_HEADER_MD5));
                channel.fail = true;
                assertThrows(LibmpqException.class, () -> archive.verifyEx());
            }
        }
    }

    @Test
    void explicitFileVerification(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("verify-file.mpq");
        try (Archive writer = Archive.create(path, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_4, 16, 512, 0, Mpq.ATTRIBUTE_MD5))) {
            writer.addData("member", new byte[] {7, 13}, null);
        }
        long digestOffset;
        try (Archive archive = Archive.open(path)) {
            int number = archive.fileNumber("member");
            assertEquals(0, archive.verifyFile(number));
            assertEquals(archive.verify(number), archive.verifyFile(number));
            digestOffset = archive.offset() + archive.fileOffset(number) + archive.filePackedSize(number);
        }
        byte[] image = Files.readAllBytes(path);
        image[Math.toIntExact(digestOffset)] ^= 1;
        Files.write(path, image);
        try (Archive archive = Archive.open(path)) {
            int number = archive.fileNumber("member");
            int raw = Mpq.VERIFY_RAW_MD5;
            assertEquals(raw, archive.verifyFile(number));
            assertEquals(raw, archive.verify(number));
            assertEquals(archive.verifyFile(number, Mpq.VERIFY_ALL), archive.verifyFile(number));
            for (int flags = 0; flags <= Mpq.VERIFY_ALL; flags++) {
                assertEquals(flags & raw, archive.verifyFile(number, flags));
                assertEquals(flags & raw, archive.verify(number, flags));
            }
            assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                () -> archive.verifyFile(number, Mpq.VERIFY_METADATA_ALL)).code());
            assertEquals(Mpq.ERROR_FORMAT, assertThrows(LibmpqException.class,
                () -> archive.verify(number, Mpq.VERIFY_METADATA_ALL)).code());
            assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                () -> archive.verifyFile(-1)).code());
            assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                () -> archive.verify(-1)).code());
            assertEquals(new Archive.VerificationResult(Mpq.VERIFY_FILE_MD5 | raw,
                    Mpq.VERIFY_SECTOR_CRC | Mpq.VERIFY_FILE_CRC32, raw),
                archive.verifyFileResult(number, Mpq.VERIFY_ALL));
            assertEquals(0, archive.verifyEx().mismatches());
        }
    }

    /** Resolves a Storm hash and reads a known fixture through the facade. */
    @Test
    void hashesAndReadsFixture() throws Exception {
        Mpq.StormHash hash = Mpq.fileHash("overview.txt");
        Path fixture = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures",
                               "mpq-v1-features.mpq");
        try (Archive archive = Archive.open(fixture)) {
            int number = archive.fileNumber(hash);
            for (int flags = 0; flags < 16; flags++) {
                Archive.VerificationResult coverage = archive.verifyFileResult(number, flags, "overview.txt");
                assertEquals(flags & 6, coverage.checked());
                assertEquals(flags & 9, coverage.unavailable());
                assertEquals(0, coverage.mismatches());
                assertEquals(coverage, archive.verifyFileResult(number, flags));
            }
            assertEquals(new Archive.VerificationResult(0, 6, 0),
                archive.verifyFileResult(archive.fileNumber("(attributes)"), 6));
            byte[] data = archive.readFile(number);
            assertEquals(7, archive.attributes().orElseThrow());
            FileAttributes attributes = archive.attributes(number);
            assertEquals(0, archive.verify(number));
            assertEquals(0, archive.verify(number, Mpq.VERIFY_FILE_MD5));
            assertEquals(0, archive.verify(number, Mpq.VERIFY_SECTOR_CRC));
            assertEquals(1, Mpq.VERIFY_SECTOR_CRC);
            assertEquals(2, Mpq.VERIFY_FILE_CRC32);
            assertEquals(4, Mpq.VERIFY_FILE_MD5);
            assertEquals(8, Mpq.VERIFY_RAW_MD5);
            assertEquals(15, Mpq.VERIFY_ALL);
            assertEquals(0, archive.verify(number, Mpq.VERIFY_RAW_MD5));
            assertEquals(0x04000000, Mpq.FILE_FLAG_SECTOR_CRC);
            // The (attributes) self-MD5 is an absent, all-zero placeholder.
            assertEquals(0,
                archive.verify(archive.fileNumber("(attributes)"), Mpq.VERIFY_FILE_MD5));
            java.util.zip.CRC32 crc = new java.util.zip.CRC32();
            crc.update(data);
            assertEquals(crc.getValue(), attributes.crc32());
            assertArrayEquals(java.security.MessageDigest.getInstance("MD5").digest(data), attributes.md5());
            assertEquals(132537600000000000L, attributes.filetime());
            assertFalse(attributes.patchBit());
            assertTrue(new String(data, StandardCharsets.UTF_8).contains("libmpq"));
            assertTrue(archive.fileCount() > 0);
        }
    }

    /** Logical streams retain their private native clone after archive close. */
    @Test
    void streamsFixtureIncrementally() throws Exception {
        Path fixture = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures",
                               "mpq-v1-features.mpq");
        Archive archive = Archive.open(fixture);
        byte[] expected = archive.readFile(archive.fileNumber("overview.txt"));
        try (MpqStream stream = archive.openStream("overview.txt")) {
            assertEquals(expected.length, stream.size());
            byte[] first = new byte[2];
            assertEquals(2, stream.read(first));
            assertArrayEquals(java.util.Arrays.copyOf(expected, 2), first);
            stream.seek(-1, Mpq.SEEK_CUR);
            stream.seek(0, Mpq.SEEK_SET);
            archive.close();
            byte[] all = new byte[expected.length];
            assertEquals(expected.length, stream.read(all));
            assertArrayEquals(expected, all);
            assertEquals(-1, stream.read(new byte[1]));
        }
    }

    /** Name-derived encrypted keys, numeric opens, and MPQE lifetime reach streams. */
    @Test
    void streamsEncryptedAndMpqeFixtures() throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        try (Archive archive = Archive.open(root.resolve("mpq-v1-features.mpq"))) {
            byte[] expected = archive.readFile(archive.fileNumber("encrypted-compress.txt"));
            try (MpqStream stream = archive.openStream("encrypted-compress.txt")) {
                byte[] actual = new byte[expected.length];
                assertEquals(expected.length, stream.read(actual));
                assertArrayEquals(expected, actual);
            }
            try (MpqStream stream = archive.openStream(archive.fileNumber("overview.txt"))) {
                assertTrue(stream.read(new byte[8]) > 0);
            }
        }
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        Archive archive = Archive.openMpqe(root.resolve("mpq-v1-features.mpqe"), code, 0);
        byte[] expected = archive.readFile(archive.fileNumber("overview.txt"));
        try (MpqStream stream = archive.openStream("overview.txt")) {
            archive.close();
            byte[] actual = new byte[expected.length];
            assertEquals(expected.length, stream.read(actual));
            assertArrayEquals(expected, actual);
        }
    }

    /** Borrowed seekable channels remain usable for archive-owned native clones. */
    @Test
    void opensCustomSourcesAndRetainsThemForStreams() throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        try (SeekableByteChannel channel = Files.newByteChannel(root.resolve("mpq-v1-features.mpq"))) {
            channel.position(3);
            try (Archive archive = Archive.openSource(channel, "fixture.mpq");
                 Archive clone = archive.cloneArchive()) {
                assertEquals(3, channel.position());
                byte[] expected = archive.readFile(archive.fileNumber("overview.txt"));
                archive.close();
                assertArrayEquals(expected, clone.readFile(clone.fileNumber("overview.txt")));
                try (MpqStream stream = clone.openStream("overview.txt")) {
                    clone.close();
                    byte[] actual = new byte[expected.length];
                    assertEquals(expected.length, stream.read(actual));
                    assertArrayEquals(expected, actual);
                }
                assertEquals(3, channel.position());
            }
            assertTrue(channel.isOpen());
        }
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        try (SeekableByteChannel channel = Files.newByteChannel(root.resolve("mpq-v1-features.mpqe"))) {
            Archive archive = Archive.openMpqeSource(channel, code, "fixture.mpqe", 0);
            MpqStream stream = archive.openStream("overview.txt");
            archive.close();
            assertTrue(stream.read(new byte[8]) > 0);
            stream.close();
            assertTrue(channel.isOpen());
        }
        try (SeekableByteChannel channel = new FailingChannel(
                 Files.newByteChannel(root.resolve("mpq-v1-features.mpq")))) {
            assertThrows(LibmpqException.class, () -> Archive.openSource(channel, null));
        }
    }

    @Test
    void streamReadPreservesPartialResult(@TempDir Path directory) throws Exception {
        int sector = 4096;
        byte[] payload = new byte[3 * sector + 23];
        for (int i = 0; i < payload.length; i++) {
            payload[i] = (byte) (i / sector + 1);
        }
        Path path = directory.resolve("partial.mpq");
        try (Archive writer = Archive.create(path, new ArchiveCreateOptions(
                Mpq.ARCHIVE_VERSION_1, 16, sector, 0))) {
            writer.add("payload", payload, FileOptions.raw());
        }
        for (int block = 0; block < 3; block++) {
            try (var channel = new FailingChannel(Files.newByteChannel(path))) {
                channel.fail = false;
                int expected = block * sector;
                MpqStream stream;
                try (Archive archive = Archive.openSource(channel, null)) {
                    channel.readFault = archive.fileOffset(archive.fileNumber("payload")) + expected;
                    stream = archive.openStream("payload");
                }
                try (stream; Arena arena = Arena.ofConfined()) {
                    int offset = 3;
                    byte[] buffer = new byte[payload.length + 8];
                    byte[] expectedBuffer = buffer.clone();
                    Arrays.fill(buffer, (byte) 0x7e);
                    Arrays.fill(expectedBuffer, (byte) 0x7e);
                    System.arraycopy(payload, 0, expectedBuffer, offset, expected);
                    int calls = channel.readCalls;
                    assertEquals(0, stream.read(buffer, offset, 0));
                    assertEquals(calls, channel.readCalls);
                    assertEquals(0, stream.position());
                    LibmpqException error = assertThrows(LibmpqException.class,
                        () -> stream.read(buffer, offset, payload.length));
                    assertEquals(Mpq.ERROR_READ, error.code());
                    assertEquals(expected, error.transferred());
                    assertEquals(expected, stream.position());
                    assertArrayEquals(expectedBuffer, buffer);
                    stream.seek(0, Mpq.SEEK_SET);
                    MemorySegment output = arena.allocate(buffer.length).fill((byte) 0x7e);
                    LibmpqException segmentError = assertThrows(LibmpqException.class,
                            () -> stream.readSegment(output.asSlice(offset, payload.length)));
                    assertEquals(Mpq.ERROR_READ, segmentError.code());
                    assertEquals(expected, segmentError.transferredLong());
                    assertEquals(expected, segmentError.transferred());
                    assertEquals(expected, stream.position());
                    assertArrayEquals(expectedBuffer, output.toArray(ValueLayout.JAVA_BYTE));

                    channel.readFault = -1;
                    var rest = new byte[payload.length - expected];
                    assertEquals(rest.length, stream.read(rest));
                    assertArrayEquals(Arrays.copyOfRange(payload, expected, payload.length), rest);
                    assertEquals(-1, stream.read(buffer));
                    stream.seek(-11, Mpq.SEEK_END);
                    assertEquals(11, stream.read(buffer, offset, 32));
                    assertArrayEquals(Arrays.copyOfRange(payload, payload.length - 11, payload.length),
                                      Arrays.copyOfRange(buffer, offset, offset + 11));
                    assertEquals(-1, stream.read(buffer));
                    assertEquals(0, stream.read(new byte[0]));
                    stream.seek(0, Mpq.SEEK_SET);
                    var complete = new byte[payload.length];
                    assertEquals(payload.length, stream.read(complete));
                    assertArrayEquals(payload, complete);
                }
            }
        }
        assertEquals(0, new LibmpqException(Mpq.ERROR_READ, "read").transferred());
    }

    @Test
    void positionedSourceCallbackStatuses() throws Exception {
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        for (boolean wrapped : new boolean[] {false, true}) {
            Path path = root.resolve(wrapped ? "mpq-v1-features.mpqe" : "mpq-v1-features.mpq");
            try (var channel = new FailingChannel(Files.newByteChannel(path))) {
                channel.position(7);
                for (int mode = 0; mode < 3; mode++) {
                    channel.readStatus = mode == 0 ? Mpq.ERROR_MALLOC : 0;
                    channel.fail = mode == 1;
                    channel.shortRead = mode == 2;
                    LibmpqException error = assertThrows(LibmpqException.class, () -> {
                        try (Archive archive = wrapped ? Archive.openMpqeSource(channel, code, null, 0)
                                                       : Archive.openSource(channel, null, 0)) { }
                    });
                    assertEquals(mode == 0 ? Mpq.ERROR_MALLOC : Mpq.ERROR_READ, error.code());
                    assertEquals(7, channel.position());
                    assertTrue(channel.isOpen());
                }
            }
        }
    }

    @Test
    void positionedSinkCallbackStatuses(@TempDir Path directory) throws Exception {
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        for (boolean wrapped : new boolean[] {false, true}) {
            for (String phase : wrapped ? List.of("write", "flush") : List.of("write", "read", "flush", "short")) {
                try (var channel = new FailingChannel(Files.newByteChannel(
                        directory.resolve("sink-" + wrapped + "-" + phase),
                        StandardOpenOption.CREATE_NEW, StandardOpenOption.READ, StandardOpenOption.WRITE))) {
                    channel.fail = wrapped;
                    channel.position(7);
                    int[] flushes = {0};
                    Archive.FlushCallback flush = () -> {
                        flushes[0]++;
                        throw new LibmpqCallbackException(Mpq.ERROR_MALLOC);
                    };
                    try (Archive writer = wrapped ? Archive.createMpqeSink(channel, code, null, flush)
                            : Archive.createSink(channel, true, ArchiveCreateOptions.v1(), flush)) {
                        writer.add("payload", new byte[] {1, 2, 3}, null);
                        if (phase.equals("read")) {
                            writer.sign(weakPrivateKey());
                            channel.readStatus = Mpq.ERROR_MALLOC;
                        }
                        if (phase.equals("write")) {
                            channel.writeStatus = Mpq.ERROR_MALLOC;
                            if (!wrapped) {
                                assertEquals(Mpq.ERROR_MALLOC, assertThrows(LibmpqException.class,
                                    () -> writer.add("failed", new byte[] {4}, null)).code());
                                int writes = channel.writeCalls;
                                channel.writeStatus = Mpq.ERROR_WRITE;
                                assertEquals(Mpq.ERROR_MALLOC, assertThrows(LibmpqException.class,
                                    () -> writer.add("retry", new byte[] {5}, null)).code());
                                assertEquals(writes, channel.writeCalls);
                            }
                        }
                        channel.shortWrite = phase.equals("short");
                        int expected = phase.equals("short") ? Mpq.ERROR_WRITE : Mpq.ERROR_MALLOC;
                        assertEquals(expected, assertThrows(LibmpqException.class, writer::close).code());
                        assertEquals(phase.equals("flush") ? 1 : 0, flushes[0]);
                        assertEquals(phase.equals("read"), channel.readCalls > 0);
                        assertEquals(7, channel.position());
                        assertTrue(channel.isOpen());
                        int writes = channel.writeCalls;
                        int reads = channel.readCalls;
                        writer.close();
                        assertEquals(writes, channel.writeCalls);
                        assertEquals(reads, channel.readCalls);
                        assertEquals(phase.equals("flush") ? 1 : 0, flushes[0]);
                    }
                }
            }
        }
        for (int status = Mpq.ERROR_UNPACK; status <= Mpq.ERROR_OPEN; status++) {
            assertEquals(status, new LibmpqCallbackException(status).code());
        }
        for (int status : new int[] {0, 1, Mpq.ERROR_UNPACK - 1, Integer.MIN_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> new LibmpqCallbackException(status));
        }
    }

    /** Injects I/O failures and records the requests through the FFM adapter. */
    private static final class FailingChannel implements SeekableByteChannel {
        private final SeekableByteChannel delegate;
        private boolean fail = true;
        private long readFault = -1;
        private boolean failWrites;
        private int readStatus;
        private int writeStatus;
        private boolean shortRead;
        private boolean shortWrite;
        private int readCalls;
        private int writeCalls;
        private int largestWrite;

        FailingChannel(SeekableByteChannel delegate) { this.delegate = delegate; }
        @Override public int read(ByteBuffer target) throws IOException {
            readCalls++;
            if (readStatus != 0) throw new LibmpqCallbackException(readStatus);
            if (shortRead) return 0;
            if (fail || delegate.position() == readFault) throw new IOException("failure");
            return delegate.read(target);
        }
        @Override public int write(ByteBuffer source) throws IOException {
            writeCalls++;
            if (writeStatus != 0) throw new LibmpqCallbackException(writeStatus);
            if (shortWrite) return 0;
            if (failWrites) throw new IOException("write failure");
            largestWrite = Math.max(largestWrite, source.remaining());
            return delegate.write(source);
        }
        @Override public long position() throws IOException { return delegate.position(); }
        @Override public SeekableByteChannel position(long value) throws IOException {
            delegate.position(value);
            return this;
        }
        @Override public long size() throws IOException { return delegate.size(); }
        @Override public SeekableByteChannel truncate(long size) throws IOException {
            delegate.truncate(size);
            return this;
        }
        @Override public boolean isOpen() { return delegate.isOpen(); }
        @Override public void close() throws IOException { delegate.close(); }
    }

    /** Exercises MPQE v1/v2 opening, credential validation, and independent cloning. */
    @Test
    void opensMpqeFixturesAndClones() throws Exception {
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        Path root = Path.of(System.getProperty("libmpq.sourceDir", "."), "tests", "fixtures");

        try (Archive v1 = Archive.openMpqe(root.resolve("mpq-v1-features.mpqe"), code);
             Archive v2 = Archive.openMpqe(root.resolve("mpq-v2-features.mpqe"), code, -1);
             Archive clone = v1.cloneArchive()) {
            assertEquals(1, v1.version());
            assertEquals(2, v2.version());
            assertArrayEquals(v1.readFile(v1.fileNumber("overview.txt")),
                              clone.readFile(clone.fileNumber("overview.txt")));
        }
        LibmpqException error = assertThrows(LibmpqException.class,
            () -> Archive.openMpqe(root.resolve("mpq-v1-features.mpqe"),
                                   java.util.Arrays.copyOf(code, code.length - 1)));
        assertEquals(Mpq.ERROR_DECRYPT, error.code());
    }

    /** Creates MPQE output, replaces an existing target, and reads it back. */
    @Test
    void createsMpqeArchive(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("created.mpqe");
        byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
        byte[] payload = "Java MPQE writer regression\n".getBytes(StandardCharsets.UTF_8);
        Files.write(path, "previous destination".getBytes(StandardCharsets.UTF_8));
        ArchiveCreateOptions options = new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_2,
            8, 4096, 0, Mpq.ATTRIBUTE_CRC32);
        try (Archive archive = Archive.createMpqe(path, code, options)) {
            archive.add("payload.txt", payload, FileOptions.raw());
        }
        try (Archive archive = Archive.openMpqe(path, code, 0)) {
            assertEquals(2, archive.version());
            assertEquals(Mpq.ATTRIBUTE_CRC32, archive.attributes().orElseThrow());
            assertEquals(0, archive.verify(archive.fileNumber("payload.txt")));
            assertArrayEquals(payload, archive.readFile(archive.fileNumber("payload.txt")));
        }
        LibmpqException error = assertThrows(LibmpqException.class,
            () -> Archive.createMpqe(path, java.util.Arrays.copyOf(code, code.length - 1),
                                     ArchiveCreateOptions.v1()));
        assertEquals(Mpq.ERROR_DECRYPT, error.code());
    }

    /** Exercises v2 creation, compression, path addition, cloning, and blocks. */
    @Test
    void createsReadsAndClonesArchive(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("created.mpq");
        Path source = directory.resolve("source.txt");
        byte[] payload = "java binding payload".getBytes(StandardCharsets.UTF_8);
        byte[] repetitive = new byte[12000];
        java.util.Arrays.fill(repetitive, (byte) 'J');
        Files.write(source, "path payload".getBytes(StandardCharsets.UTF_8));
        try (Archive archive = Archive.create(path, ArchiveCreateOptions.v2())) {
            archive.add("payload.txt", payload, FileOptions.raw());
            archive.add("compressed.txt", repetitive,
                        new FileOptions(Mpq.FILE_FLAG_COMPRESS | Mpq.FILE_FLAG_SECTOR_CRC,
                            Mpq.COMPRESSION_ZLIB, Mpq.COMPRESSION_ZLIB, 0, 0));
            archive.add("lzma.txt", repetitive,
                        FileOptions.compressed(Mpq.COMPRESSION_LZMA, Mpq.COMPRESSION_LZMA));
            archive.addPath("source.txt", source, FileOptions.raw());
        }
        try (Archive archive = Archive.open(path); Archive clone = archive.cloneArchive()) {
            int number = archive.fileNumber("payload.txt");
            assertArrayEquals(payload, archive.readFile(number));
            assertArrayEquals(payload, clone.readFile(clone.fileNumber("payload.txt")));
            ArchiveMetadata metadata = archive.metadata();
            assertEquals(2, metadata.version());
            FileMetadata fileMetadata = archive.fileMetadata(number);
            assertEquals(payload.length, fileMetadata.unpackedSize());
            assertArrayEquals(payload, archive.readBlock(number, 0));
            assertArrayEquals(repetitive, archive.readFile(archive.fileNumber("compressed.txt")));
            assertEquals(0, archive.verify(archive.fileNumber("compressed.txt"), Mpq.VERIFY_SECTOR_CRC));
            assertArrayEquals(repetitive, archive.readFile(archive.fileNumber("lzma.txt")));
            assertArrayEquals("path payload".getBytes(StandardCharsets.UTF_8),
                              archive.readFile(archive.fileNumber("source.txt")));
        }
    }

    @Test
    void readBlockReturnsActualDecodedLength(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("blocks.mpq");
        byte[] single = new byte[4000];
        Arrays.fill(single, (byte) 'J');
        byte[] sectors = "encrypted sector".repeat(40).getBytes(StandardCharsets.US_ASCII);
        FileOptions compressedSingle = new FileOptions(Mpq.FILE_FLAG_SINGLE | Mpq.FILE_FLAG_COMPRESS,
            Mpq.COMPRESSION_ZLIB, Mpq.COMPRESSION_ZLIB, 0, 0);
        FileOptions encryptedSectors = new FileOptions(Mpq.FILE_FLAG_COMPRESS | Mpq.FILE_FLAG_ENCRYPTED,
            Mpq.COMPRESSION_ZLIB, Mpq.COMPRESSION_ZLIB, 0, 0);
        try (Archive writer = Archive.create(path,
                new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_1, 16, 512, Mpq.ARCHIVE_CREATE_LISTFILE))) {
            writer.add("single.bin", single, compressedSingle);
            writer.add("sectors.bin", sectors, encryptedSectors);
            writer.add("empty.bin", new byte[0], new FileOptions(Mpq.FILE_FLAG_SINGLE, 0, 0, 0, 0));
        }

        int offset;
        int packedSize;
        try (Archive archive = Archive.open(path); Arena arena = Arena.ofConfined()) {
            int number = archive.fileNumber("single.bin");
            assertEquals(4000, archive.blockSizeUnpacked(number, 0));
            assertEquals(4000, archive.blockSize(number, 0));
            assertEquals(Mpq.COMPRESSION_ZLIB, archive.blockCompression(number, 0));
            assertArrayEquals(single, archive.readBlock(number, 0));
            MemorySegment destination = arena.allocate(single.length);
            assertEquals(single.length, archive.readBlock(number, 0, destination));
            assertArrayEquals(single, destination.toArray(ValueLayout.JAVA_BYTE));
            int singleNumber = number;
            assertEquals(Mpq.ERROR_SIZE, assertThrows(LibmpqException.class,
                    () -> archive.readBlock(singleNumber, 0, destination.asSlice(0, 3999))).code());
            assertThrows(IllegalArgumentException.class,
                    () -> archive.readBlock(singleNumber, 0, destination.asReadOnly()));
            offset = Math.toIntExact(archive.offset() + archive.fileOffset(number));
            packedSize = Math.toIntExact(archive.blockSizePacked(number, 0));

            number = archive.fileNumber("sectors.bin");
            assertEquals(Mpq.COMPRESSION_ZLIB, archive.blockCompression(number, 0));
            assertEquals(512, archive.blockSizeUnpacked(number, 0));
            assertEquals(sectors.length - 512, archive.blockSizeUnpacked(number, 1));
            assertArrayEquals(Arrays.copyOfRange(sectors, 0, 512), archive.readBlock(number, 0));
            assertArrayEquals(Arrays.copyOfRange(sectors, 512, sectors.length), archive.readBlock(number, 1));

            assertEquals(512, archive.readBlock(number, 0, destination));
            assertArrayEquals(Arrays.copyOfRange(sectors, 0, 512),
                    destination.asSlice(0, 512).toArray(ValueLayout.JAVA_BYTE));
            assertEquals(sectors.length - 512, archive.readBlock(number, 1, destination));
            assertArrayEquals(Arrays.copyOfRange(sectors, 512, sectors.length),
                    destination.asSlice(0, sectors.length - 512).toArray(ValueLayout.JAVA_BYTE));

            int empty = archive.fileNumber("empty.bin");
            assertEquals(1, archive.fileBlocks(empty));
            assertEquals(0, archive.blockSizeUnpacked(empty, 0));
            assertArrayEquals(new byte[0], archive.readBlock(empty, 0));
            assertEquals(0, archive.readBlock(empty, 0, MemorySegment.NULL));
            assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                    () -> archive.readBlock(empty, 1, MemorySegment.NULL)).code());
            assertEquals(Mpq.ERROR_EXIST,
                assertThrows(LibmpqException.class, () -> archive.readBlock(empty, 1)).code());
            assertEquals(Mpq.ERROR_EXIST,
                assertThrows(LibmpqException.class, () -> archive.blockSizeUnpacked(empty, 1)).code());
            assertEquals(Mpq.ERROR_EXIST,
                assertThrows(LibmpqException.class, () -> archive.blockSize(empty, 1)).code());

            archive.close();
            assertEquals(Mpq.ERROR_NOT_INITIALIZED,
                assertThrows(LibmpqException.class, () -> archive.blockSizeUnpacked(empty, 0)).code());
            assertEquals(Mpq.ERROR_NOT_INITIALIZED,
                assertThrows(LibmpqException.class, () -> archive.blockSize(empty, 0)).code());
        }

        byte[] wire = Files.readAllBytes(path);
        byte[] shortPayload = "short block".getBytes(StandardCharsets.US_ASCII);
        assertEquals(11, shortPayload.length);
        for (byte[] payload : List.of(shortPayload, new byte[0])) {
            // Replace the zlib stream without changing the SINGLE member's table sizes.
            byte[] packed = new byte[packedSize];
            packed[0] = Mpq.COMPRESSION_ZLIB;
            Deflater deflater = new Deflater();
            try {
                deflater.setInput(payload);
                deflater.finish();
                deflater.deflate(packed, 1, packedSize - 1);
                assertTrue(deflater.finished());
            } finally {
                deflater.end();
            }
            System.arraycopy(packed, 0, wire, offset, packedSize);
            Files.write(path, wire);
            try (Archive archive = Archive.open(path); Arena arena = Arena.ofConfined()) {
                int number = archive.fileNumber("single.bin");
                assertEquals(4000, archive.blockSizeUnpacked(number, 0));
                MemorySegment output = arena.allocate(4000);
                MemorySegment transferred = arena.allocate(ValueLayout.JAVA_LONG);
                assertEquals(0, LibmpqNative.blockRead(archive.nativeHandle(), number, 0,
                                                       output, 4000, transferred));
                assertEquals(payload.length, LibmpqNative.getLong(transferred));
                assertArrayEquals(payload, archive.readBlock(number, 0));
                output.fill((byte) 85);
                assertEquals(payload.length, archive.readBlock(number, 0, output));
                assertArrayEquals(payload, output.asSlice(0, payload.length).toArray(ValueLayout.JAVA_BYTE));
                assertEquals((byte) 85, output.get(ValueLayout.JAVA_BYTE, payload.length));
            }
        }

        // Keep the compression tag but replace the zlib header with invalid bytes.
        Arrays.fill(wire, offset + 1, offset + packedSize, (byte) 0);
        Files.write(path, wire);
        try (Archive archive = Archive.open(path)) {
            int number = archive.fileNumber("single.bin");
            assertEquals(Mpq.ERROR_UNPACK,
                assertThrows(LibmpqException.class, () -> archive.readBlock(number, 0)).code());
        }
    }

    /** Extended-table creation shares metadata, stream and MPQE paths. */
    @Test
    void createsExtendedArchives(@TempDir Path directory) throws Exception {
        for (int version : new int[] {Mpq.ARCHIVE_VERSION_3, Mpq.ARCHIVE_VERSION_4}) {
            byte[] payload = new byte[12000];
            java.util.Arrays.fill(payload, (byte) 'V');
            byte[] code = "LIBMPQ-MPQE-TEST-AUTH-CODE-00001".getBytes(StandardCharsets.US_ASCII);
            ArchiveCreateOptions options = new ArchiveCreateOptions(version,
                8, 512, Mpq.ARCHIVE_CREATE_LISTFILE, Mpq.ATTRIBUTE_CRC32 | Mpq.ATTRIBUTE_FILETIME);
            for (boolean encrypted : new boolean[] {false, true}) {
                Path path = directory.resolve(encrypted ? "v3.mpqe" : "v3.mpq");
                try (Archive archive = encrypted ? Archive.createMpqe(path, code, options)
                                                 : Archive.create(path, options)) {
                    archive.add("payload", payload, FileOptions.compressed(Mpq.COMPRESSION_ZLIB, Mpq.COMPRESSION_ZLIB));
                    try (MpqFileWriter writer = archive.begin("stamp", 3, FileOptions.raw())) {
                        writer.timestamp(123456789L);
                        writer.write(new byte[] {1, 2, 3});
                    }
                }
                try (Archive archive = encrypted ? Archive.openMpqe(path, code, 0) : Archive.open(path, 0)) {
                    assertEquals(version + 1, archive.version());
                    assertArrayEquals(payload, archive.readFile(archive.fileNumber("payload")));
                    assertEquals(0, archive.verify(archive.fileNumber("payload")));
                }
                Path source = directory.resolve("v3-add-source");
                Files.write(source, new byte[] {4, 5, 6});
                try (MpqUpdate update = encrypted ? MpqUpdate.beginMpqe(path, code) : MpqUpdate.begin(path)) {
                    update.addData("added", new byte[] {7, 8}, null);
                    assertEquals(Mpq.ERROR_EXIST, assertThrows(LibmpqException.class,
                        () -> update.addData("ADDED", new byte[] {9}, null)).code());
                    update.addPath("from-path", source, null);
                    update.remove("added");
                    update.addData("added", new byte[] {9}, null);
                    update.replaceData("from-path", new byte[] {6, 5, 4}, null);
                    update.rename("payload", "renamed");
                    update.commit();
                }
                try (Archive archive = encrypted ? Archive.openMpqe(path, code, 0) : Archive.open(path, 0)) {
                    assertEquals(version + 1, archive.version());
                    assertArrayEquals(payload, archive.readFile(archive.fileNumber("renamed")));
                    assertArrayEquals(new byte[] {9}, archive.readFile(archive.fileNumber("added")));
                    assertArrayEquals(new byte[] {6, 5, 4}, archive.readFile(archive.fileNumber("from-path")));
                }
                byte[] original = Files.readAllBytes(path);
                try (MpqUpdate update = encrypted ? MpqUpdate.beginMpqe(path, code) : MpqUpdate.begin(path)) {
                    update.remove("added");
                    update.abort();
                }
                assertArrayEquals(original, Files.readAllBytes(path));
                if (!encrypted) {
                    for (boolean wrapped : new boolean[] {false, true}) {
                        Path output = directory.resolve(wrapped ? "patch.mpqe" : "patch.mpq");
                        try (MpqPatch patch = wrapped ? MpqPatch.beginMpqe(path, output, code)
                                                      : MpqPatch.begin(path, output)) {
                            patch.replaceData("renamed", new byte[] {1, 2, 3});
                            patch.remove("added");
                            patch.finish();
                        }
                        try (Archive patch = wrapped ? Archive.openMpqe(output, code, 0)
                                                     : Archive.open(output, 0)) {
                            assertEquals(version + 1, patch.version());
                            int number = patch.fileNumber("renamed");
                            assertEquals("PTCH", new String(patch.readPatchPayload(number, "renamed"),
                                0, 4, StandardCharsets.US_ASCII));
                            assertEquals(0, patch.verify(number, Mpq.VERIFY_RAW_MD5));
                        }
                    }
                }
            }
        }
    }

    /** Exercises streaming finalization and missing-file error propagation. */
    @Test
    void streamsAndRejectsMissingFile(@TempDir Path directory) throws Exception {
        Path path = directory.resolve("stream.mpq");
        byte[] payload = "streamed".getBytes(StandardCharsets.UTF_8);
        ArchiveCreateOptions options = new ArchiveCreateOptions(Mpq.ARCHIVE_VERSION_1,
            8, 4096, 0, Mpq.ATTRIBUTE_CRC32 |
            Mpq.ATTRIBUTE_FILETIME | Mpq.ATTRIBUTE_MD5);
        try (Archive archive = Archive.create(path, options)) {
            try (MpqFileWriter writer = archive.begin("stream.txt", payload.length, FileOptions.raw())) {
                writer.timestamp(0xfedcba9876543210L);
                writer.write(payload);
            }
        }
        try (Archive archive = Archive.open(path)) {
            FileAttributes attributes = archive.attributes(archive.fileNumber("stream.txt"));
            assertEquals(7, attributes.flags());
            assertEquals(0xfedcba9876543210L, attributes.filetime());
            assertArrayEquals(java.security.MessageDigest.getInstance("MD5").digest(payload), attributes.md5());
            assertEquals(Mpq.ERROR_EXIST,
                         org.junit.jupiter.api.Assertions.assertThrows(
                             LibmpqException.class, () -> archive.fileNumber("missing"))
                             .code());
        }
    }
}
