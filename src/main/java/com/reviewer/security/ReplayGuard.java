package com.reviewer.security;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

/** Durable, bounded replay reservations on a local filesystem with advisory locks. */
@org.springframework.stereotype.Component
public final class ReplayGuard {
    private static final int MAX_ENTRIES = 10_000;
    private static final long RETENTION_MILLIS = Duration.ofMinutes(10).toMillis();
    private static final ReentrantLock JVM_LOCK = new ReentrantLock();
    private final Path directory;
    private final LongSupplier clock;

    @org.springframework.beans.factory.annotation.Autowired
    public ReplayGuard(@org.springframework.beans.factory.annotation.Value(
            "${reviewer.replay-dir:${REVIEWER_REPLAY_DIR:/var/lib/reviewer/replay}}") String directory) {
        this(Path.of(directory), System::currentTimeMillis);
    }

    /** True when reservations can currently be persisted. */
    public boolean isWritable() {
        try {
            Files.createDirectories(directory);
            return !Files.isSymbolicLink(directory) && Files.isWritable(directory);
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    /** Give back a reservation whose processing failed, so the sender can redeliver it. */
    public void release(String signature) throws IOException {
        if (signature == null || !signature.matches("sha256=[0-9a-f]{64}")) return;
        JVM_LOCK.lock();
        try (FileChannel lockChannel = FileChannel.open(directory.resolve(".lock"), StandardOpenOption.CREATE,
                StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
             FileLock ignored = lockChannel.lock()) {
            Files.deleteIfExists(directory.resolve(signature));
            try (FileChannel dir = FileChannel.open(directory, StandardOpenOption.READ)) { dir.force(true); }
        } finally {
            JVM_LOCK.unlock();
        }
    }

    ReplayGuard(Path directory, LongSupplier clock) {
        this.directory = directory;
        this.clock = clock;
    }

    /** A storage failure throws; callers must reject the request without processing it. */
    public boolean accept(String signature) throws IOException {
        if (signature == null || !signature.matches("sha256=[0-9a-f]{64}")) return false;
        JVM_LOCK.lock();
        try {
            Files.createDirectories(directory);
            if (Files.isSymbolicLink(directory)) throw new IOException("Replay directory must not be a symlink");
            Path lockPath = directory.resolve(".lock");
            try (FileChannel lockChannel = FileChannel.open(lockPath, StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
                 FileLock ignored = lockChannel.lock()) {
                long now = clock.getAsLong();
                int count = 0;
                try (DirectoryStream<Path> entries = Files.newDirectoryStream(directory, "sha256=*")) {
                    for (Path entry : entries) {
                        if (!Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid replay entry");
                        long created = Files.getLastModifiedTime(entry, LinkOption.NOFOLLOW_LINKS).toMillis();
                        if (now >= created && now - created >= RETENTION_MILLIS) Files.delete(entry);
                        else count++;
                    }
                }
                Path entry = directory.resolve(signature);
                if (Files.exists(entry, LinkOption.NOFOLLOW_LINKS) || count >= MAX_ENTRIES) return false;
                try (FileChannel file = FileChannel.open(entry, StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                    file.write(ByteBuffer.wrap("reserved\n".getBytes(StandardCharsets.US_ASCII)));
                    file.force(true);
                }
                // Persist directory updates, including any expired entries removed above.
                try (FileChannel dir = FileChannel.open(directory, StandardOpenOption.READ)) { dir.force(true); }
                return true;
            }
        } finally {
            JVM_LOCK.unlock();
        }
    }
}
