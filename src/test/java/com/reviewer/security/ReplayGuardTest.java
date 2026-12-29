package com.reviewer.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class ReplayGuardTest {
    private static final String SIG = "sha256=" + "a".repeat(64);

    @Test void survivesRestartAndExpires(@TempDir Path dir) throws IOException {
        var clock = new AtomicLong(System.currentTimeMillis());
        assertTrue(new ReplayGuard(dir, clock::get).accept(SIG));
        assertFalse(new ReplayGuard(dir, clock::get).accept(SIG));
        clock.addAndGet(Duration.ofMinutes(11).toMillis());
        assertTrue(new ReplayGuard(dir, clock::get).accept(SIG));
    }

    @Test void concurrentInstancesAcceptOnlyOnce(@TempDir Path dir) throws Exception {
        try (var pool = Executors.newFixedThreadPool(12)) {
            var calls = java.util.stream.IntStream.range(0, 32)
                .<java.util.concurrent.Callable<Boolean>>mapToObj(i -> () -> new ReplayGuard(dir, System::currentTimeMillis).accept(SIG)).toList();
            var results = pool.invokeAll(calls);
            int accepted = 0;
            for (var result : results) if (result.get()) accepted++;
            assertEquals(1, accepted);
        }
    }

    @Test void unavailableStorageFailsClosed(@TempDir Path dir) throws IOException {
        Path notDirectory = Files.writeString(dir.resolve("file"), "x");
        assertThrows(IOException.class, () -> new ReplayGuard(notDirectory, System::currentTimeMillis).accept(SIG));
        assertFalse(new ReplayGuard(dir, System::currentTimeMillis).accept("invalid"));
    }
}
