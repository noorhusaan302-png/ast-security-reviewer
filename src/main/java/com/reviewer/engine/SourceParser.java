package com.reviewer.engine;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseProblemException;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Each operation has isolated parser state and a bounded source input. */
public final class SourceParser {
    private SourceParser() {}

    private static JavaParser parser(String configured) {
        var level = ParserConfiguration.LanguageLevel.valueOf(configured);
        return new JavaParser(new ParserConfiguration().setLanguageLevel(level).setPreprocessUnicodeEscapes(true));
    }

    public static int maxSourceBytes() {
        int limit = Integer.getInteger("reviewer.maxSourceBytes", 4 * 1024 * 1024);
        if (limit < 1 || limit > 32 * 1024 * 1024) throw new IllegalArgumentException("Invalid reviewer.maxSourceBytes");
        return limit;
    }

    public static CompilationUnit parse(String source) {
        if (source.length() > maxSourceBytes() || source.getBytes(StandardCharsets.UTF_8).length > maxSourceBytes())
            throw new IllegalArgumentException("Source exceeds configured byte limit");
        String configured = System.getProperty("reviewer.java.level");
        var result = parser(configured == null ? "JAVA_21" : configured).parse(source);
        if (configured == null && !result.isSuccessful()) {
            var messages = result.getProblems().stream().map(problem -> problem.getMessage()).toList();
            if (messages.stream().anyMatch(message -> message.contains("Flexible constructor bodies"))) {
                result = parser("JAVA_25").parse(source);
            } else if (messages.stream().anyMatch(message -> message.contains("'_' is a reserved keyword"))) {
                result = parser("JAVA_22").parse(source);
            }
        }
        if (!result.isSuccessful()) throw new ParseProblemException(result.getProblems());
        return result.getResult().orElseThrow();
    }

    public static CompilationUnit parse(Path file) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Expected a regular source file");
        int limit = maxSourceBytes();
        try (var input = Files.newInputStream(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(limit + 1);
            if (bytes.length > limit) throw new IOException("Source exceeds configured byte limit");
            var unit = parse(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString());
            unit.setStorage(file);
            return unit;
        }
    }
}
