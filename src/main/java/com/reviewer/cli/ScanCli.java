package com.reviewer.cli;

import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.reviewer.model.Finding;
import com.reviewer.visitors.Rules;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Scans a folder of Java source files with the AST rules and prints what it finds.
 * No LLM and no network are needed, so it can run in CI.
 *
 * Usage: ScanCli <path> [--include-tests] [--no-fail] [--github] [--all-rules] [--legacy-sql]
 *                       [--param-sources none|sql|all] [--no-properties]
 *   --include-tests  also scan files under src/test (skipped by default: test code is full of fake secrets)
 *   --no-fail        always exit 0, even when there are findings
 *   --github         print GitHub Actions annotations so findings show up on the pull request
 *   --all-rules      also run the optional rules WEAK_HASH and WEAK_RANDOM
 *   --legacy-sql     use the older SQL rule (no data-flow tracking), to compare the two
 *   --param-sources  for which rules a method parameter counts as user input when the method shows
 *                    no request object: none, sql (the default) or all
 *   --no-properties  do not read .properties files to find algorithm names loaded with getProperty
 *
 * Exit code: 0 = clean, 1 = findings, 2 = bad usage.
 */
public class ScanCli {

    /** One finding plus the file it came from. */
    public record FileFinding(Path file, Finding finding) {}

    /** What a scan produced: the findings, plus counts for the summary line. */
    public record ScanResult(List<FileFinding> findings, int filesScanned, int filesSkipped, int methodsSkipped) {
        public ScanResult(List<FileFinding> findings, int filesScanned, int filesSkipped) {
            this(findings, filesScanned, filesSkipped, 0);
        }
    }

    private static final String USAGE = "Usage: ScanCli <path> [--include-tests] [--no-fail] [--github] [--all-rules]"
            + " [--legacy-sql] [--param-sources none|sql|all] [--no-properties]";

    public static void main(String[] args) {
        if (args.length == 0 || args[0].startsWith("--")) {
            System.err.println(USAGE);
            System.exit(2);
        }
        Path root = Path.of(args[0]);
        List<String> flags = List.of(args).subList(1, args.length);
        Rules.Options options = options(flags);
        if (options == null) {
            System.err.println(USAGE);
            System.exit(2);
        }
        boolean includeTests = flags.contains("--include-tests");
        boolean noFail = flags.contains("--no-fail");
        boolean github = flags.contains("--github") || "true".equals(System.getenv("GITHUB_ACTIONS"));

        if (!Files.exists(root)) {
            System.err.println("Path not found: " + root);
            System.exit(2);
        }

        ScanResult result;
        try {
            result = scan(root, includeTests, options, !flags.contains("--no-properties"));
        } catch (IOException e) {
            System.err.println("Could not read " + root + ": " + e.getMessage());
            System.exit(2);
            return;
        }

        for (FileFinding ff : result.findings()) {
            Finding f = ff.finding();
            Path shown = relativize(root, ff.file());
            System.out.printf("%s:%d  [%s] %s%n    %s%n", shown, f.lineNumber(), f.ruleName(), f.message(),
                    firstLine(f.codeSnippet()));
            if (github) {
                // GitHub turns this line into an annotation on the file and line in the PR
                System.out.printf("::error file=%s,line=%d,title=%s::%s%n",
                        shown, f.lineNumber(), f.ruleName(), escape(f.message()));
            }
        }

        System.out.printf("%nScanned %d Java file(s), skipped %d that could not be parsed. %d finding(s).%n",
                result.filesScanned(), result.filesSkipped(), result.findings().size());
        if (result.methodsSkipped() > 0) {
            System.out.printf("%d method(s) were too unusual for a rule to analyse and were left out.%n",
                    result.methodsSkipped());
        }

        if (!result.findings().isEmpty() && !noFail) System.exit(1);
    }

    /** Reads the rule options from the command line flags. Null means the flags are not valid. */
    static Rules.Options options(List<String> flags) {
        Rules.Options options = Rules.Options.defaults()
                .withOptionalRules(flags.contains("--all-rules"))
                .withLegacySql(flags.contains("--legacy-sql"));
        int at = flags.indexOf("--param-sources");
        if (at >= 0) {
            String value = at + 1 < flags.size() ? flags.get(at + 1) : "";
            switch (value) {
                case "none" -> options = options.withParameterSources(Set.of());
                case "sql" -> options = options.withParameterSources(Set.of(Rules.SQL));
                case "all" -> options = options.withParameterSources(Set.of(Rules.SQL, Rules.COMMAND, Rules.PATH));
                default -> {
                    return null;
                }
            }
        }
        return options;
    }

    /** Scans one file or every .java file under a folder, with the default rules. */
    public static ScanResult scan(Path root, boolean includeTests) throws IOException {
        return scan(root, includeTests, Rules.Options.defaults(), true);
    }

    /**
     * @param readProperties also read the .properties files under the folder, so that an algorithm
     *                       name loaded with getProperty("key", "default") can be looked up
     */
    public static ScanResult scan(Path root, boolean includeTests, Rules.Options options, boolean readProperties)
            throws IOException {
        // Parse with the newest language level so modern syntax (records, switch patterns) is accepted
        StaticJavaParser.getParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.BLEEDING_EDGE);

        List<Path> files;
        List<Path> propertyFiles;
        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> all = walk.filter(Files::isRegularFile).sorted().toList();
            files = all.stream()
                    .filter(p -> p.toString().endsWith(".java"))
                    .filter(p -> includeTests || !isTestFile(root, p))
                    .toList();
            propertyFiles = all.stream().filter(p -> p.toString().endsWith(".properties")).toList();
        }
        if (readProperties && options.properties().isEmpty()) {
            options = options.withProperties(readProperties(root, propertyFiles));
        }

        List<FileFinding> all = new ArrayList<>();
        int scanned = 0, skipped = 0, methodsSkipped = 0;
        for (Path file : files) {
            CompilationUnit cu;
            try {
                cu = StaticJavaParser.parse(file);
            } catch (Exception | StackOverflowError e) {
                skipped++;            // not valid Java (templates, broken files): skip, don't crash
                continue;
            }
            scanned++;
            Rules.Outcome outcome = Rules.scan(cu, options);
            methodsSkipped += outcome.skippedMethods();
            for (Finding f : outcome.findings()) all.add(new FileFinding(file, f));
        }
        return new ScanResult(all, scanned, skipped, methodsSkipped);
    }

    /**
     * Key/value pairs from the project's .properties files. Build output folders are left out,
     * and a key that has different values in different files is dropped, since the scanner
     * cannot tell which file the program will load.
     */
    static Map<String, String> readProperties(Path root, List<Path> propertyFiles) {
        Map<String, String> values = new HashMap<>();
        Set<String> conflicting = new HashSet<>();
        for (Path file : propertyFiles) {
            String rel = relativize(root, file).toString().replace('\\', '/');
            if (rel.startsWith("target/") || rel.contains("/target/") || rel.startsWith("build/")
                    || rel.contains("/build/") || rel.contains("node_modules/") || rel.startsWith(".git/")) {
                continue;
            }
            Properties loaded = new Properties();
            try {
                if (Files.size(file) > 1_000_000) continue;
                try (Reader reader = Files.newBufferedReader(file, StandardCharsets.ISO_8859_1)) {
                    loaded.load(reader);
                }
            } catch (IOException | IllegalArgumentException e) {
                continue;   // unreadable or malformed: ignore it
            }
            for (String key : loaded.stringPropertyNames()) {
                String value = loaded.getProperty(key);
                String previous = values.putIfAbsent(key, value);
                if (previous != null && !previous.equals(value)) conflicting.add(key);
            }
        }
        values.keySet().removeAll(conflicting);
        return values;
    }

    private static boolean isTestFile(Path root, Path file) {
        String rel = relativize(root, file).toString().replace('\\', '/');
        return rel.contains("src/test/") || rel.startsWith("test/") || rel.contains("/test/");
    }

    private static Path relativize(Path root, Path file) {
        return Files.isDirectory(root) ? root.relativize(file) : file.getFileName();
    }

    private static String firstLine(String code) {
        String line = code.strip().lines().findFirst().orElse("");
        return line.length() > 160 ? line.substring(0, 157) + "..." : line;
    }

    /** GitHub annotation messages need %, CR and LF escaped. */
    private static String escape(String s) {
        return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A");
    }
}
