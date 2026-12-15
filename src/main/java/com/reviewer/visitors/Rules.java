package com.reviewer.visitors;

import com.github.javaparser.ast.CompilationUnit;
import com.reviewer.model.Finding;
import com.reviewer.taint.TaintAnalyzer;
import com.reviewer.taint.TaintConfig;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Runs every rule on one parsed file. The command line scanner, the webhook service and the
 * evaluation all go through here, so they always agree on what is reported.
 *
 * Rule names:
 *   SQL_INJECTION_RISK, COMMAND_INJECTION, PATH_TRAVERSAL, WEAK_CRYPTO   data-flow rules (TaintAnalyzer)
 *   HARDCODED_SECRET                                                     HardcodedSecretVisitor
 *   WEAK_HASH, WEAK_RANDOM                                               optional, off by default
 */
public final class Rules {

    private Rules() {}

    public static final String SQL = TaintConfig.SQL;
    public static final String SECRET = "HARDCODED_SECRET";
    public static final String COMMAND = TaintConfig.COMMAND;
    public static final String PATH = TaintConfig.PATH;
    public static final String CRYPTO = TaintConfig.CRYPTO;
    public static final String HASH = TaintConfig.HASH;
    public static final String RANDOM = TaintConfig.RANDOM;

    /** Rules that run unless asked otherwise, in the order they are listed in reports. */
    public static final List<String> DEFAULT = List.of(SQL, SECRET, COMMAND, PATH, CRYPTO);

    /** Extra rules that are only run on request (--all-rules). */
    public static final List<String> OPTIONAL = List.of(HASH, RANDOM);

    /**
     * @param legacySql        use the older SQL rule (any non-constant string passed to execute,
     *                         executeQuery or executeUpdate) instead of data-flow tracking
     * @param optionalRules    also run WEAK_HASH and WEAK_RANDOM
     * @param parameterSources rules for which a method parameter counts as user input when the method
     *                         shows no request object of its own (SQL_INJECTION_RISK by default)
     * @param properties       key/value pairs from the project's .properties files
     */
    public record Options(boolean legacySql, boolean optionalRules, Set<String> parameterSources,
                          Map<String, String> properties) {

        public static Options defaults() {
            return new Options(false, false, Set.of(SQL), Map.of());
        }

        public Options withLegacySql(boolean value) {
            return new Options(value, optionalRules, parameterSources, properties);
        }

        public Options withOptionalRules(boolean value) {
            return new Options(legacySql, value, parameterSources, properties);
        }

        public Options withParameterSources(Set<String> value) {
            return new Options(legacySql, optionalRules, Set.copyOf(value), properties);
        }

        public Options withProperties(Map<String, String> value) {
            return new Options(legacySql, optionalRules, parameterSources, Map.copyOf(value));
        }
    }

    /** What a scan of one file produced. skippedMethods counts methods a rule could not finish. */
    public record Outcome(List<Finding> findings, int skippedMethods) {}

    public static List<Finding> scan(CompilationUnit cu) {
        return scan(cu, Options.defaults()).findings();
    }

    /** Never throws: a rule that fails on a strange file is skipped and counted, the others still run. */
    public static Outcome scan(CompilationUnit cu, Options options) {
        List<Finding> findings = new ArrayList<>();
        int skipped = 0;

        Set<String> flowRules = new HashSet<>(TaintConfig.DEFAULT_RULES);
        if (options.optionalRules()) flowRules.addAll(TaintConfig.OPTIONAL_RULES);
        if (options.legacySql()) {
            flowRules.remove(SQL);
            try {
                List<Finding> sql = new ArrayList<>();
                cu.accept(new SqlInjectionVisitor(), sql);
                findings.addAll(sql);
            } catch (RuntimeException | StackOverflowError e) {
                skipped++;
            }
        }
        try {
            TaintAnalyzer.Result result = TaintAnalyzer.run(cu,
                    new TaintConfig(flowRules, options.parameterSources(), options.properties()));
            findings.addAll(result.findings());
            skipped += result.skippedMethods();
        } catch (RuntimeException | StackOverflowError e) {
            skipped++;
        }
        try {
            List<Finding> secrets = new ArrayList<>();
            cu.accept(new HardcodedSecretVisitor(), secrets);
            findings.addAll(secrets);
        } catch (RuntimeException | StackOverflowError e) {
            skipped++;
        }
        return new Outcome(findings, skipped);
    }

    /** One sentence telling a model what a good fix for the rule looks like. */
    public static String fixHint(String ruleName) {
        return switch (ruleName) {
            case SQL -> "Use a PreparedStatement with ? placeholders and bind the values.";
            case SECRET -> "Read the value from the environment or a secret store instead of the source code.";
            case COMMAND -> "Do not build the command from the input: use a fixed command with ProcessBuilder,"
                    + " pass the input as a single argument and check it against an allowlist.";
            case PATH -> "Resolve the name against the intended base folder, normalise it, and reject it"
                    + " if the result is outside that folder.";
            case CRYPTO -> "Use AES in GCM mode (\"AES/GCM/NoPadding\") with a random 12-byte IV.";
            case HASH -> "Use SHA-256 or stronger. For passwords use a password hash such as bcrypt or Argon2.";
            case RANDOM -> "Use java.security.SecureRandom.";
            default -> "";
        };
    }
}
