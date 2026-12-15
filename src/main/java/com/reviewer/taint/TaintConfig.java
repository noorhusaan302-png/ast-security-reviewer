package com.reviewer.taint;

import java.util.Map;
import java.util.Set;

/**
 * What the data-flow analysis should look for and what it may assume.
 *
 * @param rules            rule names to report (see TaintAnalyzer for the names)
 * @param parameterSources rules for which a method parameter counts as user input when the
 *                         method shows no other source (no request object, no annotated parameter).
 *                         By default only SQL injection, which is how the older SQL rule behaved.
 * @param properties       values from .properties files of the scanned project, used when an
 *                         algorithm name is read with getProperty("key", "default")
 */
public record TaintConfig(Set<String> rules, Set<String> parameterSources, Map<String, String> properties) {

    public static final String SQL = "SQL_INJECTION_RISK";
    public static final String COMMAND = "COMMAND_INJECTION";
    public static final String PATH = "PATH_TRAVERSAL";
    public static final String CRYPTO = "WEAK_CRYPTO";
    public static final String HASH = "WEAK_HASH";
    public static final String RANDOM = "WEAK_RANDOM";

    /** The rules that are on unless asked otherwise. */
    public static final Set<String> DEFAULT_RULES = Set.of(SQL, COMMAND, PATH, CRYPTO);

    /** Off by default: they fire on a lot of code that has nothing to do with security. */
    public static final Set<String> OPTIONAL_RULES = Set.of(HASH, RANDOM);

    public static TaintConfig defaults() {
        return new TaintConfig(DEFAULT_RULES, Set.of(SQL), Map.of());
    }
}
