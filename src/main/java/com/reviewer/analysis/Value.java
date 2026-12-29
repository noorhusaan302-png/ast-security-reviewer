package com.reviewer.analysis;

import java.util.Objects;

/**
 * An abstract runtime value.
 *
 * @param taint    how much untrusted data it may carry
 * @param constant the exact value when statically known, otherwise null
 * @param type     best known static type name, or null
 * @param ref      heap object identity, or 0
 * @param built    true when produced by combining text with a non-constant part
 */
record Value(Taint taint, Object constant, String type, int ref, boolean built) {

    /** Ordered by severity. CLEAN cannot carry injected syntax. */
    enum Taint {
        CLEAN, UNKNOWN, MAYBE, TAINTED;

        /** Both inputs contribute to the result, as in concatenation. */
        Taint combine(Taint other) { return compareTo(other) >= 0 ? this : other; }

        /** Only one of two paths happens, so taint on one side is possible rather than proven. */
        Taint join(Taint other) {
            if (this == other) return this;
            Taint worst = combine(other);
            return worst == TAINTED ? MAYBE : worst;
        }
    }

    static final Object NULL = new Object() { @Override public String toString() { return "null"; } };

    static final Value UNKNOWN = new Value(Taint.UNKNOWN, null, null, 0, false);
    static final Value CLEAN = new Value(Taint.CLEAN, null, null, 0, false);

    static Value constant(Object value) {
        return new Value(Taint.CLEAN, value, value instanceof String ? "String" : null, 0, false);
    }

    static Value of(Taint taint, String type) { return new Value(taint, null, type, 0, false); }

    Value withType(String name) { return new Value(taint, constant, name, ref, built); }

    Value withTaint(Taint level) { return new Value(level, level == Taint.CLEAN ? constant : null, type, ref, built); }

    Value join(Value other) {
        if (equals(other)) return this;
        return new Value(taint.join(other.taint), Objects.equals(constant, other.constant) ? constant : null,
            Objects.equals(type, other.type) ? type : type == null ? other.type : other.type == null ? type : null,
            ref == other.ref ? ref : 0, built || other.built);
    }
}
