package com.reviewer.analysis;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/** Variables and heap at one program point. Heap objects are immutable, so copies are shallow. */
final class State {
    enum Kind { LIST, ARRAY, MAP, BUILDER, INSTANCE, ITERATOR }

    /**
     * @param items   ordered elements of a list or array
     * @param entries map entries or instance fields
     * @param rest    join of everything whose position or key is not known
     * @param exact   items and entries describe the whole object
     */
    record Obj(Kind kind, List<Value> items, Map<Object, Value> entries, Value rest, boolean exact, String type) {
        static Obj of(Kind kind, String type) {
            return new Obj(kind, List.of(), Map.of(), null, true, type);
        }
        Obj withItems(List<Value> next) { return new Obj(kind, List.copyOf(next), entries, rest, exact, type); }
        Obj with(Object key, Value value) {
            var next = new HashMap<>(entries);
            next.put(key, value);
            return new Obj(kind, items, next, rest, exact, type);
        }
        /** Positions are no longer known: fold everything into the summary value. */
        Obj smash(Value extra) {
            Value summary = summary();
            if (extra != null) summary = summary == null ? extra : mix(summary, extra);
            return new Obj(kind, List.of(), Map.of(), summary, false, type);
        }
        Value summary() {
            Value result = rest;
            for (Value item : items) result = result == null ? item : mix(result, item);
            for (Value item : entries.values()) result = result == null ? item : mix(result, item);
            return result;
        }
        private static Value mix(Value a, Value b) {
            Value joined = a.join(b);
            // Membership is not a choice between paths: a tainted element stays proven tainted.
            return joined.withTaint(a.taint().combine(b.taint()));
        }
    }

    final Map<String, Value> vars;
    final Map<Integer, Obj> heap;

    State() { this(new HashMap<>(), new HashMap<>()); }
    private State(Map<String, Value> vars, Map<Integer, Obj> heap) { this.vars = vars; this.heap = heap; }

    State copy() { return new State(new HashMap<>(vars), new HashMap<>(heap)); }

    /**
     * Merge two control-flow paths. With {@code proven} false, taint present on only one side is
     * downgraded to possible; loops and exception paths keep the stronger level.
     */
    static State merge(State a, State b, boolean branch) {
        if (a == null) return b;
        if (b == null) return a;
        var vars = new HashMap<String, Value>();
        var names = new HashSet<>(a.vars.keySet());
        names.addAll(b.vars.keySet());
        for (String name : names) {
            Value left = a.vars.get(name), right = b.vars.get(name);
            vars.put(name, left == null ? right : right == null ? left : merge(left, right, branch));
        }
        var heap = new HashMap<>(a.heap);
        b.heap.forEach((id, right) -> heap.merge(id, right, (left, other) -> merge(left, other, branch)));
        return new State(vars, heap);
    }

    private static Value merge(Value a, Value b, boolean branch) {
        Value joined = a.join(b);
        return branch ? joined : joined.withTaint(a.taint().combine(b.taint()));
    }

    private static Obj merge(Obj a, Obj b, boolean branch) {
        if (a.equals(b)) return a;
        if (a.exact() && b.exact() && a.items().size() == b.items().size()
                && a.entries().keySet().equals(b.entries().keySet())) {
            var items = new ArrayList<Value>();
            for (int i = 0; i < a.items().size(); i++) items.add(merge(a.items().get(i), b.items().get(i), branch));
            var entries = new HashMap<Object, Value>();
            a.entries().forEach((key, value) -> entries.put(key, merge(value, b.entries().get(key), branch)));
            Value rest = a.rest() == null ? b.rest() : b.rest() == null ? a.rest() : merge(a.rest(), b.rest(), branch);
            return new Obj(a.kind(), items, entries, rest, true, a.type());
        }
        if (a.kind() == Kind.INSTANCE) {
            var entries = new HashMap<>(a.entries());
            b.entries().forEach((key, value) -> entries.merge(key, value, (x, y) -> merge(x, y, branch)));
            return new Obj(a.kind(), a.items(), entries, a.rest(), false, a.type());
        }
        return a.smash(b.summary());
    }
}
