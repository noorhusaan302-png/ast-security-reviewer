package com.reviewer.taint;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * What the analysis knows about a value while it walks through a method.
 *
 * A Val records whether the value may hold user input (one bit per kind of sink, so a
 * sanitizer can clear one kind and leave the others), where that input came from, the
 * value itself when it is a compile-time constant, and, for lists, maps, arrays and string
 * builders, a small model of their contents so that "put it in a map and take another key
 * out" is followed correctly.
 */
final class Values {

    private Values() {}

    static final int SQL = 1, CMD = 2, PATH = 4, ALL = 7;

    /**
     * Two notes that travel with the taint bits. STRONG: the input was read from a request (not just
     * assumed because it is a method parameter). BUILT: it has been combined with other text.
     * A bare parameter handed on unchanged as a whole query is how JDBC wrappers work, not an
     * injection, so the SQL rule wants one of the two.
     */
    static final int BUILT = 8, STRONG = 16;

    private static final int MAX_DEPTH = 6;
    private static final int MAX_ITEMS = 48;

    static final class Val {
        final int taint;
        final String origin;          // where the user input entered, in plain words (null if not tainted)
        final List<String> trail;     // variables it passed through
        final Object constant;        // String, Long, Character or Boolean when the value is known
        final String note;            // how a constant was found, when that is worth saying
        final Obj obj;                // model of a collection, builder or request object

        Val(int taint, String origin, List<String> trail, Object constant, String note, Obj obj) {
            this.taint = (taint & ALL) == 0 ? 0 : taint;   // the notes mean nothing without a taint bit
            this.origin = origin;
            this.trail = trail;
            this.constant = constant;
            this.note = note;
            this.obj = obj;
        }

        static final Val UNKNOWN = new Val(0, null, List.of(), null, null, null);

        static Val constant(Object value) {
            return new Val(0, null, List.of(), value, null, null);
        }

        static Val tainted(int bits, String origin) {
            return new Val(bits, origin, List.of(), null, null, null);
        }

        static Val of(Obj obj) {
            return new Val(0, null, List.of(), null, null, obj);
        }

        boolean isTainted() {
            return taint != 0;
        }

        Val withObj(Obj newObj) {
            return newObj == obj ? this : new Val(taint, origin, trail, constant, note, newObj);
        }

        Val withNote(String newNote) {
            return new Val(taint, origin, trail, constant, newNote, obj);
        }

        /** The same value with some kinds of taint removed. */
        Val without(int bits) {
            int left = taint & ~bits;
            if ((left & ALL) == 0) left = 0;
            if (left == taint) return this;
            return new Val(left, left == 0 ? null : origin, left == 0 ? List.of() : trail, constant, note, obj);
        }

        /** Remembers that the value was stored in a variable, for the message. */
        Val via(String variable) {
            if (taint == 0) return this;
            if (!trail.isEmpty() && trail.get(trail.size() - 1).equals(variable)) return this;
            if (trail.size() >= 8) return this;
            List<String> longer = new ArrayList<>(trail);
            longer.add(variable);
            return new Val(taint, origin, List.copyOf(longer), constant, note, obj);
        }

        /** Taint of the value itself plus anything stored inside it. */
        int deepTaint() {
            return taint | (obj == null ? 0 : obj.taint(0));
        }

        /** A tainted value to describe in a message: this one, or one stored inside it. */
        Val firstTainted() {
            if (taint != 0) return this;
            return obj == null ? null : obj.firstTainted(0);
        }

        /** A plain value carrying everything this one and its contents may hold. */
        Val flattened() {
            if (obj == null) return this;
            Val inside = obj.firstTainted(0);
            int bits = deepTaint();
            if (bits == taint) return new Val(taint, origin, trail, null, null, null);
            Val from = taint != 0 ? this : inside;
            return new Val(bits, from == null ? null : from.origin, from == null ? List.of() : from.trail,
                    null, null, null);
        }

        void signature(StringBuilder sb, int depth) {
            sb.append(taint).append('/');
            if (constant != null) sb.append(constant.getClass().getSimpleName().charAt(0)).append(constant);
            if (obj != null) {
                sb.append('{');
                if (depth < MAX_DEPTH) obj.signature(sb, depth + 1);
                sb.append('}');
            }
        }
    }

    /** The two values a variable may have after an if/else, a loop or a try/catch, as one value. */
    static Val join(Val a, Val b, IdentityHashMap<Obj, Obj> memo) {
        if (a == b) return a;
        if (a == null) return b;
        if (b == null) return a;
        int bits = a.taint | b.taint;
        Val from = a.taint != 0 ? a : b;
        Object constant = Objects.equals(a.constant, b.constant) ? a.constant : null;
        String note = constant != null ? a.note : null;

        Obj obj;
        if (a.obj == null || b.obj == null) {
            obj = a.obj != null ? a.obj : b.obj;
        } else if (a.obj == b.obj) {
            obj = a.obj;
        } else if (memo.containsKey(a.obj)) {
            obj = memo.get(a.obj);
        } else if (a.obj.getClass() == b.obj.getClass()) {
            obj = a.obj.joinWith(b.obj, memo);
            memo.put(a.obj, obj);
        } else {
            // two different kinds of object: keep only what they may carry
            obj = null;
            int inside = a.obj.taint(0) | b.obj.taint(0);
            if ((inside & ~bits) != 0) {
                Val t = a.obj.firstTainted(0) != null ? a.obj.firstTainted(0) : b.obj.firstTainted(0);
                if (from.taint == 0 && t != null) from = t;
                bits |= inside;
            }
        }
        return new Val(bits, bits == 0 ? null : from.origin, bits == 0 ? List.of() : from.trail, constant, note, obj);
    }

    static Val joinAll(List<Val> values) {
        Val result = null;
        IdentityHashMap<Obj, Obj> memo = new IdentityHashMap<>();
        for (Val v : values) result = result == null ? v : join(result, v, memo);
        return result == null ? Val.UNKNOWN : result;
    }

    // ---------- modelled objects ----------

    abstract static class Obj {
        abstract Obj copy(IdentityHashMap<Obj, Obj> memo);
        abstract Obj joinWith(Obj other, IdentityHashMap<Obj, Obj> memo);
        abstract int taint(int depth);
        abstract Val firstTainted(int depth);
        /** Something tainted may have been written into this object by code the analysis cannot see. */
        abstract void smear(Val tainted);
        abstract void signature(StringBuilder sb, int depth);
    }

    static Val copy(Val v, IdentityHashMap<Obj, Obj> memo) {
        if (v == null || v.obj == null) return v;
        Obj existing = memo.get(v.obj);
        return v.withObj(existing != null ? existing : v.obj.copy(memo));
    }

    /** A list, set or array. Positions are tracked while every operation on it is understood. */
    static final class ListObj extends Obj {
        final List<Val> items = new ArrayList<>();
        boolean precise = true;
        Val rest;   // everything that may be inside once positions are no longer known

        void add(Val v) {
            if (precise && items.size() < MAX_ITEMS) items.add(v);
            else {
                blur();
                rest = join(rest, v.flattened(), new IdentityHashMap<>());
            }
        }

        /** Gives up on positions: from now on any element may be any of the stored values. */
        void blur() {
            if (!precise) return;
            precise = false;
            IdentityHashMap<Obj, Obj> memo = new IdentityHashMap<>();
            for (Val v : items) rest = join(rest, v.flattened(), memo);
            items.clear();
        }

        Val any() {
            if (precise) {
                List<Val> flat = new ArrayList<>();
                for (Val v : items) flat.add(v.flattened());
                return items.isEmpty() ? Val.UNKNOWN : joinAll(flat);
            }
            return rest == null ? Val.UNKNOWN : rest;
        }

        @Override Obj copy(IdentityHashMap<Obj, Obj> memo) {
            ListObj c = new ListObj();
            memo.put(this, c);
            c.precise = precise;
            c.rest = rest;
            for (Val v : items) c.items.add(Values.copy(v, memo));
            return c;
        }

        @Override Obj joinWith(Obj other, IdentityHashMap<Obj, Obj> memo) {
            ListObj o = (ListObj) other;
            ListObj r = new ListObj();
            if (precise && o.precise && items.size() == o.items.size()) {
                for (int i = 0; i < items.size(); i++) r.items.add(join(items.get(i), o.items.get(i), memo));
            } else {
                r.precise = false;
                r.rest = join(any(), o.any(), memo);
            }
            return r;
        }

        @Override int taint(int depth) {
            if (depth > MAX_DEPTH) return 0;
            int bits = rest == null ? 0 : rest.taint;
            for (Val v : items) bits |= v.taint | (v.obj == null ? 0 : v.obj.taint(depth + 1));
            return bits;
        }

        @Override Val firstTainted(int depth) {
            if (depth > MAX_DEPTH) return null;
            for (Val v : items) {
                if (v.taint != 0) return v;
                Val inner = v.obj == null ? null : v.obj.firstTainted(depth + 1);
                if (inner != null) return inner;
            }
            return rest != null && rest.taint != 0 ? rest : null;
        }

        @Override void smear(Val tainted) {
            blur();
            rest = join(rest, tainted.flattened(), new IdentityHashMap<>());
        }

        @Override void signature(StringBuilder sb, int depth) {
            sb.append(precise ? 'L' : 'l').append(items.size()).append(':');
            for (Val v : items) {
                v.signature(sb, depth);
                sb.append(',');
            }
            if (rest != null) rest.signature(sb, depth);
        }
    }

    /** A map. Values stored under constant keys are kept apart, everything else is pooled. */
    static final class MapObj extends Obj {
        final Map<String, Val> entries = new LinkedHashMap<>();
        Val rest;   // values stored under keys that are not constants

        void put(Object key, Val v) {
            if (key instanceof String s && entries.size() < MAX_ITEMS) entries.put(s, v);
            else rest = join(rest, v.flattened(), new IdentityHashMap<>());
        }

        Val get(Object key) {
            if (key instanceof String s) {
                Val exact = entries.get(s);
                if (exact != null) return rest == null ? exact : join(exact, rest, new IdentityHashMap<>());
                return rest == null ? Val.UNKNOWN : rest;
            }
            return any();
        }

        Val any() {
            List<Val> all = new ArrayList<>();
            for (Val v : entries.values()) all.add(v.flattened());
            if (rest != null) all.add(rest);
            return all.isEmpty() ? Val.UNKNOWN : joinAll(all);
        }

        @Override Obj copy(IdentityHashMap<Obj, Obj> memo) {
            MapObj c = new MapObj();
            memo.put(this, c);
            c.rest = rest;
            for (Map.Entry<String, Val> e : entries.entrySet()) c.entries.put(e.getKey(), Values.copy(e.getValue(), memo));
            return c;
        }

        @Override Obj joinWith(Obj other, IdentityHashMap<Obj, Obj> memo) {
            MapObj o = (MapObj) other;
            MapObj r = new MapObj();
            r.rest = join(rest, o.rest, memo);
            for (Map.Entry<String, Val> e : entries.entrySet()) {
                Val theirs = o.entries.get(e.getKey());
                r.entries.put(e.getKey(), join(e.getValue(), theirs == null ? Val.UNKNOWN : theirs, memo));
            }
            for (Map.Entry<String, Val> e : o.entries.entrySet()) {
                if (!entries.containsKey(e.getKey())) r.entries.put(e.getKey(), join(e.getValue(), Val.UNKNOWN, memo));
            }
            return r;
        }

        @Override int taint(int depth) {
            if (depth > MAX_DEPTH) return 0;
            int bits = rest == null ? 0 : rest.taint;
            for (Val v : entries.values()) bits |= v.taint | (v.obj == null ? 0 : v.obj.taint(depth + 1));
            return bits;
        }

        @Override Val firstTainted(int depth) {
            if (depth > MAX_DEPTH) return null;
            for (Val v : entries.values()) {
                if (v.taint != 0) return v;
                Val inner = v.obj == null ? null : v.obj.firstTainted(depth + 1);
                if (inner != null) return inner;
            }
            return rest != null && rest.taint != 0 ? rest : null;
        }

        @Override void smear(Val tainted) {
            rest = join(rest, tainted.flattened(), new IdentityHashMap<>());
        }

        @Override void signature(StringBuilder sb, int depth) {
            sb.append('M');
            for (Map.Entry<String, Val> e : new TreeMap<>(entries).entrySet()) {
                sb.append(e.getKey()).append('=');
                e.getValue().signature(sb, depth);
                sb.append(',');
            }
            if (rest != null) rest.signature(sb, depth);
        }
    }

    /** A StringBuilder or StringBuffer: one value that everything appended is folded into. */
    static final class BuilderObj extends Obj {
        Val content;

        BuilderObj(Val content) {
            this.content = content;
        }

        @Override Obj copy(IdentityHashMap<Obj, Obj> memo) {
            BuilderObj c = new BuilderObj(content);
            memo.put(this, c);
            return c;
        }

        @Override Obj joinWith(Obj other, IdentityHashMap<Obj, Obj> memo) {
            return new BuilderObj(join(content, ((BuilderObj) other).content, memo));
        }

        @Override int taint(int depth) {
            return content.taint;
        }

        @Override Val firstTainted(int depth) {
            return content.taint != 0 ? content : null;
        }

        @Override void smear(Val tainted) {
            Val joined = join(content, tainted.flattened(), new IdentityHashMap<>());
            content = new Val(joined.taint, joined.origin, joined.trail, null, null, null);
        }

        @Override void signature(StringBuilder sb, int depth) {
            sb.append('B');
            content.signature(sb, depth);
        }
    }

    /**
     * An HTTP request, or an object built around one (wrapper = true). Reading a parameter,
     * header, cookie and so on from it yields user input.
     */
    static final class RequestObj extends Obj {
        final boolean wrapper;
        final String typeName;

        RequestObj(boolean wrapper, String typeName) {
            this.wrapper = wrapper;
            this.typeName = typeName;
        }

        @Override Obj copy(IdentityHashMap<Obj, Obj> memo) {
            return this;
        }

        @Override Obj joinWith(Obj other, IdentityHashMap<Obj, Obj> memo) {
            return this;
        }

        @Override int taint(int depth) {
            return 0;
        }

        @Override Val firstTainted(int depth) {
            return null;
        }

        @Override void smear(Val tainted) {
            // nothing to track
        }

        @Override void signature(StringBuilder sb, int depth) {
            sb.append('R');
        }
    }
}
