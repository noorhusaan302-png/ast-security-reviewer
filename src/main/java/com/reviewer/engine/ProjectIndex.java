package com.reviewer.engine;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.Iterator;
import java.util.Set;

/** A bounded source index. Ambiguous or unavailable names remain unresolved. */
public final class ProjectIndex {
    public record Diagnostic(Path file, String message) {}
    /** Every declaring file is kept, so a duplicated name can be resolved by location. */
    private final Map<String, List<Path>> types = new LinkedHashMap<>();
    /** Possible supertype name to the names of types that declare it. */
    private final Map<String, Set<String>> subtypeNames = new java.util.HashMap<>();
    private final List<Path> filesIndexed = new ArrayList<>();
    private record FileStamp(long size, java.nio.file.attribute.FileTime modified, Object key) {}
    private final Map<Path, FileStamp> stamps = new LinkedHashMap<>();
    private final Map<Path, CompilationUnit> recent = new LinkedHashMap<>(16, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<Path, CompilationUnit> entry) { return size() > 8; }
    };
    /** Units still referenced by a caller, so one file is never held twice. */
    private final Map<Path, java.lang.ref.WeakReference<CompilationUnit>> live = new java.util.HashMap<>();
    private final List<Diagnostic> diagnostics = new ArrayList<>();
    private final int maxFiles;
    private final long maxBytes;

    public ProjectIndex(int maxFiles) {
        this(maxFiles, 64L * 1024 * 1024);
    }

    public ProjectIndex(int maxFiles, long maxBytes) {
        if (maxFiles < 1 || maxFiles > 100_000) throw new IllegalArgumentException("Invalid project file limit");
        if (maxBytes < 1 || maxBytes > 1024L * 1024 * 1024) throw new IllegalArgumentException("Invalid project byte limit");
        this.maxFiles = maxFiles;
        this.maxBytes = maxBytes;
    }

    public void index(Path root) throws IOException {
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Expected a source directory");
        List<Path> files;
        try (Stream<Path> walk = Files.walk(root)) {
            files = walk.filter(p -> p.toString().endsWith(".java"))
                .filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)).limit((long) maxFiles + 1).sorted().toList();
        }
        if (files.size() > maxFiles) throw new IOException("Project exceeds configured file limit");
        long totalBytes = 0;
        for (Path file : files) {
            long size = Files.size(file);
            if (size > maxBytes - totalBytes) throw new IOException("Project exceeds configured byte limit");
            totalBytes += size;
        }
        for (Path file : files) {
            try {
                var before = stamp(file);
                CompilationUnit unit = SourceParser.parse(file);
                if (!before.equals(stamp(file))) throw new IOException("Source changed while indexing");
                filesIndexed.add(file);
                stamps.put(file, before);
                record(file, unit);
            } catch (IOException | RuntimeException e) {
                diagnostics.add(new Diagnostic(file, e.getClass().getSimpleName() + ": " + e.getMessage()));
            } catch (StackOverflowError e) {
                diagnostics.add(new Diagnostic(file, "StackOverflowError: source nesting too deep"));
            }
        }
    }

    private void record(Path file, CompilationUnit unit) {
        for (TypeDeclaration<?> type : unit.findAll(TypeDeclaration.class)) {
            var qualified = ((TypeDeclaration<?>) type).getFullyQualifiedName();
            if (qualified.isEmpty()) continue;   // local classes are not visible to other files
            String name = qualified.get();
            var declaring = types.computeIfAbsent(name, key -> new ArrayList<>(1));
            if (!declaring.isEmpty())
                diagnostics.add(new Diagnostic(file, "Ambiguous duplicate type: " + name));
            declaring.add(file);
            if (type instanceof ClassOrInterfaceDeclaration declaration) {
                var supers = new ArrayList<>(declaration.getExtendedTypes());
                supers.addAll(declaration.getImplementedTypes());
                for (var parent : supers) {
                    for (String candidate : candidateNames(unit, parent.getNameWithScope())) {
                        subtypeNames.computeIfAbsent(candidate, key -> new java.util.LinkedHashSet<>()).add(name);
                    }
                }
            }
        }
    }

    /** Fully qualified names a type reference could mean, using the file's package and imports. */
    private static List<String> candidateNames(CompilationUnit context, String name) {
        var explicit = context.getImports().stream().filter(i -> !i.isStatic() && !i.isAsterisk())
            .map(i -> i.getNameAsString()).filter(i -> i.endsWith("." + name)).distinct().toList();
        if (!explicit.isEmpty()) return explicit;
        var result = new ArrayList<String>();
        if (name.contains(".")) result.add(name);
        result.add(context.getPackageDeclaration().map(p -> p.getNameAsString() + ".").orElse("") + name);
        context.getImports().stream().filter(i -> !i.isStatic() && i.isAsterisk())
            .forEach(i -> result.add(i.getNameAsString() + "." + name));
        return result;
    }

    /** The only declaring file, or the one strictly closest to the referring file. */
    private Path choose(String name, CompilationUnit context) {
        var declaring = types.get(name);
        if (declaring == null) return null;
        if (declaring.size() == 1) return declaring.getFirst();
        var from = context == null ? null : context.getStorage().map(s -> s.getPath()).orElse(null);
        if (from == null) return null;
        Path best = null;
        int bestShared = -1;
        boolean tied = false;
        for (Path candidate : declaring) {
            int shared = 0;
            while (shared < Math.min(candidate.getNameCount(), from.getNameCount())
                    && candidate.getName(shared).equals(from.getName(shared))) shared++;
            if (shared > bestShared) { best = candidate; bestShared = shared; tied = false; }
            else if (shared == bestShared) tied = true;
        }
        return tied ? null : best;
    }

    private synchronized Optional<TypeDeclaration<?>> load(String name, CompilationUnit context) {
        Path file = choose(name, context);
        if (file == null) return Optional.empty();
        try {
            CompilationUnit unit = loadUnit(file);
            return Optional.ofNullable(declarations(unit).get(name));
        } catch (IOException | RuntimeException e) {
            diagnostics.add(new Diagnostic(file, "Resolution failed: " + e.getClass().getSimpleName()));
            return Optional.empty();
        }
    }

    private static final com.github.javaparser.ast.DataKey<Map<String, TypeDeclaration<?>>> DECLARATIONS =
        new com.github.javaparser.ast.DataKey<>() {};

    /** Declarations of one unit by qualified name, walked once and released with the unit. */
    private static Map<String, TypeDeclaration<?>> declarations(CompilationUnit unit) {
        if (unit.containsData(DECLARATIONS)) return unit.getData(DECLARATIONS);
        Map<String, TypeDeclaration<?>> byName = new java.util.HashMap<>();
        for (TypeDeclaration<?> type : unit.findAll(TypeDeclaration.class)) {
            ((TypeDeclaration<?>) type).getFullyQualifiedName().ifPresent(name -> byName.putIfAbsent(name, type));
        }
        unit.setData(DECLARATIONS, byName);
        return byName;
    }

    private synchronized CompilationUnit loadUnit(Path file) throws IOException {
        var expected = stamps.get(file);
        if (expected == null || !expected.equals(stamp(file))) throw new IOException("Source changed since indexing");
        var unit = recent.get(file);
        if (unit == null) {
            var reference = live.get(file);
            unit = reference == null ? null : reference.get();
            if (unit == null) {
                unit = SourceParser.parse(file);
                if (!expected.equals(stamp(file))) throw new IOException("Source changed while loading");
                live.put(file, new java.lang.ref.WeakReference<>(unit));
            }
            recent.put(file, unit);
        }
        return unit;
    }

    private static FileStamp stamp(Path file) throws IOException {
        var attributes = Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()) throw new IOException("Expected a regular source file");
        return new FileStamp(attributes.size(), attributes.lastModifiedTime(), attributes.fileKey());
    }

    public Optional<ClassOrInterfaceDeclaration> resolveType(CompilationUnit context, String name) {
        return resolveDeclaration(context, name).filter(t -> t instanceof ClassOrInterfaceDeclaration)
            .map(t -> (ClassOrInterfaceDeclaration) t);
    }

    /** Any top-level or nested type, following Java's import precedence. */
    public Optional<TypeDeclaration<?>> resolveDeclaration(CompilationUnit context, String name) {
        var explicit = context.getImports().stream().filter(i -> !i.isStatic() && !i.isAsterisk())
            .map(i -> i.getNameAsString()).filter(i -> i.endsWith("." + name)).distinct().toList();
        if (explicit.size() > 1) return Optional.empty();
        if (explicit.size() == 1) return load(explicit.getFirst(), context);
        if (name.contains(".") && types.containsKey(name)) return load(name, context);
        String local = context.getPackageDeclaration().map(p -> p.getNameAsString() + ".").orElse("") + name;
        if (types.containsKey(local)) return load(local, context);
        var candidates = context.getImports().stream().filter(i -> !i.isStatic() && i.isAsterisk())
            .map(i -> i.getNameAsString() + "." + name).filter(types::containsKey).distinct().toList();
        return candidates.size() == 1 ? load(candidates.getFirst(), context) : Optional.empty();
    }

    /** Project types that directly or indirectly extend or implement the given one, up to a limit. */
    public List<ClassOrInterfaceDeclaration> subtypes(ClassOrInterfaceDeclaration type, int limit) {
        String root = type.getFullyQualifiedName().orElse(type.getNameAsString());
        var found = new ArrayList<ClassOrInterfaceDeclaration>();
        var seen = new java.util.HashSet<String>(Set.of(root));
        var pending = new java.util.ArrayDeque<ClassOrInterfaceDeclaration>(List.of(type));
        while (!pending.isEmpty() && found.size() < limit) {
            var parent = pending.removeFirst();
            String parentName = parent.getFullyQualifiedName().orElse(parent.getNameAsString());
            for (String child : subtypeNames.getOrDefault(parentName, Set.of())) {
                if (found.size() >= limit || !seen.add(child)) continue;
                var loaded = load(child, type.findCompilationUnit().orElse(null))
                    .filter(t -> t instanceof ClassOrInterfaceDeclaration).map(t -> (ClassOrInterfaceDeclaration) t);
                if (loaded.isEmpty() || loaded.get().findCompilationUnit().isEmpty()) continue;
                var unit = loaded.get().findCompilationUnit().orElseThrow();
                var supers = new ArrayList<>(loaded.get().getExtendedTypes());
                supers.addAll(loaded.get().getImplementedTypes());
                // The name index is permissive; confirm the reference really means this parent.
                if (supers.stream().anyMatch(s -> resolveType(unit, s.getNameWithScope())
                        .map(r -> r.getFullyQualifiedName().equals(parent.getFullyQualifiedName())).orElse(false))) {
                    found.add(loaded.get());
                    pending.add(loaded.get());
                }
            }
        }
        return found;
    }

    /** The nearest superclass or default-method declarations of a method. */
    public List<MethodDeclaration> inheritedMethods(ClassOrInterfaceDeclaration type, String name, int arity) {
        var seen = new java.util.HashSet<String>();
        var pending = new java.util.ArrayDeque<ClassOrInterfaceDeclaration>(List.of(type));
        while (!pending.isEmpty() && seen.size() < 32) {
            var current = pending.removeFirst();
            var unit = current.findCompilationUnit();
            if (unit.isEmpty()) continue;
            var supers = new ArrayList<>(current.getExtendedTypes());
            supers.addAll(current.getImplementedTypes());
            for (var parent : supers) {
                var resolved = resolveType(unit.get(), parent.getNameWithScope());
                if (resolved.isEmpty() || !seen.add(resolved.get().getFullyQualifiedName().orElse(""))) continue;
                var matches = resolved.get().getMethodsByName(name).stream()
                    .filter(m -> m.getParameters().size() == arity && m.getBody().isPresent()).toList();
                if (!matches.isEmpty()) return matches;
                pending.add(resolved.get());
            }
        }
        return List.of();
    }

    public Optional<MethodDeclaration> resolveMethod(CompilationUnit context, String type, String name, int arity) {
        return resolveType(context, type).flatMap(declaration -> {
            var matches = declaration.getMethodsByName(name).stream().filter(m -> m.getParameters().size() == arity).toList();
            return matches.size() == 1 ? Optional.of(matches.getFirst()) : Optional.empty();
        });
    }

    /** Concrete project implementations of an interface; external and reflective targets are unresolved. */
    public List<MethodDeclaration> resolveInterfaceTargets(CompilationUnit context, String type, String method, int arity) {
        var declared = resolveType(context, type);
        if (declared.isEmpty() || !declared.get().isInterface()) return List.of();
        var targets = new ArrayList<MethodDeclaration>();
        for (var candidate : subtypes(declared.get(), 64)) {
            if (candidate.isInterface()) continue;
            var matches = candidate.getMethodsByName(method).stream()
                .filter(m -> m.getParameters().size() == arity && !m.isStatic()).toList();
            if (matches.size() == 1) targets.add(matches.getFirst());
        }
        return List.copyOf(targets);
    }

    public Optional<com.github.javaparser.ast.body.VariableDeclarator> resolveStaticField(CompilationUnit context, String type, String field) {
        return resolveType(context, type).flatMap(declaration -> {
            var fields = declaration.getFields().stream().filter(f -> f.isStatic() || declaration.isInterface())
                .flatMap(f -> f.getVariables().stream())
                .filter(v -> v.getNameAsString().equals(field)).toList();
            return fields.size() == 1 ? Optional.of(fields.getFirst()) : Optional.empty();
        });
    }

    public List<Diagnostic> diagnostics() { return List.copyOf(diagnostics); }
    synchronized int residentUnits() { return recent.size(); }
    /** Parse indexed units on demand; callers must not retain all values for large projects. */
    public Map<Path, CompilationUnit> units() {
        return new AbstractMap<>() {
            @Override public Set<Entry<Path, CompilationUnit>> entrySet() {
                return new AbstractSet<>() {
                    @Override public int size() { return filesIndexed.size(); }
                    @Override public Iterator<Entry<Path, CompilationUnit>> iterator() {
                        var iterator = filesIndexed.iterator();
                        return new Iterator<>() {
                            public boolean hasNext() { return iterator.hasNext(); }
                            public Entry<Path, CompilationUnit> next() {
                                Path file = iterator.next();
                                try { return Map.entry(file, loadUnit(file)); }
                                catch (IOException e) { throw new java.io.UncheckedIOException(e); }
                            }
                        };
                    }
                };
            }
        };
    }
    /** Type names declared exactly once. */
    public int indexedTypes() { return (int) types.values().stream().filter(files -> files.size() == 1).count(); }
}
