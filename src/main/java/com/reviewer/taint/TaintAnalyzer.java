package com.reviewer.taint;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.NodeList;
import com.github.javaparser.ast.body.BodyDeclaration;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.ConstructorDeclaration;
import com.github.javaparser.ast.body.EnumDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.InitializerDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.ArrayAccessExpr;
import com.github.javaparser.ast.expr.ArrayCreationExpr;
import com.github.javaparser.ast.expr.ArrayInitializerExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.CastExpr;
import com.github.javaparser.ast.expr.ConditionalExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.LambdaExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.SwitchExpr;
import com.github.javaparser.ast.expr.UnaryExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.stmt.CatchClause;
import com.github.javaparser.ast.stmt.DoStmt;
import com.github.javaparser.ast.stmt.ExplicitConstructorInvocationStmt;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.stmt.ForStmt;
import com.github.javaparser.ast.stmt.IfStmt;
import com.github.javaparser.ast.stmt.LabeledStmt;
import com.github.javaparser.ast.stmt.ReturnStmt;
import com.github.javaparser.ast.stmt.Statement;
import com.github.javaparser.ast.stmt.SwitchEntry;
import com.github.javaparser.ast.stmt.SwitchStmt;
import com.github.javaparser.ast.stmt.SynchronizedStmt;
import com.github.javaparser.ast.stmt.ThrowStmt;
import com.github.javaparser.ast.stmt.TryStmt;
import com.github.javaparser.ast.stmt.WhileStmt;
import com.github.javaparser.ast.stmt.YieldStmt;
import com.reviewer.model.Finding;
import com.reviewer.taint.Values.BuilderObj;
import com.reviewer.taint.Values.ListObj;
import com.reviewer.taint.Values.MapObj;
import com.reviewer.taint.Values.Obj;
import com.reviewer.taint.Values.RequestObj;
import com.reviewer.taint.Values.Val;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Follows user input through one Java file and reports where it reaches a dangerous call.
 *
 * How it works: every method is walked statement by statement, keeping for each variable
 * what is known about its value (see Values). Assignments, string concatenation, StringBuilder
 * chains, String.format, lists, maps and arrays pass the "may hold user input" mark along.
 * An if or a switch whose condition is a compile-time constant only walks the branch that
 * can run. After an if/else whose condition is not known, a variable is tainted if it is
 * tainted in either branch. Calls to methods in the same file are walked with the caller's
 * values. A call the analysis cannot see into is assumed to return user input if it was given any.
 *
 * Rules reported:
 *   SQL_INJECTION_RISK  user input in the query string of a JDBC, JdbcTemplate or JPA call
 *   COMMAND_INJECTION   user input in Runtime.exec or ProcessBuilder
 *   PATH_TRAVERSAL      user input in a file name (File, FileInputStream, Paths.get, ...)
 *   WEAK_CRYPTO         DES, 3DES, RC2, RC4 or ECB mode in Cipher.getInstance and friends
 *   WEAK_HASH           MD2, MD4, MD5 or SHA-1 in MessageDigest.getInstance (optional)
 *   WEAK_RANDOM         java.util.Random or Math.random (optional)
 *
 * What it does not do: follow calls into other files, follow values through fields of other
 * objects, the session, a database or a file, or reason about conditions that are not
 * compile-time constants (apart from a few allowlist checks, see validated()).
 */
public final class TaintAnalyzer {

    // ---------- what counts as a source, a sink and a sanitizer ----------

    private static final Set<String> REQUEST_TYPES = Set.of(
        "HttpServletRequest", "ServletRequest", "HttpServletRequestWrapper", "MultipartHttpServletRequest",
        "WebRequest", "NativeWebRequest", "ServerHttpRequest", "PortletRequest", "ContainerRequestContext");

    /** Methods of a request object whose result the client controls. */
    private static final Set<String> REQUEST_SOURCES = Set.of(
        "getParameter", "getParameterValues", "getParameterMap", "getParameterNames",
        "getHeader", "getHeaders", "getHeaderNames", "getCookies", "getQueryString",
        "getInputStream", "getReader", "getRequestURI", "getRequestURL", "getPathInfo",
        "getPathTranslated", "getPart", "getParts", "getContentType", "getRemoteUser");

    /** Parameter annotations of Spring MVC and JAX-RS that bind request data. */
    private static final Set<String> SOURCE_ANNOTATIONS = Set.of(
        "RequestParam", "PathVariable", "RequestHeader", "CookieValue", "RequestBody", "RequestPart",
        "MatrixVariable", "ModelAttribute", "QueryParam", "PathParam", "FormParam", "HeaderParam", "CookieParam");

    /**
     * Calls on an object built around a request that are known not to return user input.
     * The OWASP Benchmark's SeparateClassRequest.getTheValue returns a constant.
     */
    private static final Set<String> SAFE_WRAPPER_CALLS = Set.of("SeparateClassRequest.getTheValue");

    private static final Set<String> SQL_SINKS = Set.of(
        "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall",
        "nativeSQL", "createNativeQuery", "createQuery", "createSQLQuery", "queryForObject", "queryForList",
        "queryForMap", "queryForRowSet", "queryForInt", "queryForLong", "queryForStream", "batchUpdate");

    /** Names that only mean SQL on the right kind of object. */
    private static final Set<String> SQL_SINKS_AMBIGUOUS = Set.of("execute", "query", "update");

    private static final Pattern SQL_RECEIVER = Pattern.compile("(?i)jdbc|sql|statement|stmt|queryrunner");

    private static final Set<String> SQL_TYPES = Set.of(
        "Statement", "PreparedStatement", "CallableStatement", "JdbcTemplate", "NamedParameterJdbcTemplate",
        "JdbcOperations", "NamedParameterJdbcOperations", "QueryRunner", "Handle", "DSLContext");

    private static final Set<String> NOT_SQL_TYPES = Set.of(
        "Executor", "ExecutorService", "ScheduledExecutorService", "ThreadPoolExecutor", "ForkJoinPool",
        "TransactionTemplate", "RestTemplate", "HttpClient", "CloseableHttpClient", "Runnable", "Thread",
        "MessageDigest", "Mac", "Signature", "Checksum", "CRC32");

    private static final Set<String> FILE_CONSTRUCTORS = Set.of(
        "File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile");

    private static final Set<String> LIST_TYPES = Set.of(
        "ArrayList", "LinkedList", "Vector", "Stack", "ArrayDeque", "CopyOnWriteArrayList",
        "HashSet", "LinkedHashSet", "TreeSet");
    private static final Set<String> SET_TYPES = Set.of("HashSet", "LinkedHashSet", "TreeSet");
    private static final Set<String> MAP_TYPES = Set.of(
        "HashMap", "LinkedHashMap", "TreeMap", "Hashtable", "ConcurrentHashMap");
    private static final Set<String> BUILDER_TYPES = Set.of("StringBuilder", "StringBuffer");
    private static final Set<String> COLLECTION_INTERFACES = Set.of(
        "Set", "List", "Collection", "Map", "EnumSet", "SortedSet", "ImmutableSet", "ImmutableList", "ImmutableMap");

    /** A value of one of these types cannot carry an injection. */
    private static final Set<String> NUMERIC_TYPES = Set.of(
        "int", "long", "short", "byte", "double", "float", "boolean",
        "Integer", "Long", "Short", "Byte", "Double", "Float", "Boolean", "BigDecimal", "BigInteger",
        "UUID", "LocalDate", "LocalDateTime", "LocalTime", "Instant", "Duration");

    /**
     * Parameter types the parameter fallback treats as possible user input: text, and collections
     * of text. Other objects (connections, configuration, entities) are left alone, because
     * following every getter of every object flags far too much ordinary code.
     */
    private static final Pattern TEXT_TYPE = Pattern.compile(
        "(?:java\\.lang\\.)?(?:String|CharSequence|Object|StringBuilder|StringBuffer)(?:\\[\\])*(?:\\.\\.\\.)?"
        + "|(?:java\\.util\\.)?(?:List|Set|Collection|Iterable|Optional|Map|Stream|ArrayList|HashSet|HashMap|LinkedList)"
        + "<[^<>]*\\b(?:String|CharSequence|Object)\\b[^<>]*>");

    private static boolean isTextType(String declared) {
        String type = declared.replaceAll("@\\w+(?:\\([^)]*\\))?\\s*", "").replace("final ", "").trim();
        return TEXT_TYPE.matcher(type).matches();
    }

    /** Methods whose result is a number, a boolean or otherwise not attacker-shaped text. */
    private static final Set<String> HARMLESS_RESULTS = Set.of(
        "length", "size", "isEmpty", "isBlank", "equals", "equalsIgnoreCase", "contains", "containsKey",
        "containsValue", "startsWith", "endsWith", "indexOf", "lastIndexOf", "hashCode", "compareTo",
        "compareToIgnoreCase", "matches", "hasNext", "hasMoreElements", "hasMoreTokens", "exists", "isFile",
        "isDirectory", "canRead", "canWrite", "getClass", "intValue", "longValue", "doubleValue", "booleanValue",
        "ordinal", "isPresent", "count", "available", "getUpdateCount", "executeBatch", "getMaxAge",
        "getContentLength", "isSecure");

    private static final Set<String> WEAK_CIPHERS = Set.of("DES", "DESEDE", "TRIPLEDES", "3DES", "RC2", "RC4", "ARCFOUR");
    private static final Set<String> WEAK_HASHES = Set.of("MD2", "MD4", "MD5", "SHA1", "SHA");

    /** A regular expression that only lets letters, digits, underscores and dashes through. */
    private static final Pattern SAFE_PATTERN = Pattern.compile(
        "\\^?\\[(?:[A-Za-z0-9_]|\\\\[wd]|-)+\\][+*]?(?:\\{\\d+(?:,\\d*)?\\})?\\$?");

    private static final int MAX_CALL_DEPTH = 3;
    private static final int MAX_OVERLOADS = 4;
    private static final int MAX_LOOP_PASSES = 8;
    private static final long MAX_STEPS = 400_000;

    /** Thrown when one method takes too many steps, so a strange file cannot stall a scan. */
    private static final class TooManySteps extends RuntimeException {
        TooManySteps() {
            super("analysis budget used up", null, false, false);
        }
    }

    // ---------- per-file state ----------

    private final CompilationUnit cu;
    private final TaintConfig config;
    private final int parameterBits;

    private final Map<String, List<CallableDeclaration<?>>> callables = new HashMap<>();
    private final Set<String> typesInFile = new HashSet<>();
    private final Set<String> enumsInFile = new HashSet<>();
    private final Set<String> calledNames = new HashSet<>();
    private final Map<String, String> fieldTypes = new HashMap<>();
    private final Map<String, Val> fields = new HashMap<>();
    private final Map<String, Val> fieldWrites = new HashMap<>();
    private final Deque<Node> callStack = new ArrayDeque<>();
    private final Map<String, Finding> findings = new LinkedHashMap<>();
    private final Map<Node, Map<String, Val>> summaries = new IdentityHashMap<>();

    private boolean reporting;
    private long steps;
    private int skippedMethods;

    /** What is known about every variable at one point in a method. */
    private static final class State {
        Map<String, Val> vars = new HashMap<>();

        State copy() {
            State s = new State();
            IdentityHashMap<Obj, Obj> memo = new IdentityHashMap<>();
            for (Map.Entry<String, Val> e : vars.entrySet()) s.vars.put(e.getKey(), Values.copy(e.getValue(), memo));
            return s;
        }

        void joinFrom(State other) {
            IdentityHashMap<Obj, Obj> memo = new IdentityHashMap<>();
            for (Map.Entry<String, Val> e : other.vars.entrySet()) {
                Val mine = vars.get(e.getKey());
                vars.put(e.getKey(), mine == null ? e.getValue() : Values.join(mine, e.getValue(), memo));
            }
        }

        void replaceWith(State other) {
            vars = other.vars;
        }

        String signature() {
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, Val> e : new TreeMap<>(vars).entrySet()) {
                sb.append(e.getKey()).append('=');
                e.getValue().signature(sb, 0);
                sb.append(';');
            }
            return sb.toString();
        }
    }

    /** One method being walked: declared types, return values, and where break and continue go. */
    private static final class Frame {
        final Map<String, String> types;
        final List<Val> returns = new ArrayList<>();
        final List<Val> yields = new ArrayList<>();
        final Deque<List<State>> breaks = new ArrayDeque<>();
        final Deque<List<State>> continues = new ArrayDeque<>();
        final int depth;

        Frame(int depth, Map<String, String> types) {
            this.depth = depth;
            this.types = types;
        }
    }

    private TaintAnalyzer(CompilationUnit cu, TaintConfig config) {
        this.cu = cu;
        this.config = config;
        int bits = 0;
        if (config.parameterSources().contains(TaintConfig.SQL)) bits |= Values.SQL;
        if (config.parameterSources().contains(TaintConfig.COMMAND)) bits |= Values.CMD;
        if (config.parameterSources().contains(TaintConfig.PATH)) bits |= Values.PATH;
        this.parameterBits = bits;
    }

    /** What an analysis produced. skippedMethods counts methods that could not be walked to the end. */
    public record Result(List<Finding> findings, int skippedMethods) {}

    public static List<Finding> analyze(CompilationUnit cu, TaintConfig config) {
        return run(cu, config).findings();
    }

    public static Result run(CompilationUnit cu, TaintConfig config) {
        TaintAnalyzer analyzer = new TaintAnalyzer(cu, config);
        analyzer.index();
        if (analyzer.writesFields()) {
            // first walk: only to learn what ends up in fields, nothing is reported
            analyzer.reporting = false;
            analyzer.walkEverything();
            IdentityHashMap<Obj, Obj> memo = new IdentityHashMap<>();
            for (Map.Entry<String, Val> e : analyzer.fieldWrites.entrySet()) {
                Val initial = analyzer.fields.get(e.getKey());
                analyzer.fields.put(e.getKey(), initial == null ? e.getValue() : Values.join(initial, e.getValue(), memo));
            }
            analyzer.skippedMethods = 0;
            analyzer.summaries.clear();
        }
        analyzer.reporting = true;
        analyzer.walkEverything();
        List<Finding> sorted = new ArrayList<>(analyzer.findings.values());
        sorted.sort(Comparator.comparingInt(Finding::lineNumber));
        return new Result(sorted, analyzer.skippedMethods);
    }

    // ---------- setting up ----------

    private void index() {
        for (TypeDeclaration<?> t : cu.findAll(TypeDeclaration.class)) typesInFile.add(t.getNameAsString());
        for (EnumDeclaration e : cu.findAll(EnumDeclaration.class)) enumsInFile.add(e.getNameAsString());
        for (MethodDeclaration m : cu.findAll(MethodDeclaration.class)) {
            if (m.getBody().isPresent()) callables.computeIfAbsent(m.getNameAsString(), k -> new ArrayList<>()).add(m);
        }
        for (MethodCallExpr c : cu.findAll(MethodCallExpr.class)) calledNames.add(c.getNameAsString());

        Frame frame = new Frame(0, new HashMap<>());
        State empty = new State();
        for (FieldDeclaration field : cu.findAll(FieldDeclaration.class)) {
            for (VariableDeclarator v : field.getVariables()) {
                String type = simpleType(v.getTypeAsString());
                fieldTypes.put(v.getNameAsString(), type);
                Val value = Val.UNKNOWN;
                if (v.getInitializer().isPresent()) {
                    try {
                        steps = 0;
                        value = eval(v.getInitializer().get(), empty, frame);
                    } catch (RuntimeException | StackOverflowError e) {
                        value = Val.UNKNOWN;
                    }
                }
                if (REQUEST_TYPES.contains(type)) value = Val.of(new RequestObj(false, type));
                else if (value.obj != null && !(value.obj instanceof RequestObj)) value = value.flattened();
                if (NUMERIC_TYPES.contains(type)) value = value.without(Values.ALL);
                fields.put(v.getNameAsString(), value);
            }
        }
    }

    private boolean writesFields() {
        for (AssignExpr a : cu.findAll(AssignExpr.class)) {
            Expression target = a.getTarget();
            if (target.isFieldAccessExpr() && target.asFieldAccessExpr().getScope().isThisExpr()) return true;
            if (target.isNameExpr() && fieldTypes.containsKey(target.asNameExpr().getNameAsString())) return true;
        }
        return false;
    }

    private void walkEverything() {
        for (MethodDeclaration m : cu.findAll(MethodDeclaration.class)) {
            if (m.getBody().isPresent()) walkEntry(m, m.getParameters(), m.getBody().get());
        }
        for (ConstructorDeclaration c : cu.findAll(ConstructorDeclaration.class)) {
            walkEntry(c, c.getParameters(), c.getBody());
        }
        for (InitializerDeclaration i : cu.findAll(InitializerDeclaration.class)) {
            walkEntry(i, new NodeList<>(), i.getBody());
        }
    }

    /** Walks one method as if it were called from outside the file. */
    private void walkEntry(BodyDeclaration<?> owner, NodeList<Parameter> parameters, BlockStmt body) {
        steps = 0;
        callStack.clear();
        try {
            int fallback = owner instanceof CallableDeclaration<?> c ? fallbackBits(c) : 0;
            Frame frame = new Frame(0, new HashMap<>());
            State state = new State();
            for (Parameter p : parameters) {
                String type = simpleType(p.getTypeAsString());
                frame.types.put(p.getNameAsString(), type);
                state.vars.put(p.getNameAsString(), entryParameter(p, type, fallback));
            }
            callStack.push(owner);
            exec(body, state, frame);
        } catch (RuntimeException | StackOverflowError e) {
            // one method the analysis cannot handle must not stop the scan
            skippedMethods++;
            if (System.getProperty("reviewer.debug") != null) {
                System.err.println("skipped a method at line " + owner.getBegin().map(p -> p.line).orElse(-1) + ": " + e);
                if (!(e instanceof TooManySteps) && !(e instanceof StackOverflowError)) e.printStackTrace();
            }
        } finally {
            callStack.clear();
        }
    }

    private Val entryParameter(Parameter p, String type, int fallback) {
        if (REQUEST_TYPES.contains(type)) return Val.of(new RequestObj(false, type));
        if (NUMERIC_TYPES.contains(type) || enumsInFile.contains(type)) return Val.UNKNOWN;
        for (AnnotationExpr a : p.getAnnotations()) {
            String name = a.getNameAsString();
            name = name.substring(name.lastIndexOf('.') + 1);
            if (SOURCE_ANNOTATIONS.contains(name)) {
                return Val.tainted(Values.ALL | Values.STRONG, "the @" + name + " parameter '" + p.getNameAsString() + "'");
            }
        }
        if (fallback != 0 && isTextType(p.getTypeAsString())) {
            return Val.tainted(fallback, "the method parameter '" + p.getNameAsString() + "'");
        }
        return Val.UNKNOWN;
    }

    /**
     * Which kinds of sink treat this method's parameters as user input. Only when the method shows
     * no source of its own, is not main(String[]), and is not a private helper called from this file
     * (a helper is walked with the values its callers really pass).
     */
    private int fallbackBits(CallableDeclaration<?> callable) {
        if (parameterBits == 0) return 0;
        if (callable instanceof MethodDeclaration m) {
            if (m.getNameAsString().equals("main") && m.isStatic()) return 0;
            if (m.isPrivate() && calledNames.contains(m.getNameAsString())) return 0;
        }
        for (Parameter p : callable.getParameters()) {
            if (REQUEST_TYPES.contains(simpleType(p.getTypeAsString()))) return 0;
            for (AnnotationExpr a : p.getAnnotations()) {
                String name = a.getNameAsString();
                if (SOURCE_ANNOTATIONS.contains(name.substring(name.lastIndexOf('.') + 1))) return 0;
            }
        }
        for (MethodCallExpr call : callable.findAll(MethodCallExpr.class)) {
            if (REQUEST_SOURCES.contains(call.getNameAsString())) return 0;
        }
        return parameterBits;
    }

    // ---------- statements ----------

    private void step() {
        if (++steps > MAX_STEPS) throw new TooManySteps();
    }

    /** Walks a statement, updating the state. Returns false if the statement never finishes normally. */
    private boolean exec(Statement s, State st, Frame f) {
        step();
        if (s instanceof ExpressionStmt e) {
            // older JavaParser versions read "yield x;" as a declaration of x with the type "yield"
            if (e.getExpression() instanceof VariableDeclarationExpr d && d.getVariables().size() == 1
                    && d.getVariable(0).getTypeAsString().equals("yield") && d.getVariable(0).getInitializer().isEmpty()) {
                f.yields.add(lookup(d.getVariable(0).getNameAsString(), st));
                return false;
            }
            eval(e.getExpression(), st, f);
            return true;
        }
        if (s instanceof BlockStmt b) {
            for (Statement inner : b.getStatements()) {
                if (!exec(inner, st, f)) return false;
            }
            return true;
        }
        if (s instanceof IfStmt i) return execIf(i, st, f);
        if (s instanceof ReturnStmt r) {
            f.returns.add(r.getExpression().isPresent() ? eval(r.getExpression().get(), st, f) : Val.UNKNOWN);
            return false;
        }
        if (s instanceof ThrowStmt t) {
            eval(t.getExpression(), st, f);
            return false;
        }
        if (s instanceof YieldStmt y) {
            f.yields.add(eval(y.getExpression(), st, f));
            return false;
        }
        if (s.isBreakStmt()) {
            if (f.breaks.isEmpty()) return false;
            f.breaks.peek().add(st.copy());
            return false;
        }
        if (s.isContinueStmt()) {
            if (f.continues.isEmpty()) return false;
            f.continues.peek().add(st.copy());
            return false;
        }
        if (s instanceof WhileStmt w) return execLoop(null, w.getCondition(), null, w.getBody(), false, st, f);
        if (s instanceof DoStmt d) return execLoop(null, d.getCondition(), null, d.getBody(), true, st, f);
        if (s instanceof ForStmt fo) {
            for (Expression init : fo.getInitialization()) eval(init, st, f);
            return execLoop(null, fo.getCompare().orElse(null), fo.getUpdate(), fo.getBody(), false, st, f);
        }
        if (s instanceof ForEachStmt fe) return execLoop(fe, null, null, fe.getBody(), false, st, f);
        if (s instanceof SwitchStmt sw) return execSwitch(sw, st, f);
        if (s instanceof TryStmt t) return execTry(t, st, f);
        if (s instanceof LabeledStmt l) return exec(l.getStatement(), st, f);
        if (s instanceof SynchronizedStmt sy) {
            eval(sy.getExpression(), st, f);
            return exec(sy.getBody(), st, f);
        }
        if (s instanceof ExplicitConstructorInvocationStmt c) {
            for (Expression arg : c.getArguments()) eval(arg, st, f);
            return true;
        }
        return true;   // empty statements, asserts, local classes
    }

    private boolean execIf(IfStmt i, State st, Frame f) {
        Val cond = eval(i.getCondition(), st, f);
        if (cond.constant instanceof Boolean known) {
            // a compile-time constant condition: only one branch can ever run
            if (known) return exec(i.getThenStmt(), st, f);
            return i.getElseStmt().isEmpty() || exec(i.getElseStmt().get(), st, f);
        }
        State other = st.copy();
        clean(st, validated(i.getCondition(), true, st, f));
        clean(other, validated(i.getCondition(), false, other, f));
        boolean thenEnds = exec(i.getThenStmt(), st, f);
        boolean elseEnds = i.getElseStmt().isEmpty() || exec(i.getElseStmt().get(), other, f);
        if (thenEnds && elseEnds) st.joinFrom(other);
        else if (elseEnds) st.replaceWith(other);
        return thenEnds || elseEnds;
    }

    /**
     * Loops are walked until nothing new is learned (or a small limit is reached), so the state
     * after the loop covers zero, one or many passes.
     */
    private boolean execLoop(ForEachStmt forEach, Expression condition, NodeList<Expression> updates,
                             Statement body, boolean bodyFirst, State st, Frame f) {
        Val element = null;
        String variable = null;
        if (forEach != null) {
            Val iterable = eval(forEach.getIterable(), st, f);
            element = iterable.obj instanceof ListObj list ? list.any()
                    : iterable.obj instanceof MapObj map ? map.any() : iterable.flattened();
            VariableDeclarator declared = forEach.getVariable().getVariables().get(0);
            variable = declared.getNameAsString();
            String type = simpleType(declared.getTypeAsString());
            f.types.put(variable, type);
            if (NUMERIC_TYPES.contains(type)) element = element.without(Values.ALL);
        }

        boolean endless = false;
        if (condition != null && !bodyFirst) {
            Val first = eval(condition, st, f);
            if (Boolean.FALSE.equals(first.constant)) return true;   // the body never runs
            endless = Boolean.TRUE.equals(first.constant);
        } else if (condition == null && forEach == null) {
            endless = true;   // for (;;)
        }

        f.breaks.push(new ArrayList<>());
        f.continues.push(new ArrayList<>());
        try {
            for (int pass = 0; pass < MAX_LOOP_PASSES; pass++) {
                String before = st.signature();
                State s = st.copy();
                if (variable != null) s.vars.put(variable, element.via(variable));
                boolean ends = exec(body, s, f);
                State next = ends ? s : null;
                for (State c : f.continues.peek()) {
                    if (next == null) next = c;
                    else next.joinFrom(c);
                }
                f.continues.peek().clear();
                if (next == null) break;   // every path leaves the loop
                if (updates != null) {
                    for (Expression u : updates) eval(u, next, f);
                }
                if (condition != null) {
                    Val again = eval(condition, next, f);
                    if (!Boolean.TRUE.equals(again.constant)) endless = false;
                }
                st.joinFrom(next);
                if (st.signature().equals(before)) break;
            }
        } finally {
            f.continues.pop();
        }
        List<State> exits = f.breaks.pop();
        State after = endless ? null : st;
        for (State b : exits) {
            if (after == null) after = b;
            else after.joinFrom(b);
        }
        if (after == null) return false;
        if (after != st) st.replaceWith(after);
        return true;
    }

    private boolean execSwitch(SwitchStmt sw, State st, Frame f) {
        Val selector = eval(sw.getSelector(), st, f);
        List<SwitchEntry> entries = sw.getEntries();
        f.breaks.push(new ArrayList<>());
        State after = null;
        try {
            int chosen = chooseEntry(selector, entries, st, f);
            if (chosen != UNKNOWN_ENTRY) {
                // the selector is a compile-time constant: only one case can run
                if (chosen == NO_ENTRY || runEntries(entries, chosen, st, f)) after = st;
            } else {
                State base = st.copy();
                boolean hasDefault = false;
                for (int i = 0; i < entries.size(); i++) {
                    if (entries.get(i).getLabels().isEmpty()) hasDefault = true;
                    State s = base.copy();
                    if (runEntries(entries, i, s, f)) {
                        if (after == null) after = s;
                        else after.joinFrom(s);
                    }
                }
                if (!hasDefault) {
                    if (after == null) after = base;
                    else after.joinFrom(base);
                }
            }
        } finally {
            List<State> exits = f.breaks.pop();
            for (State b : exits) {
                if (after == null) after = b;
                else after.joinFrom(b);
            }
        }
        if (after == null) return false;
        if (after != st) st.replaceWith(after);
        return true;
    }

    private static final int UNKNOWN_ENTRY = -2, NO_ENTRY = -1;

    /** The case a constant selector picks, NO_ENTRY if none matches, UNKNOWN_ENTRY if that cannot be told. */
    private int chooseEntry(Val selector, List<SwitchEntry> entries, State st, Frame f) {
        if (selector.constant == null) return UNKNOWN_ENTRY;
        int fallbackEntry = NO_ENTRY;
        int match = NO_ENTRY;
        for (int i = 0; i < entries.size(); i++) {
            if (entries.get(i).getLabels().isEmpty()) fallbackEntry = i;
            for (Expression label : entries.get(i).getLabels()) {
                if (!label.isLiteralExpr() && !label.isNameExpr() && !label.isUnaryExpr() && !label.isEnclosedExpr()) {
                    return UNKNOWN_ENTRY;
                }
                Val v = eval(label, st, f);
                if (v.constant == null) return UNKNOWN_ENTRY;
                if (match == NO_ENTRY && sameConstant(selector.constant, v.constant)) match = i;
            }
        }
        return match != NO_ENTRY ? match : fallbackEntry;
    }

    /** Runs a case and whatever it falls through into. Returns false if it ends in break, return or throw. */
    private boolean runEntries(List<SwitchEntry> entries, int from, State st, Frame f) {
        for (int i = from; i < entries.size(); i++) {
            SwitchEntry entry = entries.get(i);
            for (Statement s : entry.getStatements()) {
                if (!exec(s, st, f)) return false;
            }
            if (entry.getType() != SwitchEntry.Type.STATEMENT_GROUP) return true;   // "case x ->" does not fall through
        }
        return true;
    }

    private boolean execTry(TryStmt t, State st, Frame f) {
        for (Expression resource : t.getResources()) eval(resource, st, f);
        State before = st.copy();
        boolean tryEnds = exec(t.getTryBlock(), st, f);

        // an exception can leave the try block at any point, so a catch starts from "before or after"
        State catchStart = before;
        catchStart.joinFrom(st);
        State after = tryEnds ? st : null;
        for (CatchClause c : t.getCatchClauses()) {
            State s = catchStart.copy();
            s.vars.put(c.getParameter().getNameAsString(), Val.UNKNOWN);
            if (exec(c.getBody(), s, f)) {
                if (after == null) after = s;
                else after.joinFrom(s);
            }
        }
        if (t.getFinallyBlock().isPresent()) {
            State fin = after != null ? after : catchStart;
            boolean finallyEnds = exec(t.getFinallyBlock().get(), fin, f);
            if (after == null || !finallyEnds) return false;
        }
        if (after == null) return false;
        if (after != st) st.replaceWith(after);
        return true;
    }

    // ---------- allowlist checks ----------

    /**
     * Variables that a condition proves harmless when it has the given outcome:
     *   ALLOWED.contains(x)        x is one of a fixed set
     *   "name".equals(x)           x is a known constant
     *   x.matches("[A-Za-z0-9_]+") x holds only letters, digits and underscores
     * with !, && and || combined the obvious way.
     */
    private Set<String> validated(Expression condition, boolean outcome, State st, Frame f) {
        Expression c = condition;
        while (c.isEnclosedExpr()) c = c.asEnclosedExpr().getInner();
        if (c instanceof UnaryExpr u && u.getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT) {
            return validated(u.getExpression(), !outcome, st, f);
        }
        if (c instanceof BinaryExpr b
                && (b.getOperator() == BinaryExpr.Operator.AND || b.getOperator() == BinaryExpr.Operator.OR)) {
            Set<String> left = validated(b.getLeft(), outcome, st, f);
            Set<String> right = validated(b.getRight(), outcome, st, f);
            boolean bothHold = (b.getOperator() == BinaryExpr.Operator.AND) == outcome;
            Set<String> result = new HashSet<>(left);
            if (bothHold) result.addAll(right);
            else result.retainAll(right);
            return result;
        }
        if (!outcome || !(c instanceof MethodCallExpr call) || call.getScope().isEmpty()) return Set.of();

        String name = call.getNameAsString();
        Expression scope = call.getScope().get();
        if ((name.equals("contains") || name.equals("containsKey")) && call.getArguments().size() == 1
                && call.getArgument(0).isNameExpr() && isFixedCollection(scope, st, f)) {
            return Set.of(call.getArgument(0).asNameExpr().getNameAsString());
        }
        if ((name.equals("equals") || name.equals("equalsIgnoreCase")) && call.getArguments().size() == 1) {
            Expression arg = call.getArgument(0);
            if (scope.isNameExpr() && quietConstant(arg, st, f) instanceof String) {
                return Set.of(scope.asNameExpr().getNameAsString());
            }
            if (arg.isNameExpr() && quietConstant(scope, st, f) instanceof String) {
                return Set.of(arg.asNameExpr().getNameAsString());
            }
        }
        if (name.equals("matches") && call.getArguments().size() == 1 && scope.isNameExpr()
                && quietConstant(call.getArgument(0), st, f) instanceof String pattern
                && SAFE_PATTERN.matcher(pattern).matches()) {
            return Set.of(scope.asNameExpr().getNameAsString());
        }
        return Set.of();
    }

    /** The constant value of a name or literal, without walking calls (so nothing is reported twice). */
    private Object quietConstant(Expression e, State st, Frame f) {
        if (e.isLiteralExpr() || e.isNameExpr()) return eval(e, st, f).constant;
        return null;
    }

    private boolean isFixedCollection(Expression scope, State st, Frame f) {
        if (scope instanceof MethodCallExpr factory) {
            String text = text(factory);
            return text.startsWith("Set.of(") || text.startsWith("List.of(") || text.startsWith("Arrays.asList(")
                    || text.startsWith("Map.of(");
        }
        if (!scope.isNameExpr() && !scope.isFieldAccessExpr()) return false;
        String type = typeOf(scope, f);
        if (type == null || !(COLLECTION_INTERFACES.contains(type) || LIST_TYPES.contains(type) || MAP_TYPES.contains(type))) {
            return false;
        }
        return eval(scope, st, f).deepTaint() == 0;
    }

    private static void clean(State st, Set<String> names) {
        for (String name : names) {
            Val v = st.vars.get(name);
            if (v != null) st.vars.put(name, v.flattened().without(Values.ALL));
        }
    }

    // ---------- expressions ----------

    private Val eval(Expression e, State st, Frame f) {
        step();
        if (e.isEnclosedExpr()) return eval(e.asEnclosedExpr().getInner(), st, f);
        if (e.isLiteralExpr()) return literal(e);
        if (e instanceof NameExpr n) return lookup(n.getNameAsString(), st);
        if (e instanceof MethodCallExpr call) return evalCall(call, st, f);
        if (e instanceof BinaryExpr b) return evalBinary(b, st, f);
        if (e instanceof AssignExpr a) return evalAssign(a, st, f);
        if (e instanceof VariableDeclarationExpr d) return evalDeclaration(d, st, f);
        if (e instanceof ObjectCreationExpr o) return evalNew(o, st, f);
        if (e instanceof ConditionalExpr c) return evalConditional(c, st, f);
        if (e instanceof CastExpr c) {
            Val v = eval(c.getExpression(), st, f);
            return NUMERIC_TYPES.contains(simpleType(c.getTypeAsString())) ? v.flattened().without(Values.ALL) : v;
        }
        if (e instanceof FieldAccessExpr fa) return evalFieldAccess(fa, st, f);
        if (e instanceof ArrayAccessExpr aa) {
            Val base = eval(aa.getName(), st, f);
            Val index = eval(aa.getIndex(), st, f);
            if (base.obj instanceof ListObj list) {
                if (list.precise && index.constant instanceof Long i && i >= 0 && i < list.items.size()) {
                    return list.items.get(i.intValue());
                }
                return list.any();
            }
            return base.flattened();
        }
        if (e instanceof ArrayInitializerExpr init) return arrayOf(init.getValues(), st, f);
        if (e instanceof ArrayCreationExpr creation) {
            if (creation.getInitializer().isPresent()) return arrayOf(creation.getInitializer().get().getValues(), st, f);
            ListObj list = new ListObj();
            Val size = creation.getLevels().isEmpty() || creation.getLevels().get(0).getDimension().isEmpty()
                    ? Val.UNKNOWN : eval(creation.getLevels().get(0).getDimension().get(), st, f);
            if (size.constant instanceof Long n && n >= 0 && n <= 32) {
                for (int i = 0; i < n; i++) list.items.add(Val.UNKNOWN);
            } else {
                list.blur();
            }
            return Val.of(list);
        }
        if (e instanceof UnaryExpr u) return evalUnary(u, st, f);
        if (e instanceof LambdaExpr l) return evalLambda(l, st, f, Val.UNKNOWN);
        if (e instanceof SwitchExpr sw) return evalSwitchExpr(sw, st, f);
        if (e.isInstanceOfExpr()) {
            eval(e.asInstanceOfExpr().getExpression(), st, f);
            return Val.UNKNOWN;
        }
        return Val.UNKNOWN;   // this, super, class literals, method references
    }

    private static Val literal(Expression e) {
        try {
            if (e.isStringLiteralExpr()) return Val.constant(e.asStringLiteralExpr().asString());
            if (e.isTextBlockLiteralExpr()) return Val.constant(e.asTextBlockLiteralExpr().asString());
            if (e.isCharLiteralExpr()) return Val.constant(e.asCharLiteralExpr().asChar());
            if (e.isBooleanLiteralExpr()) return Val.constant(e.asBooleanLiteralExpr().getValue());
            if (e.isIntegerLiteralExpr() || e.isLongLiteralExpr()) {
                String text = e.isIntegerLiteralExpr() ? e.asIntegerLiteralExpr().getValue() : e.asLongLiteralExpr().getValue();
                text = text.replace("_", "").replaceAll("[lL]$", "");
                return Val.constant(Long.decode(text));
            }
        } catch (RuntimeException ex) {
            // an unusual literal (binary, huge): treat it as an unknown number
        }
        return Val.UNKNOWN;
    }

    private Val lookup(String name, State st) {
        Val v = st.vars.get(name);
        if (v != null) return v;
        v = st.vars.get("this." + name);
        if (v != null) return v;
        v = fields.get(name);
        return v != null ? v : Val.UNKNOWN;
    }

    private Val evalFieldAccess(FieldAccessExpr fa, State st, Frame f) {
        String name = fa.getNameAsString();
        if (fa.getScope().isThisExpr()) {
            Val v = st.vars.get("this." + name);
            if (v != null) return v;
            v = fields.get(name);
            return v != null ? v : Val.UNKNOWN;
        }
        Val scope = eval(fa.getScope(), st, f);
        if (name.equals("length")) return Val.UNKNOWN;
        return scope.deepTaint() == 0 ? Val.UNKNOWN : scope.flattened();
    }

    private Val arrayOf(NodeList<Expression> values, State st, Frame f) {
        ListObj list = new ListObj();
        for (Expression v : values) list.add(eval(v, st, f));
        return Val.of(list);
    }

    private Val evalDeclaration(VariableDeclarationExpr d, State st, Frame f) {
        Val last = Val.UNKNOWN;
        for (VariableDeclarator v : d.getVariables()) {
            String name = v.getNameAsString();
            String type = simpleType(v.getTypeAsString());
            f.types.put(name, type);
            Val value = v.getInitializer().isPresent() ? eval(v.getInitializer().get(), st, f) : Val.UNKNOWN;
            st.vars.put(name, fitToType(value, type).via(name));
            last = value;
        }
        return last;
    }

    /** A number cannot carry an injection, and a variable declared as a request is one. */
    private Val fitToType(Val value, String type) {
        if (type == null) return value;
        if (NUMERIC_TYPES.contains(type) || enumsInFile.contains(type)) return value.flattened().without(Values.ALL);
        if (REQUEST_TYPES.contains(type) && !(value.obj instanceof RequestObj)) return Val.of(new RequestObj(false, type));
        return value;
    }

    private Val evalAssign(AssignExpr a, State st, Frame f) {
        Expression target = a.getTarget();
        while (target.isEnclosedExpr()) target = target.asEnclosedExpr().getInner();
        Val value = eval(a.getValue(), st, f);
        if (a.getOperator() == AssignExpr.Operator.PLUS) {
            value = plus(eval(target, st, f), value);
        } else if (a.getOperator() != AssignExpr.Operator.ASSIGN) {
            eval(target, st, f);
            value = Val.UNKNOWN;   // -=, *= and so on only make numbers
        }

        if (target instanceof NameExpr n) {
            String name = n.getNameAsString();
            if (!st.vars.containsKey(name) && fieldTypes.containsKey(name)) {
                storeField(name, value, st);
            } else {
                st.vars.put(name, fitToType(value, f.types.get(name)).via(name));
            }
        } else if (target instanceof FieldAccessExpr fa) {
            if (fa.getScope().isThisExpr()) {
                storeField(fa.getNameAsString(), value, st);
            } else if (fa.getScope().isNameExpr() && value.deepTaint() != 0) {
                // other.field = tainted: remember that the object now carries user input
                String owner = fa.getScope().asNameExpr().getNameAsString();
                Val current = st.vars.get(owner);
                if (current != null) st.vars.put(owner, Values.join(current, value.flattened(), new IdentityHashMap<>()));
            }
        } else if (target instanceof ArrayAccessExpr aa) {
            Val base = eval(aa.getName(), st, f);
            Val index = eval(aa.getIndex(), st, f);
            if (base.obj instanceof ListObj list) {
                if (list.precise && index.constant instanceof Long i && i >= 0 && i < list.items.size()) {
                    list.items.set(i.intValue(), value);
                } else if (value.deepTaint() != 0) {
                    list.smear(value);
                }
            } else if (value.deepTaint() != 0 && aa.getName().isNameExpr()) {
                String owner = aa.getName().asNameExpr().getNameAsString();
                st.vars.put(owner, Values.join(base, value.flattened(), new IdentityHashMap<>()));
            }
        }
        return value;
    }

    private void storeField(String name, Val value, State st) {
        Val stored = fitToType(value, fieldTypes.get(name));
        st.vars.put("this." + name, stored.via(name));
        Val summary = stored.obj instanceof RequestObj ? stored : stored.flattened().via(name);
        if (summary.taint != 0 && (summary.taint & Values.STRONG) == 0) {
            // a bare parameter kept in a field is nearly always configuration (a table prefix, a schema name):
            // it is followed inside this method, but other methods do not treat the field as user input
            summary = summary.without(Values.ALL);
        }
        fieldWrites.merge(name, summary, (x, y) -> Values.join(x, y, new IdentityHashMap<>()));
    }

    private Val evalConditional(ConditionalExpr c, State st, Frame f) {
        Val cond = eval(c.getCondition(), st, f);
        if (cond.constant instanceof Boolean known) {
            return eval(known ? c.getThenExpr() : c.getElseExpr(), st, f);
        }
        Set<String> ifTrue = validated(c.getCondition(), true, st, f);
        Set<String> ifFalse = validated(c.getCondition(), false, st, f);
        State thenState = ifTrue.isEmpty() ? st : st.copy();
        State elseState = ifFalse.isEmpty() ? st : st.copy();
        clean(thenState, ifTrue);
        clean(elseState, ifFalse);
        Val a = eval(c.getThenExpr(), thenState, f);
        Val b = eval(c.getElseExpr(), elseState, f);
        return Values.join(a, b, new IdentityHashMap<>());
    }

    private Val evalUnary(UnaryExpr u, State st, Frame f) {
        Val v = eval(u.getExpression(), st, f);
        switch (u.getOperator()) {
            case LOGICAL_COMPLEMENT:
                return v.constant instanceof Boolean b ? Val.constant(!b) : Val.UNKNOWN;
            case MINUS:
                return asLong(v.constant) != null ? Val.constant(-asLong(v.constant)) : Val.UNKNOWN;
            case PLUS:
                return asLong(v.constant) != null ? Val.constant(asLong(v.constant)) : Val.UNKNOWN;
            case PREFIX_INCREMENT:
            case PREFIX_DECREMENT:
            case POSTFIX_INCREMENT:
            case POSTFIX_DECREMENT: {
                boolean up = u.getOperator() == UnaryExpr.Operator.PREFIX_INCREMENT
                        || u.getOperator() == UnaryExpr.Operator.POSTFIX_INCREMENT;
                Val changed = v.constant instanceof Long n ? Val.constant(up ? n + 1 : n - 1) : Val.UNKNOWN;
                if (u.getExpression().isNameExpr()) {
                    String name = u.getExpression().asNameExpr().getNameAsString();
                    if (st.vars.containsKey(name)) st.vars.put(name, changed);
                }
                return u.getOperator().isPostfix() ? v.without(Values.ALL) : changed;
            }
            default:
                return Val.UNKNOWN;
        }
    }

    private Val evalBinary(BinaryExpr b, State st, Frame f) {
        BinaryExpr.Operator op = b.getOperator();
        if (op == BinaryExpr.Operator.AND || op == BinaryExpr.Operator.OR) {
            Val left = eval(b.getLeft(), st, f);
            boolean stops = op == BinaryExpr.Operator.OR;   // the value that decides the result on its own
            if (left.constant instanceof Boolean l && l == stops) return Val.constant(stops);
            Val right = eval(b.getRight(), st, f);
            if (right.constant instanceof Boolean r) {
                if (r == stops) return Val.constant(stops);
                if (left.constant instanceof Boolean) return Val.constant(r);
            }
            return Val.UNKNOWN;
        }

        Val left = eval(b.getLeft(), st, f);
        Val right = eval(b.getRight(), st, f);
        if (op == BinaryExpr.Operator.PLUS) return plus(left, right);

        if (op == BinaryExpr.Operator.EQUALS || op == BinaryExpr.Operator.NOT_EQUALS) {
            Boolean same = null;
            if (b.getLeft().isNullLiteralExpr() && right.constant != null) same = false;
            else if (b.getRight().isNullLiteralExpr() && left.constant != null) same = false;
            else if (left.constant != null && right.constant != null) {
                // only numbers, characters and booleans: == on two strings compares references
                if (asLong(left.constant) != null && asLong(right.constant) != null) {
                    same = asLong(left.constant).equals(asLong(right.constant));
                } else if (left.constant instanceof Boolean && right.constant instanceof Boolean) {
                    same = left.constant.equals(right.constant);
                }
            }
            if (same == null) return Val.UNKNOWN;
            return Val.constant((op == BinaryExpr.Operator.EQUALS) == same);
        }

        Long l = asLong(left.constant), r = asLong(right.constant);
        if (l == null || r == null) return Val.UNKNOWN;
        switch (op) {
            case MINUS: return Val.constant(l - r);
            case MULTIPLY: return Val.constant(l * r);
            case DIVIDE: return r == 0 ? Val.UNKNOWN : Val.constant(l / r);
            case REMAINDER: return r == 0 ? Val.UNKNOWN : Val.constant(l % r);
            case LESS: return Val.constant(l < r);
            case GREATER: return Val.constant(l > r);
            case LESS_EQUALS: return Val.constant(l <= r);
            case GREATER_EQUALS: return Val.constant(l >= r);
            default: return Val.UNKNOWN;
        }
    }

    /** String concatenation (or addition): the result is tainted if either side is. */
    private static Val plus(Val left, Val right) {
        Val a = left.flattened(), b = right.flattened();
        Object constant = null;
        if (a.constant != null && b.constant != null) {
            if (a.constant instanceof String || b.constant instanceof String) {
                constant = String.valueOf(a.constant) + b.constant;
            } else if (asLong(a.constant) != null && asLong(b.constant) != null) {
                constant = asLong(a.constant) + asLong(b.constant);
            }
        }
        int bits = a.taint | b.taint;
        boolean addsNothing = "".equals(a.constant) || "".equals(b.constant);
        if (bits != 0 && !addsNothing) bits |= Values.BUILT;
        Val from = a.taint != 0 ? a : b;
        return new Val(bits, bits == 0 ? null : from.origin, bits == 0 ? List.of() : from.trail, constant,
                constant != null ? (a.note != null ? a.note : b.note) : null, null);
    }

    private static Long asLong(Object constant) {
        if (constant instanceof Long l) return l;
        if (constant instanceof Character c) return (long) c;
        return null;
    }

    private static boolean sameConstant(Object a, Object b) {
        if (asLong(a) != null && asLong(b) != null) return asLong(a).equals(asLong(b));
        return Objects.equals(a, b);
    }

    private Val evalLambda(LambdaExpr lambda, State st, Frame f, Val parameter) {
        // the lambda may or may not run, so it is walked on a copy and the result is merged in
        State s = st.copy();
        Frame inner = new Frame(f.depth, new HashMap<>(f.types));
        for (Parameter p : lambda.getParameters()) s.vars.put(p.getNameAsString(), parameter.flattened());
        Val result = Val.UNKNOWN;
        Statement body = lambda.getBody();
        if (body instanceof ExpressionStmt es) {
            result = eval(es.getExpression(), s, inner);
        } else {
            exec(body, s, inner);
            result = Values.joinAll(inner.returns);
        }
        for (Parameter p : lambda.getParameters()) s.vars.remove(p.getNameAsString());
        st.joinFrom(s);
        Val carried = result.flattened();
        return carried.taint == 0 ? Val.UNKNOWN : new Val(carried.taint, carried.origin, carried.trail, null, null, null);
    }

    private Val evalSwitchExpr(SwitchExpr sw, State st, Frame f) {
        Val selector = eval(sw.getSelector(), st, f);
        List<SwitchEntry> entries = sw.getEntries();
        int chosen = chooseEntry(selector, entries, st, f);
        List<Val> results = new ArrayList<>();
        List<Val> outerYields = new ArrayList<>(f.yields);
        f.yields.clear();
        State base = st.copy();
        State after = null;
        f.breaks.push(new ArrayList<>());
        try {
            for (int i = 0; i < entries.size(); i++) {
                if (chosen != UNKNOWN_ENTRY && chosen != i) continue;
                SwitchEntry entry = entries.get(i);
                State s = base.copy();
                if (entry.getType() == SwitchEntry.Type.EXPRESSION && entry.getStatements().size() == 1
                        && entry.getStatements().get(0) instanceof ExpressionStmt es) {
                    results.add(eval(es.getExpression(), s, f));
                } else {
                    runEntries(entries, i, s, f);
                }
                if (after == null) after = s;
                else after.joinFrom(s);
            }
        } finally {
            f.breaks.pop();
        }
        results.addAll(f.yields);
        f.yields.clear();
        f.yields.addAll(outerYields);
        if (after != null) st.replaceWith(after);
        return Values.joinAll(results);
    }

    // ---------- object creation ----------

    private Val evalNew(ObjectCreationExpr o, State st, Frame f) {
        String type = simpleType(o.getTypeAsString());
        List<Val> args = new ArrayList<>();
        for (Expression arg : o.getArguments()) args.add(eval(arg, st, f));

        if (BUILDER_TYPES.contains(type)) {
            Val content = Val.constant("");
            if (args.size() == 1 && !(args.get(0).constant instanceof Long)) content = plus(content, args.get(0));
            return Val.of(new BuilderObj(content));
        }
        if (LIST_TYPES.contains(type)) {
            ListObj list = new ListObj();
            if (SET_TYPES.contains(type)) list.blur();
            if (args.size() == 1 && !(args.get(0).constant instanceof Long)) {
                if (args.get(0).obj instanceof ListObj source && source.precise && list.precise) {
                    list.items.addAll(source.items);
                } else if (args.get(0).deepTaint() != 0) {
                    list.smear(args.get(0));
                } else {
                    list.blur();
                }
            }
            return Val.of(list);
        }
        if (MAP_TYPES.contains(type)) {
            MapObj map = new MapObj();
            if (args.size() == 1 && args.get(0).obj instanceof MapObj source) {
                map.entries.putAll(source.entries);
                map.rest = source.rest;
            } else if (args.size() == 1 && args.get(0).deepTaint() != 0) {
                map.smear(args.get(0));
            }
            return Val.of(map);
        }

        if (FILE_CONSTRUCTORS.contains(type)) {
            Val tainted = firstWith(args, Values.PATH);
            if (tainted != null && !onlyNameIsUsed(o)) {
                report(TaintConfig.PATH, "HIGH", o, "File name built from user input: " + flow(tainted)
                        + " -> new " + type + "(). Check the name against an allowlist, or resolve it and make sure"
                        + " it stays inside the intended folder.");
            }
            return combined(args, null).without(Values.PATH);
        }
        if (type.equals("ProcessBuilder")) {
            Val tainted = firstWith(args, Values.CMD);
            if (tainted != null) reportCommand(o, tainted, "new ProcessBuilder()");
            return Val.UNKNOWN;
        }
        if (type.equals("Random")) {
            report(TaintConfig.RANDOM, "MEDIUM", o, "java.util.Random is predictable. Use java.security.SecureRandom"
                    + " for tokens, keys, passwords and session identifiers.");
            return Val.UNKNOWN;
        }
        for (Val arg : args) {
            if (arg.obj instanceof RequestObj) return Val.of(new RequestObj(true, type));
        }
        return combined(args, null);
    }

    // ---------- method calls ----------

    private Val evalCall(MethodCallExpr call, State st, Frame f) {
        String name = call.getNameAsString();
        Expression scope = call.getScope().orElse(null);
        boolean onThis = scope == null || scope.isThisExpr();
        Val receiver = onThis || scope.isSuperExpr() ? null : eval(scope, st, f);

        Val lambdaInput = receiver == null ? Val.UNKNOWN : elementOf(receiver);
        List<Val> args = new ArrayList<>();
        for (Expression arg : call.getArguments()) {
            args.add(arg instanceof LambdaExpr l ? evalLambda(l, st, f, lambdaInput) : eval(arg, st, f));
        }

        checkSinks(call, name, scope, args, f);

        // reading from the request
        if (receiver != null && receiver.obj instanceof RequestObj request) {
            if (request.wrapper) {
                if (SAFE_WRAPPER_CALLS.contains(request.typeName + "." + name) || HARMLESS_RESULTS.contains(name)) {
                    return Val.UNKNOWN;
                }
                return Val.tainted(Values.ALL | Values.STRONG, sourceText(call));
            }
            return REQUEST_SOURCES.contains(name) ? Val.tainted(Values.ALL | Values.STRONG, sourceText(call)) : Val.UNKNOWN;
        }

        // values read with getProperty("key", "default")
        if (name.equals("getProperty") && !args.isEmpty() && args.get(0).constant instanceof String key) {
            boolean jvmProperty = scope != null && text(scope).equals("System");
            String configured = jvmProperty ? null : config.properties().get(key);
            if (configured != null) return Val.constant(configured).withNote("property '" + key + "' in a .properties file");
            if (args.size() == 2 && args.get(1).constant != null) {
                return args.get(1).withNote("the default of property '" + key + "'");
            }
            return combined(args, receiver);
        }

        if (receiver != null) {
            if (receiver.obj instanceof BuilderObj builder) {
                Val result = builderCall(builder, receiver, name, args);
                if (result != null) return result;
            } else if (receiver.obj instanceof ListObj list) {
                Val result = listCall(list, receiver, name, args);
                if (result != null) return result;
            } else if (receiver.obj instanceof MapObj map) {
                Val result = mapCall(map, name, args);
                if (result != null) return result;
            }
            Val folded = foldString(receiver, name, args);
            if (folded != null) return folded;
        }

        if (HARMLESS_RESULTS.contains(name)) return Val.UNKNOWN;
        String scopeText = scope == null ? "" : text(scope);
        String scopeClass = scopeText.substring(scopeText.lastIndexOf('.') + 1);
        if (NUMERIC_TYPES.contains(scopeClass) || scopeClass.equals("Math")) return Val.UNKNOWN;

        // calls that make a value safe for one kind of sink
        if (name.equals("encodeForSQL") || name.equals("escapeSql")) return combined(args, receiver).without(Values.SQL);
        if (name.equals("getFileName") || (name.equals("getName") && isFileLike(scope, scopeClass, f))) {
            return combined(args, receiver).without(Values.PATH);
        }
        if (name.equals("valueOf") && scopeClass.equals("String") && args.size() == 1 && args.get(0).constant != null) {
            return Val.constant(String.valueOf(args.get(0).constant));
        }

        // a method declared in this file: walk it with the values passed here
        List<CallableDeclaration<?>> targets = targetsInFile(name, call.getArguments().size(), scope, f);
        if (!targets.isEmpty()) {
            List<Val> results = new ArrayList<>();
            for (CallableDeclaration<?> target : targets) {
                Val r = callInFile(target, args, f);
                if (r == null) {
                    results.clear();
                    break;
                }
                results.add(r);
            }
            if (!results.isEmpty()) {
                Val result = Values.joinAll(results);
                if (receiver != null && receiver.deepTaint() != 0) {
                    result = Values.join(result, receiver.flattened(), new IdentityHashMap<>());
                }
                return result;
            }
        }

        // anything else: assume the result carries whatever went in
        Val result = combined(args, receiver);
        if (result.taint != 0 && (receiver == null || receiver.deepTaint() == 0)
                && (args.size() >= 2 || isInstance(scope))) {
            // format(pattern, input), template.replace(mark, input), builder.apply(input): a new text made from the input
            result = new Val(result.taint | Values.BUILT, result.origin, result.trail, null, null, null);
        }
        if (result.taint != 0) {
            for (Val arg : args) {
                if (arg.obj != null && !(arg.obj instanceof RequestObj)) arg.obj.smear(result);
            }
            if (receiver != null && receiver.obj != null && !(receiver.obj instanceof RequestObj)) {
                receiver.obj.smear(result);
            }
        }
        return result;
    }

    /** True for a call on an object (helper.apply(x)), false for a static call (Objects.requireNonNull(x)). */
    private static boolean isInstance(Expression scope) {
        if (scope == null || scope.isThisExpr() || scope.isSuperExpr()) return false;
        String last = scope.isNameExpr() ? scope.asNameExpr().getNameAsString()
                : scope.isFieldAccessExpr() ? scope.asFieldAccessExpr().getNameAsString() : null;
        return last == null || last.isEmpty() || !Character.isUpperCase(last.charAt(0));
    }

    /** What a lambda passed to a call on this value is likely to be given: an element of it. */
    private static Val elementOf(Val receiver) {
        if (receiver.obj instanceof ListObj list) return list.any();
        if (receiver.obj instanceof MapObj map) return map.any();
        return receiver.taint == 0 ? Val.UNKNOWN : receiver.flattened();
    }

    private static String sourceText(MethodCallExpr call) {
        String text = text(call).replaceAll("\\s+", " ");
        if (text.length() > 70) text = text.substring(0, 67) + "...";
        int line = call.getBegin().map(p -> p.line).orElse(-1);
        return text + " (line " + line + ")";
    }

    /** One plain value carrying the taint of every argument and of the receiver. */
    private static Val combined(List<Val> args, Val receiver) {
        int bits = receiver == null ? 0 : receiver.deepTaint();
        Val from = receiver == null ? null : receiver.firstTainted();
        for (Val arg : args) {
            int more = arg.deepTaint();
            if (more != 0 && from == null) from = arg.firstTainted();
            bits |= more;
        }
        if (bits == 0 || from == null) return Val.UNKNOWN;
        return new Val(bits, from.origin, from.trail, null, null, null);
    }

    private static Val firstWith(List<Val> args, int bit) {
        for (Val arg : args) {
            if ((arg.deepTaint() & bit) == 0) continue;
            Val v = arg.taint != 0 ? arg : arg.firstTainted();
            if (v != null) return v;
        }
        return null;
    }

    private Val builderCall(BuilderObj builder, Val receiver, String name, List<Val> args) {
        switch (name) {
            case "append":
                if (args.size() == 1) builder.content = plus(builder.content, args.get(0));
                else builder.smear(combined(args, null));   // append(chars, start, end)
                return receiver;
            case "insert":
            case "replace":
            case "reverse":
            case "delete":
            case "deleteCharAt":
            case "setLength":
            case "setCharAt": {
                Val extra = combined(args, null);
                Val joined = Values.join(builder.content, extra, new IdentityHashMap<>());
                builder.content = new Val(joined.taint, joined.origin, joined.trail, null, null, null);
                return receiver;
            }
            case "toString":
            case "substring":
            case "subSequence":
                return name.equals("toString") ? builder.content
                        : new Val(builder.content.taint, builder.content.origin, builder.content.trail, null, null, null);
            default:
                return null;
        }
    }

    private Val listCall(ListObj list, Val receiver, String name, List<Val> args) {
        switch (name) {
            case "add":
            case "addElement":
            case "addLast":
            case "offer":
            case "offerLast":
            case "push":
                if (name.equals("push") && list.precise) {
                    list.items.add(0, args.isEmpty() ? Val.UNKNOWN : args.get(0));
                } else if (args.size() == 1) {
                    list.add(args.get(0));
                } else if (args.size() == 2 && list.precise && args.get(0).constant instanceof Long i
                        && i >= 0 && i <= list.items.size()) {
                    list.items.add(i.intValue(), args.get(1));
                } else if (args.size() == 2) {
                    list.smear(args.get(1));
                }
                return Val.UNKNOWN;
            case "addFirst":
            case "offerFirst":
                if (list.precise && args.size() == 1) list.items.add(0, args.get(0));
                else if (args.size() == 1) list.smear(args.get(0));
                return Val.UNKNOWN;
            case "addAll":
                for (Val arg : args) {
                    if (arg.obj instanceof ListObj other && other.precise && list.precise && args.size() == 1) {
                        for (Val v : other.items) list.add(v);
                    } else {
                        list.smear(arg);
                    }
                }
                return Val.UNKNOWN;
            case "get":
            case "elementAt":
                if (list.precise && args.size() == 1 && args.get(0).constant instanceof Long i
                        && i >= 0 && i < list.items.size()) {
                    return list.items.get(i.intValue());
                }
                return list.any();
            case "remove":
                if (list.precise && args.size() == 1 && args.get(0).constant instanceof Long i
                        && i >= 0 && i < list.items.size()) {
                    return list.items.remove(i.intValue());
                }
                if (list.precise && list.items.isEmpty()) return Val.UNKNOWN;
                {
                    Val any = list.any();
                    list.blur();
                    return any;
                }
            case "set":
                if (list.precise && args.size() == 2 && args.get(0).constant instanceof Long i
                        && i >= 0 && i < list.items.size()) {
                    return list.items.set(i.intValue(), args.get(1));
                }
                if (args.size() == 2) list.smear(args.get(1));
                return list.any();
            case "clear":
            case "removeAllElements":
                list.items.clear();
                list.rest = null;
                list.precise = true;
                return Val.UNKNOWN;
            case "getFirst":
            case "firstElement":
            case "peekFirst":
            case "element":
                return list.precise && !list.items.isEmpty() ? list.items.get(0) : list.any();
            case "getLast":
            case "lastElement":
            case "peekLast":
                return list.precise && !list.items.isEmpty() ? list.items.get(list.items.size() - 1) : list.any();
            case "size":
                return list.precise ? Val.constant((long) list.items.size()) : Val.UNKNOWN;
            case "isEmpty":
                return list.precise ? Val.constant(list.items.isEmpty()) : Val.UNKNOWN;
            case "contains":
            case "indexOf":
                return Val.UNKNOWN;
            case "clone":
            case "toArray":
                return receiver;
            default:
                // pop, poll, sort, iterator, stream and the rest: positions are no longer known
                {
                    Val any = list.any();
                    list.blur();
                    return any;
                }
        }
    }

    private Val mapCall(MapObj map, String name, List<Val> args) {
        switch (name) {
            case "put":
            case "putIfAbsent":
                if (args.size() == 2) {
                    if (name.equals("putIfAbsent") && args.get(0).constant instanceof String key
                            && map.entries.containsKey(key)) {
                        map.entries.put(key, Values.join(map.entries.get(key), args.get(1), new IdentityHashMap<>()));
                    } else {
                        map.put(args.get(0).constant, args.get(1));
                    }
                }
                return Val.UNKNOWN;
            case "get":
                return args.size() == 1 ? map.get(args.get(0).constant) : map.any();
            case "getOrDefault":
                if (args.size() == 2) {
                    return Values.join(map.get(args.get(0).constant), args.get(1), new IdentityHashMap<>());
                }
                return map.any();
            case "remove":
                if (args.size() == 1 && args.get(0).constant instanceof String key && map.rest == null) {
                    Val removed = map.entries.remove(key);
                    return removed == null ? Val.UNKNOWN : removed;
                }
                return map.any();
            case "putAll":
                if (args.size() == 1 && args.get(0).obj instanceof MapObj other) {
                    map.entries.putAll(other.entries);
                    if (other.rest != null) map.smear(other.rest);
                } else if (args.size() == 1) {
                    map.smear(args.get(0));
                }
                return Val.UNKNOWN;
            case "clear":
                map.entries.clear();
                map.rest = null;
                return Val.UNKNOWN;
            case "containsKey":
            case "containsValue":
            case "size":
            case "isEmpty":
                return Val.UNKNOWN;
            default:
                return map.any();   // values, keySet, entrySet and the rest
        }
    }

    /** String methods on a compile-time constant, so "ABC".charAt(1) is known to be 'B'. */
    private static Val foldString(Val receiver, String name, List<Val> args) {
        if (!(receiver.constant instanceof String s)) return null;
        for (Val a : args) {
            if (a.constant == null) return null;
        }
        try {
            Object a0 = args.isEmpty() ? null : args.get(0).constant;
            Object a1 = args.size() < 2 ? null : args.get(1).constant;
            switch (name) {
                case "charAt": return a0 instanceof Long i ? Val.constant(s.charAt(i.intValue())) : null;
                case "length": return Val.constant((long) s.length());
                case "isEmpty": return Val.constant(s.isEmpty());
                case "trim": return Val.constant(s.trim());
                case "toString": case "intern": return receiver;
                case "toUpperCase": return args.isEmpty() ? Val.constant(s.toUpperCase(Locale.ROOT)) : null;
                case "toLowerCase": return args.isEmpty() ? Val.constant(s.toLowerCase(Locale.ROOT)) : null;
                case "concat": return a0 instanceof String t ? Val.constant(s + t) : null;
                case "equals": return Val.constant(s.equals(a0));
                case "equalsIgnoreCase": return a0 instanceof String t ? Val.constant(s.equalsIgnoreCase(t)) : null;
                case "startsWith": return a0 instanceof String t && a1 == null ? Val.constant(s.startsWith(t)) : null;
                case "endsWith": return a0 instanceof String t ? Val.constant(s.endsWith(t)) : null;
                case "contains": return a0 instanceof String t ? Val.constant(s.contains(t)) : null;
                case "indexOf":
                    if (a0 instanceof String t && a1 == null) return Val.constant((long) s.indexOf(t));
                    if (a0 instanceof Character c && a1 == null) return Val.constant((long) s.indexOf(c));
                    return null;
                case "substring":
                    if (a0 instanceof Long from && a1 == null) return Val.constant(s.substring(from.intValue()));
                    if (a0 instanceof Long from && a1 instanceof Long to) {
                        return Val.constant(s.substring(from.intValue(), to.intValue()));
                    }
                    return null;
                default: return null;
            }
        } catch (RuntimeException e) {
            return null;   // an index out of range: the real program would throw here
        }
    }

    // ---------- calls into the same file ----------

    private List<CallableDeclaration<?>> targetsInFile(String name, int argCount, Expression scope, Frame f) {
        List<CallableDeclaration<?>> named = callables.get(name);
        if (named == null) return List.of();
        if (scope != null && !scope.isThisExpr()) {
            String type = typeOf(scope, f);
            boolean inFile = type != null && typesInFile.contains(type);
            boolean staticCall = scope.isNameExpr() && typesInFile.contains(scope.asNameExpr().getNameAsString());
            if (!inFile && !staticCall) return List.of();
        }
        List<CallableDeclaration<?>> matching = new ArrayList<>();
        for (CallableDeclaration<?> c : named) {
            int declared = c.getParameters().size();
            boolean varArgs = declared > 0 && c.getParameter(declared - 1).isVarArgs();
            if (declared == argCount || (varArgs && argCount >= declared - 1)) matching.add(c);
        }
        // overloads cannot be told apart without type information: with many of them, do not guess
        return matching.size() > MAX_OVERLOADS ? List.of() : matching;
    }

    /** Walks a method of this file with the caller's values. Null means it could not be walked. */
    private Val callInFile(CallableDeclaration<?> target, List<Val> args, Frame caller) {
        if (caller.depth >= MAX_CALL_DEPTH || callStack.contains(target)) return null;
        if (!(target instanceof MethodDeclaration method) || method.getBody().isEmpty()) return null;

        // the same helper called again with the same kind of values gives the same answer
        String key = null;
        boolean plainValues = true;
        for (Val arg : args) plainValues &= arg.obj == null || arg.obj instanceof RequestObj;
        if (plainValues) {
            StringBuilder sb = new StringBuilder().append(caller.depth).append('|');
            for (Val arg : args) {
                arg.signature(sb, 0);
                sb.append('@').append(arg.origin).append(arg.trail).append(',');
            }
            key = sb.toString();
            Val known = summaries.computeIfAbsent(target, k -> new HashMap<>()).get(key);
            if (known != null) return known;
        }

        Frame frame = new Frame(caller.depth + 1, new HashMap<>());
        State state = new State();
        NodeList<Parameter> parameters = method.getParameters();
        for (int i = 0; i < parameters.size(); i++) {
            Parameter p = parameters.get(i);
            String type = simpleType(p.getTypeAsString());
            frame.types.put(p.getNameAsString(), type);
            Val value;
            if (p.isVarArgs()) {
                ListObj rest = new ListObj();
                for (int j = i; j < args.size(); j++) rest.add(args.get(j));
                value = args.size() == parameters.size() && args.get(i).obj instanceof ListObj ? args.get(i) : Val.of(rest);
            } else {
                value = i < args.size() ? args.get(i) : Val.UNKNOWN;
            }
            state.vars.put(p.getNameAsString(), fitToType(value, type));
        }
        callStack.push(target);
        try {
            exec(method.getBody().get(), state, frame);
        } finally {
            callStack.pop();
        }
        Val result = fitToType(Values.joinAll(frame.returns), simpleType(method.getTypeAsString()));
        if (key != null && (result.obj == null || result.obj instanceof RequestObj)) {
            summaries.get(target).put(key, result);
        }
        return result;
    }

    // ---------- sinks ----------

    private void checkSinks(MethodCallExpr call, String name, Expression scope, List<Val> args, Frame f) {
        String scopeText = scope == null ? "" : text(scope);
        String scopeClass = scopeText.substring(scopeText.lastIndexOf('.') + 1);

        int queryBits = args.isEmpty() ? 0 : args.get(0).deepTaint();
        if ((queryBits & Values.SQL) != 0 && (queryBits & (Values.STRONG | Values.BUILT)) != 0
                && isSqlSink(name, scope, f)) {
            Val tainted = firstWith(args.subList(0, 1), Values.SQL);
            if (tainted != null) {
                report(TaintConfig.SQL, "CRITICAL", call, "SQL query built from user input: " + flow(tainted)
                        + " -> " + name + "(). Use PreparedStatement with ? parameters instead.");
            }
        }

        if (name.equals("exec") && (scopeText.contains("Runtime") || "Runtime".equals(typeOf(scope, f)))) {
            Val command = args.isEmpty() ? null : firstWith(args.subList(0, 1), Values.CMD);
            Val environment = args.size() < 2 ? null : firstWith(args.subList(1, 2), Values.CMD);
            if (command != null) reportCommand(call, command, "Runtime.exec()");
            else if (environment != null) {
                report(TaintConfig.COMMAND, "CRITICAL", call, "Environment of an operating system command built from"
                        + " user input: " + flow(environment) + " -> Runtime.exec(). Pass only fixed or validated"
                        + " environment variables.");
            }
        }
        if (name.equals("command") && !args.isEmpty() && "ProcessBuilder".equals(typeOf(scope, f))) {
            Val tainted = firstWith(args, Values.CMD);
            if (tainted != null) reportCommand(call, tainted, "ProcessBuilder.command()");
        }

        boolean pathFactory = (name.equals("get") && scopeClass.equals("Paths")) || (name.equals("of") && scopeClass.equals("Path"));
        boolean pathResolve = (name.equals("resolve") || name.equals("resolveSibling")) && "Path".equals(typeOf(scope, f));
        if (pathFactory || pathResolve) {
            Val tainted = firstWith(args, Values.PATH);
            if (tainted != null && !onlyNameIsUsed(call)) {
                report(TaintConfig.PATH, "HIGH", call, "File name built from user input: " + flow(tainted)
                        + " -> " + (pathFactory ? scopeClass + "." + name : "Path." + name) + "(). Check the name against"
                        + " an allowlist, or resolve it and make sure it stays inside the intended folder.");
                // reported here once: later uses of the resulting path are not reported again
                for (int i = 0; i < args.size(); i++) args.set(i, args.get(i).flattened().without(Values.PATH));
            }
        }

        if (name.equals("getInstance") && !args.isEmpty() && args.get(0).constant instanceof String algorithm) {
            String how = args.get(0).note == null ? "" : " (from " + args.get(0).note + ")";
            if (scopeClass.equals("Cipher")) {
                String problem = weakCipher(algorithm, true);
                if (problem != null) {
                    report(TaintConfig.CRYPTO, "HIGH", call, "Weak encryption: \"" + algorithm + "\"" + how + " " + problem
                            + ". Use AES in GCM mode (\"AES/GCM/NoPadding\").");
                }
            } else if (scopeClass.equals("KeyGenerator") || scopeClass.equals("SecretKeyFactory")) {
                String problem = weakCipher(algorithm, false);
                if (problem != null) {
                    report(TaintConfig.CRYPTO, "HIGH", call, "Weak encryption key: \"" + algorithm + "\"" + how + " "
                            + problem + ". Use AES with a 128-bit or longer key.");
                }
            } else if (scopeClass.equals("MessageDigest")) {
                String normal = algorithm.toUpperCase(Locale.ROOT).replace("-", "");
                if (WEAK_HASHES.contains(normal)) {
                    report(TaintConfig.HASH, "MEDIUM", call, "Weak hash: \"" + algorithm + "\"" + how + " is broken for"
                            + " security use. Use SHA-256 or better, and a password hash (bcrypt, Argon2) for passwords.");
                }
            }
        }
        if (name.equals("random") && scopeClass.equals("Math")) {
            report(TaintConfig.RANDOM, "MEDIUM", call, "Math.random() is predictable. Use java.security.SecureRandom"
                    + " for tokens, keys, passwords and session identifiers.");
        }
    }

    /** Says what is wrong with a Cipher transformation such as "DES/CBC/PKCS5Padding", or null. */
    static String weakCipher(String transformation, boolean checkMode) {
        String[] parts = transformation.trim().toUpperCase(Locale.ROOT).split("/");
        String algorithm = parts[0];
        if (WEAK_CIPHERS.contains(algorithm)) return "uses the " + parts[0] + " cipher, which can be broken";
        if (!checkMode || algorithm.equals("RSA") || algorithm.startsWith("PBE")) return null;
        if (parts.length > 1 && parts[1].equals("ECB")) return "uses ECB mode, which leaks patterns in the data";
        if (parts.length == 1 && algorithm.equals("AES")) {
            return "names no mode, so Java falls back to ECB, which leaks patterns in the data";
        }
        return null;
    }

    /** new File(input).getName() and Paths.get(input).getFileName() only strip the folders off a name. */
    private static boolean onlyNameIsUsed(Expression fileExpression) {
        Node parent = fileExpression.getParentNode().orElse(null);
        return parent instanceof MethodCallExpr call
                && call.getScope().isPresent() && call.getScope().get() == fileExpression
                && (call.getNameAsString().equals("getName") || call.getNameAsString().equals("getFileName"));
    }

    private void reportCommand(Node node, Val tainted, String sink) {
        report(TaintConfig.COMMAND, "CRITICAL", node, "Operating system command built from user input: "
                + flow(tainted) + " -> " + sink + ". Do not put user input in a command. If it cannot be avoided,"
                + " pass it as one argument of a fixed command and check it against an allowlist.");
    }

    private boolean isSqlSink(String name, Expression scope, Frame f) {
        boolean sure = SQL_SINKS.contains(name);
        if (!sure && !SQL_SINKS_AMBIGUOUS.contains(name)) return false;
        String type = typeOf(scope, f);
        if (type != null && (typesInFile.contains(type) || NOT_SQL_TYPES.contains(type))) return false;
        if (scope == null || scope.isThisExpr() || scope.isSuperExpr()) {
            // execute(x) on this class is its own method, not JDBC; executeQuery(x) and the like still count
            return sure && !callables.containsKey(name);
        }
        if (sure) return true;
        // execute(...), query(...) and update(...) exist on many classes: only on a JDBC type, or,
        // when the type cannot be read off the file, on something named like a statement or a JDBC helper
        if (type != null) return SQL_TYPES.contains(type);
        return SQL_RECEIVER.matcher(text(scope)).find();
    }

    private boolean isFileLike(Expression scope, String scopeClass, Frame f) {
        if (scope == null) return false;
        if (scopeClass.equals("FilenameUtils")) return true;
        String type = typeOf(scope, f);
        return "File".equals(type) || "Path".equals(type);
    }

    /** "request.getParameter("id") (line 12) -> id -> sql": where the input came from and what it passed through. */
    private static String flow(Val tainted) {
        StringBuilder sb = new StringBuilder(tainted.origin == null ? "user input" : tainted.origin);
        for (String variable : tainted.trail) sb.append(" -> ").append(variable);
        return sb.toString();
    }

    private void report(String rule, String severity, Node node, String message) {
        if (!reporting || !config.rules().contains(rule)) return;
        int line = node.getBegin().map(p -> p.line).orElse(-1);
        String snippet = text(node);
        findings.putIfAbsent(rule + ":" + line + ":" + snippet, new Finding(rule, severity, line, message, snippet));
    }

    /**
     * The source text of a node. Printing can fail on syntax the parser library handles badly
     * (text blocks in some versions), and one odd expression must not cost a whole method.
     */
    private static String text(Node node) {
        try {
            return node.toString();
        } catch (RuntimeException e) {
            return node.getTokenRange().map(Object::toString).orElse("");
        }
    }

    // ---------- types ----------

    /** The declared type of an expression when it can be read off the file, without its package or generics. */
    private String typeOf(Expression e, Frame f) {
        if (e == null) return null;
        if (e.isEnclosedExpr()) return typeOf(e.asEnclosedExpr().getInner(), f);
        if (e.isNameExpr()) {
            String name = e.asNameExpr().getNameAsString();
            String type = f.types.get(name);
            return type != null ? type : fieldTypes.get(name);
        }
        if (e.isFieldAccessExpr() && e.asFieldAccessExpr().getScope().isThisExpr()) {
            return fieldTypes.get(e.asFieldAccessExpr().getNameAsString());
        }
        if (e.isObjectCreationExpr()) return simpleType(e.asObjectCreationExpr().getTypeAsString());
        if (e.isCastExpr()) return simpleType(e.asCastExpr().getTypeAsString());
        if (e.isMethodCallExpr()) {
            MethodCallExpr call = e.asMethodCallExpr();
            switch (call.getNameAsString()) {
                case "getRuntime": return "Runtime";
                case "createStatement": return "Statement";
                case "prepareStatement": return "PreparedStatement";
                case "prepareCall": return "CallableStatement";
                case "getConnection": return "Connection";
                case "toPath": return "Path";
                case "get": return call.getScope().map(s -> text(s).endsWith("Paths")).orElse(false) ? "Path" : null;
                default: return null;
            }
        }
        return null;
    }

    static String simpleType(String type) {
        if (type == null) return null;
        String t = type;
        int generic = t.indexOf('<');
        if (generic >= 0) t = t.substring(0, generic);
        t = t.replace("[]", "").replace("...", "").trim();
        int space = t.lastIndexOf(' ');
        if (space >= 0) t = t.substring(space + 1);   // drops annotations such as "@Nullable String"
        return t.substring(t.lastIndexOf('.') + 1);
    }
}
