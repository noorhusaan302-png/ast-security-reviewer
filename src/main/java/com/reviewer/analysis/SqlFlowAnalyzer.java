package com.reviewer.analysis;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import com.github.javaparser.ast.type.Type;
import com.reviewer.analysis.State.Kind;
import com.reviewer.analysis.State.Obj;
import com.reviewer.analysis.Value.Taint;
import com.reviewer.engine.ProjectIndex;
import com.reviewer.model.Finding;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Bounded, flow-sensitive abstract interpretation of one compilation unit.
 *
 * <p>Every method is analysed with unknown parameters, except private methods that have callers in
 * the unit, which are analysed in their callers' contexts. Project calls are inlined to a fixed
 * depth. This is a review aid: reflection, frameworks, concurrency and unindexed code are not
 * modelled, and exhausted limits are reported through {@link #incomplete()}.
 */
public final class SqlFlowAnalyzer {
    private static final int MAX_DEPTH = 5;
    private static final int MAX_STEPS_PER_ENTRY = 60_000;
    private static final int MAX_STEPS_PER_UNIT = 3_000_000;
    private static final int MAX_TARGETS = 12;
    private static final int MAX_ITEMS = 256;
    private static final int MAX_TEXT = 4_096;

    private final ProjectIndex project;
    private final CompilationUnit unit;
    private final Map<Node, Finding> findings = new IdentityHashMap<>();
    private final Deque<Node> callStack = new ArrayDeque<>();
    private final Set<Node> reached = Collections.newSetFromMap(new IdentityHashMap<>());
    private final Map<Node, Set<String>> assignedFields = new IdentityHashMap<>();
    private final Set<String> incomplete = new LinkedHashSet<>();
    private int steps, entrySteps, nextRef = 1;
    private long deadline;
    private static final int MAX_FOREIGN_UNITS = 48;
    private final Map<CompilationUnit, Map<String, TypeDeclaration<?>>> localTypes = new IdentityHashMap<>();
    private final Map<CompilationUnit, Boolean> foreign = new IdentityHashMap<>();

    /** Thrown to abandon one entry point without losing the rest of the unit. */
    private static final class Budget extends RuntimeException {
        Budget() { super(null, null, false, false); }
    }

    private static final class Frame {
        final TypeDeclaration<?> owner;
        final Map<String, String> declared = new HashMap<>();
        final int self;
        Value result;
        State exit;
        final Deque<List<State>> breaks = new ArrayDeque<>();
        final Deque<List<State>> continues = new ArrayDeque<>();
        Frame(TypeDeclaration<?> owner, int self) { this.owner = owner; this.self = self; }
    }

    public SqlFlowAnalyzer(CompilationUnit unit, ProjectIndex project) {
        this.unit = unit;
        this.project = project;
    }

    /** Each parsed file held by one analysis costs memory, so their number is bounded. */
    private boolean admit(Node node) {
        var owner = node.findCompilationUnit().orElse(null);
        if (owner == null || owner == unit || foreign.containsKey(owner)) return true;
        if (foreign.size() >= MAX_FOREIGN_UNITS) {
            incomplete.add("cross-file limit reached");
            return false;
        }
        foreign.put(owner, Boolean.TRUE);
        return true;
    }

    public Set<String> incomplete() { return Collections.unmodifiableSet(incomplete); }

    /** Sink findings located in this unit, in source order. */
    public List<Finding> analyze() {
        // Step budgets do not bound the cost of each step, so elapsed time is limited as well.
        deadline = System.nanoTime() + Long.getLong("reviewer.maxUnitMillis", 5_000L) * 1_000_000;
        // Only sinks written in this unit are reported, so without one there is nothing to interpret.
        if (unit.findFirst(MethodCallExpr.class, c -> JavaModels.isSinkName(c.getNameAsString())).isEmpty())
            return List.of();
        var methods = unit.findAll(BodyDeclaration.class, b -> b instanceof MethodDeclaration
            || b instanceof ConstructorDeclaration || b instanceof InitializerDeclaration);
        var calls = new HashSet<String>();
        unit.findAll(MethodCallExpr.class).forEach(c -> calls.add(c.getNameAsString() + "/" + c.getArguments().size()));
        var deferred = new ArrayList<MethodDeclaration>();
        for (BodyDeclaration<?> body : methods) {
            if (body instanceof MethodDeclaration method && method.isPrivate()
                    && calls.contains(method.getNameAsString() + "/" + method.getParameters().size())) {
                deferred.add(method);
                continue;
            }
            entry(body);
        }
        for (MethodDeclaration method : deferred) if (!reached.contains(method)) entry(method);
        return findings.entrySet().stream()
            .filter(e -> e.getKey().findCompilationUnit().orElse(null) == unit)
            .map(Map.Entry::getValue)
            .sorted(Comparator.comparingInt(Finding::lineNumber))
            .toList();
    }

    private void entry(BodyDeclaration<?> body) {
        entrySteps = 0;
        callStack.clear();
        var state = new State();
        var owner = (TypeDeclaration<?>) body.findAncestor(TypeDeclaration.class).orElse(null);
        int self = allocate(state, Obj.of(Kind.INSTANCE, qualifiedName(owner)));
        var frame = new Frame(owner, self);
        try {
            if (body instanceof CallableDeclaration<?> callable) {
                for (Parameter parameter : callable.getParameters()) {
                    bind(state, frame, parameter.getNameAsString(), parameter.getTypeAsString(), entryValue(parameter));
                }
                callStack.push(callable);
                if (callable instanceof MethodDeclaration method) method.getBody().ifPresent(b -> execute(b, state, frame));
                else execute(((ConstructorDeclaration) callable).getBody(), state, frame);
            } else {
                execute(((InitializerDeclaration) body).getBody(), state, frame);
            }
        } catch (Budget exhausted) {
            incomplete.add("analysis budget exceeded");
            syntacticFallback(body);
        } catch (StackOverflowError tooDeep) {
            incomplete.add("source nesting too deep");
            syntacticFallback(body);
        }
    }

    /** When interpretation is abandoned, keep every dynamic sink argument visible as a weak lead. */
    private void syntacticFallback(Node body) {
        body.walk(MethodCallExpr.class, call -> {
            if (JavaModels.isSinkName(call.getNameAsString()) && !call.getArguments().isEmpty()
                    && !call.getArgument(0).isLiteralExpr() && !findings.containsKey(call)) {
                report(call, Value.UNKNOWN, "LOW");
            }
        });
    }

    private Value entryValue(Parameter parameter) {
        String type = parameter.getTypeAsString();
        if (JavaModels.NUMERIC_TYPES.contains(type)) return Value.of(Taint.CLEAN, type);
        boolean external = parameter.getAnnotations().stream()
            .anyMatch(a -> JavaModels.ENTRY_ANNOTATIONS.contains(a.getName().getIdentifier()));
        return Value.of(external ? Taint.TAINTED : Taint.UNKNOWN, type);
    }

    private void bind(State state, Frame frame, String name, String type, Value value) {
        frame.declared.put(name, type);
        state.vars.put(name, coerce(value, type));
    }

    private static Value coerce(Value value, String declared) {
        if (declared == null || declared.equals("var")) return value;
        if (JavaModels.NUMERIC_TYPES.contains(declared)) return new Value(Taint.CLEAN, value.constant(), declared, 0, false);
        return value.withType(declared);
    }

    private int allocate(State state, Obj object) {
        int ref = nextRef++;
        state.heap.put(ref, object);
        return ref;
    }

    private void step() {
        if (++entrySteps > MAX_STEPS_PER_ENTRY || ++steps > MAX_STEPS_PER_UNIT
                || (steps & 255) == 0 && System.nanoTime() - deadline > 0) throw new Budget();
    }

    // ---------------------------------------------------------------- statements

    /** Returns the state after the statement, or null when control cannot continue. */
    private State execute(Statement statement, State state, Frame frame) {
        if (state == null) return null;
        step();
        if (statement instanceof BlockStmt block) {
            State current = state;
            for (Statement child : block.getStatements()) {
                current = execute(child, current, frame);
                if (current == null) break;
            }
            return current;
        }
        if (statement instanceof ExpressionStmt expression) {
            evaluate(expression.getExpression(), state, frame);
            return state;
        }
        if (statement instanceof IfStmt branch) return executeIf(branch, state, frame);
        if (statement instanceof ReturnStmt returned) {
            if (returned.getExpression().isPresent()) {
                Value value = evaluate(returned.getExpression().get(), state, frame);
                frame.result = frame.result == null ? value : frame.result.join(value);
            }
            frame.exit = State.merge(frame.exit, state.copy(), true);
            return null;
        }
        if (statement instanceof ThrowStmt thrown) {
            evaluate(thrown.getExpression(), state, frame);
            return null;
        }
        if (statement instanceof SwitchStmt choice) return executeSwitch(choice, state, frame);
        if (statement instanceof WhileStmt loop) {
            return loop(loop.getCondition(), state, frame, s -> execute(loop.getBody(), s, frame), false);
        }
        if (statement instanceof DoStmt loop) {
            return loop(loop.getCondition(), state, frame, s -> execute(loop.getBody(), s, frame), true);
        }
        if (statement instanceof ForStmt loop) {
            loop.getInitialization().forEach(e -> evaluate(e, state, frame));
            return loop(loop.getCompare().orElse(null), state, frame, s -> {
                State after = execute(loop.getBody(), s, frame);
                if (after != null) loop.getUpdate().forEach(e -> evaluate(e, after, frame));
                return after;
            }, false);
        }
        if (statement instanceof ForEachStmt loop) {
            Value source = evaluate(loop.getIterable(), state, frame);
            Value element = elements(source, state);
            var variable = loop.getVariable().getVariable(0);
            return loop(null, state, frame, s -> {
                bind(s, frame, variable.getNameAsString(), variable.getTypeAsString(), element);
                return execute(loop.getBody(), s, frame);
            }, false);
        }
        if (statement instanceof TryStmt attempt) return executeTry(attempt, state, frame);
        if (statement instanceof SynchronizedStmt locked) return execute(locked.getBody(), state, frame);
        if (statement instanceof LabeledStmt labeled) return execute(labeled.getStatement(), state, frame);
        if (statement instanceof BreakStmt) {
            if (frame.breaks.isEmpty()) return state;
            frame.breaks.peek().add(state.copy());
            return null;
        }
        if (statement instanceof ContinueStmt) {
            if (frame.continues.isEmpty()) return state;
            frame.continues.peek().add(state.copy());
            return null;
        }
        if (statement instanceof YieldStmt yielded) {
            evaluate(yielded.getExpression(), state, frame);
            return state;
        }
        if (statement instanceof AssertStmt assertion) {
            evaluate(assertion.getCheck(), state, frame);
            return state;
        }
        if (statement instanceof ExplicitConstructorInvocationStmt chained) {
            chained.getArguments().forEach(a -> evaluate(a, state, frame));
        }
        return state;
    }

    private State executeIf(IfStmt branch, State state, Frame frame) {
        Value condition = evaluate(branch.getCondition(), state, frame);
        if (condition.constant() instanceof Boolean known) {
            if (known) return execute(branch.getThenStmt(), state, frame);
            return branch.getElseStmt().map(s -> execute(s, state, frame)).orElse(state);
        }
        State whenTrue = state.copy();
        refine(branch.getCondition(), true, whenTrue, frame);
        State afterThen = execute(branch.getThenStmt(), whenTrue, frame);
        State whenFalse = state.copy();
        refine(branch.getCondition(), false, whenFalse, frame);
        State afterElse = branch.getElseStmt().map(s -> execute(s, whenFalse, frame)).orElse(whenFalse);
        return State.merge(afterThen, afterElse, true);
    }

    /** A regular expression whose matches can only contain letters, digits and underscores. */
    private static final Pattern RESTRICTIVE_PATTERN = Pattern.compile(
        "\\^?(?:(?:\\[(?:a-z|A-Z|0-9|_|\\\\d|\\\\w)+\\]|\\\\d|\\\\w)(?:[+*?]|\\{\\d+(?:,\\d*)?\\})?)+\\$?");

    /** Recognise allow-list checks: equality with a constant, or membership of a constant collection. */
    private void refine(Expression condition, boolean truth, State state, Frame frame) {
        if (condition instanceof EnclosedExpr enclosed) refine(enclosed.getInner(), truth, state, frame);
        else if (condition instanceof UnaryExpr not && not.getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT) {
            refine(not.getExpression(), !truth, state, frame);
        } else if (condition instanceof BinaryExpr both
                && both.getOperator() == (truth ? BinaryExpr.Operator.AND : BinaryExpr.Operator.OR)) {
            refine(both.getLeft(), truth, state, frame);
            refine(both.getRight(), truth, state, frame);
        } else if (truth && condition instanceof MethodCallExpr call && call.getArguments().size() == 1
                && call.getScope().isPresent()) {
            Expression scope = call.getScope().get(), argument = call.getArgument(0);
            String name = call.getNameAsString();
            if (name.equals("equals") || name.equals("equalsIgnoreCase")) {
                if (argument.isNameExpr() && scope.isStringLiteralExpr()) markAllowed(argument, state);
                else if (scope.isNameExpr() && argument.isStringLiteralExpr()) markAllowed(scope, state);
            } else if (name.equals("matches") && scope.isNameExpr() && argument.isStringLiteralExpr()
                    && RESTRICTIVE_PATTERN.matcher(argument.asStringLiteralExpr().asString()).matches()) {
                markAllowed(scope, state);
            } else if (name.equals("contains") && argument.isNameExpr()) {
                Value collection = evaluate(scope, state, frame);
                Obj object = state.heap.get(collection.ref());
                if (object != null && object.exact() && object.kind() == Kind.LIST && !object.items().isEmpty()
                        && object.items().stream().allMatch(v -> v.constant() != null)) markAllowed(argument, state);
            }
        }
    }

    private static void markAllowed(Expression variable, State state) {
        state.vars.computeIfPresent(variable.asNameExpr().getNameAsString(),
            (name, value) -> new Value(Taint.CLEAN, null, value.type(), 0, false));
    }

    private State executeSwitch(SwitchStmt choice, State state, Frame frame) {
        Value selector = evaluate(choice.getSelector(), state, frame);
        var entries = choice.getEntries();
        boolean arrows = entries.stream().anyMatch(e -> e.getType() != SwitchEntry.Type.STATEMENT_GROUP);
        int chosen = -1, fallback = -1;
        boolean decidable = selector.constant() != null;
        for (int i = 0; i < entries.size(); i++) {
            var labels = entries.get(i).getLabels();
            if (labels.isEmpty()) fallback = i;
            for (Expression label : labels) {
                Value value = evaluate(label, state, frame);
                if (value.constant() == null) decidable = false;
                else if (value.constant().equals(selector.constant()) && chosen < 0) chosen = i;
            }
        }
        var breaks = new ArrayList<State>();
        frame.breaks.push(breaks);
        State result = null;
        if (decidable) {
            int start = chosen >= 0 ? chosen : fallback;
            result = start < 0 ? state : runCases(entries, start, state, frame, arrows);
        } else {
            State falling = null;
            for (var entry : entries) {
                State input = State.merge(state.copy(), falling, true);
                State after = input;
                for (Statement statement : entry.getStatements()) after = execute(statement, after, frame);
                if (arrows) result = State.merge(result, after, true);
                else falling = after;
            }
            if (!arrows) result = falling;
            if (fallback < 0) result = State.merge(result, state, true);
        }
        frame.breaks.pop();
        for (State broken : breaks) result = State.merge(result, broken, true);
        return result;
    }

    private State runCases(List<SwitchEntry> entries, int start, State state, Frame frame, boolean arrows) {
        State current = state;
        for (int i = start; i < entries.size() && current != null; i++) {
            for (Statement statement : entries.get(i).getStatements()) current = execute(statement, current, frame);
            if (arrows) break;
        }
        return current;
    }

    private interface Body { State run(State state); }

    private State loop(Expression condition, State state, Frame frame, Body body, boolean atLeastOnce) {
        if (!atLeastOnce && condition != null
                && Boolean.FALSE.equals(evaluate(condition, state.copy(), frame).constant())) return state;
        // A literally endless loop is only left through a break, so the entry state does not flow past it.
        boolean endless = condition == null
            || condition instanceof BooleanLiteralExpr literal && literal.getValue();
        var breaks = new ArrayList<State>();
        var continues = new ArrayList<State>();
        frame.breaks.push(breaks);
        frame.continues.push(continues);
        State current = state;
        // Two passes are enough for taint to cross one loop-carried assignment.
        for (int pass = 0; pass < 2; pass++) {
            if (condition != null && (pass > 0 || !atLeastOnce)) evaluate(condition, current, frame);
            State after = body.run(current.copy());
            for (State next : continues) after = State.merge(after, next, false);
            continues.clear();
            if (after == null) break;
            current = State.merge(current, after, false);
        }
        frame.breaks.pop();
        frame.continues.pop();
        if (endless && !breaks.isEmpty()) current = null;
        for (State broken : breaks) current = State.merge(current, broken, false);
        return current;
    }

    private State executeTry(TryStmt attempt, State state, Frame frame) {
        attempt.getResources().forEach(r -> evaluate(r, state, frame));
        State before = state.copy();
        State after = execute(attempt.getTryBlock(), state, frame);
        State result = after;
        for (CatchClause clause : attempt.getCatchClauses()) {
            State caught = State.merge(before.copy(), after == null ? null : after.copy(), false);
            bind(caught, frame, clause.getParameter().getNameAsString(), clause.getParameter().getTypeAsString(),
                Value.UNKNOWN);
            result = State.merge(result, execute(clause.getBody(), caught, frame), false);
        }
        if (attempt.getFinallyBlock().isPresent()) {
            State entry = result != null ? result : before;
            State finished = execute(attempt.getFinallyBlock().get(), entry, frame);
            return result == null ? null : finished;
        }
        return result;
    }

    // ---------------------------------------------------------------- expressions

    private Value evaluate(Expression expression, State state, Frame frame) {
        step();
        if (expression instanceof StringLiteralExpr text) return Value.constant(text.asString());
        if (expression instanceof TextBlockLiteralExpr text) return Value.constant(text.asString());
        if (expression instanceof IntegerLiteralExpr number) return integral(number.asNumber());
        if (expression instanceof LongLiteralExpr number) return integral(number.asNumber());
        if (expression instanceof CharLiteralExpr character) return Value.constant(character.asChar());
        if (expression instanceof BooleanLiteralExpr flag) return Value.constant(flag.getValue());
        if (expression instanceof NullLiteralExpr) return Value.constant(Value.NULL);
        if (expression.isLiteralExpr()) return Value.CLEAN;
        if (expression instanceof EnclosedExpr enclosed) return evaluate(enclosed.getInner(), state, frame);
        if (expression instanceof NameExpr name) return read(name.getNameAsString(), expression, state, frame);
        if (expression instanceof BinaryExpr binary) return binary(binary, state, frame);
        if (expression instanceof UnaryExpr unary) return unary(unary, state, frame);
        if (expression instanceof MethodCallExpr call) return call(call, state, frame);
        if (expression instanceof ObjectCreationExpr creation) return create(creation, state, frame);
        if (expression instanceof FieldAccessExpr access) return field(access, state, frame);
        if (expression instanceof VariableDeclarationExpr declaration) {
            for (VariableDeclarator variable : declaration.getVariables()) {
                String type = variable.getTypeAsString();
                Value value = variable.getInitializer()
                    .map(i -> i instanceof ArrayInitializerExpr array ? array(array, type, state, frame)
                        : evaluate(i, state, frame))
                    .orElse(Value.UNKNOWN);
                bind(state, frame, variable.getNameAsString(), type.equals("var") ? value.type() : type, value);
            }
            return Value.CLEAN;
        }
        if (expression instanceof AssignExpr assignment) return assign(assignment, state, frame);
        if (expression instanceof CastExpr cast) {
            return coerce(evaluate(cast.getExpression(), state, frame), cast.getTypeAsString());
        }
        if (expression instanceof ConditionalExpr conditional) {
            Value test = evaluate(conditional.getCondition(), state, frame);
            if (test.constant() instanceof Boolean known) {
                return evaluate(known ? conditional.getThenExpr() : conditional.getElseExpr(), state, frame);
            }
            State whenTrue = state.copy();
            refine(conditional.getCondition(), true, whenTrue, frame);
            return evaluate(conditional.getThenExpr(), whenTrue, frame)
                .join(evaluate(conditional.getElseExpr(), state, frame));
        }
        if (expression instanceof ArrayAccessExpr access) {
            Value array = evaluate(access.getName(), state, frame);
            Value index = evaluate(access.getIndex(), state, frame);
            Obj object = state.heap.get(array.ref());
            if (object != null && object.exact() && index.constant() instanceof Long i
                    && i >= 0 && i < object.items().size()) return object.items().get(i.intValue());
            return elements(array, state);
        }
        if (expression instanceof ArrayCreationExpr creation) {
            creation.getLevels().forEach(l -> l.getDimension().ifPresent(d -> evaluate(d, state, frame)));
            String type = creation.getElementType().asString() + "[]";
            if (creation.getInitializer().isPresent()) return array(creation.getInitializer().get(), type, state, frame);
            Obj empty = Obj.of(Kind.ARRAY, type).smash(Value.CLEAN);
            return new Value(Taint.CLEAN, null, type, allocate(state, empty), false);
        }
        if (expression instanceof ArrayInitializerExpr array) return array(array, null, state, frame);
        if (expression instanceof InstanceOfExpr check) {
            evaluate(check.getExpression(), state, frame);
            check.getPattern().ifPresent(pattern -> pattern.toTypePatternExpr().ifPresent(named -> bind(state, frame,
                named.getNameAsString(), named.getTypeAsString(), evaluate(check.getExpression(), state, frame))));
            return Value.CLEAN;
        }
        if (expression instanceof LambdaExpr lambda) {
            // Analyse the body against the captured state so sinks inside callbacks are seen.
            State captured = state.copy();
            var inner = new Frame(frame.owner, frame.self);
            inner.declared.putAll(frame.declared);
            lambda.getParameters().forEach(p -> captured.vars.put(p.getNameAsString(), Value.UNKNOWN));
            execute(lambda.getBody(), captured, inner);
            return Value.UNKNOWN;
        }
        if (expression instanceof SwitchExpr choice) {
            evaluate(choice.getSelector(), state, frame);
            Value result = null;
            for (SwitchEntry entry : choice.getEntries()) {
                State branch = state.copy();
                for (Statement statement : entry.getStatements()) {
                    Value value = statement instanceof ExpressionStmt e ? evaluate(e.getExpression(), branch, frame)
                        : statement instanceof YieldStmt y ? evaluate(y.getExpression(), branch, frame) : null;
                    if (value == null) execute(statement, branch, frame);
                    else result = result == null ? value : result.join(value);
                }
            }
            return result == null ? Value.UNKNOWN : result;
        }
        return Value.UNKNOWN;
    }

    private static Value integral(Number number) {
        return Value.constant(number.longValue());
    }

    private Value array(ArrayInitializerExpr initializer, String type, State state, Frame frame) {
        var items = new ArrayList<Value>();
        for (Expression item : initializer.getValues()) items.add(evaluate(item, state, frame));
        Obj object = Obj.of(Kind.ARRAY, type);
        object = items.size() <= MAX_ITEMS ? object.withItems(items) : object.withItems(items).smash(null);
        return new Value(Taint.CLEAN, null, type, allocate(state, object), false);
    }

    private Value unary(UnaryExpr unary, State state, Frame frame) {
        Value inner = evaluate(unary.getExpression(), state, frame);
        switch (unary.getOperator()) {
            case LOGICAL_COMPLEMENT:
                return inner.constant() instanceof Boolean b ? Value.constant(!b) : Value.CLEAN;
            case MINUS:
                return inner.constant() instanceof Long n ? Value.constant(-n) : Value.CLEAN;
            case PREFIX_INCREMENT, PREFIX_DECREMENT, POSTFIX_INCREMENT, POSTFIX_DECREMENT:
                if (unary.getExpression() instanceof NameExpr name) state.vars.put(name.getNameAsString(), Value.CLEAN);
                return Value.CLEAN;
            default:
                return inner.constant() != null ? inner : Value.CLEAN;
        }
    }

    private Value binary(BinaryExpr binary, State state, Frame frame) {
        // Long concatenation chains are left-deep; flatten them to avoid deep recursion.
        if (binary.getOperator() == BinaryExpr.Operator.PLUS) {
            var parts = new ArrayDeque<Expression>();
            Expression left = binary;
            while (left instanceof BinaryExpr plus && plus.getOperator() == BinaryExpr.Operator.PLUS) {
                parts.push(plus.getRight());
                left = plus.getLeft();
            }
            Value total = evaluate(left, state, frame);
            while (!parts.isEmpty()) total = plus(total, evaluate(parts.pop(), state, frame), state);
            return total;
        }
        Value left = evaluate(binary.getLeft(), state, frame);
        if (binary.getOperator() == BinaryExpr.Operator.AND && Boolean.FALSE.equals(left.constant())) return left;
        if (binary.getOperator() == BinaryExpr.Operator.OR && Boolean.TRUE.equals(left.constant())) return left;
        Value right = evaluate(binary.getRight(), state, frame);
        Object a = number(left.constant()), b = number(right.constant());
        if (a instanceof Long x && b instanceof Long y) {
            return switch (binary.getOperator()) {
                case MINUS -> Value.constant(x - y);
                case MULTIPLY -> Value.constant(x * y);
                case DIVIDE -> y == 0 ? Value.CLEAN : Value.constant(x / y);
                case REMAINDER -> y == 0 ? Value.CLEAN : Value.constant(x % y);
                case LESS -> Value.constant(x < y);
                case GREATER -> Value.constant(x > y);
                case LESS_EQUALS -> Value.constant(x <= y);
                case GREATER_EQUALS -> Value.constant(x >= y);
                case EQUALS -> Value.constant(x.equals(y));
                case NOT_EQUALS -> Value.constant(!x.equals(y));
                default -> Value.CLEAN;
            };
        }
        if (left.constant() instanceof Boolean x && right.constant() instanceof Boolean y) {
            return switch (binary.getOperator()) {
                case AND -> Value.constant(x && y);
                case OR -> Value.constant(x || y);
                case EQUALS -> Value.constant(x.equals(y));
                case NOT_EQUALS -> Value.constant(!x.equals(y));
                default -> Value.CLEAN;
            };
        }
        return Value.CLEAN;   // every remaining operator yields a number or boolean
    }

    private static Object number(Object constant) {
        return constant instanceof Character c ? Long.valueOf(c) : constant;
    }

    private Value plus(Value left, Value right, State state) {
        boolean text = isText(left) || isText(right);
        if (!text && left.constant() instanceof Object && right.constant() instanceof Object) {
            Object a = number(left.constant()), b = number(right.constant());
            if (a instanceof Long x && b instanceof Long y) return Value.constant(x + y);
        }
        Taint taint = deepTaint(left, state).combine(deepTaint(right, state));
        if (left.constant() != null && right.constant() != null) {
            String joined = String.valueOf(left.constant()) + right.constant();
            if (joined.length() <= MAX_TEXT) return Value.constant(joined);
        }
        boolean dynamic = left.built() || right.built() || left.constant() == null || right.constant() == null;
        return new Value(taint, null, "String", 0, dynamic);
    }

    private static boolean isText(Value value) {
        return value.constant() instanceof String || "String".equals(value.type());
    }

    private Value assign(AssignExpr assignment, State state, Frame frame) {
        Value value = evaluate(assignment.getValue(), state, frame);
        Expression target = assignment.getTarget();
        if (assignment.getOperator() != AssignExpr.Operator.ASSIGN) {
            Value old = evaluate(target, state, frame);
            value = assignment.getOperator() == AssignExpr.Operator.PLUS ? plus(old, value, state) : Value.CLEAN;
        }
        store(target, value, state, frame);
        return value;
    }

    private void store(Expression target, Value value, State state, Frame frame) {
        if (target instanceof NameExpr name) {
            String id = name.getNameAsString();
            if (frame.declared.containsKey(id)) state.vars.put(id, coerce(value, frame.declared.get(id)));
            else storeField(frame, id, value, state);
        } else if (target instanceof FieldAccessExpr access) {
            String id = access.getNameAsString();
            if (access.getScope().isThisExpr()) storeField(frame, id, value, state);
            else if (access.getScope() instanceof NameExpr owner && !frame.declared.containsKey(owner.getNameAsString())) {
                state.vars.put("static:" + owner.getNameAsString() + "." + id, value);
            } else {
                Value holder = evaluate(access.getScope(), state, frame);
                Obj object = state.heap.get(holder.ref());
                if (object != null && object.kind() == Kind.INSTANCE) state.heap.put(holder.ref(), object.with(id, value));
                else taint(access.getScope(), value, state, frame);
            }
        } else if (target instanceof ArrayAccessExpr access) {
            Value array = evaluate(access.getName(), state, frame);
            Value index = evaluate(access.getIndex(), state, frame);
            Obj object = state.heap.get(array.ref());
            if (object == null) taint(access.getName(), value, state, frame);
            else if (object.exact() && index.constant() instanceof Long i && i >= 0 && i < object.items().size()) {
                var items = new ArrayList<>(object.items());
                items.set(i.intValue(), value);
                state.heap.put(array.ref(), object.withItems(items));
            } else state.heap.put(array.ref(), object.smash(value));
        }
    }

    private void storeField(Frame frame, String name, Value value, State state) {
        VariableDeclarator declared = declaredField(frame.owner, name);
        if (declared != null && declared.getParentNode().orElse(null) instanceof FieldDeclaration f && f.isStatic()) {
            state.vars.put("static:" + frame.owner.getNameAsString() + "." + name, value);
        } else {
            Obj self = state.heap.get(frame.self);
            if (self != null) state.heap.put(frame.self, self.with(name, value));
        }
    }

    private Value read(String name, Expression context, State state, Frame frame) {
        Value local = state.vars.get(name);
        if (local != null) return local;
        Obj self = state.heap.get(frame.self);
        if (self != null && self.entries().containsKey(name)) return self.entries().get(name);
        for (TypeDeclaration<?> owner = frame.owner; owner != null;
                owner = (TypeDeclaration<?>) owner.findAncestor(TypeDeclaration.class).orElse(null)) {
            Value stored = state.vars.get("static:" + owner.getNameAsString() + "." + name);
            if (stored != null) return stored;
            VariableDeclarator declared = declaredField(owner, name);
            if (declared != null) return fieldDefault(owner, declared, state, frame);
        }
        if (project != null) {
            var imported = context.findCompilationUnit().stream().flatMap(u -> u.getImports().stream())
                .filter(i -> i.isStatic() && !i.isAsterisk() && i.getNameAsString().endsWith("." + name)).findFirst();
            if (imported.isPresent()) {
                String qualified = imported.get().getNameAsString();
                return staticField(context, qualified.substring(0, qualified.lastIndexOf('.')), name, state, frame);
            }
        }
        return Value.UNKNOWN;
    }

    private static VariableDeclarator declaredField(TypeDeclaration<?> owner, String name) {
        if (owner == null) return null;
        for (var member : owner.getMembers()) {
            if (member instanceof FieldDeclaration field) {
                for (VariableDeclarator variable : field.getVariables()) {
                    if (variable.getNameAsString().equals(name)) return variable;
                }
            }
        }
        return null;
    }

    /** A field keeps its initializer only when nothing in its class can have changed it. */
    private Value fieldDefault(TypeDeclaration<?> owner, VariableDeclarator variable, State state, Frame frame) {
        String type = variable.getTypeAsString();
        var declaration = (FieldDeclaration) variable.getParentNode().orElseThrow();
        boolean fixed = declaration.isFinal() || declaration.isPrivate()
            && !assignedIn(owner).contains(variable.getNameAsString());
        if (fixed && variable.getInitializer().isPresent() && callStack.size() <= MAX_DEPTH
                && !active(variable)) {
            callStack.push(variable);
            try {
                Expression initializer = variable.getInitializer().get();
                var inner = new Frame(owner, frame.self);
                Value value = initializer instanceof ArrayInitializerExpr array ? array(array, type, state, inner)
                    : evaluate(initializer, state, inner);
                return coerce(value, qualify(type, variable));
            } finally {
                callStack.pop();
            }
        }
        return coerce(Value.UNKNOWN, qualify(type, variable));
    }

    private Set<String> assignedIn(TypeDeclaration<?> owner) {
        return assignedFields.computeIfAbsent(owner, type -> {
            var names = new HashSet<String>();
            type.walk(AssignExpr.class, a -> {
                Expression target = a.getTarget();
                while (target instanceof ArrayAccessExpr array) target = array.getName();
                if (target instanceof NameExpr n) names.add(n.getNameAsString());
                else if (target instanceof FieldAccessExpr f) names.add(f.getNameAsString());
            });
            return names;
        });
    }

    /** Distinguishes pkg.Type.StaticField from a qualified type name such as pkg.Type. */
    private boolean declaresStaticField(FieldAccessExpr access) {
        var compilation = access.findCompilationUnit();
        return project != null && compilation.isPresent() && project.resolveStaticField(compilation.get(),
            access.getScope().toString(), access.getNameAsString()).isPresent();
    }

    private Value field(FieldAccessExpr access, State state, Frame frame) {
        String name = access.getNameAsString();
        Expression scope = access.getScope();
        if (scope.isThisExpr()) {
            Obj self = state.heap.get(frame.self);
            if (self != null && self.entries().containsKey(name)) return self.entries().get(name);
            VariableDeclarator declared = declaredField(frame.owner, name);
            return declared == null ? Value.UNKNOWN : fieldDefault(frame.owner, declared, state, frame);
        }
        if (name.equals("length")) {
            Value array = evaluate(scope, state, frame);
            Obj object = state.heap.get(array.ref());
            return object != null && object.exact() ? Value.constant((long) object.items().size()) : Value.CLEAN;
        }
        boolean typeName = scope instanceof FieldAccessExpr
            || scope instanceof NameExpr n && !state.vars.containsKey(n.getNameAsString())
                && declaredField(frame.owner, n.getNameAsString()) == null;
        if (typeName) {
            Value stored = state.vars.get("static:" + scope + "." + name);
            if (stored != null) return stored;
            return staticField(access, scope.toString(), name, state, frame);
        }
        Value holder = evaluate(scope, state, frame);
        Obj object = state.heap.get(holder.ref());
        if (object != null && object.entries().containsKey(name)) return object.entries().get(name);
        return Value.of(deepTaint(holder, state).combine(Taint.UNKNOWN), null);
    }

    private Value staticField(Node context, String type, String name, State state, Frame frame) {
        var compilation = context.findCompilationUnit();
        if (compilation.isEmpty()) return Value.UNKNOWN;
        TypeDeclaration<?> owner = null;
        VariableDeclarator variable = null;
        for (var local : compilation.get().getTypes()) {
            if (local.getNameAsString().equals(type)) {
                owner = local;
                variable = declaredField(local, name);
            }
        }
        if (variable == null && project != null) {
            var found = project.resolveStaticField(compilation.get(), type, name);
            if (found.isPresent() && admit(found.get())) {
                variable = found.get();
                owner = (TypeDeclaration<?>) variable.findAncestor(TypeDeclaration.class).orElse(null);
            }
        }
        if (variable != null && owner != null) {
            return fieldDefault(owner, variable, state, frame);
        }
        // An enum constant cannot carry injected text.
        if (project != null && project.resolveDeclaration(compilation.get(), type)
                .filter(t -> t instanceof EnumDeclaration).isPresent()) return Value.CLEAN;
        return Value.UNKNOWN;
    }

    // ---------------------------------------------------------------- heap helpers

    private Taint deepTaint(Value value, State state) {
        Obj object = state.heap.get(value.ref());
        if (object == null || object.kind() == Kind.INSTANCE) return value.taint();
        Value summary = object.summary();
        return summary == null ? value.taint() : value.taint().combine(summary.taint());
    }

    private Value elements(Value container, State state) {
        Obj object = state.heap.get(container.ref());
        if (object != null && object.kind() != Kind.INSTANCE) {
            Value summary = object.summary();
            return summary == null ? Value.CLEAN : summary;
        }
        return Value.of(container.taint(), null);
    }

    /** Record that untrusted data was put into an object the analyzer does not model. */
    private void taint(Expression holder, Value added, State state, Frame frame) {
        if (holder instanceof NameExpr name && state.vars.containsKey(name.getNameAsString())) {
            Value current = state.vars.get(name.getNameAsString());
            Taint level = current.taint().combine(deepTaint(added, state));
            state.vars.put(name.getNameAsString(), new Value(level, null, current.type(), current.ref(), true));
        }
    }

    // ---------------------------------------------------------------- types

    private static String raw(Type type) {
        return type.isClassOrInterfaceType() ? type.asClassOrInterfaceType().getNameWithScope() : type.asString();
    }

    /** Qualify JDBC, Servlet and ORM simple names using the file's imports. */
    private static String qualify(String name, Node context) {
        if (name == null) return null;
        int generic = name.indexOf('<');
        if (generic > 0) name = name.substring(0, generic);
        if (name.contains(".")) return name;
        var imports = context.findCompilationUnit().stream().flatMap(u -> u.getImports().stream())
            .filter(i -> !i.isStatic()).toList();
        for (var entry : imports) {
            if (!entry.isAsterisk() && entry.getNameAsString().endsWith("." + name)) return entry.getNameAsString();
        }
        for (var entry : imports) {
            if (entry.isAsterisk() && JavaModels.QUALIFIED_PACKAGES.contains(entry.getNameAsString())) {
                String candidate = entry.getNameAsString() + "." + name;
                if (JavaModels.STATEMENT_TYPES.contains(candidate) || JavaModels.CONNECTION_TYPES.contains(candidate)
                        || JavaModels.REQUEST_TYPES.contains(candidate) || JavaModels.TEMPLATE_TYPES.contains(candidate)
                        || JavaModels.ORM_TYPES.contains(candidate)) return candidate;
            }
        }
        return name;
    }

    private static String simple(String type) {
        if (type == null) return null;
        int generic = type.indexOf('<');
        if (generic > 0) type = type.substring(0, generic);
        return type.substring(type.lastIndexOf('.') + 1);
    }

    // ---------------------------------------------------------------- objects and calls

    private static String qualifiedName(TypeDeclaration<?> type) {
        if (type == null) return null;
        return ((TypeDeclaration<?>) type).getFullyQualifiedName().orElse(type.getNameAsString());
    }

    private Value create(ObjectCreationExpr creation, State state, Frame frame) {
        var arguments = new ArrayList<Value>();
        for (Expression argument : creation.getArguments()) arguments.add(evaluate(argument, state, frame));
        String name = creation.getType().getNameWithScope();
        String type = qualify(name, creation);
        String shortName = simple(type);
        Taint inputs = Taint.CLEAN;
        for (Value argument : arguments) inputs = inputs.combine(deepTaint(argument, state));

        if (creation.getAnonymousClassBody().isPresent()) {
            escape(arguments, state);
            return Value.of(inputs.combine(Taint.UNKNOWN), type);
        }
        if (shortName.equals("String")) {
            return arguments.isEmpty() ? Value.constant("") : new Value(inputs, null, "String", 0, arguments.getFirst().built());
        }
        if (shortName.equals("StringBuilder") || shortName.equals("StringBuffer")) {
            Value initial = arguments.isEmpty() || JavaModels.NUMERIC_TYPES.contains(String.valueOf(arguments.getFirst().type()))
                || arguments.getFirst().constant() instanceof Long ? Value.constant("") : arguments.getFirst();
            Obj builder = Obj.of(Kind.BUILDER, shortName).withItems(List.of(initial));
            return new Value(Taint.CLEAN, null, shortName, allocate(state, builder), false);
        }
        if (JavaModels.LIST_TYPES.contains(shortName) || JavaModels.MAP_TYPES.contains(shortName)) {
            boolean map = JavaModels.MAP_TYPES.contains(shortName);
            Obj object = Obj.of(map ? Kind.MAP : Kind.LIST, shortName);
            if (!arguments.isEmpty() && inputs != Taint.CLEAN) object = object.smash(Value.of(inputs, null));
            return new Value(Taint.CLEAN, null, type, allocate(state, object), false);
        }
        var declaration = declaration(creation, name);
        if (declaration != null) {
            int ref = allocate(state, Obj.of(Kind.INSTANCE, qualifiedName(declaration)));
            var instance = new Value(inputs, null, declaration.getFullyQualifiedName().orElse(name), ref, false);
            construct(declaration, ref, arguments, state, frame);
            return instance;
        }
        // A wrapper such as a writer may later change what it was given.
        if (!"String".equals(shortName)) escape(arguments, state);
        return Value.of(inputs, type);
    }

    /** Recursion check by identity; structural node equality would walk whole subtrees. */
    private boolean active(Node node) {
        for (Node frame : callStack) if (frame == node) return true;
        return false;
    }

    private Map<String, TypeDeclaration<?>> typesByName(CompilationUnit compilation) {
        Map<String, TypeDeclaration<?>> byName = new HashMap<>();
        for (TypeDeclaration<?> type : compilation.findAll(TypeDeclaration.class)) {
            byName.putIfAbsent(type.getNameAsString(), type);
            byName.putIfAbsent(qualifiedName(type), type);
        }
        return byName;
    }

    private TypeDeclaration<?> declaration(Node context, String name) {
        var compilation = context.findCompilationUnit();
        if (compilation.isEmpty()) return null;
        var local = localTypes.computeIfAbsent(compilation.get(), this::typesByName).get(name);
        if (local != null) return local;
        if (project == null) return null;
        var resolved = project.resolveDeclaration(compilation.get(), name).orElse(null);
        return resolved != null && admit(resolved) ? resolved : null;
    }

    private void construct(TypeDeclaration<?> declaration, int ref, List<Value> arguments, State state, Frame caller) {
        if (declaration instanceof RecordDeclaration record && record.getConstructors().isEmpty()
                && record.getCompactConstructors().isEmpty() && record.getParameters().size() == arguments.size()) {
            Obj instance = state.heap.get(ref);
            var fields = new HashMap<>(instance.entries());
            for (int i = 0; i < arguments.size(); i++) fields.put(record.getParameter(i).getNameAsString(), arguments.get(i));
            state.heap.put(ref, new Obj(instance.kind(), instance.items(), Map.copyOf(fields), instance.rest(),
                instance.exact(), instance.type()));
            return;
        }
        var constructors = declaration.getConstructors().stream()
            .filter(c -> c.getParameters().size() == arguments.size()).toList();
        if (constructors.size() != 1) return;
        ConstructorDeclaration constructor = constructors.getFirst();
        if (callStack.size() > MAX_DEPTH || active(constructor)) return;
        reached.add(constructor);
        var frame = new Frame(declaration, ref);
        State inner = scope(state);
        for (int i = 0; i < arguments.size(); i++) {
            Parameter parameter = constructor.getParameter(i);
            bind(inner, frame, parameter.getNameAsString(), qualify(parameter.getTypeAsString(), parameter), arguments.get(i));
        }
        callStack.push(constructor);
        State after = execute(constructor.getBody(), inner, frame);
        callStack.pop();
        publish(State.merge(after, frame.exit, true), state);
    }

    /** A callee sees the heap and static values, never the caller's locals. */
    private static State scope(State state) {
        State inner = state.copy();
        inner.vars.keySet().removeIf(k -> !k.startsWith("static:"));
        return inner;
    }

    private static void publish(State callee, State caller) {
        if (callee == null) return;
        caller.heap.putAll(callee.heap);
        callee.vars.forEach((key, value) -> {
            if (key.startsWith("static:")) caller.vars.put(key, value);
        });
    }

    /** True when the call reads a record component through the implicit accessor. */
    private boolean isRecordAccessor(MethodCallExpr call, Value receiver, State state) {
        Obj object = state.heap.get(receiver.ref());
        if (object == null || object.type() == null || !object.entries().containsKey(call.getNameAsString())) return false;
        return declaration(call, object.type()) instanceof RecordDeclaration record
            && record.getMethodsByName(call.getNameAsString()).stream().noneMatch(m -> m.getParameters().isEmpty());
    }

    private record Target(MethodDeclaration method, int self) {}
    private record Dispatch(List<Target> targets, boolean exact) {}

    private Value call(MethodCallExpr call, State state, Frame frame) {
        String name = call.getNameAsString();
        Expression scope = call.getScope().orElse(null);
        boolean typeScope = false;
        Value receiver = null;
        String staticType = null;
        if (scope != null && !scope.isThisExpr() && !scope.isSuperExpr()) {
            if (scope instanceof NameExpr n && !state.vars.containsKey(n.getNameAsString())
                    && declaredField(frame.owner, n.getNameAsString()) == null
                    && Character.isUpperCase(n.getNameAsString().charAt(0))) {
                typeScope = true;
                staticType = n.getNameAsString();
            } else if (scope instanceof FieldAccessExpr f && !f.toString().startsWith("this.")
                    && Character.isUpperCase(f.getNameAsString().charAt(0)) && !declaresStaticField(f)) {
                typeScope = true;
                staticType = f.toString();
            } else {
                receiver = evaluate(scope, state, frame);
            }
        }
        var arguments = new ArrayList<Value>();
        for (Expression argument : call.getArguments()) arguments.add(evaluate(argument, state, frame));

        sink(call, receiver, typeScope, arguments, state, frame);

        if (receiver != null && arguments.isEmpty() && isRecordAccessor(call, receiver, state)) {
            return state.heap.get(receiver.ref()).entries().get(name);
        }
        if (staticType != null && (name.equals("valueOf") || name.equals("values"))
                && declaration(call, staticType) instanceof EnumDeclaration constants) {
            // The result can only be one of the constants written in the source.
            return Value.of(Taint.CLEAN, qualifiedName(constants));
        }

        Dispatch dispatch = dispatch(call, receiver, staticType, state, frame);
        if (!dispatch.targets().isEmpty()) return invoke(dispatch, arguments, state);
        Obj target = receiver == null ? null : state.heap.get(receiver.ref());
        Value result = library(call, name, receiver, staticType, arguments, state, frame);
        if (mayWriteIntoArguments(name, receiver, target, staticType)) escape(arguments, state);
        return result;
    }

    private static final Set<String> READ_ONLY_CALLS = Set.of("print", "println", "printf", "format", "valueOf",
        "join", "info", "debug", "warn", "error", "trace", "log", "equals", "hashCode", "toString", "length",
        "requireNonNull", "asList", "of", "copyOf", "isEmpty", "isBlank");

    private static boolean mayWriteIntoArguments(String name, Value receiver, Obj target, String staticType) {
        // Methods of a modelled container only store their arguments.
        if (target != null && target.kind() != Kind.INSTANCE) return false;
        if (name.equals("fill") || name.equals("addAll") || name.equals("getChars") || name.equals("getBytes")) return true;
        if (READ_ONLY_CALLS.contains(name)) return false;
        if (staticType != null) return !JavaModels.PURE_TYPES.contains(simple(staticType));
        return receiver == null || !"String".equals(simple(receiver.type()));
    }

    /** Unseen code may have written into a mutable argument, so its old contents prove nothing. */
    private void escape(List<Value> arguments, State state) {
        for (int i = 0; i < arguments.size(); i++) {
            Obj object = state.heap.get(arguments.get(i).ref());
            if (object == null) continue;
            Taint added = Taint.UNKNOWN;
            for (int j = 0; j < arguments.size(); j++) {
                if (j != i) added = added.combine(deepTaint(arguments.get(j), state));
            }
            int ref = arguments.get(i).ref();
            if (object.kind() == Kind.INSTANCE) {
                var fields = new HashMap<>(object.entries());
                Taint level = added;
                fields.replaceAll((key, value) -> value.withTaint(value.taint().combine(level)));
                state.heap.put(ref, new Obj(object.kind(), object.items(), Map.copyOf(fields), object.rest(),
                    object.exact(), object.type()));
            } else if (object.kind() == Kind.BUILDER) {
                Value content = object.exact() ? object.items().getFirst() : object.rest();
                Value next = new Value(content.taint().combine(added), null, "String", 0, true);
                state.heap.put(ref, object.exact() ? object.withItems(List.of(next)) : object.smash(next));
            } else {
                state.heap.put(ref, object.smash(Value.of(added, null)));
            }
        }
    }

    private void sink(MethodCallExpr call, Value receiver, boolean typeScope, List<Value> arguments,
                      State state, Frame frame) {
        String name = call.getNameAsString();
        if (!JavaModels.isSinkName(name) || arguments.isEmpty() || typeScope) return;
        if (call.getArgument(0) instanceof LambdaExpr) return;
        Value query = arguments.getFirst();
        Taint taint = deepTaint(query, state);
        if (query.constant() != null || taint == Taint.CLEAN) return;
        String type = receiver == null ? null : receiver.type();
        String qualified = type == null ? null : qualify(type, call);
        boolean jdbc = qualified != null && (JavaModels.STATEMENT_TYPES.contains(qualified) && JavaModels.STATEMENT_SINKS.contains(name)
            || JavaModels.CONNECTION_TYPES.contains(qualified) && JavaModels.CONNECTION_SINKS.contains(name)
            || JavaModels.TEMPLATE_TYPES.contains(qualified) && JavaModels.TEMPLATE_SINKS.contains(name)
            || JavaModels.ORM_TYPES.contains(qualified) && JavaModels.ORM_SINKS.contains(name));
        // Without any type information, only visibly assembled text sent to execute methods counts.
        boolean heuristic = type == null && Set.of("execute", "executeQuery", "executeUpdate").contains(name)
            && (query.built() || taint == Taint.TAINTED)
            && (!name.equals("execute") || call.getArgument(0) instanceof BinaryExpr binary && startsLikeSql(binary));
        if (!jdbc && !heuristic) return;
        String level = !jdbc ? "LOW" : taint == Taint.TAINTED ? "HIGH"
            : taint == Taint.UNKNOWN && query.built() ? "MEDIUM" : "LOW";
        report(call, query, level);
    }

    private static boolean startsLikeSql(Expression expression) {
        while (expression instanceof BinaryExpr binary) expression = binary.getLeft();
        return expression instanceof StringLiteralExpr text && text.asString().stripLeading().toUpperCase(Locale.ROOT)
            .matches("(?s)^(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|WITH|USE|SET|MERGE|TRUNCATE|GRANT|REVOKE|CALL)\\b.*");
    }

    private void report(MethodCallExpr call, Value query, String level) {
        var order = List.of("LOW", "MEDIUM", "HIGH");
        Finding existing = findings.get(call);
        if (existing != null && order.indexOf(existing.confidence()) >= order.indexOf(level)) return;
        findings.put(call, new Finding("SQL_INJECTION_RISK", level,
            call.getBegin().map(p -> p.line).orElse(-1),
            level.equals("HIGH")
                ? "Untrusted input reaches a query argument. Bind values with parameters."
                : "Dynamic query candidate. Verify receiver and input flow, then bind values and allowlist identifiers.",
            call.getNameAsString() + "(dynamic expression)", "CWE-89", level));
    }

    private Dispatch dispatch(MethodCallExpr call, Value receiver, String staticType, State state, Frame frame) {
        var none = new Dispatch(List.of(), false);
        String name = call.getNameAsString();
        int arity = call.getArguments().size();
        Expression scope = call.getScope().orElse(null);
        if (scope == null || scope.isThisExpr() || scope.isSuperExpr()) {
            for (TypeDeclaration<?> owner = frame.owner; owner != null;
                    owner = (TypeDeclaration<?>) owner.findAncestor(TypeDeclaration.class).orElse(null)) {
                var methods = methodsOf(owner, name, arity);
                if (!methods.isEmpty()) return targets(methods, frame.self, true);
                if (project != null && owner instanceof ClassOrInterfaceDeclaration type) {
                    var inherited = project.inheritedMethods(type, name, arity);
                    if (!inherited.isEmpty()) return targets(inherited, frame.self, true);
                }
            }
            return none;
        }
        if (staticType != null) {
            var declaration = declaration(call, staticType);
            if (declaration == null) return none;
            var methods = methodsOf(declaration, name, arity).stream().filter(MethodDeclaration::isStatic).toList();
            return targets(methods, 0, true);
        }
        if (receiver == null) return none;
        Obj object = state.heap.get(receiver.ref());
        if (object != null && object.kind() != Kind.INSTANCE) return none;
        // A constructed object dispatches on its own class, whatever the variable is declared as.
        String type = object != null && object.type() != null ? object.type() : receiver.type();
        if (type == null) return none;
        var declaration = declaration(call, simpleOrQualified(type));
        if (declaration == null) return none;
        var methods = new ArrayList<>(methodsOf(declaration, name, arity));
        if (methods.isEmpty() && project != null && declaration instanceof ClassOrInterfaceDeclaration c) {
            methods.addAll(project.inheritedMethods(c, name, arity));
        }
        // A constructed instance has a known class. Anything else may be a subtype or a proxy.
        if (object != null) return targets(methods, receiver.ref(), true);
        boolean sealedOff = methods.size() == 1 && (methods.getFirst().isFinal() || methods.getFirst().isPrivate()
            || methods.getFirst().isStatic());
        if (project != null && declaration instanceof ClassOrInterfaceDeclaration c && !sealedOff) {
            for (var subtype : project.subtypes(c, MAX_TARGETS + 1)) methods.addAll(methodsOf(subtype, name, arity));
        }
        return targets(methods, 0, sealedOff);
    }

    private static String simpleOrQualified(String type) {
        int generic = type.indexOf('<');
        return generic > 0 ? type.substring(0, generic) : type;
    }

    private static List<MethodDeclaration> methodsOf(TypeDeclaration<?> type, String name, int arity) {
        var result = new ArrayList<MethodDeclaration>();
        for (MethodDeclaration method : type.getMethodsByName(name)) {
            if (method.getParameters().size() == arity) result.add(method);
        }
        return result;
    }

    private Dispatch targets(List<MethodDeclaration> methods, int self, boolean exact) {
        int offered = methods.size();
        methods = methods.stream().filter(this::admit).toList();
        exact &= methods.size() == offered;
        var bodies = methods.stream().filter(m -> m.getBody().isPresent()).map(m -> new Target(m, self)).toList();
        if (bodies.size() > MAX_TARGETS) {
            incomplete.add("too many dispatch targets");
            return new Dispatch(List.of(), false);
        }
        return new Dispatch(bodies, exact);
    }

    private Value invoke(Dispatch dispatch, List<Value> arguments, State state) {
        Value result = null;
        State merged = null;
        for (Target target : dispatch.targets()) {
            MethodDeclaration method = target.method();
            if (callStack.size() > MAX_DEPTH || active(method)) {
                result = result == null ? Value.UNKNOWN : result.join(Value.UNKNOWN);
                continue;
            }
            reached.add(method);
            var owner = (TypeDeclaration<?>) method.findAncestor(TypeDeclaration.class).orElse(null);
            State inner = scope(state);
            int self = target.self() != 0 ? target.self()
                : allocate(inner, Obj.of(Kind.INSTANCE, qualifiedName(owner)));
            var frame = new Frame(owner, self);
            for (int i = 0; i < arguments.size(); i++) {
                Parameter parameter = method.getParameter(i);
                bind(inner, frame, parameter.getNameAsString(), qualify(parameter.getTypeAsString(), parameter),
                    arguments.get(i));
            }
            callStack.push(method);
            State after = execute(method.getBody().orElseThrow(), inner, frame);
            callStack.pop();
            State exit = State.merge(after, frame.exit, true);
            merged = State.merge(merged, exit, true);
            Value returned = frame.result == null ? Value.CLEAN : frame.result;
            returned = coerce(returned, qualify(method.getTypeAsString(), method));
            if (result == null) result = returned;
            else {
                // Any implementation may be the one that runs, so report the most dangerous of them.
                Taint worst = result.taint().combine(returned.taint());
                result = result.join(returned);
                if (result.taint() != worst) result = result.withTaint(worst);
            }
        }
        publish(merged, state);
        if (result == null) return Value.UNKNOWN;
        // Unlisted subtypes could return anything, so an inexact dispatch never proves safety.
        if (!dispatch.exact() && result.taint() == Taint.CLEAN) {
            return new Value(Taint.UNKNOWN, null, result.type(), result.ref(), result.built());
        }
        return result;
    }

    // ---------------------------------------------------------------- library models

    private Value library(MethodCallExpr call, String name, Value receiver, String staticType,
                          List<Value> arguments, State state, Frame frame) {
        Taint inputs = Taint.CLEAN;
        boolean built = false;
        for (Value argument : arguments) {
            inputs = inputs.combine(deepTaint(argument, state));
            built |= argument.built();
        }

        if (staticType != null) return staticLibrary(name, simple(staticType), arguments, inputs, built, state);
        if (receiver == null) return Value.of(inputs.combine(Taint.UNKNOWN), null);

        Obj object = state.heap.get(receiver.ref());
        if (object != null && object.kind() != Kind.INSTANCE) return container(name, receiver, object, arguments, state);

        String type = receiver.type() == null ? null : qualify(receiver.type(), call);
        if (type != null) {
            if (JavaModels.REQUEST_TYPES.contains(type) && JavaModels.REQUEST_SOURCES.contains(name)) {
                return Value.of(Taint.TAINTED, name.equals("getParameterMap") ? "Map" : null);
            }
            if (name.equals("getInputStream") && JavaModels.NETWORK_TYPES.contains(type)) {
                return Value.of(Taint.TAINTED, "InputStream");
            }
            if (JavaModels.CONNECTION_TYPES.contains(type)) {
                if (name.equals("createStatement")) return Value.of(Taint.UNKNOWN, "java.sql.Statement");
                if (name.equals("prepareStatement")) return Value.of(Taint.UNKNOWN, "java.sql.PreparedStatement");
                if (name.equals("prepareCall")) return Value.of(Taint.UNKNOWN, "java.sql.CallableStatement");
            }
        }
        if (name.equals("getConnection")) return Value.of(Taint.UNKNOWN, "java.sql.Connection");
        if (name.equals("accept") && receiver.type() != null && receiver.type().endsWith("ServerSocket")) {
            return Value.of(Taint.UNKNOWN, "java.net.Socket");
        }
        if (name.equals("openConnection")) return Value.of(Taint.UNKNOWN, "java.net.URLConnection");
        if (JavaModels.NEUTRALIZING.contains(name)) return Value.CLEAN;

        Taint taint = receiver.taint().combine(inputs);
        if (isText(receiver)) return text(name, receiver, arguments, inputs, built);
        if (JavaModels.MUTATORS.contains(name) && inputs != Taint.CLEAN && call.getScope().isPresent()) {
            taint(call.getScope().get(), Value.of(inputs, null), state, frame);
        }
        // Encoder and decoder factories hand out objects that only transform their arguments.
        if ("Codec".equals(receiver.type())) return new Value(inputs, null, null, 0, built);
        // An unmodelled method can read anything, so its result is never proven clean.
        return new Value(taint.combine(Taint.UNKNOWN), null, null, 0, built || receiver.built());
    }

    private Value staticLibrary(String name, String type, List<Value> arguments, Taint inputs, boolean built, State state) {
        if (type.equals("System")) return Value.of(Taint.UNKNOWN, "String");
        if (JavaModels.NEUTRALIZING.contains(name) || JavaModels.NUMERIC_FACTORIES.contains(type)) return Value.CLEAN;
        if (type.equals("DriverManager")) return Value.of(Taint.UNKNOWN, "java.sql.Connection");
        if (type.equals("Base64") && name.startsWith("get")) return Value.of(Taint.CLEAN, "Codec");
        if ((type.equals("List") || type.equals("Set") || type.equals("Arrays"))
                && (name.equals("of") || name.equals("asList"))) {
            Obj list = Obj.of(Kind.LIST, "List");
            list = arguments.size() <= MAX_ITEMS ? list.withItems(arguments) : list.withItems(arguments).smash(null);
            return new Value(Taint.CLEAN, null, "List", allocate(state, list), false);
        }
        if (type.equals("String") && name.equals("valueOf") && arguments.size() == 1
                && arguments.getFirst().constant() != null) return Value.constant(String.valueOf(arguments.getFirst().constant()));
        if (JavaModels.PURE_TYPES.contains(type)) {
            return new Value(inputs, null, type.equals("String") || type.equals("URLDecoder") ? "String" : null, 0,
                built || type.equals("String") && inputs != Taint.CLEAN);
        }
        return new Value(inputs.combine(Taint.UNKNOWN), null, null, 0, built);
    }

    private Value text(String name, Value receiver, List<Value> arguments, Taint inputs, boolean built) {
        if (receiver.constant() instanceof String text) {
            Object first = arguments.isEmpty() ? null : arguments.getFirst().constant();
            if (name.equals("charAt") && first instanceof Long i && i >= 0 && i < text.length()) {
                return Value.constant(text.charAt(i.intValue()));
            }
            if (name.equals("length")) return Value.constant((long) text.length());
            if ((name.equals("equals") || name.equals("contains")) && first instanceof String other) {
                return Value.constant(name.equals("equals") ? text.equals(other) : text.contains(other));
            }
            if (name.equals("isEmpty")) return Value.constant(text.isEmpty());
            if (name.equals("substring") && first instanceof Long from && from >= 0 && from <= text.length()) {
                Object second = arguments.size() > 1 ? arguments.get(1).constant() : (long) text.length();
                if (second instanceof Long to && to >= from && to <= text.length()) {
                    return Value.constant(text.substring(from.intValue(), to.intValue()));
                }
            }
        }
        if (JavaModels.NEUTRALIZING.contains(name) || name.startsWith("equals") || name.startsWith("is")
                || name.startsWith("starts") || name.startsWith("ends") || name.equals("contains")
                || name.equals("matches") || name.equals("compareTo")) return Value.CLEAN;
        Taint taint = receiver.taint().combine(inputs);
        String type = name.equals("toCharArray") || name.equals("split") || name.equals("getBytes")
            || name.equals("charAt") ? null : "String";
        return new Value(taint, null, type, 0, receiver.built() || built);
    }

    private Value container(String name, Value receiver, Obj object, List<Value> arguments, State state) {
        int ref = receiver.ref();
        Value first = arguments.isEmpty() ? null : arguments.getFirst();
        if (object.kind() == Kind.BUILDER) {
            Value content = object.exact() ? object.items().getFirst() : object.rest();
            if (name.equals("append") || name.equals("insert") || name.equals("replace")) {
                Value added = arguments.get(arguments.size() - 1);
                Value next = plus(content.constant() != null || "String".equals(content.type()) ? content
                    : content.withType("String"), added, state);
                if (!name.equals("append") && next.constant() != null) next = new Value(Taint.CLEAN, null, "String", 0, false);
                state.heap.put(ref, object.exact() ? object.withItems(List.of(next)) : object.smash(next));
                return receiver;
            }
            if (name.equals("toString") || name.equals("substring")) return content;
            if (name.equals("length") || name.equals("indexOf")) return Value.CLEAN;
            return name.equals("charAt") ? Value.of(content.taint(), null) : receiver;
        }
        if (object.kind() == Kind.MAP) {
            // Bulk and computed writes add content this model cannot key, so it must not stay empty.
            if (first != null && (name.equals("load") || name.equals("loadFromXML") || name.equals("putAll")
                    || name.equals("merge") || name.startsWith("compute") || name.startsWith("replace"))) {
                Value added = Value.UNKNOWN;
                for (Value argument : arguments) added = added.withTaint(added.taint().combine(deepTaint(argument, state)));
                state.heap.put(ref, object.smash(added));
                return added;
            }
            Object key = first == null ? null : first.constant();
            if ((name.equals("put") || name.equals("setProperty") || name.equals("putIfAbsent")) && arguments.size() == 2) {
                state.heap.put(ref, key != null && object.entries().size() < MAX_ITEMS
                    ? object.with(key, arguments.get(1)) : object.smash(arguments.get(1)));
                return Value.UNKNOWN;
            }
            if (name.equals("get") || name.equals("getOrDefault") || name.equals("getProperty") || name.equals("remove")) {
                if (key != null && object.entries().containsKey(key)) return object.entries().get(key);
                if (object.exact() && key != null) {
                    return arguments.size() > 1 ? arguments.get(1) : Value.constant(Value.NULL);
                }
                Value summary = object.summary();
                return summary == null ? Value.UNKNOWN : summary;
            }
        } else if (object.kind() == Kind.LIST) {
            if ((name.equals("add") || name.equals("addElement") || name.equals("push") || name.equals("offer")
                    || name.equals("addLast") || name.equals("addFirst")) && first != null) {
                Value added = arguments.get(arguments.size() - 1);
                if (!object.exact() || object.items().size() >= MAX_ITEMS) state.heap.put(ref, object.smash(added));
                else {
                    var items = new ArrayList<>(object.items());
                    Object index = arguments.size() == 2 ? first.constant() : null;
                    if (name.equals("addFirst")) items.addFirst(added);
                    else if (index instanceof Long i && i >= 0 && i <= items.size()) items.add(i.intValue(), added);
                    else items.add(added);
                    state.heap.put(ref, object.withItems(items));
                }
                return Value.CLEAN;
            }
            if (name.equals("addAll") && first != null) {
                state.heap.put(ref, object.smash(elements(arguments.getLast(), state)));
                return Value.CLEAN;
            }
            if ((name.equals("get") || name.equals("elementAt")) && first != null) {
                if (object.exact() && first.constant() instanceof Long i && i >= 0 && i < object.items().size()) {
                    return object.items().get(i.intValue());
                }
                return elements(receiver, state);
            }
            if (name.equals("remove") && first != null && object.exact() && first.constant() instanceof Long i
                    && i >= 0 && i < object.items().size()) {
                var items = new ArrayList<>(object.items());
                Value removed = items.remove(i.intValue());
                state.heap.put(ref, object.withItems(items));
                return removed;
            }
        }
        if (name.equals("size") || name.equals("length") || name.equals("contains") || name.equals("containsKey")
                || name.equals("isEmpty") || name.equals("hasNext") || name.equals("hasMoreElements")
                || name.equals("indexOf")) return Value.CLEAN;
        if (name.equals("iterator") || name.equals("elements") || name.equals("stream") || name.equals("values")
                || name.equals("keySet") || name.equals("entrySet") || name.equals("keys")) return receiver;
        return elements(receiver, state);
    }
}
