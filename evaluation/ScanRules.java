import com.github.javaparser.*;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.reviewer.visitors.Rules;
import java.nio.file.*;
import java.util.stream.Stream;

/**
 * SQL findings of the default rules (Rules, used by the CLI, action and webhook), in the same
 * output format as ScanMethods, which runs the cross-file analyzer used by Main.
 */
public class ScanRules {
    public static void main(String[] args) throws Exception {
        long started = System.nanoTime();
        StaticJavaParser.getParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.BLEEDING_EDGE);
        try (Stream<Path> walk = Files.walk(Path.of(args[0]))) {
            for (Path file : walk.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                try {
                    CompilationUnit unit = StaticJavaParser.parse(file);
                    var outcome = Rules.scan(unit, Rules.Options.defaults());
                    for (var f : outcome.findings()) {
                        if (!f.ruleName().equals("SQL_INJECTION_RISK")) continue;
                        String method = unit.findAll(MethodDeclaration.class).stream()
                            .filter(m -> m.getRange().map(r -> r.begin.line <= f.lineNumber() && r.end.line >= f.lineNumber()).orElse(false))
                            .reduce((a, b) -> b).map(MethodDeclaration::getNameAsString).orElse("-");
                        System.out.println("FINDING\t" + file + "\t" + method + "\t" + f.lineNumber() + "\t-");
                    }
                    System.out.println("RESULT\t" + file);
                } catch (Exception | StackOverflowError e) {
                    System.out.println("ERROR\t" + file + "\t" + e.getClass().getSimpleName());
                }
            }
        }
        System.err.println("seconds=" + (System.nanoTime() - started) / 1e9);
    }
}
