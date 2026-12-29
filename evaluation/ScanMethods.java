import com.github.javaparser.ast.body.MethodDeclaration;
import com.reviewer.engine.ProjectIndex;
import com.reviewer.model.Finding;
import com.reviewer.visitors.SqlInjectionVisitor;
import java.nio.file.Path;
import java.util.ArrayList;

/**
 * Project-mode SQL scan that reports the enclosing method of each lead, for scoring.
 * Output: FINDING file method line confidence | PARTIAL file reason | RESULT file | ERROR file message.
 */
public class ScanMethods {
    public static void main(String[] args) throws Exception {
        long started = System.nanoTime();
        var index = new ProjectIndex(100_000, 1024L * 1024 * 1024);
        index.index(Path.of(args[0]));
        for (var entry : index.units().entrySet()) {
            long fileStarted = System.nanoTime();
            try {
                var unit = entry.getValue();
                var findings = new ArrayList<Finding>();
                var visitor = new SqlInjectionVisitor(index);
                unit.accept(visitor, findings);
                for (var reason : visitor.incomplete())
                    System.out.println("PARTIAL\t" + entry.getKey() + "\t" + reason);
                for (var finding : findings) {
                    String method = unit.findAll(MethodDeclaration.class).stream()
                        .filter(m -> m.getRange().map(r -> r.begin.line <= finding.lineNumber()
                            && r.end.line >= finding.lineNumber()).orElse(false))
                        .reduce((outer, inner) -> inner).map(MethodDeclaration::getNameAsString).orElse("-");
                    System.out.println("FINDING\t" + entry.getKey() + "\t" + method + "\t" + finding.lineNumber()
                        + "\t" + finding.confidence());
                }
                System.out.println("RESULT\t" + entry.getKey());
            } catch (RuntimeException | StackOverflowError e) {
                System.out.println("ERROR\t" + entry.getKey() + "\t" + e.getClass().getSimpleName());
            }
            long millis = (System.nanoTime() - fileStarted) / 1_000_000;
            if (millis > 1_000) System.err.println("slow " + millis + "ms " + entry.getKey());
        }
        for (var diagnostic : index.diagnostics()) {
            if (!diagnostic.message().startsWith("Ambiguous duplicate type:"))
                System.out.println("ERROR\t" + diagnostic.file() + "\t" + diagnostic.message().replace('\n', ' '));
        }
        System.err.println("seconds=" + (System.nanoTime() - started) / 1_000_000_000.0);
    }
}
