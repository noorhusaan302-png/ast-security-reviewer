import com.reviewer.engine.ProjectIndex;
import com.reviewer.model.Finding;
import com.reviewer.visitors.SqlInjectionVisitor;
import java.nio.file.Path;
import java.util.ArrayList;

/** SQL-only project benchmark adapter; output compatible with BatchScan. */
public class ProjectBatchScan {
    public static void main(String[] args) throws Exception {
        var index = new ProjectIndex(100000, 512L * 1024 * 1024);
        index.index(Path.of(args[0]));
        for (var entry : index.units().entrySet()) {
            if (args.length < 2 && !entry.getKey().getFileName().toString().startsWith("BenchmarkTest")) continue;
            var findings = new ArrayList<Finding>();
            entry.getValue().accept(new SqlInjectionVisitor(index), findings);
            for (var f : findings) System.out.println("FINDING\t" + entry.getKey() + "\t" + f.lineNumber() + "\t" + f.severity() + "\t" + f.ruleName());
            System.out.println("RESULT\t" + entry.getKey());
        }
        int ambiguous = 0;
        for (var error : index.diagnostics()) {
            boolean duplicate = error.message().startsWith("Ambiguous duplicate type:");
            if (duplicate) ambiguous++;
            System.out.println((duplicate ? "WARN\t" : "ERROR\t") + error.file() + "\t" + error.message().replace('\n', ' '));
        }
        System.err.println("indexed=" + index.indexedTypes() + " file_or_resolution_errors="
            + (index.diagnostics().size() - ambiguous) + " ambiguous_types=" + ambiguous);
    }
}
