import com.github.javaparser.*;
import java.nio.file.*;
public class Diagnose {
  public static void main(String[] args) throws Exception {
    for (String f: args) {
      System.out.print(f);
      for (var level : new ParserConfiguration.LanguageLevel[]{ParserConfiguration.LanguageLevel.JAVA_11, ParserConfiguration.LanguageLevel.JAVA_21, ParserConfiguration.LanguageLevel.BLEEDING_EDGE}) {
        var result = new JavaParser(new ParserConfiguration().setLanguageLevel(level)).parse(Path.of(f));
        String problem = result.isSuccessful() ? "OK" : result.getProblems().get(0).getMessage().replace('\n',' ').replace('\t',' ');
        System.out.print("\t" + level + ":" + problem);
      }
      System.out.println();
    }
  }
}
