public class RecipeSafeJobs {
    public interface JobRunner {
        void execute(String jobName);
    }

    private final JobRunner runner;

    public RecipeSafeJobs(JobRunner runner) {
        this.runner = runner;
    }

    public void reindex(String author) {
        runner.execute("reindex-recipes-" + author);
    }
}
