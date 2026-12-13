public class ParcelSafeJobs {
    public interface JobRunner {
        void execute(String jobName);
    }

    private final JobRunner runner;

    public ParcelSafeJobs(JobRunner runner) {
        this.runner = runner;
    }

    public void reindex(String depot) {
        runner.execute("reindex-parcels-" + depot);
    }
}
