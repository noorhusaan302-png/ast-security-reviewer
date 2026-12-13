public class PaymentSafeJobs {
    public interface JobRunner {
        void execute(String jobName);
    }

    private final JobRunner runner;

    public PaymentSafeJobs(JobRunner runner) {
        this.runner = runner;
    }

    public void reindex(String currency) {
        runner.execute("reindex-payments-" + currency);
    }
}
