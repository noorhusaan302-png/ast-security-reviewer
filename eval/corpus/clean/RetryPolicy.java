public class RetryPolicy {
    private static final int MAX_ATTEMPTS = 5;
    private static final long BASE_DELAY_MS = 200;

    public long delayFor(int attempt) {
        if (attempt >= MAX_ATTEMPTS) {
            return -1;
        }
        return BASE_DELAY_MS << attempt;
    }
}
