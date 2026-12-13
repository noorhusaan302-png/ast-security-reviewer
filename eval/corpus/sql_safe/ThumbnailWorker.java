import java.util.concurrent.ExecutorService;

public class ThumbnailWorker {
    private final ExecutorService pool;

    public ThumbnailWorker(ExecutorService pool) {
        this.pool = pool;
    }

    public void schedule(String imagePath) {
        Runnable task = () -> System.out.println("resizing " + imagePath);
        pool.execute(task);
    }
}
