public class CacheCommands {
    interface CommandBus {
        void execute(String command);
    }

    private final CommandBus bus;

    public CacheCommands(CommandBus bus) {
        this.bus = bus;
    }

    public void refresh(String cacheName) {
        bus.execute("refresh:" + cacheName);
    }
}
