package com.reviewer.ops;

import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.atomic.LongAdder;

/** Process-local counters in Prometheus text format. Labels are fixed strings, never request data. */
@Component
public class Metrics {
    private final Map<String, LongAdder> counters = new ConcurrentSkipListMap<>();

    public void add(String series, long amount) { counters.computeIfAbsent(series, key -> new LongAdder()).add(amount); }

    public void increment(String series) { add(series, 1); }

    public String render() {
        var out = new StringBuilder();
        counters.forEach((series, value) -> out.append(series).append(' ').append(value.sum()).append('\n'));
        var runtime = Runtime.getRuntime();
        out.append("reviewer_jvm_heap_used_bytes ").append(runtime.totalMemory() - runtime.freeMemory()).append('\n');
        out.append("reviewer_jvm_heap_max_bytes ").append(runtime.maxMemory()).append('\n');
        return out.toString();
    }
}
