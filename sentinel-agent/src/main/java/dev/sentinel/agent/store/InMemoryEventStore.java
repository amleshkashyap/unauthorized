package dev.sentinel.agent.store;

import dev.sentinel.core.model.SecurityEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Repository;

/** Bounded, non-blocking ring-like store. Swap this implementation for durable storage at larger scale. */
@Repository
public class InMemoryEventStore implements EventStore {
    private final int capacity;
    private final ConcurrentLinkedDeque<SecurityEvent> events = new ConcurrentLinkedDeque<>();
    private final AtomicLong received = new AtomicLong(), dropped = new AtomicLong(), size = new AtomicLong();
    private final Counter receivedMetric, droppedMetric;

    public InMemoryEventStore(@Value("${sentinel.agent.retention:20000}") int capacity, MeterRegistry meters) {
        this.capacity = Math.max(100, Math.min(capacity, 1_000_000));
        this.receivedMetric = Counter
                .builder("sentinel.events.received")
                .description("Events accepted by the Sentinel agent")
                .register(meters);

        this.droppedMetric = Counter
                .builder("sentinel.events.evicted")
                .description("Events evicted from the bounded retention buffer")
                .register(meters);

        meters.gauge("sentinel.events.retained", size, AtomicLong::get);
    }
    @Override public void append(SecurityEvent event) {
        events.addFirst(event);
        received.incrementAndGet();
        receivedMetric.increment();
        if (size.incrementAndGet() > capacity && events.pollLast() != null) {
            size.decrementAndGet();
            dropped.incrementAndGet();
            droppedMetric.increment();
        }
    }

    @Override public List<SecurityEvent> latest(int limit) {
        int bounded = Math.max(1, Math.min(limit, 500));
        List<SecurityEvent> result = new ArrayList<>(bounded);
        for (SecurityEvent event : events) {
            if (result.size() == bounded) {
                break;
            }
            result.add(event);
        }
        return List.copyOf(result);
    }
    @Override public long totalReceived() { return received.get(); }
    @Override public long retained() { return Math.min(size.get(), capacity); }
    @Override public long dropped() { return dropped.get(); }
}
