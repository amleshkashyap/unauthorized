package dev.sentinel.agent.store;

import dev.sentinel.core.model.SecurityEvent;
import java.util.List;

public interface EventStore {
    void append(SecurityEvent event);
    List<SecurityEvent> latest(int limit);
    long totalReceived();
    long retained();
    long dropped();
}
