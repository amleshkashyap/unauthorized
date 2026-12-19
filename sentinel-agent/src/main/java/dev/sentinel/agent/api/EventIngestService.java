package dev.sentinel.agent.api;

import dev.sentinel.agent.config.RuntimeEnforcementAdapter;
import dev.sentinel.agent.store.EventStore;
import dev.sentinel.core.decision.DecisionEngine;
import dev.sentinel.core.enforcement.EnforcementAdapter;
import dev.sentinel.core.model.SecurityEvent;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Value;

@Service
public class EventIngestService {
    private final EventStore store;
    private final DecisionEngine decisions;
    private final RuntimeEnforcementAdapter enforcement;

    public EventIngestService(
            EventStore store,
            DecisionEngine decisions,
            RuntimeEnforcementAdapter enforcement
    ) {
        this.store = store;
        this.decisions = decisions;
        this.enforcement = enforcement;
    }

    public SecurityEvent accept(EventIngestRequest request) {
        SecurityEvent event = request.toEvent();
        store.append(event);
        var decision = decisions.decide(event);
        enforcement.apply(event,decision);
        return event;
    }
}
