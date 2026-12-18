package dev.sentinel.core.processing;

import dev.sentinel.core.decision.DecisionEngine;
import dev.sentinel.core.enforcement.EnforcementAdapter;
import dev.sentinel.core.model.SecurityEvent;

public final class EventProcessor {
    private final DecisionEngine decisions;
    private final EnforcementAdapter enforcement;

    public EventProcessor(DecisionEngine decisions, EnforcementAdapter enforcement) {
        this.decisions = decisions;
        this.enforcement = enforcement;
    }

    public void accept(SecurityEvent event) {
        var decision = decisions.decide(event);
        enforcement.apply(event, decision);
    }
}
