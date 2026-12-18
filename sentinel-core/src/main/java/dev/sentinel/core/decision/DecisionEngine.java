package dev.sentinel.core.decision;

import dev.sentinel.core.model.SecurityEvent;

/** Extension point for the future detection / ML pipeline. */
@FunctionalInterface
public interface DecisionEngine {
    Decision decide(SecurityEvent event);
}