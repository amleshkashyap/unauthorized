package dev.sentinel.core.enforcement;

import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.model.SecurityEvent;

/** Deployment-specific enforcement boundary. Decisions are observe-only until explicitly enabled. */
public interface EnforcementAdapter {
    String deployment();
    void apply(SecurityEvent event, Decision decision);
}
