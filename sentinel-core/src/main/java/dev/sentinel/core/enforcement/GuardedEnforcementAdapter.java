package dev.sentinel.core.enforcement;

import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.model.SecurityEvent;

/** Safety latch: the adapter may be configured but remains passive until enforcement is explicitly enabled. */
public final class GuardedEnforcementAdapter implements EnforcementAdapter {
    private final EnforcementAdapter delegate;
    private final boolean enabled;

    public GuardedEnforcementAdapter(EnforcementAdapter delegate, boolean enabled) {
        this.delegate = delegate;
        this.enabled = enabled;
    }

    @Override public String deployment() {
        return delegate.deployment();
    }

    @Override public void apply(SecurityEvent event, Decision decision) {
        if (enabled) {
            delegate.apply(event,decision);
        }
    }
}
