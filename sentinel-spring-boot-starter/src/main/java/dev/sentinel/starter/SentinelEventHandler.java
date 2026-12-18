package dev.sentinel.starter;

import dev.sentinel.core.model.SecurityEvent;

@FunctionalInterface
public interface SentinelEventHandler {
    void handle(SecurityEvent event);
}