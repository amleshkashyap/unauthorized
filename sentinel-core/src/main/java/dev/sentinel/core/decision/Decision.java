package dev.sentinel.core.decision;

public record Decision(Action action, String reason) {
    public enum Action { ALLOW, BLOCK, OBSERVE }

    public static Decision observe(String reason) {
        return new Decision(Action.OBSERVE, reason);
    }
}
