package dev.sentinel.core.model;

import java.time.Instant;
import java.util.UUID;

/** Canonical event shared by the remote agent and in-process starter. */
public record SecurityEvent(
        UUID id,
        Instant observedAt,
        String sourceIp,
        Integer sourcePort,
        String destinationIp,
        Integer destinationPort,
        String method,
        PacketFlag packetFlag,
        String authorization,
        String path,
        String deployment
) {
    public SecurityEvent {
        if (id == null) {
            id = UUID.randomUUID();
        }
        if (observedAt == null) {
            observedAt = Instant.now();
        }
        if (packetFlag == null) {
            packetFlag = PacketFlag.UNKNOWN;
        }
        authorization = maskAuthorization(authorization);
        if (method != null && method.length() > 16) {
            method = method.substring(0, 16);
        }
        if (path != null && path.length() > 512) {
            path = path.substring(0, 512);
        }
    }
    private static String maskAuthorization(String value) {
        if (value == null || value.isBlank()) {
            return "—";
        }
        int split = value.indexOf(' ');
        String scheme = split > 0 ? value.substring(0, split) : "credential";
        return scheme + " ••••••••";
    }
}