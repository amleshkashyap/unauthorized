package dev.sentinel.agent.api;

import dev.sentinel.core.model.PacketFlag;
import dev.sentinel.core.model.SecurityEvent;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;

public record EventIngestRequest(
        Instant observedAt,

        @Size(max=64)
        String sourceIp,

        @Min(0)
        @Max(65535)
        Integer sourcePort,

        @Size(max=64)
        String destinationIp,

        @Min(0)
        @Max(65535)
        Integer destinationPort,

        @Size(max=16)
        String method,

        @NotNull
        PacketFlag packetFlag,

        @Size(max=4096)
        String authorization,

        @Size(max=512)
        String path,

        @Size(max=64)
        String deployment
) {
    public SecurityEvent toEvent() {
        return new SecurityEvent(null, observedAt, sourceIp, sourcePort, destinationIp,
                destinationPort, method, packetFlag, authorization, path, deployment);
    }
}
