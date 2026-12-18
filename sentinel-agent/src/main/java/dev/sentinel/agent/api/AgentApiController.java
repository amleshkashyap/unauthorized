package dev.sentinel.agent.api;

import dev.sentinel.agent.store.EventStore;
import dev.sentinel.core.model.SecurityEvent;
import jakarta.validation.Valid;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class AgentApiController {
    private final EventStore store;
    private final EventIngestService ingest;
    private final String expectedKey;
    private final String deploymentMode;
    private final boolean enforcementEnabled;
    private final int capacity;
    public AgentApiController(
            EventStore store,
            EventIngestService ingest,
            @Value("${sentinel.agent.api-key}") String expectedKey,
            @Value("${sentinel.deployment.mode:observe-only}") String deploymentMode,
            @Value("${sentinel.deployment.enforcement-enabled:false}") boolean enforcementEnabled,
            @Value("${sentinel.agent.retention:20000}") int capacity
    ) {
        this.store = store;
        this.ingest = ingest;
        this.expectedKey = expectedKey;
        this.deploymentMode = deploymentMode;
        this.enforcementEnabled = enforcementEnabled;
        this.capacity = capacity;
    }

    @PostMapping("/events")
    public Map<String, Object> ingest(
            @RequestHeader(name="X-Sentinel-Key", required=false) String key,
            @Valid @RequestBody EventIngestRequest request
    ) {
        authorize(key);
        SecurityEvent event = ingest.accept(request);
        return Map.of(
                "accepted", true,
                "id", event.id()
        );
    }

    @GetMapping("/events")
    public List<SecurityEvent> events(
            @RequestHeader(name="X-Sentinel-Key", required=false) String key,
            @RequestParam(defaultValue="100") int limit
    ) {
        authorize(key);
        return store.latest(limit);
    }

    @GetMapping("/stats")
    public Map<String, Object> stats(@RequestHeader(name="X-Sentinel-Key", required=false) String key) {
        authorize(key);
        return Map.of(
                "received", store.totalReceived(),
                "retained", store.retained(),
                "dropped", store.dropped(),
                "status",
                "operational",
                "since", Instant.now()
        );
    }

    @GetMapping("/config")
    public Map<String,Object> config(@RequestHeader(name="X-Sentinel-Key", required=false) String key) {
        authorize(key);
        return Map.of(
                "deploymentMode",deploymentMode,
                "enforcementEnabled",enforcementEnabled,
                "capacity",capacity
        );
    }

    private void authorize(String candidate) {
        boolean matches = candidate != null && MessageDigest.isEqual(expectedKey.getBytes(StandardCharsets.UTF_8), candidate.getBytes(StandardCharsets.UTF_8));
        if (!matches) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Valid X-Sentinel-Key required");
        }
    }
}
