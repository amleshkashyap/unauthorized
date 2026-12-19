package dev.sentinel.agent.api;

import dev.sentinel.agent.config.RuntimeEnforcementAdapter;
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
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class AgentApiController {
    private final EventStore store;
    private final EventIngestService ingest;
    private final String expectedKey;
    private final RuntimeEnforcementAdapter enforcement;
    private final int capacity;

    public AgentApiController(
            EventStore store,
            EventIngestService ingest,
            RuntimeEnforcementAdapter enforcement,
            @Value("${sentinel.agent.api-key}") String expectedKey,
            @Value("${sentinel.agent.retention:20000}") int capacity
    ) {
        this.store = store;
        this.ingest = ingest;
        this.expectedKey = expectedKey;
        this.capacity = capacity;
        this.enforcement = enforcement;
    }

    @PostMapping("/events")
    public Map<String, Object> ingest(
            @RequestHeader(name = "X-Sentinel-Key", required = false) String key,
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
            @RequestHeader(name = "X-Sentinel-Key", required = false) String key,
            @RequestParam(defaultValue = "100") int limit
    ) {
        authorize(key);
        return store.latest(limit);
    }

    @GetMapping("/stats")
    public Map<String, Object> stats(@RequestHeader(name = "X-Sentinel-Key", required = false) String key) {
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
    public Map<String,Object> config(@RequestHeader(name = "X-Sentinel-Key", required = false) String key) {
        authorize(key);
        var deployment = enforcement.view();
        return Map.of(
                "deploymentMode", deployment.deploymentMode(),
                "enforcementEnabled", deployment.enforcementEnabled(),
                "webhookUrl", deployment.webhookUrl(),
                "webhookTokenConfigured", deployment.webhookTokenConfigured(),
                "nftFamily", deployment.nftFamily(),
                "nftTable", deployment.nftTable(),
                "nftSet", deployment.nftSet(),
                "capacity", capacity
        );
    }

    @PutMapping("/config/deployment")
    public RuntimeEnforcementAdapter.View configureDeployment(
            @RequestHeader(name = "X-Sentinel-Key", required = false) String key,
            @RequestBody RuntimeEnforcementAdapter.Settings settings) {
        authorize(key);
        try {
            return enforcement.configure(settings);
        } catch (IllegalArgumentException invalid) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    invalid.getMessage(),
                    invalid
            );
        }
    }

    @PostMapping("/enforcement/nftables/block")
    public Map<String,String> blockNftablesAddress(
            @RequestHeader(name = "X-Sentinel-Key", required = false) String key,
            @RequestBody NftablesBlockRequest request) {
        authorize(key);
        System.out.println("Received request to block: " + request.address());
        try {
            return Map.of(
                    "blockedAddress", enforcement.blockNftablesAddress(request == null ? null : request.address())
            );
        } catch (IllegalArgumentException invalid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, invalid.getMessage(), invalid);
        } catch (IllegalStateException unavailable) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, unavailable.getMessage(), unavailable);
        }
    }

    public record NftablesBlockRequest(String address) { }

    private void authorize(String candidate) {
        boolean matches = candidate != null && MessageDigest.isEqual(expectedKey.getBytes(StandardCharsets.UTF_8), candidate.getBytes(StandardCharsets.UTF_8));
        if (!matches) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Valid X-Sentinel-Key required");
        }
    }
}
