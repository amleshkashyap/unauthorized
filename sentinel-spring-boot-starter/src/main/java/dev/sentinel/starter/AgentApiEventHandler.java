package dev.sentinel.starter;

import dev.sentinel.core.model.SecurityEvent;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Objects;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/** Sends captured events to a Sentinel agent's authenticated ingest endpoint. */
public final class AgentApiEventHandler implements SentinelEventHandler {
    private final RestClient client;

    public AgentApiEventHandler(String agentUrl, String apiKey) {
        if (agentUrl == null || agentUrl.isBlank()) {
            throw new IllegalArgumentException("sentinel.capture.agent-url must be configured");
        }
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalArgumentException("sentinel.capture.agent-api-key must be configured");
        }
        String baseUrl = agentUrl.replaceAll("/+$", "");
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build());
        requestFactory.setReadTimeout(Duration.ofSeconds(3));
        this.client = RestClient.builder()
                .baseUrl(baseUrl)
                .defaultHeader("X-Sentinel-Key", apiKey)
                .requestFactory(requestFactory)
                .build();
    }

    @Override
    public void handle(SecurityEvent event) {
        client.post()
                .uri("/api/events")
                .body(Objects.requireNonNull(event, "event"))
                .retrieve()
                .toBodilessEntity();
    }
}