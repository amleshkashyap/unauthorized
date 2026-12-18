package dev.sentinel.core.enforcement;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.model.SecurityEvent;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/** Generic controller bridge for OpenResty/Lua, Kubernetes ingress controllers, and Docker proxy setups. */
public final class WebhookEnforcementAdapter implements EnforcementAdapter {
    private final String deployment;
    private final URI endpoint;
    private final String token;
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    private final ObjectMapper mapper = new ObjectMapper();

    public WebhookEnforcementAdapter(String deployment, URI endpoint, String token) {
        this.deployment = deployment;
        this.endpoint = endpoint;
        this.token = token;
    }

    @Override public String deployment() {
        return deployment;
    }

    @Override public void apply(SecurityEvent event, Decision decision) {
        if(decision.action() != Decision.Action.BLOCK) {
            return;
        }

        try {
            byte[] body = mapper.writeValueAsBytes(Map.of(
                    "action", "block",
                    "address", event.sourceIp() == null ? "" : event.sourceIp(),
                    "eventId", event.id().toString(),
                    "reason", decision.reason() == null ? "" : decision.reason()
            ));
            var builder = HttpRequest
                    .newBuilder(endpoint)
                    .timeout(Duration.ofSeconds(4))
                    .header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(body));

            if(token != null && !token.isBlank()) {
                builder.header("Authorization","Bearer " + token);
            }

            var response = client.send(builder.build(), HttpResponse.BodyHandlers.discarding());

            if(response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new IllegalStateException("Enforcement endpoint returned HTTP " + response.statusCode());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Enforcement request interrupted", e);
        } catch (Exception e) {
            throw new IllegalStateException("Could not apply deployment action", e);
        }
    }
}