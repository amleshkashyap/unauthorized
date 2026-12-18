package dev.sentinel.agent.config;

import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.decision.DecisionEngine;
import dev.sentinel.core.enforcement.EnforcementAdapter;
import dev.sentinel.core.enforcement.GuardedEnforcementAdapter;
import dev.sentinel.core.enforcement.NftablesEnforcementAdapter;
import dev.sentinel.core.enforcement.WebhookEnforcementAdapter;
import java.net.URI;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class AgentProcessingConfiguration {
    @Bean
    @ConditionalOnMissingBean
    DecisionEngine decisionEngine() {
        return event -> Decision.observe("Decision engine not configured");
    }

    @Bean
    @ConditionalOnMissingBean
    EnforcementAdapter enforcementAdapter(
            @Value("${sentinel.deployment.mode:observe-only}") String mode,
            @Value("${sentinel.deployment.enforcement-enabled:false}") boolean enabled,
            @Value("${sentinel.deployment.webhook-url:}") String webhook,
            @Value("${sentinel.deployment.webhook-token:}") String token,
            @Value("${sentinel.deployment.nftables.family:inet}") String family,
            @Value("${sentinel.deployment.nftables.table:sentinel}") String table,
            @Value("${sentinel.deployment.nftables.set:blocked_ips}") String set) {

        EnforcementAdapter adapter = switch(mode) {
            case "nginx-lua", "kubernetes-ingress", "docker-proxy" -> {
                if(webhook == null || webhook.isBlank()) {
                    if (enabled) {
                        throw new IllegalStateException("SENTINEL_ENFORCEMENT_WEBHOOK is required when enforcement is enabled for mode " + mode);
                    }
                    yield new EnforcementAdapter() {
                        public String deployment() {
                            return mode;
                        }
                        public void apply(dev.sentinel.core.model.SecurityEvent event, Decision decision) {
                            // apply
                        }
                    };
                }
                yield new WebhookEnforcementAdapter(mode, URI.create(webhook), token);
            }
            case "linux-nftables" -> new NftablesEnforcementAdapter(family, table, set);
            case "observe-only" -> new EnforcementAdapter() {
                public String deployment() {
                    return "observe-only";
                }
                public void apply(dev.sentinel.core.model.SecurityEvent event,Decision decision) {
                    // pass
                }
            };
            default -> throw new IllegalArgumentException("Unknown Sentinel deployment mode: "+mode);
        };
        return new GuardedEnforcementAdapter(adapter, enabled);
    }
}
