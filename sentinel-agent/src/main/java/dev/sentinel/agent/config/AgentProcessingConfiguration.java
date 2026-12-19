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
    RuntimeEnforcementAdapter enforcementAdapter(
            @Value("${sentinel.deployment.mode:observe-only}") String mode,
            @Value("${sentinel.deployment.enforcement-enabled:false}") boolean enabled,
            @Value("${sentinel.deployment.webhook-url:}") String webhook,
            @Value("${sentinel.deployment.webhook-token:}") String token,
            @Value("${sentinel.deployment.nftables.family:inet}") String family,
            @Value("${sentinel.deployment.nftables.table:sentinel}") String table,
            @Value("${sentinel.deployment.nftables.set:blocked_ips}") String set) {
        return new RuntimeEnforcementAdapter(new RuntimeEnforcementAdapter.Settings(
                mode,
                enabled,
                webhook,
                token,
                family,
                table,
                set
        ));
    }
}
