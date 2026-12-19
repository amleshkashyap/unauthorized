package dev.sentinel.starter;

import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.decision.DecisionEngine;
import dev.sentinel.core.enforcement.EnforcementAdapter;
import dev.sentinel.core.enforcement.GuardedEnforcementAdapter;
import dev.sentinel.core.enforcement.NftablesEnforcementAdapter;
import dev.sentinel.core.enforcement.WebhookEnforcementAdapter;
import java.net.URI;
import dev.sentinel.core.model.SecurityEvent;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

@AutoConfiguration
@EnableConfigurationProperties(SentinelProperties.class)
@ConditionalOnProperty(
        prefix = "sentinel.capture",
        name = "enabled",
        havingValue = "true",
        matchIfMissing = true
)
public class SentinelAutoConfiguration {
    @Bean
    @ConditionalOnMissingBean
    DecisionEngine sentinelDecisionEngine() {
        return event -> Decision.observe("Decision engine not configured");
    }

    @Bean
    @ConditionalOnMissingBean
    EnforcementAdapter sentinelEnforcementAdapter(SentinelProperties props) {
        EnforcementAdapter selected = switch(props.getMode()) {
            case "nginx-lua", "kubernetes-ingress", "docker-proxy" -> {
                if(props.getWebhookUrl() == null || props.getWebhookUrl().isBlank()) {
                    if (props.isEnforcementEnabled()) {
                        throw new IllegalStateException("sentinel.capture.webhook-url is required when enforcement is enabled for mode " + props.getMode());
                    }
                    yield new EnforcementAdapter() {
                        public String deployment() {
                            return props.getMode();
                        }
                        public void apply(SecurityEvent event,Decision decision) {
                            // pass
                        }
                    };
                }
                yield new WebhookEnforcementAdapter(
                        props.getMode(),
                        URI.create(props.getWebhookUrl()),
                        props.getWebhookToken()
                );
            }

            case "linux-nftables" -> new NftablesEnforcementAdapter(
                    props.getNftFamily(),
                    props.getNftTable(),
                    props.getNftSet()
            );

            case "observe-only" -> new EnforcementAdapter() {
                public String deployment() {
                    return "observe-only";
                }
                public void apply(SecurityEvent event,Decision decision) {
                    // pass
                }
            };

            default -> throw new IllegalArgumentException("Unknown Sentinel deployment mode: " + props.getMode());
        };
        return new GuardedEnforcementAdapter(selected,props.isEnforcementEnabled());
    }

    @Bean
    @ConditionalOnMissingBean
    SentinelEventHandler sentinelEventHandler(
            DecisionEngine engine,
            EnforcementAdapter adapter,
            SentinelProperties props
    ) {
        if(props.getAgentUrl() != null && !props.getAgentUrl().isBlank()) {
            return new AgentApiEventHandler(props.getAgentUrl(), props.getAgentApiKey());
        }
        return event -> {
            var decision = engine.decide(event);
            if (props.isEnforcementEnabled()) {
                adapter.apply(event, decision);
            }
        };
    }

    @Bean
    SentinelEventCaptureFilter sentinelEventCaptureFilter(SentinelEventHandler handler, SentinelProperties props) {
        return new SentinelEventCaptureFilter(handler, props.getDeployment());
    }
}