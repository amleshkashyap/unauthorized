package dev.sentinel.agent.config;

import jakarta.annotation.PostConstruct;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
public class AgentStartupGuard {
    private final Environment environment;

    public AgentStartupGuard(Environment environment) {
        this.environment = environment;
    }

    @PostConstruct void requireStrongKeyWhenNetworkBound() {
        String bind = environment.getProperty("server.address","127.0.0.1");
        boolean loopback = bind.equals("127.0.0.1") || bind.equals("localhost") || bind.equals("::1");
        String key = environment.getProperty("sentinel.agent.api-key","");
        if (!loopback && (key.length() < 32 || key.equals("local-dev-change-me"))) {
            throw new IllegalStateException("Set SENTINEL_API_KEY to a random value of at least 32 characters before binding Sentinel beyond loopback");
        }
    }
}
