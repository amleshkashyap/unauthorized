package dev.sentinel.agent.config;

import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.enforcement.EnforcementAdapter;
import dev.sentinel.core.enforcement.NftablesEnforcementAdapter;
import dev.sentinel.core.enforcement.WebhookEnforcementAdapter;
import dev.sentinel.core.model.SecurityEvent;
import java.net.URI;

/** Runtime-switchable deployment adapter. Configuration changes are applied atomically. */
public final class RuntimeEnforcementAdapter implements EnforcementAdapter {
    public record Settings(
            String deploymentMode,
            boolean enforcementEnabled,
            String webhookUrl,
            String webhookToken,
            String nftFamily,
            String nftTable,
            String nftSet
    ) { }

    public record View(
            String deploymentMode,
            boolean enforcementEnabled,
            String webhookUrl,
            boolean webhookTokenConfigured,
            String nftFamily,
            String nftTable,
            String nftSet
    ) { }

    private record Active(
            Settings settings,
            EnforcementAdapter delegate
    ) { }

    private volatile Active active;

    public RuntimeEnforcementAdapter(Settings initial) {
        configure(initial);
    }

    public synchronized View configure(Settings requested) {
        if (requested == null) {
            throw new IllegalArgumentException("Deployment settings are required");
        }

        String mode = requested.deploymentMode() == null ? "observe-only" : requested.deploymentMode().trim();

        String url = clean(requested.webhookUrl());
        String token = clean(requested.webhookToken());
        Active previous = active;
        if (token.isEmpty() && previous != null
                && mode.equals(previous.settings().deploymentMode())
                && url.equals(clean(previous.settings().webhookUrl()))) {
            token = clean(previous.settings().webhookToken());
        }
        String family = valueOr(requested.nftFamily(), "inet");
        String table = valueOr(requested.nftTable(), "sentinel");
        String set = valueOr(requested.nftSet(), "blocked_ips");
        boolean enabled = requested.enforcementEnabled();

        EnforcementAdapter delegate = switch (mode) {
            case "observe-only" -> {
                if (enabled) {
                    throw new IllegalArgumentException("Observe-only mode cannot enable enforcement");
                }
                yield noop(mode);
            }
            case "linux-nftables" -> new NftablesEnforcementAdapter(family, table, set);
            case "nginx-lua", "kubernetes-ingress", "docker-proxy" -> {
                if (url.isEmpty()) {
                    if (enabled) {
                        throw new IllegalArgumentException("A webhook URL is required to enable " + mode);
                    }
                    yield noop(mode);
                }
                URI uri;
                try {
                    uri = URI.create(url);
                } catch (IllegalArgumentException invalid) {
                    throw new IllegalArgumentException("Webhook URL is invalid", invalid);
                }
                if (!("http".equalsIgnoreCase(uri.getScheme()) ||
                        "https".equalsIgnoreCase(uri.getScheme())) ||
                        uri.getHost() == null
                ) {
                    throw new IllegalArgumentException("Webhook URL must be an absolute HTTP or HTTPS URL");
                }
                yield new WebhookEnforcementAdapter(mode, uri, token);
            }
            default -> throw new IllegalArgumentException("Unsupported deployment mode: " + mode);
        };
        Settings saved = new Settings(mode, enabled, url, token, family, table, set);
        active = new Active(saved, delegate);
        return view(saved);
    }

    public View view() {
        return view(active.settings());
    }

    /** Manual operator action. It intentionally bypasses the automatic enforcement latch. */
    public String blockNftablesAddress(String address) {
        Active current = active;
        if (!"linux-nftables".equals(current.settings().deploymentMode())
                || !(current.delegate() instanceof NftablesEnforcementAdapter nftables)) {
            throw new IllegalStateException("Manual IP blocking is available only when linux-nftables is the active deployment");
        }
        return nftables.blockAddress(address);
    }

    @Override public String deployment() {
        return active.settings().deploymentMode();
    }

    @Override public void apply(SecurityEvent event, Decision decision) {
        Active current = active;
        if (current.settings().enforcementEnabled()) {
            current.delegate().apply(event, decision);
        }
    }

    private static View view(Settings settings) {
        return new View(
                settings.deploymentMode(),
                settings.enforcementEnabled(),
                settings.webhookUrl(),
                !clean(settings.webhookToken()).isEmpty(),
                settings.nftFamily(),
                settings.nftTable(),
                settings.nftSet()
        );
    }

    private static EnforcementAdapter noop(String mode) {
        return new EnforcementAdapter() {
            @Override public String deployment() {
                return mode;
            }
            @Override public void apply(SecurityEvent event, Decision decision) { }
        };
    }

    private static String clean(String value) {
        return value == null ? "" : value.trim();
    }

    private static String valueOr(String value, String fallback) {
        return clean(value).isEmpty() ? fallback : clean(value);
    }
}