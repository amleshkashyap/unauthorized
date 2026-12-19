package dev.sentinel.starter;

import dev.sentinel.core.model.PacketFlag;
import dev.sentinel.core.model.SecurityEvent;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

public final class SentinelEventCaptureFilter extends OncePerRequestFilter {
    private final SentinelEventHandler handler;
    private final String deployment;
    private static final System.Logger LOGGER = System.getLogger(SentinelEventCaptureFilter.class.getName());


    public SentinelEventCaptureFilter(SentinelEventHandler handler, String deployment) {
        this.handler = handler;
        this.deployment = deployment;
    }

    @Override protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain
    ) throws ServletException, IOException {
        try {
            chain.doFilter(request, response);
        } finally {
            capture(request);
        }
    }

    private void capture(HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return;
        }

        SecurityEvent event = new SecurityEvent(
                UUID.randomUUID(),
                Instant.now(),
                request.getRemoteAddr(),
                validPort(request.getRemotePort()),
                request.getLocalAddr(),
                validPort(request.getLocalPort()),
                request.getMethod(),
                PacketFlag.UNKNOWN,
                request.getHeader("Authorization"),
                request.getRequestURI(),
                deployment
        );

        try { handler.handle(event); } catch (RuntimeException failure) {
            LOGGER.log(System.Logger.Level.WARNING, "Failed to deliver Sentinel event {0}; application response is unaffected", event.id());
            LOGGER.log(System.Logger.Level.DEBUG, "Sentinel event delivery failure", failure);
        }

        try {
            handler.handle(event);
        } catch (RuntimeException ignored) {
            /* Telemetry failures must not change the application response. */
        }
    }

    private static Integer validPort(int p) {
        return (p >= 0 && p <= 65535) ? p : null;
    }
}