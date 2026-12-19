package dev.sentinel.starter;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.HttpSecurityBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.access.intercept.AuthorizationFilter;

/** Add with http.with(SentinelSecurityConfigurer.sentinel(), Customizer.withDefaults()). */
public final class SentinelSecurityConfigurer extends AbstractHttpConfigurer<SentinelSecurityConfigurer, HttpSecurity> {
    private SentinelEventCaptureFilter filter;

    private SentinelSecurityConfigurer() {
        // pass
    }

    public static SentinelSecurityConfigurer sentinel() {
        return new SentinelSecurityConfigurer();
    }

    @Override public void configure(HttpSecurity http) {
        if (filter != null) {
            http.addFilterAfter(filter, AuthorizationFilter.class);
        }
    }

    public SentinelSecurityConfigurer captureWith(SentinelEventCaptureFilter filter) {
        this.filter = filter;
        return this;
    }

    public static Customizer<SentinelSecurityConfigurer> withFilter(SentinelEventCaptureFilter filter) {
        return configurer -> configurer.captureWith(filter);
    }
}
