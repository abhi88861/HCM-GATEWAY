package hcm.gateway.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsWebFilter;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;
import org.springframework.web.util.pattern.PathPatternParser;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;

/**
 * Global CORS configuration for the HCM API Gateway (spec §3, §36).
 *
 * <p>The web app is served from tenant subdomains ({@code {code}.mydomain.com})
 * and the super-admin surface ({@code superadmin.mydomain.com}); the mobile
 * app calls the same routes via HTTPS. Nginx may add CORS headers in front
 * of the gateway, but that fallback shouldn't be the only line — direct
 * calls to the gateway during dev, tests, and container-to-container hops
 * still need CORS handled here.</p>
 *
 * <p>Origin patterns are configurable so ops can add/remove environments
 * without a code change:</p>
 * <pre>
 *   security.cors.allowed-origin-patterns=
 *     http://localhost:5173,http://*.localhost:5173,
 *     https://*.hcmplatform.com,https://hcmplatform.com
 * </pre>
 */
@Configuration
public class CorsConfig {

    private final List<String> allowedOriginPatterns;

    public CorsConfig(
            @Value("${security.cors.allowed-origin-patterns:http://localhost:5173,http://*.localhost:5173,https://*.hcmplatform.com,https://hcmplatform.com}")
            String allowedOriginPatternsCsv) {
        this.allowedOriginPatterns = Arrays.stream(allowedOriginPatternsCsv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    /**
     * Runs before every other {@link org.springframework.web.server.WebFilter}
     * so preflight ({@code OPTIONS}) requests short-circuit before the JWT
     * and tenant filters (both of which would reject an unauthenticated
     * preflight).
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public CorsWebFilter corsWebFilter() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(allowedOriginPatterns);
        cfg.setAllowedMethods(List.of(
                HttpMethod.GET.name(),
                HttpMethod.POST.name(),
                HttpMethod.PUT.name(),
                HttpMethod.PATCH.name(),
                HttpMethod.DELETE.name(),
                HttpMethod.OPTIONS.name(),
                HttpMethod.HEAD.name()
        ));
        cfg.setAllowedHeaders(List.of(
                HttpHeaders.AUTHORIZATION,
                HttpHeaders.CONTENT_TYPE,
                HttpHeaders.ACCEPT,
                HttpHeaders.ORIGIN,
                "X-Requested-With",
                "X-Tenant-Subdomain",
                "X-Tenant-API-Key",
                "X-Request-Id"
        ));
        // Expose traceability + rate-limit headers so the web can display them.
        cfg.setExposedHeaders(List.of(
                "X-Request-Id",
                "Retry-After",
                HttpHeaders.CONTENT_DISPOSITION
        ));
        cfg.setAllowCredentials(true);   // refresh-token cookie
        cfg.setMaxAge(Duration.ofHours(1));

        UrlBasedCorsConfigurationSource source =
                new UrlBasedCorsConfigurationSource(new PathPatternParser());
        source.registerCorsConfiguration("/**", cfg);
        return new CorsWebFilter(source);
    }
}
