package hcm.gateway.security;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * Stateless tenant resolution filter for the HCM API Gateway (spec §3, §36).
 *
 * <p>Runs immediately after {@link JwtAuthenticationFilter}. Two jobs:</p>
 *
 * <ol>
 *   <li><b>Cross-tenant guard.</b> When a request carries a JWT, the JWT filter
 *       has already set {@code X-HCM-Tenant-Subdomain} from the token claim.
 *       This filter re-derives the subdomain from the request Host (or the
 *       leftmost {@code X-Forwarded-Host} value when Nginx is in front) and
 *       rejects the request with HTTP 403 if the two disagree — closing the
 *       "stolen token replayed from a different tenant's browser" hole.</li>
 *
 *   <li><b>Populate for public paths.</b> When there is no JWT (login,
 *       registration, career portal, branding lookup, JWKS, actuator, …) the
 *       JWT filter passes through without setting the header. In that case we
 *       populate {@code X-HCM-Tenant-Subdomain} from the Host so downstream
 *       services still know which tenant the caller is targeting.</li>
 * </ol>
 *
 * <p><b>Reserved subdomains</b> — {@code www}, {@code api}, {@code app},
 * {@code superadmin}, {@code admin}, and localhost — are treated as
 * "no tenant" (the request either targets a platform surface or is coming
 * from local dev without a subdomain).</p>
 *
 * <p>Stateless. No Redis, no Billing dependency. Feature / subscription
 * enforcement is deferred to Phase 9 by design.</p>
 */
@Component
@Slf4j
public class TenantResolutionFilter implements GlobalFilter, Ordered {

    /** JWT filter is at HIGHEST_PRECEDENCE + 10; run right after it. */
    private static final int ORDER = Ordered.HIGHEST_PRECEDENCE + 11;

    private static final String HEADER_TENANT_SUBDOMAIN = "X-HCM-Tenant-Subdomain";
    private static final String HEADER_FORWARDED_HOST   = "X-Forwarded-Host";

    private static final Set<String> RESERVED_SUBDOMAINS = Set.of(
            "www", "api", "app", "superadmin", "admin", "localhost"
    );

    private final String platformBaseDomain;

    public TenantResolutionFilter(
            @Value("${platform.base-domain:hcmplatform.com}") String platformBaseDomain) {
        this.platformBaseDomain = platformBaseDomain == null ? "" : platformBaseDomain.toLowerCase();
    }

    @Override
    public int getOrder() {
        return ORDER;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String host = resolveHost(request);
        String subdomainFromHost = extractSubdomain(host);
        String subdomainFromJwt  = request.getHeaders().getFirst(HEADER_TENANT_SUBDOMAIN);
        subdomainFromJwt = (subdomainFromJwt == null || subdomainFromJwt.isBlank()) ? null : subdomainFromJwt.toLowerCase();

        // ── Case 1: authenticated request (JWT filter populated the header) ──
        if (subdomainFromJwt != null) {
            // If host also resolves to a tenant subdomain, both must agree.
            // If host resolves to no tenant (e.g. direct-to-gateway call, or a
            // reserved subdomain), we trust the JWT — the request has just
            // bypassed the tenant subdomain entry point (common in dev).
            if (subdomainFromHost != null && !subdomainFromHost.equals(subdomainFromJwt)) {
                log.warn("Cross-tenant access blocked: JWT tenant '{}' vs host tenant '{}' (host={}, path={})",
                        subdomainFromJwt, subdomainFromHost, host, request.getPath().value());
                return reject(exchange, HttpStatus.FORBIDDEN,
                        "TENANT_MISMATCH",
                        "Authenticated tenant does not match the host tenant.");
            }
            return chain.filter(exchange);
        }

        // ── Case 2: public request (no JWT) — populate header from host ──
        if (subdomainFromHost != null) {
            ServerHttpRequest enriched = request.mutate()
                    .header(HEADER_TENANT_SUBDOMAIN, subdomainFromHost)
                    .build();
            return chain.filter(exchange.mutate().request(enriched).build());
        }

        // No JWT and no resolvable tenant subdomain — pass through untouched.
        return chain.filter(exchange);
    }

    /**
     * Prefer the leftmost value of {@code X-Forwarded-Host} (set by Nginx per
     * spec §3), falling back to the {@code Host} header for direct calls.
     */
    private String resolveHost(ServerHttpRequest request) {
        String forwarded = request.getHeaders().getFirst(HEADER_FORWARDED_HOST);
        if (StringUtils.hasText(forwarded)) {
            int comma = forwarded.indexOf(',');
            String first = comma > 0 ? forwarded.substring(0, comma) : forwarded;
            return first.trim().toLowerCase();
        }
        String host = request.getHeaders().getFirst(HttpHeaders.HOST);
        return host == null ? null : host.trim().toLowerCase();
    }

    /**
     * Extract the tenant subdomain from a hostname. Returns null for:
     * bare domain, hostnames not matching the configured base domain,
     * reserved subdomains, IP literals, and empty inputs.
     */
    private String extractSubdomain(String host) {
        if (!StringUtils.hasText(host)) return null;

        // Strip port.
        int colon = host.indexOf(':');
        String hostname = colon > 0 ? host.substring(0, colon) : host;

        // Ignore IPv4 literals (IPv6 rarely reaches here — Netty normalizes).
        if (hostname.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$")) return null;

        // Must end with .{platformBaseDomain} — otherwise no tenant.
        if (platformBaseDomain.isEmpty()) return null;
        String suffix = "." + platformBaseDomain;
        if (!hostname.endsWith(suffix)) return null;
        if (hostname.length() == suffix.length()) return null; // exactly the base domain

        String prefix = hostname.substring(0, hostname.length() - suffix.length());
        // Only accept a single-level subdomain per spec §3; ignore deeper nesting.
        if (prefix.indexOf('.') >= 0) return null;
        if (prefix.isEmpty() || RESERVED_SUBDOMAINS.contains(prefix)) return null;
        return prefix;
    }

    /**
     * Emit the platform-standard JSON error envelope so the web client can
     * surface a meaningful message.
     */
    private Mono<Void> reject(ServerWebExchange exchange, HttpStatus status,
                              String errorCode, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        String body = "{\"success\":false,\"errorCode\":\"" + errorCode
                + "\",\"message\":\"" + message + "\"}";
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }
}
