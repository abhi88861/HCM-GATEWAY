package hcm.gateway.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.Set;

/**
 * Global JWT authentication filter for the HCM API Gateway.
 *
 * Responsibilities:
 *  1. Skip public / anonymous paths (auth endpoints, public employee APIs,
 *     JWKS, Swagger, actuator).
 *  2. Require and validate a Bearer token on every other request using the
 *     RS256 public key loaded from JwksKeyProvider (auto-refreshed hourly).
 *  3. Forward verified claims as X-* headers to downstream services so they
 *     can trust them without re-parsing the JWT.
 *  4. Strip any inbound X-HCM-* headers to prevent spoofing from the outside.
 *
 * Token validation: RS256 via the JWKS endpoint of hcm-auth-service.
 * No shared secret is needed — the public key is sufficient.
 */
@Component
@Slf4j
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    /**
     * Run before all other filters (lowest number = highest priority).
     * Spring Cloud Gateway's NettyRoutingFilter is at Integer.MAX_VALUE,
     * so HIGHEST_PRECEDENCE + 10 gives us safe headroom.
     */
    private static final int ORDER = Ordered.HIGHEST_PRECEDENCE + 10;

    /**
     * Paths that are fully public — no token required.
     * Ant-style patterns; /** means any depth.
     */
    private static final Set<String> PUBLIC_PATHS = Set.of(
            // Auth endpoints anyone can call
            "/api/auth/platform/setup",
            "/api/auth/platform/login",
            "/api/auth/platform/mfa/verify",
            "/api/auth/platform/refresh",
            "/api/auth/tenant/register",
            "/api/auth/tenant/login",
            "/api/auth/tenant/mfa/verify",
            "/api/auth/tenant/refresh",
            "/api/auth/tenant/forgot-password",
            "/api/auth/tenant/reset-password",
            "/api/auth/tenant/verify-email",
            "/api/auth/tenant/resend-verification",
            // JWKS — public so sibling services can fetch the key
            "/api/auth/.well-known/jwks.json",
            // Branding lookup used on unauthenticated login page
            "/api/auth/tenant/branding/public/**",
            // Tokenized candidate / onboarding public forms
            "/api/employee/public/**",
            // OpenAPI / Swagger (per-service)
            "/*/v3/api-docs/**",
            "/*/swagger-ui/**",
            "/*/swagger-ui.html",
            // Actuator — health checks from load balancer / orchestrator
            "/actuator/**",
            "/*/actuator/**"
    );

    /**
     * Paths a SUSPENDED or EXPIRED tenant may still hit — logout / refresh
     * (so the user isn't trapped), plus billing so they can renew or fix
     * payment. Everything else returns 403 with a status-specific message.
     */
    private static final Set<String> RESTRICTED_STATUS_ALLOW = Set.of(
            "/api/auth/tenant/logout",
            "/api/auth/platform/logout",
            "/api/auth/tenant/refresh",
            "/api/auth/platform/refresh",
            "/api/billing/**",
            "/api/v1/billing/**",
            "/api/v1/tenant/**"
    );

    private static final Set<String> BLOCKING_STATUSES = Set.of("SUSPENDED", "EXPIRED");

    private static final AntPathMatcher PATH_MATCHER = new AntPathMatcher();

    private final JwksKeyProvider jwksKeyProvider;
    private final TokenRevocationCheck revocationCheck;

    public JwtAuthenticationFilter(JwksKeyProvider jwksKeyProvider,
                                   TokenRevocationCheck revocationCheck) {
        this.jwksKeyProvider = jwksKeyProvider;
        this.revocationCheck = revocationCheck;
    }

    @Override
    public int getOrder() {
        return ORDER;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getPath().value();

        // ── 1. Strip inbound spoofed X-HCM-* headers before doing anything else ──
        ServerHttpRequest sanitised = exchange.getRequest().mutate()
                .headers(headers -> headers.keySet()
                        .removeIf(h -> h.toLowerCase().startsWith("x-hcm-")))
                .build();
        exchange = exchange.mutate().request(sanitised).build();

        // ── 2. Skip public paths ────────────────────────────────────────────────
        if (isPublicPath(path)) {
            return chain.filter(exchange);
        }

        // ── 3. Extract Bearer token ─────────────────────────────────────────────
        String token = extractToken(exchange.getRequest());
        if (!StringUtils.hasText(token)) {
            return reject(exchange, HttpStatus.UNAUTHORIZED, "Missing Authorization header");
        }

        // ── 4. Validate token using RS256 public key ────────────────────────────
        RSAPublicKey publicKey = jwksKeyProvider.getPublicKey();
        if (publicKey == null) {
            // Key not yet loaded — fail closed, never fail open
            log.error("JWKS public key not available — rejecting request to {}", path);
            return reject(exchange, HttpStatus.SERVICE_UNAVAILABLE, "Auth service unavailable");
        }

        Claims claims;
        try {
            claims = Jwts.parser()
                    .verifyWith(publicKey)
                    .requireIssuer("hcm-auth-service")
                    .requireAudience("hcm-platform")
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
        } catch (ExpiredJwtException e) {
            log.debug("Rejected expired JWT for path {}", path);
            return reject(exchange, HttpStatus.UNAUTHORIZED, "Token expired");
        } catch (JwtException e) {
            log.warn("Rejected invalid JWT for path {}: {}", path, e.getMessage());
            return reject(exchange, HttpStatus.UNAUTHORIZED, "Invalid token");
        }

        // ── 5. SRS §14 revocation check: reject stale tokens after logout-all
        //       AND explicit JTI blacklist (e.g. impersonation session ended). ──
        String userUuid = claims.getSubject();
        Object tokenVerRaw = claims.get("token_ver");
        Long tokenVer = tokenVerRaw instanceof Number n ? n.longValue() : null;
        String jti = claims.getId();

        // ── 6. Tenant-lifecycle gate: SRS §5 SUSPENDED / EXPIRED tenants can
        //       only hit logout, refresh, and billing (renewal) endpoints. ──
        String tenantStatus = claims.get("tenant_status", String.class);
        if (tenantStatus != null && BLOCKING_STATUSES.contains(tenantStatus)
                && !isAllowedForRestrictedStatus(path)) {
            log.info("Rejected {} tenant access to {} — user {}", tenantStatus, path, userUuid);
            return reject(exchange, HttpStatus.FORBIDDEN,
                    "Tenant " + tenantStatus.toLowerCase() + " — renew subscription to continue");
        }

        ServerWebExchange finalExchange = exchange;
        return revocationCheck.isRevoked(userUuid, tokenVer, jti)
                .flatMap(revoked -> {
                    if (Boolean.TRUE.equals(revoked)) {
                        log.info("Rejected revoked token for user {} on {}", userUuid, path);
                        return reject(finalExchange, HttpStatus.UNAUTHORIZED, "Session revoked");
                    }

                    // ── 7. Forward verified claims as trusted headers to downstream ─
                    //    Downstream services read these instead of re-parsing the JWT,
                    //    but they MUST NOT trust these headers unless they come from
                    //    the gateway (downstream ports must not be publicly exposed).
                    ServerHttpRequest enriched = finalExchange.getRequest().mutate()
                            .header("X-HCM-User-Id",          safeStr(claims.getSubject()))
                            .header("X-HCM-User-Email",        safeStr(claims.get("email",            String.class)))
                            .header("X-HCM-User-Full-Name",    safeStr(claims.get("full_name",         String.class)))
                            .header("X-HCM-User-Side",         safeStr(claims.get("side",              String.class)))
                            .header("X-HCM-Tenant-Id",         safeStr(claims.get("tenant_id",         String.class)))
                            .header("X-HCM-Tenant-Schema",     safeStr(claims.get("tenant_schema",     String.class)))
                            .header("X-HCM-Tenant-Subdomain",  safeStr(claims.get("tenant_subdomain",  String.class)))
                            .header("X-HCM-Tenant-Plan",       safeStr(claims.get("tenant_plan",       String.class)))
                            .header("X-HCM-Tenant-Status",     safeStr(claims.get("tenant_status",     String.class)))
                            .header("X-HCM-Roles",             joinList(claims.get("roles",            List.class)))
                            .build();

                    return chain.filter(finalExchange.mutate().request(enriched).build());
                });
    }

    // ── helpers ────────────────────────────────────────────────────────────────

    private boolean isPublicPath(String path) {
        for (String pattern : PUBLIC_PATHS) {
            if (PATH_MATCHER.match(pattern, path)) {
                return true;
            }
        }
        return false;
    }

    private boolean isAllowedForRestrictedStatus(String path) {
        for (String pattern : RESTRICTED_STATUS_ALLOW) {
            if (PATH_MATCHER.match(pattern, path)) {
                return true;
            }
        }
        return false;
    }

    private String extractToken(ServerHttpRequest request) {
        String bearer = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (StringUtils.hasText(bearer) && bearer.startsWith("Bearer ")) {
            return bearer.substring(7).trim();
        }
        return null;
    }

    private Mono<Void> reject(ServerWebExchange exchange, HttpStatus status, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] body = ("{\"error\":\"" + message + "\"}").getBytes(StandardCharsets.UTF_8);
        return response.writeWith(
                Mono.just(response.bufferFactory().wrap(body)));
    }

    private String safeStr(String value) {
        return value != null ? value : "";
    }

    @SuppressWarnings("unchecked")
    private String joinList(List<?> list) {
        if (list == null || list.isEmpty()) return "";
        return String.join(",", (List<String>) list);
    }
}