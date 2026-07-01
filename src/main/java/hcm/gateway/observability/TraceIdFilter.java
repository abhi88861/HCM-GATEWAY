package hcm.gateway.observability;

import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.UUID;

/**
 * Correlation-ID (trace-ID) propagation filter for the HCM API Gateway
 * (spec §29 {@code traceId} in response envelopes, §36 request logging).
 *
 * <p>Every request gets a stable {@code X-Request-Id}:</p>
 * <ol>
 *   <li>If the caller sent one (Nginx, mobile app, or a re-entrant service),
 *       we reuse it — this stitches upstream + downstream logs together.</li>
 *   <li>Otherwise we mint a fresh UUID.</li>
 * </ol>
 *
 * <p>The ID is:</p>
 * <ul>
 *   <li>forwarded to downstream services on the request as {@code X-Request-Id},</li>
 *   <li>echoed back on the response so the client can quote it in bug reports,</li>
 *   <li>pushed onto the SLF4J {@link MDC} for the duration of the exchange so
 *       every gateway log line carries {@code traceId=…}.</li>
 * </ul>
 *
 * <p>This is a lightweight correlation ID, not full distributed tracing.
 * Micrometer Tracing / OpenTelemetry integration is a Phase 11 concern.</p>
 */
@Component
@Slf4j
public class TraceIdFilter implements GlobalFilter, Ordered {

    /** Runs before JWT + tenant filters so their logs also carry the trace id. */
    private static final int ORDER = Ordered.HIGHEST_PRECEDENCE + 1;

    public static final String HEADER_REQUEST_ID = "X-Request-Id";
    public static final String MDC_KEY           = "traceId";

    @Override
    public int getOrder() {
        return ORDER;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String incoming = request.getHeaders().getFirst(HEADER_REQUEST_ID);
        String traceId = StringUtils.hasText(incoming) ? sanitize(incoming) : UUID.randomUUID().toString();

        // Echo on the response before any writes happen.
        ServerHttpResponse response = exchange.getResponse();
        response.getHeaders().set(HEADER_REQUEST_ID, traceId);

        // Forward to downstream services.
        ServerHttpRequest enriched = request.mutate()
                .header(HEADER_REQUEST_ID, traceId)
                .build();
        ServerWebExchange mutated = exchange.mutate().request(enriched).build();

        // Put on MDC for gateway logs, then clear once the chain completes.
        MDC.put(MDC_KEY, traceId);
        return chain.filter(mutated)
                .doFinally(sig -> MDC.remove(MDC_KEY));
    }

    /**
     * Reject any injected control chars / newlines in a caller-supplied
     * trace id so it can't be used to smuggle log content. Keep only the
     * safe alphabet — dashes, dots, alnum, colons — up to 64 chars.
     */
    private static String sanitize(String raw) {
        String trimmed = raw.trim();
        if (trimmed.length() > 64) trimmed = trimmed.substring(0, 64);
        StringBuilder out = new StringBuilder(trimmed.length());
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                      || (c >= 'A' && c <= 'Z')
                      || (c >= '0' && c <= '9')
                      || c == '-' || c == '_' || c == '.' || c == ':';
            out.append(ok ? c : '-');
        }
        String cleaned = out.toString();
        return cleaned.isEmpty() ? HttpHeaders.EMPTY.toString() : cleaned;
    }
}
