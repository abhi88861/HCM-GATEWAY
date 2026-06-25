package hcm.gateway.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Fetches the RS256 public key from hcm-auth-service's JWKS endpoint
 * and caches it in memory. Refreshes automatically every hour so key
 * rotation takes effect within one refresh cycle without a restart.
 *
 * The key is stored in an AtomicReference so reads from the filter
 * thread and writes from the scheduler thread are always consistent.
 *
 * On startup:
 *   - First fetch is attempted eagerly in @PostConstruct.
 *   - If auth-service is not yet up, the key stays null and every
 *     protected request gets a 503 until the next scheduled refresh
 *     succeeds. This is fail-closed behaviour — correct for security.
 */
@Component
@EnableScheduling
@Slf4j
public class JwksKeyProvider {

    @Value("${jwt.jwks-uri:http://hcm-auth-service/api/auth/.well-known/jwks.json}")
    private String jwksUri;

    private final WebClient           webClient;
    private final ObjectMapper        objectMapper;
    private final AtomicReference<RSAPublicKey> cachedKey = new AtomicReference<>();

    public JwksKeyProvider(WebClient.Builder webClientBuilder, ObjectMapper objectMapper) {
        // lb:// scheme works if LoadBalancerClient is on the classpath (it is via Eureka starter)
        this.webClient    = webClientBuilder.build();
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    public void init() {
        log.info("JwksKeyProvider: fetching initial public key from {}", jwksUri);
        for (int attempt = 1; attempt <= 12; attempt++) {
            refreshKey();
            if (cachedKey.get() != null) {
                log.info("JwksKeyProvider: key loaded on attempt {}", attempt);
                return;
            }
            if (attempt < 12) {
                log.warn("JwksKeyProvider: attempt {}/12 failed — retrying in 5 s...", attempt);
                try {
                    Thread.sleep(5_000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
        log.error("JwksKeyProvider: all 12 attempts failed — gateway will return 503 " +
                  "until the 60-second scheduled refresh succeeds");
    }

    /**
     * Refresh every hour. fixedDelay starts counting AFTER the previous
     * execution finishes, so a slow auth-service never causes overlapping
     * refresh calls.
     */
    @Scheduled(fixedDelayString = "${jwt.jwks-refresh-interval-ms:3600000}")
    public void scheduledRefresh() {
        log.debug("JwksKeyProvider: scheduled key refresh");
        refreshKey();
    }

    /** Returns the current cached public key, or null if not yet loaded. */
    public RSAPublicKey getPublicKey() {
        return cachedKey.get();
    }

    // ── internal ──────────────────────────────────────────────────────────────

    private void refreshKey() {
        try {
            String json = webClient.get()
                    .uri(jwksUri)
                    .retrieve()
                    .bodyToMono(String.class)
                    .block();

            RSAPublicKey key = parseFirstRsaKey(json);
            cachedKey.set(key);
            log.info("JwksKeyProvider: public key refreshed successfully");

        } catch (Exception e) {
            // Never overwrite a working key with null on a transient error.
            // If cachedKey is already set, keep using it.
            if (cachedKey.get() == null) {
                log.error("JwksKeyProvider: failed to load initial public key — " +
                          "all protected requests will return 503 until auth-service is reachable. Error: {}",
                          e.getMessage());
            } else {
                log.warn("JwksKeyProvider: key refresh failed — continuing with cached key. Error: {}",
                         e.getMessage());
            }
        }
    }

    private RSAPublicKey parseFirstRsaKey(String jwksJson) throws Exception {
        JsonNode root = objectMapper.readTree(jwksJson);
        JsonNode keys = root.get("keys");

        if (keys == null || !keys.isArray() || keys.isEmpty()) {
            throw new IllegalStateException("JWKS response contains no keys: " + jwksJson);
        }

        // Use the first key with kty=RSA and use=sig.
        // In a key-rotation scenario there may be multiple — we take the first
        // RSA signing key; a production upgrade would match by 'kid'.
        for (JsonNode key : keys) {
            String kty = key.path("kty").asText();
            String use = key.path("use").asText("sig");

            if (!"RSA".equals(kty) || !"sig".equals(use)) continue;

            String nB64 = key.path("n").asText();
            String eB64 = key.path("e").asText();

            if (nB64.isEmpty() || eB64.isEmpty()) continue;

            BigInteger modulus  = new BigInteger(1, Base64.getUrlDecoder().decode(nB64));
            BigInteger exponent = new BigInteger(1, Base64.getUrlDecoder().decode(eB64));

            KeyFactory kf = KeyFactory.getInstance("RSA");
            return (RSAPublicKey) kf.generatePublic(new RSAPublicKeySpec(modulus, exponent));
        }

        throw new IllegalStateException("No usable RSA signing key found in JWKS: " + jwksJson);
    }
}