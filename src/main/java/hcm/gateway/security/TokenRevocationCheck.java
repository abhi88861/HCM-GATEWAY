package hcm.gateway.security;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Duration;

/**
 * Reads the authoritative user tokenVersion from Redis and decides whether an
 * inbound JWT has been revoked (SRS §14 "logout all devices").
 *
 * <p>Contract:</p>
 * <ul>
 *   <li>Auth-service writes {@code hcm:tokver:{userUuid} = version} whenever
 *       it bumps the DB {@code users.token_version} (user-level revocation
 *       events: logout-all, password reset, EMPLOYEE_TERMINATED).</li>
 *   <li>Key TTL is 25 hours — safely longer than any issued JWT.</li>
 *   <li>If the key is missing, no user-level revocation happened recently and
 *       the token is accepted.</li>
 *   <li>If the key is present and {@code redisVersion > jwtTokenVer}, the
 *       token is stale → reject.</li>
 * </ul>
 *
 * <p><b>Failure mode:</b> Redis errors and timeouts fail <i>open</i> (accept
 * the token) rather than take the platform offline. A revocation gap of at
 * most the JWT TTL is acceptable; a platform outage is not.</p>
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class TokenRevocationCheck {

    private static final String TOKVER_PREFIX = "hcm:tokver:";
    private static final String JTI_PREFIX    = "hcm:revoked_jti:";
    private static final Duration LOOKUP_TIMEOUT = Duration.ofMillis(300);

    private final ReactiveStringRedisTemplate redis;

    /**
     * Combined revocation check: rejects if the JWT's {@code jti} is on the
     * blacklist OR its {@code token_ver} is behind the user's authoritative
     * counter. Both lookups run in parallel so p99 latency equals the slower
     * one, not their sum.
     *
     * @return {@code Mono.just(true)} if the token has been revoked and must be
     *         rejected; {@code Mono.just(false)} if it should be accepted. Never
     *         propagates errors — Redis failures fall through to accept.
     */
    public Mono<Boolean> isRevoked(String userUuid, Long jwtTokenVer, String jti) {
        Mono<Boolean> tokenVerCheck = checkTokenVersion(userUuid, jwtTokenVer);
        Mono<Boolean> jtiCheck      = checkJti(jti);
        return Mono.zip(tokenVerCheck, jtiCheck, (a, b) -> a || b);
    }

    private Mono<Boolean> checkTokenVersion(String userUuid, Long jwtTokenVer) {
        if (userUuid == null || jwtTokenVer == null) {
            return Mono.just(false);
        }
        return redis.opsForValue().get(TOKVER_PREFIX + userUuid)
                .timeout(LOOKUP_TIMEOUT)
                .map(current -> {
                    try {
                        return Long.parseLong(current) > jwtTokenVer;
                    } catch (NumberFormatException nfe) {
                        log.warn("Corrupt tokver value for {}: {}", userUuid, current);
                        return false;
                    }
                })
                .defaultIfEmpty(false)
                .onErrorResume(ex -> {
                    log.warn("Redis tokver lookup failed for {} — failing open: {}",
                            userUuid, ex.getMessage());
                    return Mono.just(false);
                });
    }

    private Mono<Boolean> checkJti(String jti) {
        if (jti == null || jti.isBlank()) {
            return Mono.just(false);
        }
        return redis.hasKey(JTI_PREFIX + jti)
                .timeout(LOOKUP_TIMEOUT)
                .onErrorResume(ex -> {
                    log.warn("Redis JTI lookup failed for {} — failing open: {}",
                            jti, ex.getMessage());
                    return Mono.just(false);
                });
    }
}
