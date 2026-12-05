package io.github.brenomega.authkit.infrastructure.security;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.Locale;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import io.github.brenomega.authkit.domain.user.entity.User;
import io.github.brenomega.authkit.exception.RateLimitExceededException;
import io.github.brenomega.authkit.exception.AbuseProtectionUnavailableException;
import io.github.brenomega.authkit.infrastructure.audit.AuditDigestService;
import io.github.brenomega.authkit.infrastructure.cache.Bucket4jProxyManagerFactory;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.distributed.proxy.ProxyManager;
import io.lettuce.core.RedisClient;
import io.micrometer.core.instrument.MeterRegistry;

/**
 * Applies use-case abuse budgets to privacy-preserving subject dimensions.
 *
 * <p>Dimensions are HMACed before they become Redis or local-cache keys. Redis is
 * the global authority when available; degradation falls back to a stricter local
 * budget unless the configured high-risk policy is eligible to fail closed.</p>
 */
@Service
public class AbuseThrottleService {

    private static final Logger log = LoggerFactory.getLogger(AbuseThrottleService.class);
    private static final long LOG_THROTTLE_MS = Duration.ofMinutes(5).toMillis();

    private final Cache<String, Bucket> localBuckets;
    private final Supplier<ProxyManager<byte[]>> distributed;
    private final AuditDigestService auditDigestService;
    private final MeterRegistry meterRegistry;
    private final long capacityMultiplier;
    private final boolean failClosedHighRisk;
    private final AtomicLong lastDegradedLogTimestamp = new AtomicLong(0);

    public AbuseThrottleService(Optional<RedisClient> redisClient,
                                AuditDigestService auditDigestService,
                                MeterRegistry meterRegistry,
                                AuthProperties authProperties) {
        this.auditDigestService = auditDigestService;
        this.meterRegistry = meterRegistry;
        this.capacityMultiplier = Math.max(1, authProperties.getAbuseControl().getCapacityMultiplier());
        this.failClosedHighRisk = authProperties.getAbuseControl().isFailClosedHighRisk();
        this.localBuckets = Caffeine.newBuilder()
                .maximumSize(250_000)
                .expireAfterAccess(Duration.ofHours(25))
                .build();
        this.distributed = Bucket4jProxyManagerFactory.recovering(redisClient, "AbuseThrottleService");

        if (distributed.get() == null) {
            log.warn("AbuseThrottleService initialized without Redis. Existing degraded policies remain in effect.");
            meterRegistry.counter("security.abuse_control.degraded", "state", "startup_no_redis").increment();
        } else {
            log.info("AbuseThrottleService initialized with distributed Redis-backed endpoint/account throttles.");
        }
    }

    /** Whether the mandatory distributed protection has initialized for this runtime. */
    public boolean isDistributedProtectionReady() {
        return !failClosedHighRisk || distributed.get() != null;
    }

    /**
     * Consumes one unit from the policy budget for a normalized dimension.
     *
     * @throws io.github.brenomega.authkit.exception.RateLimitExceededException
     *         when the applicable budget is exhausted
     * @throws io.github.brenomega.authkit.exception.AbuseProtectionUnavailableException
     *         when an eligible high-risk policy is configured to fail closed and
     *         its distributed authority is unavailable
     */
    public void check(AbuseRateLimitPolicy policy, String dimension) {
        String normalized = normalizeDimension(dimension);
        String hashedDimension = auditDigestService.hmacHex(policy.key() + '|' + normalized);
        String key = policy.key() + ':' + hashedDimension;
        ProxyManager<byte[]> proxyManager = distributed.get();

        if (proxyManager == null && shouldFailClosed(policy)) {
            failClosed(policy, "redis_unavailable_startup");
        }

        Bucket localBucket = localBuckets.get(key, ignored -> createBucket(
            scaledCapacity(policy.degradedLocalCapacity()),
            policy.window()));
        if (!localBucket.tryConsume(1)) {
            recordBlocked(policy, "local");
            throw new RateLimitExceededException();
        }

        if (proxyManager == null) {
            recordDegraded(policy, "redis_unavailable_startup");
            return;
        }

        try {
            Supplier<BucketConfiguration> config = () -> BucketConfiguration.builder()
                    .addLimit(Bandwidth.builder()
                            .capacity(scaledCapacity(policy.globalCapacity()))
                            .refillGreedy(scaledCapacity(policy.globalCapacity()), policy.window())
                            .build())
                    .build();
            Bucket globalBucket = proxyManager.builder().build(key.getBytes(StandardCharsets.UTF_8), config);
            if (!globalBucket.tryConsume(1)) {
                recordBlocked(policy, "redis");
                throw new RateLimitExceededException();
            }
        } catch (RateLimitExceededException ex) {
            throw ex;
        } catch (Exception ex) {
            recordDegraded(policy, "redis_runtime_failure");
            if (shouldFailClosed(policy)) {
                failClosed(policy, "redis_runtime_failure");
            }
            logDegraded(
                    "Redis unavailable for abuse throttle policy "
                            + policy.key()
                            + ". Strict local fallback remains active.");
        }
    }

    public void checkEmail(AbuseRateLimitPolicy policy, String email) {
        check(policy, "email:" + email);
    }

    public void checkUser(AbuseRateLimitPolicy policy, User user) {
        check(policy, "user:" + user.getId());
    }

    public void checkUserId(AbuseRateLimitPolicy policy, UUID userId) {
        check(policy, "user:" + userId);
    }

    public void checkTenant(AbuseRateLimitPolicy policy, UUID tenantId) {
        check(policy, "tenant:" + tenantId);
    }

    public void checkClient(AbuseRateLimitPolicy policy, String clientId) {
        check(policy, "client:" + clientId);
    }

    private Bucket createBucket(long capacity, Duration window) {
        return Bucket.builder()
                .addLimit(Bandwidth.builder()
                        .capacity(capacity)
                        .refillGreedy(capacity, window)
                        .build())
                .build();
    }

    private long scaledCapacity(long capacity) {
        return Math.max(1, capacity * capacityMultiplier);
    }

    private void recordBlocked(AbuseRateLimitPolicy policy, String layer) {
        meterRegistry.counter("security.abuse_control.blocked", "policy", policy.key(), "layer", layer).increment();
    }

    private void recordDegraded(AbuseRateLimitPolicy policy, String reason) {
        if (policy.highRisk()) {
            meterRegistry.counter(
                "security.abuse_control.degraded",
                "policy",
                policy.key(),
                "reason",
                reason).increment();
        }
    }

    private boolean shouldFailClosed(AbuseRateLimitPolicy policy) {
        return failClosedHighRisk && policy.failClosedEligible();
    }

    private void failClosed(AbuseRateLimitPolicy policy, String reason) {
        meterRegistry.counter("security.abuse_control.fail_closed",
                "policy", policy.key(), "reason", reason).increment();
        logDegraded("Distributed abuse protection unavailable for high-risk policy " + policy.key()
                + "; request denied by fail-closed policy.");
        throw new AbuseProtectionUnavailableException();
    }

    private void logDegraded(String message) {
        long now = System.currentTimeMillis();
        long lastLog = lastDegradedLogTimestamp.get();
        if (now - lastLog > LOG_THROTTLE_MS && lastDegradedLogTimestamp.compareAndSet(lastLog, now)) {
            log.error(message);
        } else {
            log.debug("[Throttled] {}", message);
        }
    }

    private String normalizeDimension(String value) {
        if (value == null || value.isBlank()) {
            return "unknown";
        }
        return value.trim().toLowerCase(Locale.ROOT);
    }
}
