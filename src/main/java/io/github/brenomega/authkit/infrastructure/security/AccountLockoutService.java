package io.github.brenomega.authkit.infrastructure.security;

import java.time.Duration;
import java.util.Optional;
import java.util.function.Supplier;
import java.nio.charset.StandardCharsets;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Autowired;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.distributed.proxy.ProxyManager;
import io.lettuce.core.RedisClient;
import io.github.brenomega.authkit.infrastructure.cache.Bucket4jProxyManagerFactory;
import io.github.brenomega.authkit.domain.user.util.EmailMasker;

/**
 * Enforces progressive account lockout with per-node and optional Redis-backed budgets.
 *
 * <p>The three shared budgets cover 15-minute, hourly, and daily windows. When
 * Redis is absent or fails, enforcement degrades to the local Caffeine bucket and
 * emits degradation metrics; loss of distributed coordination does not disable the
 * per-node control.</p>
 */
@Service
public class AccountLockoutService {

    private static final Logger log = LoggerFactory.getLogger(AccountLockoutService.class);

    private final Cache<String, Bucket> localBuckets;
    private final Supplier<ProxyManager<byte[]>> distributed;
    private final Supplier<BucketConfiguration> bucketConfigSupplier;
    private final MeterRegistry meterRegistry;

    public AccountLockoutService(Optional<RedisClient> redisClient) {
        this(redisClient, new SimpleMeterRegistry());
    }

    @Autowired
    public AccountLockoutService(Optional<RedisClient> redisClient, MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;

        this.localBuckets = Caffeine.newBuilder()
                .maximumSize(10_000)
                .expireAfterAccess(Duration.ofHours(24))
                .build();

        BucketConfiguration config = BucketConfiguration.builder()
                .addLimit(Bandwidth.builder().capacity(5).refillIntervally(5, Duration.ofMinutes(15)).build())
                .addLimit(Bandwidth.builder().capacity(10).refillIntervally(10, Duration.ofHours(1)).build())
                .addLimit(Bandwidth.builder().capacity(15).refillIntervally(15, Duration.ofHours(24)).build())
                .build();
        this.bucketConfigSupplier = () -> config;

        this.distributed = Bucket4jProxyManagerFactory.recovering(redisClient, "AccountLockoutService");

        if (distributed.get() != null) {
            log.info("AccountLockoutService initialized with distributed Layer 2 " +
                "(Redis) and progressive multi-bandwidth policy (DT 3.2.23).");
        } else {
            log.warn("AccountLockoutService initialized with Layer 1 only. Redis " +
                "client unavailable; lockout degrades to per-node local " +
                "enforcement.");
            meterRegistry.counter("security.lockout.degraded", "reason", "startup_no_redis").increment();
        }
    }

    /** Debits every applicable local and distributed budget for the normalized email. */
    public void recordFailedAttempt(String email) {
        try {
            Bucket localBucket = localBuckets.get(email, key -> createNewLayer1Bucket());
            localBucket.tryConsume(1);

            ProxyManager<byte[]> proxyManager = distributed.get();
            if (proxyManager != null) {
                Bucket globalBucket = proxyManager.builder()
                        .build(email.getBytes(StandardCharsets.UTF_8), bucketConfigSupplier);
                globalBucket.tryConsume(1);
            }
            log.debug("Failed attempt recorded for account: {}", EmailMasker.mask(email));
        } catch (Exception e) {
            meterRegistry.counter("security.infrastructure.failure", "component", "lockout_redis").increment();
            meterRegistry.counter("security.lockout.degraded", "reason", "redis_runtime_failure").increment();
            log.error("Redis unavailable while recording lockout state. Per-node local lockout remains active.");
        }
    }

    /**
     * Returns whether the distributed budget is exhausted, falling back to the
     * per-node budget when distributed coordination is unavailable.
     */
    public boolean isLocked(String email) {
        Bucket localBucket = localBuckets.getIfPresent(email);
        if (localBucket != null && localBucket.getAvailableTokens() == 0) {
            return true;
        }
        try {
            ProxyManager<byte[]> proxyManager = distributed.get();
            if (proxyManager != null) {
                Bucket globalBucket = proxyManager.builder()
                        .build(email.getBytes(StandardCharsets.UTF_8), bucketConfigSupplier);
                return globalBucket.getAvailableTokens() == 0;
            }
        } catch (Exception e) {
            meterRegistry.counter("security.infrastructure.failure", "component", "lockout_redis").increment();
            meterRegistry.counter("security.lockout.degraded", "reason", "redis_runtime_failure").increment();
            log.error("Redis unavailable for lockout check. Falling back to per-node local lockout.");
            localBucket = localBuckets.getIfPresent(email);
            return localBucket != null && localBucket.getAvailableTokens() == 0;
        }

        return false;
    }

    /**
     * Clears local and, when available, distributed state after a trusted successful ceremony.
     * A Redis failure may leave distributed state active and is surfaced through metrics.
     */
    public void clearLockout(String email) {
        localBuckets.invalidate(email);

        ProxyManager<byte[]> proxyManager = distributed.get();
        if (proxyManager != null) {
            try {
                proxyManager.removeProxy(email.getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                meterRegistry.counter("security.infrastructure.failure", "component", "lockout_redis").increment();
                meterRegistry.counter("security.lockout.degraded", "reason", "redis_runtime_failure").increment();
                log.error("Redis unavailable for lockout clearing. Local cache cleared; " +
                    "distributed lockout state may persist.");
            }
        }

        log.info("Lockout cleared for account after a successful trusted recovery or authentication ceremony.");
    }

    private Bucket createNewLayer1Bucket() {
        return Bucket.builder()
                .addLimit(Bandwidth.builder().capacity(5).refillIntervally(5, Duration.ofMinutes(15)).build())
                .addLimit(Bandwidth.builder().capacity(10).refillIntervally(10, Duration.ofHours(1)).build())
                .addLimit(Bandwidth.builder().capacity(15).refillIntervally(15, Duration.ofHours(24)).build())
                .build();
    }
}
