package io.github.brenomega.authkit.infrastructure.cache;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.github.bucket4j.distributed.proxy.ProxyManager;
import io.github.bucket4j.redis.lettuce.cas.LettuceBasedProxyManager;
import io.lettuce.core.RedisClient;

/** Creates Redis-backed Bucket4j coordination while preserving documented local fallback. */
public final class Bucket4jProxyManagerFactory {

    private static final Logger log = LoggerFactory.getLogger(Bucket4jProxyManagerFactory.class);
    private static final Duration RETRY_DELAY = Duration.ofSeconds(5);

    private Bucket4jProxyManagerFactory() {
    }

    /** Returns the current manager and allows recovery after a failed initial Redis connection. */
    public static Supplier<ProxyManager<byte[]>> recovering(Optional<RedisClient> client, String callerName) {
        return client.<Supplier<ProxyManager<byte[]>>>map(redis -> recovering(() -> {
            try {
                return LettuceBasedProxyManager.builderFor(redis).build();
            } catch (RuntimeException e) {
                log.warn("Redis coordination unavailable for {}. Connection will be retried ({})",
                        callerName, e.getClass().getSimpleName());
                return null;
            }
        }, System::nanoTime)).orElse(() -> null);
    }

    static Supplier<ProxyManager<byte[]>> recovering(Supplier<ProxyManager<byte[]>> connect, LongSupplier clock) {
        return new Supplier<>() {
            private final ReentrantLock connectionLock = new ReentrantLock();
            private volatile ProxyManager<byte[]> manager;
            private long retryAt = clock.getAsLong();

            @Override
            public ProxyManager<byte[]> get() {
                if (manager != null || !connectionLock.tryLock()) {
                    return manager;
                }
                try {
                    if (manager == null && clock.getAsLong() - retryAt >= 0) {
                        manager = connect.get();
                        retryAt = clock.getAsLong() + RETRY_DELAY.toNanos();
                    }
                    return manager;
                } finally {
                    connectionLock.unlock();
                }
            }
        };
    }
}
