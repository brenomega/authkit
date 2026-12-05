package io.github.brenomega.authkit.infrastructure.cache;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import io.github.bucket4j.distributed.proxy.ProxyManager;

class Bucket4jProxyManagerFactoryTest {

    @Test
    void retriesAnInitialFailureAndKeepsTheRecoveredManager() {
        AtomicLong clock = new AtomicLong();
        AtomicInteger attempts = new AtomicInteger();
        @SuppressWarnings("unchecked")
        ProxyManager<byte[]> recovered = mock(ProxyManager.class);
        var coordination = Bucket4jProxyManagerFactory.recovering(
                () -> attempts.incrementAndGet() == 1 ? null : recovered, clock::get);

        assertNull(coordination.get());
        clock.set(Duration.ofSeconds(4).toNanos());
        assertNull(coordination.get());
        assertEquals(1, attempts.get());

        clock.set(Duration.ofSeconds(5).toNanos());
        assertSame(recovered, coordination.get());
        assertSame(recovered, coordination.get());
        assertEquals(2, attempts.get());
    }
}
