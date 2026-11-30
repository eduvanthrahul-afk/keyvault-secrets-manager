package dev.keyvault.common;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Caps how many memory-hard hashes (Argon2id, 12 MiB each) run at once. Virtual threads let
 * hundreds of logins arrive together; without a cap a login spike multiplies memory use and
 * starves every other request of CPU. Extra callers queue briefly, then get a 429 instead of
 * taking the whole server down.
 */
public final class BoundedPasswordHasher implements PasswordEncoder {
    private final PasswordEncoder delegate;
    private final Semaphore permits;
    private final long maxWaitMillis;

    public BoundedPasswordHasher(PasswordEncoder delegate, int maxConcurrent, long maxWaitMillis) {
        if (maxConcurrent < 1) throw new IllegalArgumentException("maxConcurrent must be >= 1");
        this.delegate = delegate;
        this.permits = new Semaphore(maxConcurrent, true);
        this.maxWaitMillis = maxWaitMillis;
    }

    /** Two hashes per core: enough to keep the CPU busy without unbounded memory. */
    public static int defaultConcurrency() {
        return Math.max(2, Runtime.getRuntime().availableProcessors() * 2);
    }

    @Override
    public String encode(CharSequence raw) {
        acquire();
        try {
            return delegate.encode(raw);
        } finally {
            permits.release();
        }
    }

    @Override
    public boolean matches(CharSequence raw, String encoded) {
        acquire();
        try {
            return delegate.matches(raw, encoded);
        } finally {
            permits.release();
        }
    }

    public int availablePermits() {
        return permits.availablePermits();
    }

    private void acquire() {
        try {
            if (!permits.tryAcquire(maxWaitMillis, TimeUnit.MILLISECONDS)) throw new RateLimitedException(2);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RateLimitedException(2);
        }
    }
}
