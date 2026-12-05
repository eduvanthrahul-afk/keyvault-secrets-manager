package dev.keyvault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.keyvault.auth.TotpService;
import dev.keyvault.common.BoundedPasswordHasher;
import dev.keyvault.common.RateLimitedException;
import dev.keyvault.common.RateLimiter;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.junit.jupiter.api.Test;

class UnitTests {

    /** RFC 6238 Appendix B test vectors (SHA-1, 8 digits truncated to the last 6). */
    @Test
    void totpMatchesRfc6238Vectors() {
        byte[] seed = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        assertThat(TotpService.generate(seed, 59L / 30)).isEqualTo("287082");
        assertThat(TotpService.generate(seed, 1111111109L / 30)).isEqualTo("081804");
        assertThat(TotpService.generate(seed, 1234567890L / 30)).isEqualTo("005924");
        assertThat(TotpService.generate(seed, 2000000000L / 30)).isEqualTo("279037");
    }

    @Test
    void loginRateLimitKicksIn() {
        RateLimiter limiter = new RateLimiter(true);
        for (int i = 0; i < 8; i++) limiter.check(RateLimiter.Policy.LOGIN_ACCOUNT, "victim@example.com");
        assertThatThrownBy(() -> limiter.check(RateLimiter.Policy.LOGIN_ACCOUNT, "victim@example.com"))
                .isInstanceOf(RateLimitedException.class);
        // other accounts are unaffected
        limiter.check(RateLimiter.Policy.LOGIN_ACCOUNT, "someone-else@example.com");
        limiter.reset(RateLimiter.Policy.LOGIN_ACCOUNT, "victim@example.com");
        limiter.check(RateLimiter.Policy.LOGIN_ACCOUNT, "victim@example.com");
    }

    @Test
    void boundedHasherDelegatesAndReleasesPermits() {
        PasswordEncoder plain = new PasswordEncoder() {
            public String encode(CharSequence raw) { return "h:" + raw; }
            public boolean matches(CharSequence raw, String enc) { return enc.equals("h:" + raw); }
        };
        BoundedPasswordHasher hasher = new BoundedPasswordHasher(plain, 2, 100);
        assertThat(hasher.matches("pw", hasher.encode("pw"))).isTrue();
        assertThat(hasher.matches("nope", hasher.encode("pw"))).isFalse();
        assertThat(hasher.availablePermits()).isEqualTo(2);
    }

    @Test
    void boundedHasherRejectsWhenSaturated() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        PasswordEncoder slow = new PasswordEncoder() {
            public String encode(CharSequence raw) {
                entered.countDown();
                try { release.await(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                return "h";
            }
            public boolean matches(CharSequence raw, String enc) { return true; }
        };
        BoundedPasswordHasher hasher = new BoundedPasswordHasher(slow, 1, 50);
        Thread busy = Thread.ofVirtual().start(() -> hasher.encode("a"));
        entered.await();
        assertThatThrownBy(() -> hasher.matches("b", "h")).isInstanceOf(RateLimitedException.class);
        release.countDown();
        busy.join();
        assertThat(hasher.availablePermits()).isEqualTo(1);
    }

    @Test
    void slackMessagesEscapeMentionsAndDetectSlackUrls() {
        assertThat(dev.keyvault.webhook.SlackTestAccess.esc("<!channel> & <https://evil|click>"))
                .isEqualTo("&lt;!channel&gt; &amp; &lt;https://evil|click&gt;");
        assertThat(dev.keyvault.webhook.SlackTestAccess.isSlackUrl("https://hooks.slack.com/services/T0/B0/x")).isTrue();
        assertThat(dev.keyvault.webhook.SlackTestAccess.isSlackUrl("https://hooks.slack.com.evil.example/services/x")).isFalse();
        assertThat(dev.keyvault.webhook.SlackTestAccess.isSlackUrl("https://example.com/hooks.slack.com")).isFalse();
    }
}
