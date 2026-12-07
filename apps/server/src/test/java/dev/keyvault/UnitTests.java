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

    // ------------------------------------------------------------ security fixes (docs/FIXES.md)

    /** FIX #7: a chunked body has no Content-Length (-1). It must still be cut off at the cap. */
    @Test
    void bodyLimitAppliesToChunkedRequestsWithoutContentLength() throws Exception {
        var filter = new dev.keyvault.web.RequestSizeLimitFilter(1024);
        var req = new org.springframework.mock.web.MockHttpServletRequest("POST", "/api/auth/register") {
            @Override public long getContentLengthLong() { return -1; }
            @Override public int getContentLength() { return -1; }
        };
        req.setContent(new byte[4096]);
        var res = new org.springframework.mock.web.MockHttpServletResponse();
        jakarta.servlet.FilterChain readAll = (rq, rs) -> rq.getInputStream().readAllBytes();
        assertThatThrownBy(() -> filter.doFilter(req, res, readAll))
                .isInstanceOf(dev.keyvault.web.RequestSizeLimitFilter.PayloadTooLargeException.class);

        // a declared, oversized Content-Length is refused before anything is read
        var declared = new org.springframework.mock.web.MockHttpServletRequest("POST", "/api/x");
        declared.setContent(new byte[2048]);
        var res2 = new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(declared, res2, (rq, rs) -> { throw new AssertionError("must not reach the app"); });
        assertThat(res2.getStatus()).isEqualTo(413);

        // small bodies pass untouched
        var small = new org.springframework.mock.web.MockHttpServletRequest("POST", "/api/x");
        small.setContent(new byte[100]);
        int[] read = {0};
        filter.doFilter(small, new org.springframework.mock.web.MockHttpServletResponse(),
                (rq, rs) -> read[0] = rq.getInputStream().readAllBytes().length);
        assertThat(read[0]).isEqualTo(100);
    }

    /**
     * FIX #6: the resolver that the webhook HTTP client CONNECTS with refuses any answer containing an
     * internal address, so a rebinding DNS server can't swap in 127.0.0.1 after validation.
     */
    @Test
    void webhookResolverRejectsRebindingAnswers() throws Exception {
        var publicIp = java.net.InetAddress.getByAddress("hook.example", new byte[]{93, (byte) 184, (byte) 216, 34});
        var loopback = java.net.InetAddress.getByAddress("hook.example", new byte[]{127, 0, 0, 1});
        var metadata = java.net.InetAddress.getByAddress("hook.example", new byte[]{(byte) 169, (byte) 254, (byte) 169, (byte) 254});
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        // first answer public, every later answer internal: the classic rebinding pattern
        org.apache.hc.client5.http.DnsResolver rebinding = new org.apache.hc.client5.http.DnsResolver() {
            @Override public java.net.InetAddress[] resolve(String host) {
                return calls.getAndIncrement() == 0 ? new java.net.InetAddress[]{publicIp} : new java.net.InetAddress[]{loopback};
            }
            @Override public String resolveCanonicalHostname(String host) { return host; }
        };
        var guard = new dev.keyvault.webhook.WebhookService.PublicOnlyDnsResolver(rebinding, false);
        assertThat(guard.resolve("hook.example")).containsExactly(publicIp);
        assertThatThrownBy(() -> guard.resolve("hook.example")).isInstanceOf(java.net.UnknownHostException.class);

        // a mixed answer is refused as a whole, so the client can't be steered to the internal one
        org.apache.hc.client5.http.DnsResolver mixed = new org.apache.hc.client5.http.DnsResolver() {
            @Override public java.net.InetAddress[] resolve(String host) { return new java.net.InetAddress[]{publicIp, metadata}; }
            @Override public String resolveCanonicalHostname(String host) { return host; }
        };
        assertThatThrownBy(() -> new dev.keyvault.webhook.WebhookService.PublicOnlyDnsResolver(mixed, false).resolve("x"))
                .isInstanceOf(java.net.UnknownHostException.class);
        // allow-private-networks (tests, intranet installs) turns the guard off explicitly
        assertThat(new dev.keyvault.webhook.WebhookService.PublicOnlyDnsResolver(mixed, true).resolve("x")).hasSize(2);
    }

    /** FIX #6: IPv6 encodings of IPv4 addresses (NAT64, 6to4, Teredo, mapped) are treated as internal. */
    @Test
    void ipv6TunnelsToIpv4AreInternal() throws Exception {
        for (String v6 : java.util.List.of("64:ff9b::7f00:1", "2002:7f00:1::1", "2001:0:4136:e378::1", "::7f00:1", "fd00::1", "::1")) {
            assertThat(dev.keyvault.webhook.SlackTestAccess.isInternal(java.net.InetAddress.getByName(v6))).as(v6).isTrue();
        }
        assertThat(dev.keyvault.webhook.SlackTestAccess.isInternal(java.net.InetAddress.getByName("2606:4700:4700::1111"))).isFalse();
        assertThat(dev.keyvault.webhook.SlackTestAccess.isInternal(java.net.InetAddress.getByName("1.1.1.1"))).isFalse();
    }

    /** FIX #4: a stranger's failures (their IP) do not consume the real user's (other IP) budget. */
    @Test
    void perAccountLoginLimitIsAlsoKeyedByIp() {
        RateLimiter limiter = new RateLimiter(true);
        for (int i = 0; i < 8; i++) limiter.check(RateLimiter.Policy.LOGIN_ACCOUNT, "victim@example.com|198.51.100.7");
        assertThatThrownBy(() -> limiter.check(RateLimiter.Policy.LOGIN_ACCOUNT, "victim@example.com|198.51.100.7"))
                .isInstanceOf(RateLimitedException.class);
        limiter.check(RateLimiter.Policy.LOGIN_ACCOUNT, "victim@example.com|203.0.113.9");
    }
}
