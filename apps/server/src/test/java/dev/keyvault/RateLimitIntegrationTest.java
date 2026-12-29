package dev.keyvault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.keyvault.auth.TotpService;
import dev.keyvault.common.Codec;
import io.zonky.test.db.AutoConfigureEmbeddedDatabase;
import jakarta.servlet.http.Cookie;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * The main integration suite runs with rate limiting OFF so tests don't trip over each other. These
 * tests switch it ON and replay the attacks from docs/FIXES.md #4 against the real limiter wiring.
 */
@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureEmbeddedDatabase(provider = AutoConfigureEmbeddedDatabase.DatabaseProvider.ZONKY)
@ActiveProfiles("test")
@TestPropertySource(properties = "keyvault.rate-limit.enabled=true")
class RateLimitIntegrationTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;

    record Account(String email, String authKey, Cookie cookie) {}

    MvcResult send(String path, Object body, String ip, Cookie cookie) throws Exception {
        var b = post(path).header("X-KV-Request", "1").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(body))
                .with(r -> { r.setRemoteAddr(ip); return r; });
        if (cookie != null) b.cookie(cookie);
        return mvc.perform(b).andReturn();
    }

    JsonNode body(MvcResult r) throws Exception {
        return json.readTree(r.getResponse().getContentAsString());
    }

    Account register(String ip) throws Exception {
        String email = "rl-" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
        String authKey = Codec.randomToken(32);
        Map<String, Object> b = new HashMap<>();
        b.put("email", email);
        b.put("displayName", "rl");
        b.put("kdf", Map.of("algorithm", "argon2id", "memoryKiB", 65536, "iterations", 3, "parallelism", 1));
        b.put("salt", Codec.randomToken(16));
        b.put("authKey", authKey);
        b.put("protectedAccountKey", "kv1." + Codec.randomToken(48));
        b.put("publicKey", Codec.randomToken(32));
        b.put("protectedPrivateKey", "kv1." + Codec.randomToken(48));
        b.put("recoveryVerifier", Codec.randomToken(32));
        b.put("recoveryProtectedAccountKey", "kv1." + Codec.randomToken(48));
        MvcResult r = send("/api/auth/register", b, ip, null);
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        return new Account(email, authKey, r.getResponse().getCookie("__Host-kv_session"));
    }

    /**
     * FIX #4: the attacker knows the password and rotates IPs. Each correct password used to reset the
     * per-account limiter and hand out a fresh challenge with 5 guesses, so guessing never stopped.
     */
    @Test
    void totpGuessingFromManyIpsHitsThePerAccountCeiling() throws Exception {
        Account a = register("198.51.100.1");
        JsonNode setup = body(send("/api/account/totp/setup", Map.of("currentAuthKey", a.authKey()), "198.51.100.1", a.cookie()));
        byte[] seed = TotpService.fromBase32(setup.get("secret").asText());
        String code = TotpService.generate(seed, System.currentTimeMillis() / 1000 / 30);
        assertThat(send("/api/account/totp/enable", Map.of("code", code), "198.51.100.1", a.cookie()).getResponse().getStatus()).isEqualTo(200);

        int limitedAt = -1;
        for (int i = 0; i < 30 && limitedAt < 0; i++) {
            String ip = "203.0.113." + (i + 1); // a fresh address every round defeats the per-IP limits
            JsonNode login = body(send("/api/auth/login", Map.of("email", a.email(), "authKey", a.authKey()), ip, null));
            String mfa = login.get("mfaToken").asText();
            int status = send("/api/auth/login/mfa", Map.of("mfaToken", mfa, "code", "000000"), ip, null).getResponse().getStatus();
            if (status == 429) limitedAt = i;
        }
        assertThat(limitedAt).as("per-account MFA limit must stop a distributed guesser").isBetween(0, 12);
    }

    /** FIX #4: a stranger burning through the per-account budget from their IP must not lock the owner out. */
    @Test
    void failedLoginsFromOneIpDoNotLockOutTheOwnerElsewhere() throws Exception {
        Account a = register("198.51.100.2");
        for (int i = 0; i < 8; i++) {
            send("/api/auth/login", Map.of("email", a.email(), "authKey", Codec.randomToken(32)), "192.0.2.66", null);
        }
        assertThat(send("/api/auth/login", Map.of("email", a.email(), "authKey", a.authKey()), "192.0.2.66", null)
                .getResponse().getStatus()).isEqualTo(429);
        assertThat(send("/api/auth/login", Map.of("email", a.email(), "authKey", a.authKey()), "198.51.100.2", null)
                .getResponse().getStatus()).isEqualTo(200);
    }

    /** Opening guardian requests is limited per network, and recovery is no longer limited per account. */
    @Test
    void guardianRequestsAreLimitedPerNetworkNotPerAccount() throws Exception {
        String email = "victim-" + UUID.randomUUID() + "@example.com";
        int[] codes = new int[6];
        for (int i = 0; i < 6; i++) codes[i] = askGuardians(email, "2001:db8:7:7::" + (i + 1));
        assertThat(codes).containsExactly(200, 200, 200, 200, 200, 429);
        assertThat(askGuardians(email, "198.51.100.77")).isEqualTo(200);

        for (int i = 0; i < 8; i++) recover(email, "203.0.113." + (100 + i));
        assertThat(recover(email, "198.51.100.77")).isEqualTo(401); // wrong key, but not locked out
    }

    int askGuardians(String email, String ip) throws Exception {
        return send("/api/public/guardian-requests", Map.of("id", UUID.randomUUID(), "email", email, "publicKey", Codec.randomToken(1248)), ip, null)
                .getResponse().getStatus();
    }

    int recover(String email, String ip) throws Exception {
        return send("/api/auth/recover/start", Map.of("email", email, "recoveryVerifier", Codec.randomToken(32)), ip, null).getResponse().getStatus();
    }
}
