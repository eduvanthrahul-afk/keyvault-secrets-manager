package dev.keyvault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

import dev.keyvault.common.ClientInfo;
import dev.keyvault.common.Codec;
import dev.keyvault.common.RateLimitedException;
import dev.keyvault.common.RateLimiter;
import dev.keyvault.tripwire.TripwireService;
import dev.keyvault.webhook.SlackTestAccess;
import io.zonky.test.db.AutoConfigureEmbeddedDatabase;
import jakarta.servlet.http.Cookie;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Rate limiting is ON here, because a decoy must hit the same limits as a real token. */
@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureEmbeddedDatabase(provider = AutoConfigureEmbeddedDatabase.DatabaseProvider.ZONKY)
@ActiveProfiles("test")
@TestPropertySource(properties = "keyvault.rate-limit.enabled=true")
class TripwireIntegrationTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcClient db;
    @Autowired TripwireService tripwires;
    @Autowired RateLimiter limiter;

    static String key32() { return Codec.randomToken(32); }
    static String ct() { return "kv2." + Codec.randomToken(60); }
    static String uuid() { return UUID.randomUUID().toString(); }
    static int nextIp = 0;
    static synchronized String ip() { nextIp++; return "10." + (nextIp >> 16 & 255) + "." + (nextIp >> 8 & 255) + "." + (nextIp & 255); }

    record Account(String email, String authKey, Cookie cookie, String userId) {}
    record Project(String id, String env) {}
    record Token(String tokenId, String header, String rowId) {}

    MockHttpServletResponse send(MockHttpServletRequestBuilder b, Account a, Object body) throws Exception {
        String ip = ip();
        b.header("X-KV-Request", "1").contentType(MediaType.APPLICATION_JSON).with(r -> { r.setRemoteAddr(ip); return r; });
        if (a != null) b.cookie(a.cookie());
        if (body != null) b.content(json.writeValueAsString(body));
        return mvc.perform(b).andReturn().getResponse();
    }

    JsonNode call(MockHttpServletRequestBuilder b, Account a, Object body, int expected) throws Exception {
        MockHttpServletResponse r = send(b, a, body);
        assertThat(r.getStatus()).as(r.getContentAsString()).isEqualTo(expected);
        return r.getContentAsString().isEmpty() ? null : json.readTree(r.getContentAsString());
    }

    Account register(String name) throws Exception {
        String authKey = key32();
        String email = name + "-" + uuid().substring(0, 8) + "@example.com";
        Map<String, Object> b = new HashMap<>();
        b.put("email", email);
        b.put("displayName", name);
        b.put("kdf", Map.of("algorithm", "argon2id", "memoryKiB", 65536, "iterations", 3, "parallelism", 1));
        b.put("salt", Codec.randomToken(16));
        b.put("authKey", authKey);
        b.put("protectedAccountKey", "kv1." + Codec.randomToken(48));
        b.put("publicKey", key32());
        b.put("protectedPrivateKey", "kv1." + Codec.randomToken(48));
        b.put("recoveryVerifier", key32());
        b.put("recoveryProtectedAccountKey", "kv1." + Codec.randomToken(48));
        MockHttpServletResponse r = send(post("/api/auth/register"), null, b);
        assertThat(r.getStatus()).isEqualTo(200);
        return new Account(email, authKey, r.getCookie("__Host-kv_session"), json.readTree(r.getContentAsString()).at("/session/user/id").asText());
    }

    Project createProject(Account a) throws Exception {
        String pid = uuid(), env = uuid();
        call(post("/api/projects"), a, Map.of("id", pid, "name", "Payments", "description", "", "environments",
                List.of(Map.of("id", env, "name", "Production", "slug", "production", "wrappedKey", "kv1s." + Codec.randomToken(88)))), 200);
        return new Project(pid, env);
    }

    void addMember(Account owner, Project p, Account who, String role) throws Exception {
        call(post("/api/projects/" + p.id() + "/members"), owner, Map.of("userId", who.userId(), "role", role,
                "grants", List.of(Map.of("environmentId", p.env(), "wrappedKey", "kv1s." + Codec.randomToken(88)))), 200);
    }

    Map<String, Object> decoy(String tokenId, String verifier, int secrets) {
        List<Map<String, Object>> list = new ArrayList<>();
        for (int i = 0; i < secrets; i++) list.add(Map.of("id", uuid(), "nameCiphertext", ct(), "valueCiphertext", ct(), "version", 1 + i % 2));
        Map<String, Object> b = new HashMap<>();
        b.put("tokenId", tokenId);
        b.put("name", "Old laptop");
        b.put("placement", "~/.env.backup");
        b.put("verifier", verifier);
        b.put("wrappedEnvKey", "kv1." + Codec.randomToken(72));
        b.put("decoyProjectId", uuid());
        b.put("decoyEnvironmentId", uuid());
        b.put("environmentName", "Production");
        b.put("environmentSlug", "production");
        b.put("secrets", list);
        return b;
    }

    Token plant(Account a, Project p) throws Exception {
        byte[] secret = Codec.randomBytes(32);
        String tokenId = Codec.randomToken(16);
        String id = call(post("/api/projects/" + p.id() + "/tripwires"), a, decoy(tokenId, Codec.sha256B64u(secret), 2), 200).get("id").asText();
        return new Token(tokenId, "KV-Service-Token " + tokenId + "." + Codec.b64u(secret), id);
    }

    Token realToken(Account a, Project p) throws Exception {
        byte[] secret = Codec.randomBytes(32);
        String tokenId = Codec.randomToken(16);
        String id = call(post("/api/environments/" + p.env() + "/tokens"), a, Map.of("tokenId", tokenId, "name", "ci",
                "verifier", Codec.sha256B64u(secret), "wrappedEnvKey", "kv1." + Codec.randomToken(72), "keyVersion", 1), 200).get("id").asText();
        return new Token(tokenId, "KV-Service-Token " + tokenId + "." + Codec.b64u(secret), id);
    }

    MockHttpServletResponse use(MockHttpServletRequestBuilder b, String header) throws Exception {
        String ip = ip();
        return mvc.perform(b.header("Authorization", header).header("User-Agent", "keyvault-cli/3.0")
                .with(r -> { r.setRemoteAddr(ip); return r; })).andReturn().getResponse();
    }

    int fetch(Token t) throws Exception {
        return use(get("/api/v1/service/secrets"), t.header()).getStatus();
    }

    JsonNode view(Account a, Project p) throws Exception {
        return call(get("/api/projects/" + p.id() + "/tripwires"), a, null, 200).at("/tripwires/0");
    }

    List<JsonNode> audit(Account a, Project p) throws Exception {
        List<JsonNode> out = new ArrayList<>();
        call(get("/api/projects/" + p.id() + "/audit?limit=200"), a, null, 200).forEach(out::add);
        return out;
    }

    List<JsonNode> alerts(Account a, Project p) throws Exception {
        return audit(a, p).stream().filter(e -> e.get("action").asText().equals("tripwire.triggered")).toList();
    }

    void addSecrets(Account a, Project p) throws Exception {
        List<Map<String, Object>> list = new ArrayList<>();
        for (int i = 0; i < 2; i++) list.add(Map.of("id", uuid(), "nameIndex", key32(), "nameCiphertext", ct(), "valueCiphertext", ct(), "keyVersion", 1));
        call(post("/api/environments/" + p.env() + "/secrets"), a, Map.of("secrets", list), 200);
    }

    // ----------------------------------------------------------------- authz

    @Test
    void onlyAdminsCanManageTripwiresAndOthersCannotTellIfOneExists() throws Exception {
        Account owner = register("owner"), admin = register("admin"), dev = register("dev"), viewer = register("viewer"), outsider = register("out");
        Project with = createProject(owner), without = createProject(owner);
        for (Project p : List.of(with, without)) {
            addMember(owner, p, admin, "ADMIN");
            addMember(owner, p, dev, "DEVELOPER");
            addMember(owner, p, viewer, "VIEWER");
        }
        Token t = plant(admin, with);
        assertThat(view(owner, with).get("tokenId").asText()).isEqualTo(t.tokenId());

        for (Account a : List.of(dev, viewer, outsider)) {
            int expected = a == outsider ? 404 : 403;
            for (String path : List.of("", "/" + t.rowId() + "/hits")) {
                JsonNode x = call(get("/api/projects/" + with.id() + "/tripwires" + path), a, null, expected);
                JsonNode y = call(get("/api/projects/" + without.id() + "/tripwires" + path), a, null, expected);
                assertThat(x.get("detail")).isEqualTo(y.get("detail"));
            }
            call(post("/api/projects/" + with.id() + "/tripwires"), a, decoy(Codec.randomToken(16), key32(), 1), expected);
            call(post("/api/projects/" + with.id() + "/tripwires/" + t.rowId() + "/acknowledge"), a, Map.of("hitCount", 1), expected);
            call(delete("/api/projects/" + with.id() + "/tripwires/" + t.rowId()), a, null, expected);
        }
        // an admin of another project cannot reach it through their own
        Project other = createProject(outsider);
        call(get("/api/projects/" + other.id() + "/tripwires/" + t.rowId() + "/hits"), outsider, null, 404);
        call(post("/api/projects/" + other.id() + "/tripwires/" + t.rowId() + "/acknowledge"), outsider, Map.of("hitCount", 1), 404);
        call(delete("/api/projects/" + other.id() + "/tripwires/" + t.rowId()), outsider, null, 404);
        assertThat(fetch(t)).isEqualTo(200);
    }

    @Test
    void validatesInputAndLimits() throws Exception {
        Account a = register("limits");
        Project p = createProject(a);
        String url = "/api/projects/" + p.id() + "/tripwires";
        call(post(url), a, decoy(Codec.randomToken(16), key32(), 0), 400);
        call(post(url), a, decoy(Codec.randomToken(16), key32(), 51), 400);
        call(post(url), a, decoy("short", key32(), 1), 400);
        Map<String, Object> plain = decoy(Codec.randomToken(16), key32(), 1);
        plain.put("secrets", List.of(Map.of("id", uuid(), "nameCiphertext", "DATABASE_URL", "valueCiphertext", "postgres://", "version", 1)));
        call(post(url), a, plain, 400);
        Map<String, Object> twice = decoy(Codec.randomToken(16), key32(), 1);
        Object s = ((List<?>) twice.get("secrets")).getFirst();
        twice.put("secrets", List.of(s, s));
        call(post(url), a, twice, 400);
        for (int i = 0; i < TripwireService.MAX_PER_PROJECT; i++) plant(a, p);
        call(post(url), a, decoy(Codec.randomToken(16), key32(), 1), 400);
    }

    // ----------------------------------------------------- indistinguishable

    /** Field names in order, with every value reduced to its format. */
    static String shape(JsonNode n) {
        if (n.isObject()) {
            StringBuilder sb = new StringBuilder("{");
            n.properties().forEach(e -> sb.append(e.getKey()).append(':').append(shape(e.getValue())).append(','));
            return sb.append('}').toString();
        }
        if (n.isArray()) {
            StringBuilder sb = new StringBuilder("[");
            n.forEach(c -> sb.append(shape(c)).append(','));
            return sb.append(']').toString();
        }
        if (!n.isString()) return n.isNull() ? "null" : n.isNumber() ? "number" : n.toString();
        String s = n.asText();
        if (s.matches("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")) return "uuid";
        if (s.matches("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(\\.\\d+)?Z")) return "instant";
        if (s.matches("kv[12]\\.[A-Za-z0-9_-]+")) return s.substring(0, 4) + s.length();
        if (s.contains("@")) return "email";
        return s.matches("[A-Za-z0-9_-]{22}") ? "token-id" : s;
    }

    static Map<String, List<Object>> headers(MockHttpServletResponse r) {
        Map<String, List<Object>> out = new TreeMap<>();
        for (String h : r.getHeaderNames()) out.put(h, new ArrayList<>(r.getHeaderValues(h)));
        return out;
    }

    void assertSame(MockHttpServletResponse real, MockHttpServletResponse decoy, int status) throws Exception {
        assertThat(real.getStatus()).isEqualTo(status);
        assertThat(decoy.getStatus()).isEqualTo(status);
        assertThat(decoy.getContentType()).isEqualTo(real.getContentType());
        assertThat(headers(decoy)).isEqualTo(headers(real));
        if (status != 200) assertThat(decoy.getContentAsString()).isEqualTo(real.getContentAsString());
        else assertThat(shape(json.readTree(decoy.getContentAsString()))).isEqualTo(shape(json.readTree(real.getContentAsString())));
    }

    static String wrongSecret(Token t) {
        return "KV-Service-Token " + t.tokenId() + "." + key32();
    }

    @Test
    void tripwireAnswersExactlyLikeARealToken() throws Exception {
        Account a = register("same");
        Project p = createProject(a);
        addSecrets(a, p);
        Token real = realToken(a, p), trap = plant(a, p);

        for (int i = 0; i < 2; i++) { // first use also stamps last-used; the second does not
            assertSame(use(get("/api/v1/service/secrets"), real.header()), use(get("/api/v1/service/secrets"), trap.header()), 200);
        }
        JsonNode body = json.readTree(use(get("/api/v1/service/secrets"), trap.header()).getContentAsString());
        assertThat(body.get("projectId").asText()).isNotEqualTo(p.id());
        assertThat(body.get("tokenId").asText()).isEqualTo(trap.tokenId());
        // millisecond timestamps would give a decoy away: the real ones have microseconds
        List<String> times = new ArrayList<>();
        body.get("secrets").forEach(s -> { times.add(s.get("createdAt").asText()); times.add(s.get("updatedAt").asText()); });
        assertThat(times).anyMatch(s -> s.matches(".*\\.\\d{6}Z"));

        assertSame(use(get("/api/v1/service/secrets"), wrongSecret(real)), use(get("/api/v1/service/secrets"), wrongSecret(trap)), 401);
        // neither says whether the id exists
        assertSame(use(get("/api/v1/service/secrets"), wrongSecret(real)),
                use(get("/api/v1/service/secrets"), "KV-Service-Token " + Codec.randomToken(16) + "." + key32()), 401);
        assertSame(use(get("/api/projects"), real.header()), use(get("/api/projects"), trap.header()), 403);
        assertSame(use(get("/api/v1/service/other"), real.header()), use(get("/api/v1/service/other"), trap.header()), 404);
        assertSame(use(post("/api/v1/service/secrets"), real.header()), use(post("/api/v1/service/secrets"), trap.header()), 405);

        // revoked and deleted look alike too
        call(delete("/api/environments/" + p.env() + "/tokens/" + real.rowId()), a, null, 204);
        call(delete("/api/projects/" + p.id() + "/tripwires/" + trap.rowId()), a, null, 204);
        assertSame(use(get("/api/v1/service/secrets"), real.header()), use(get("/api/v1/service/secrets"), trap.header()), 401);
    }

    @Test
    void sameRateLimitForBoth() throws Exception {
        Account a = register("rate");
        Project p = createProject(a);
        List<MockHttpServletResponse> refused = new ArrayList<>();
        for (Token t : List.of(realToken(a, p), plant(a, p))) {
            assertThat(fetch(t)).isEqualTo(200);
            // Empty the token's own bucket directly: over HTTP the test database is slower than the refill.
            int spent = 0;
            try {
                for (; spent < 1000; spent++) limiter.check(RateLimiter.Policy.SERVICE_TOKEN, t.tokenId());
            } catch (RateLimitedException e) {
                refused.add(use(get("/api/v1/service/secrets"), t.header()));
            }
            assertThat(spent).isBetween(100, 130);
        }
        assertSame(refused.get(0), refused.get(1), 429);
        assertThat(view(a, p).get("hitCount").asInt()).isEqualTo(1); // refused before anyone looked at the token
    }

    @Test
    void registeringAFoundTokenIdDoesNotRevealWhetherItIsADecoy() throws Exception {
        Account a = register("probe");
        Project p = createProject(a), mine = createProject(a);
        Token real = realToken(a, p), trap = plant(a, p);
        List<String> answers = new ArrayList<>();
        for (Token t : List.of(real, trap)) {
            answers.add(call(post("/api/environments/" + mine.env() + "/tokens"), a, Map.of("tokenId", t.tokenId(), "name", "x", "verifier", key32(),
                    "wrappedEnvKey", ct(), "keyVersion", 1), 409).toString().replace(mine.env(), ""));
        }
        assertThat(answers.get(0)).isEqualTo(answers.get(1));
        // and a tripwire cannot be used to break somebody's real token
        call(post("/api/projects/" + mine.id() + "/tripwires"), a, decoy(real.tokenId(), key32(), 1), 409);
        assertThat(fetch(real)).isEqualTo(200);
    }

    @Test
    void survivesRotationAndItsCreatorLeaving() throws Exception {
        Account owner = register("stay"), admin = register("leave");
        Project p = createProject(owner);
        addMember(owner, p, admin, "ADMIN");
        Token real = realToken(admin, p), trap = plant(admin, p);
        call(post("/api/environments/" + p.env() + "/rotation"), owner, Map.of("expectedKeyVersion", 1, "secrets", List.of(),
                "grants", List.of(Map.of("userId", owner.userId(), "wrappedKey", "kv1s." + Codec.randomToken(88)))), 200);
        assertThat(fetch(real)).isEqualTo(401);
        assertThat(fetch(trap)).isEqualTo(200);
        call(delete("/api/projects/" + p.id() + "/members/" + admin.userId()), owner, null, 204);
        assertThat(fetch(trap)).isEqualTo(200);
        call(post("/api/account/delete"), admin, Map.of("currentAuthKey", admin.authKey()), 204);
        assertThat(fetch(trap)).isEqualTo(200);
        assertThat(view(owner, p).get("hitCount").asInt()).isEqualTo(3);
    }

    // -------------------------------------------------------------- alerting

    @Test
    void countsEveryHitButAlertsOnce() throws Exception {
        Account a = register("flood");
        Project p = createProject(a);
        String webhook = webhook(a, p, "json", "tripwire.triggered");
        Token t = plant(a, p);
        for (int i = 0; i < 40; i++) assertThat(fetch(t)).isEqualTo(200);

        assertThat(view(a, p).get("hitCount").asInt()).isEqualTo(40);
        assertThat(alerts(a, p)).hasSize(1);
        assertThat(deliveries(webhook)).hasSize(1);
        JsonNode first = alerts(a, p).getFirst();
        assertThat(first.get("ip").asText()).startsWith("10.");
        assertThat(first.get("userAgent").asText()).isEqualTo("keyvault-cli/3.0");

        // the sweep reports the throttled rest once the interval is over, and nothing after that
        db.sql("UPDATE tripwires SET last_alert_at = now() - interval '61 minutes' WHERE id = ?").param(UUID.fromString(t.rowId())).update();
        tripwires.sweep();
        tripwires.sweep();
        assertThat(alerts(a, p)).hasSize(2);
        assertThat(alerts(a, p).stream().mapToInt(e -> e.at("/details/hits").asInt()).sum()).isEqualTo(40);
        assertThat(deliveries(webhook)).hasSize(2);

        // metadata only
        for (String payload : deliveries(webhook)) {
            assertThat(payload).contains("Old laptop").doesNotContain(t.tokenId()).doesNotContain("kv1.").doesNotContain("kv2.");
        }
        // using the token on another endpoint is an alarm as well, a wrong secret is not
        use(get("/api/projects"), t.header());
        use(get("/api/v1/service/secrets"), wrongSecret(t));
        assertThat(view(a, p).get("hitCount").asInt()).isEqualTo(41);
    }

    @Test
    void acknowledgingClearsOnlyWhatWasSeenAndRearms() throws Exception {
        Account a = register("ack");
        Project p = createProject(a);
        Token t = plant(a, p);
        String ack = "/api/projects/" + p.id() + "/tripwires/" + t.rowId() + "/acknowledge";
        fetch(t);
        fetch(t);
        assertThat(view(a, p).get("hitCount").asInt()).isEqualTo(2);
        call(post(ack), a, Map.of("hitCount", 1), 204); // the page was one hit behind
        assertThat(view(a, p).get("acknowledgedHits").asInt()).isEqualTo(1);
        call(post(ack), a, Map.of("hitCount", 999), 204); // never above what really happened
        assertThat(view(a, p).get("acknowledgedHits").asInt()).isEqualTo(2);
        assertThat(view(a, p).get("acknowledgedBy").asText()).isEqualTo(a.email());
        int before = alerts(a, p).size();
        fetch(t);
        assertThat(alerts(a, p)).hasSize(before + 1);
    }

    @Test
    void timelineIsBoundedWhileTheTotalStaysExact() throws Exception {
        Account a = register("many");
        Project p = createProject(a);
        Token t = plant(a, p);
        for (int i = 0; i < 300; i++) tripwires.hit(UUID.fromString(t.rowId()), new ClientInfo("192.0.2." + (i % 250), "agent-" + i));
        assertThat(view(a, p).get("hitCount").asInt()).isEqualTo(300);
        JsonNode hits = call(get("/api/projects/" + p.id() + "/tripwires/" + t.rowId() + "/hits"), a, null, 200);
        assertThat(hits.size()).isLessThanOrEqualTo(200);
        int total = 0, overflow = 0;
        for (JsonNode h : hits) { total += h.get("hits").asInt(); if (h.get("overflow").asBoolean()) overflow++; }
        assertThat(total).isEqualTo(300);
        assertThat(overflow).isEqualTo(1);
    }

    @Test
    void aHitLostInACrashIsRecovered() throws Exception {
        Account a = register("crash");
        Project p = createProject(a);
        Token t = plant(a, p);
        // what the request itself leaves behind when the process dies before the flush
        db.sql("UPDATE tripwires SET last_hit_at = now() - interval '2 minutes', last_hit_ip = '203.0.113.9' WHERE id = ?").param(UUID.fromString(t.rowId())).update();
        tripwires.sweep();
        assertThat(view(a, p).get("hitCount").asInt()).isEqualTo(1);
        assertThat(alerts(a, p).getFirst().get("ip").asText()).isEqualTo("203.0.113.9");
    }

    // ------------------------------------------------------------ visibility

    String webhook(Account a, Project p, String format, String... events) throws Exception {
        return call(post("/api/projects/" + p.id() + "/webhooks"), a, Map.of("url", "http://127.0.0.1:1/x", "format", format, "events", List.of(events)), 200)
                .at("/webhook/id").asText();
    }

    List<String> deliveries(String webhookId) {
        return db.sql("SELECT payload FROM webhook_deliveries WHERE webhook_id = ?").param(UUID.fromString(webhookId)).query(String.class).list();
    }

    @Test
    void developersFindNoTraceOfATripwire() throws Exception {
        Account owner = register("boss"), dev = register("coder");
        Project p = createProject(owner);
        addMember(owner, p, dev, "DEVELOPER");
        String onlyTripwires = webhook(owner, p, "slack", "tripwire.triggered");
        String both = webhook(owner, p, "json", "secret.created", "tripwire.triggered");
        String all = webhook(owner, p, "json", "*");
        Token t = plant(owner, p);
        fetch(t);
        assertThat(alerts(owner, p)).hasSize(1);
        call(delete("/api/projects/" + p.id() + "/webhooks/" + onlyTripwires), owner, null, 204);
        addSecrets(owner, p); // something ordinary after it, so a gap in the numbering would show

        List<JsonNode> seen = audit(dev, p);
        assertThat(seen.toString().toLowerCase()).doesNotContain("tripwire").doesNotContain(t.tokenId()).doesNotContain(onlyTripwires);
        for (int i = 0; i < seen.size(); i++) assertThat(seen.get(i).get("chainIndex").asInt()).isEqualTo(seen.size() - i);
        JsonNode verify = call(get("/api/projects/" + p.id() + "/audit/verify"), dev, null, 200);
        assertThat(verify.get("valid").asBoolean()).isTrue();
        assertThat(verify.get("eventsChecked").asInt()).isEqualTo(seen.size());
        for (String path : List.of("/api/projects", "/api/projects/" + p.id(), "/api/environments/" + p.env() + "/tokens")) {
            assertThat(call(get(path), dev, null, 200).toString().toLowerCase()).doesNotContain("tripwire").doesNotContain(t.tokenId());
        }
        assertThat(call(get("/api/projects/" + p.id()), dev, null, 200).at("/environments/0/tokenCount").asInt()).isZero();

        // admins see everything, and their integrity check covers it
        List<JsonNode> full = audit(owner, p);
        assertThat(full.stream().map(e -> e.get("action").asText())).contains("tripwire.created", "tripwire.triggered", "webhook.deleted");
        assertThat(call(get("/api/projects/" + p.id() + "/audit/verify"), owner, null, 200).get("eventsChecked").asInt()).isEqualTo(full.size());
        db.sql("UPDATE audit_events SET ip = '1.1.1.1' WHERE chain_key = ? AND action = 'tripwire.triggered'").param("tripwires:" + p.id()).update();
        assertThat(call(get("/api/projects/" + p.id() + "/audit/verify"), owner, null, 200).get("valid").asBoolean()).isFalse();

        // a catch-all endpoint is not told, a named subscription is
        assertThat(deliveries(all)).noneMatch(s -> s.contains("tripwire"));
        assertThat(deliveries(both)).anyMatch(s -> s.contains("tripwire.triggered"));
    }

    @Test
    void slackAlertIsReadableAndCannotBeAbusedByTheAttacker() throws Exception {
        JsonNode payload = json.valueToTree(Map.of("event", "tripwire.triggered", "projectId", "p1", "data", Map.of("name", "Old laptop",
                "placement", "wiki <page>", "hits", 3, "ip", "203.0.113.9", "userAgent", "x` <!channel> <https://evil.example|click>")));
        String text = json.writeValueAsString(SlackTestAccess.render(payload));
        assertThat(text).contains("stolen credentials").contains("Old laptop").contains("wiki &lt;page&gt;").contains("3 times")
                .contains("https://kv.example.com/app/p/p1/tripwires").doesNotContain("<!channel>").doesNotContain("<https://evil");
    }
}
