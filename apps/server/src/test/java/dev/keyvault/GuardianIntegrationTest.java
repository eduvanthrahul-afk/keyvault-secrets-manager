package dev.keyvault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.keyvault.audit.AuditService;
import dev.keyvault.common.Codec;
import io.zonky.test.db.AutoConfigureEmbeddedDatabase;
import jakarta.servlet.http.Cookie;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Social recovery through the API. The crypto is covered in packages/crypto; here seals are opaque random strings. */
@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureEmbeddedDatabase(provider = AutoConfigureEmbeddedDatabase.DatabaseProvider.ZONKY)
@ActiveProfiles("test")
class GuardianIntegrationTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcClient db;
    @Autowired AuditService audit;

    static final String MINE = "/api/account/guardians";
    static final String HELD = "/api/guardian/shares";
    static final String PUBLIC = "/api/public/guardian-requests";

    static String key32() { return Codec.randomToken(32); }
    static String envelope() { return "kv1." + Codec.randomToken(48); }
    static String sealed() { return "kv3s." + Codec.randomToken(400); }
    static String publicKey() { return Codec.randomToken(1248); }
    static String uuid() { return UUID.randomUUID().toString(); }

    record Account(String email, String authKey, String verifier, Cookie cookie, String id) {}

    MvcResult send(MockHttpServletRequestBuilder b, Account a, String ip, Object body, int expected) throws Exception {
        b.header("X-KV-Request", "1").contentType(MediaType.APPLICATION_JSON).with(r -> { r.setRemoteAddr(ip); return r; });
        if (a != null) b.cookie(a.cookie());
        if (body != null) b.content(json.writeValueAsString(body));
        return mvc.perform(b).andExpect(status().is(expected)).andReturn();
    }

    JsonNode call(MockHttpServletRequestBuilder b, Account a, Object body, int expected) throws Exception {
        return parse(send(b, a, "127.0.0.1", body, expected));
    }

    JsonNode parse(MvcResult r) throws Exception {
        String s = r.getResponse().getContentAsString();
        return s.isEmpty() ? null : json.readTree(s);
    }

    Account register(String name) throws Exception {
        String email = name + "-" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
        String authKey = key32();
        String verifier = key32();
        Map<String, Object> body = new HashMap<>(password(authKey));
        body.putAll(Map.of("email", email, "displayName", name, "publicKey", publicKey(), "protectedPrivateKey", envelope()));
        body.putAll(recovery(verifier));
        MvcResult r = send(post("/api/auth/register"), null, "127.0.0.1", body, 200);
        return new Account(email, authKey, verifier, r.getResponse().getCookie("__Host-kv_session"), parse(r).at("/session/user/id").asText());
    }

    static Map<String, Object> password(String authKey) {
        return Map.of("kdf", Map.of("algorithm", "argon2id", "memoryKiB", 65536, "iterations", 3, "parallelism", 1),
                "salt", Codec.randomToken(16), "authKey", authKey, "protectedAccountKey", envelope());
    }

    static Map<String, Object> recovery(String verifier) {
        return Map.of("recoveryVerifier", verifier, "recoveryProtectedAccountKey", envelope());
    }

    /** A project whose members are the owner and everyone else. */
    String team(Account owner, Account... others) throws Exception {
        String pid = uuid();
        call(post("/api/projects"), owner, Map.of("id", pid, "name", "team", "description", "",
                "environments", List.of(Map.of("id", uuid(), "name", "dev", "slug", "dev", "wrappedKey", sealed()))), 200);
        for (Account o : others) call(post("/api/projects/" + pid + "/members"), owner, Map.of("userId", o.id(), "role", "VIEWER", "grants", List.of()), 200);
        return pid;
    }

    Map<String, Object> setUpBody(Account owner, String verifier, int threshold, Account... guardians) {
        List<Map<String, Object>> shares = new ArrayList<>();
        for (Account g : guardians) shares.add(Map.of("guardianId", g.id(), "index", shares.size() + 1, "sealedShare", sealed()));
        Map<String, Object> body = new HashMap<>(recovery(verifier));
        body.putAll(Map.of("currentAuthKey", owner.authKey(), "setId", uuid(), "threshold", threshold, "shares", shares));
        return body;
    }

    record Request(String id, String secret) {}

    Request ask(String email, String ip) throws Exception {
        String id = uuid();
        JsonNode r = parse(send(post(PUBLIC), null, ip, Map.of("id", id, "email", email, "publicKey", publicKey()), 200));
        return new Request(id, r.get("secret").asText());
    }

    JsonNode poll(Request r, int expected) throws Exception {
        return call(post(PUBLIC + "/" + r.id() + "/poll"), null, Map.of("secret", r.secret()), expected);
    }

    void approve(Account g, Request r, String reply, int expected) throws Exception {
        call(post("/api/guardian/requests/" + r.id() + "/approve"), g, Map.of("sealedReply", reply), expected);
    }

    List<String> actions(Account a) {
        return audit.list("user:" + a.id(), null, 200).stream().map(AuditService.EventView::action).toList();
    }

    @Test
    void twoGuardiansHelpTheOwnerSetANewPassword() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol"), dan = register("dan");
        team(ada, bob, carol, dan);
        assertThat(call(get(MINE + "/candidates"), ada, null, 200)).hasSize(3);
        assertThat(call(get(MINE), ada, null, 200).get("set").isNull()).isTrue();

        String verifier = key32();
        JsonNode view = call(post(MINE), ada, setUpBody(ada, verifier, 2, bob, carol, dan), 200);
        assertThat(view.at("/set/usable").asInt()).isEqualTo(3);
        assertThat(view.at("/set/guardians/0/state").asText()).isEqualTo("INVITED");
        // setting guardians up replaced the recovery key
        call(post("/api/auth/recover/start"), null, Map.of("email", ada.email(), "recoveryVerifier", ada.verifier()), 401);

        JsonNode held = call(get(HELD), bob, null, 200);
        assertThat(held).hasSize(1);
        assertThat(held.at("/0/ownerEmail").asText()).isEqualTo(ada.email());
        assertThat(held.at("/0/requests")).isEmpty();
        String setId = held.at("/0/setId").asText();
        call(post(HELD + "/" + setId + "/accept"), bob, null, 204);
        assertThat(call(get(MINE), ada, null, 200).at("/set/guardians/0/state").asText()).isEqualTo("READY");

        Request r = ask(ada.email().toUpperCase(), "203.0.113.7");
        assertThat(poll(r, 200).get("replies")).isEmpty();
        assertThat(call(get(HELD), bob, null, 200).at("/0/requests/0/id").asText()).isEqualTo(r.id());
        String one = sealed(), two = sealed();
        approve(bob, r, one, 204);
        approve(bob, r, sealed(), 409);
        approve(dan, r, two, 204);
        assertThat(poll(r, 200).get("replies").valueStream().map(JsonNode::asText)).containsExactly(one, two);
        JsonNode own = call(get(MINE), ada, null, 200);
        assertThat(own.at("/requests/0/approvals").asInt()).isEqualTo(2);
        assertThat(own.at("/requests/0/ip").asText()).isEqualTo("203.0.113.7");

        // the existing recovery flow does the rest
        String ticket = call(post("/api/auth/recover/start"), null, Map.of("email", ada.email(), "recoveryVerifier", verifier), 200).get("recoveryToken").asText();
        String newAuth = key32();
        Map<String, Object> done = new HashMap<>(password(newAuth));
        done.putAll(recovery(key32()));
        done.put("recoveryToken", ticket);
        call(post("/api/auth/recover/complete"), null, done, 204);
        call(get("/api/auth/session"), ada, null, 401);
        MvcResult login = send(post("/api/auth/login"), null, "127.0.0.1", Map.of("email", ada.email(), "authKey", newAuth), 200);
        Account back = new Account(ada.email(), newAuth, null, login.getResponse().getCookie("__Host-kv_session"), ada.id());

        // old shares are gone everywhere; the owner still sees who to ask again
        JsonNode after = call(get(MINE), back, null, 200);
        assertThat(after.at("/set/ended").asText()).isEqualTo("RECOVERED");
        assertThat(after.at("/set/usable").asInt()).isZero();
        assertThat(after.at("/set/guardians")).hasSize(3);
        assertThat(call(get(HELD), bob, null, 200)).isEmpty();
        assertThat(poll(r, 200).get("replies")).isEmpty();
        assertThat(db.sql("SELECT COUNT(sealed_share) FROM guardian_shares WHERE set_id = ?").param(UUID.fromString(setId)).query(Integer.class).single()).isZero();
        assertThat(actions(back)).contains("guardians.set_up", "guardians.accepted", "guardians.recovery_requested",
                "guardians.recovery_approved", "guardians.recovery_completed", "account.recovered");
        assertThat(actions(bob)).contains("guardians.recovery_approved");
        assertThat(audit.verify("user:" + ada.id()).valid()).isTrue();
    }

    @Test
    void strangersCannotTellWhoHasAnAccountOrGuardians() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol"), plain = register("plain");
        team(ada, bob, carol);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, carol), 200);
        List<Request> requests = List.of(ask(ada.email(), "192.0.2.1"), ask(plain.email(), "192.0.2.2"), ask("ghost-" + uuid() + "@example.com", "192.0.2.3"));
        for (Request r : requests) {
            JsonNode p = poll(r, 200);
            assertThat(p.get("replies")).isEmpty();
            assertThat(p.get("closed").asBoolean()).isFalse();
            assertThat(p.properties()).extracting(Map.Entry::getKey).containsExactlyInAnyOrder("replies", "closed", "expiresAt");
        }
        // cancelling before anyone helped looks like nothing happened
        assertThat(call(post(MINE + "/requests/cancel"), ada, null, 200).get("cancelled").asInt()).isEqualTo(1);
        assertThat(poll(requests.get(0), 200).get("closed").asBoolean()).isFalse();
        // the secret is needed, and a wrong one looks like an unknown id
        String wrong = send(post(PUBLIC + "/" + requests.get(0).id() + "/poll"), null, "192.0.2.1", Map.of("secret", key32()), 404).getResponse().getContentAsString();
        String unknown = send(post(PUBLIC + "/" + uuid() + "/poll"), null, "192.0.2.1", Map.of("secret", key32()), 404).getResponse().getContentAsString();
        assertThat(wrong.replaceAll("[0-9a-f-]{36}", "")).isEqualTo(unknown.replaceAll("[0-9a-f-]{36}", ""));
        // only a hash of it is stored
        assertThat(db.sql("SELECT secret_hash FROM guardian_requests WHERE id = ?").param(UUID.fromString(requests.get(0).id())).query(String.class).single())
                .isEqualTo(Codec.sha256Hex(requests.get(0).secret()));
    }

    @Test
    void ownerCancelsAnAttack() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol");
        team(ada, bob, carol);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, carol), 200);
        Request r = ask(ada.email(), "192.0.2.10");
        approve(bob, r, sealed(), 204);
        call(post(MINE + "/requests/cancel"), ada, null, 200);
        JsonNode p = poll(r, 200);
        assertThat(p.get("replies")).isEmpty();
        assertThat(p.get("closed").asBoolean()).isTrue();
        approve(carol, r, sealed(), 404);
        assertThat(call(get(HELD), carol, null, 200).at("/0/requests")).isEmpty();
        assertThat(actions(ada)).contains("guardians.recovery_cancelled");
    }

    @Test
    void strangersCannotPushOutTheRealRequestOnceAGuardianConfirmedIt() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol");
        team(ada, bob, carol);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, carol), 200);
        Request real = ask(ada.email(), "198.51.100.1");
        // one network only ever holds one slot, however often it asks, also across an IPv6 /64
        for (int i = 0; i < 6; i++) ask(ada.email(), "2001:db8:1:1::" + (i + 1));
        assertThat(call(get(HELD), bob, null, 200).at("/0/requests")).hasSize(2);
        approve(bob, real, sealed(), 204);
        for (int i = 0; i < 9; i++) ask(ada.email(), "203.0.113." + (i + 1));
        JsonNode open = call(get(HELD), carol, null, 200).at("/0/requests");
        assertThat(open).hasSize(5);
        assertThat(open.get(0).get("id").asText()).isEqualTo(real.id()); // confirmed ones come first
        approve(carol, real, sealed(), 204);
        assertThat(poll(real, 200).get("replies")).hasSize(2);
    }

    @Test
    void decliningMutesRepeatedRequests() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol");
        team(ada, bob, carol);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, carol), 200);
        String setId = call(get(HELD), bob, null, 200).at("/0/setId").asText();
        Request first = ask(ada.email(), "192.0.2.20");
        call(post(HELD + "/" + setId + "/decline"), bob, null, 204);
        JsonNode held = call(get(HELD), bob, null, 200);
        assertThat(held.at("/0/requests")).isEmpty();
        assertThat(held.at("/0/quiet").asBoolean()).isTrue();
        assertThat(poll(first, 200).get("replies")).isEmpty(); // nobody outside learns about it
        assertThat(actions(ada)).contains("guardians.recovery_declined");
        // a later, real request still reaches them, and does not depend on the earlier answer
        Request second = ask(ada.email(), "192.0.2.21");
        assertThat(call(get(HELD), bob, null, 200).at("/0/requests")).hasSize(1);
        approve(bob, second, sealed(), 204);
    }

    @Test
    void onlyGuardiansOfThatSetCanAnswerAndOnlyWhileItIsOpen() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol"), eve = register("eve");
        team(ada, bob, carol, eve);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, carol), 200);
        String setId = call(get(HELD), bob, null, 200).at("/0/setId").asText();
        Request r = ask(ada.email(), "192.0.2.30");
        approve(eve, r, sealed(), 404);
        approve(ada, r, sealed(), 404);
        for (String action : List.of("accept", "withdraw", "decline")) call(post(HELD + "/" + setId + "/" + action), eve, null, 404);
        assertThat(call(get(HELD), eve, null, 200)).isEmpty();
        for (String path : List.of(MINE, MINE + "/candidates", HELD)) call(get(path), null, null, 401);
        approve(bob, r, "kv1.notasealedbox", 400);
        // expired requests vanish for everyone
        db.sql("UPDATE guardian_requests SET expires_at = now() - interval '1 second' WHERE id = ?").param(UUID.fromString(r.id())).update();
        approve(bob, r, sealed(), 404);
        poll(r, 404);
        assertThat(call(get(HELD), bob, null, 200).at("/0/requests")).isEmpty();
    }

    @Test
    void setUpIsValidatedAndNeedsThePassword() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol"), stranger = register("stranger");
        team(ada, bob, carol);
        Map<String, Object> wrong = setUpBody(ada, key32(), 2, bob, carol);
        wrong.put("currentAuthKey", key32());
        call(post(MINE), ada, wrong, 403);
        call(post(MINE), ada, setUpBody(ada, key32(), 1, bob, carol), 400);
        call(post(MINE), ada, setUpBody(ada, key32(), 3, bob, carol), 400);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob), 400);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, bob), 400);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, stranger), 400);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, ada), 400);
        assertThat(call(get(MINE + "/candidates"), stranger, null, 200)).isEmpty();
        // a rejected setup rolls back: the old recovery key still works
        call(post("/api/auth/recover/start"), null, Map.of("email", ada.email(), "recoveryVerifier", ada.verifier()), 200);
        assertThat(call(get(MINE), ada, null, 200).get("set").isNull()).isTrue();
    }

    @Test
    void changingOrRemovingTheKeyInvalidatesShares() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol");
        team(ada, bob, carol);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, carol), 200);
        Request r = ask(ada.email(), "192.0.2.40");
        approve(bob, r, sealed(), 204);
        Map<String, Object> rotate = new HashMap<>(recovery(key32()));
        rotate.put("currentAuthKey", ada.authKey());
        call(post("/api/account/recovery-key"), ada, rotate, 204);
        assertThat(call(get(MINE), ada, null, 200).at("/set/ended").asText()).isEqualTo("KEY_CHANGED");
        assertThat(call(get(HELD), bob, null, 200)).isEmpty();
        assertThat(poll(r, 200).get("replies")).isEmpty();
        approve(carol, r, sealed(), 404);

        // set up again, then remove
        String second = key32();
        call(post(MINE), ada, setUpBody(ada, second, 2, carol, bob), 200);
        assertThat(call(get(HELD), bob, null, 200)).hasSize(1);
        rotate.put("currentAuthKey", key32());
        call(post(MINE + "/remove"), ada, rotate, 403);
        rotate.put("currentAuthKey", ada.authKey());
        rotate.put("recoveryVerifier", key32());
        call(post(MINE + "/remove"), ada, rotate, 204);
        assertThat(call(get(MINE), ada, null, 200).get("set").isNull()).isTrue();
        assertThat(call(get(HELD), bob, null, 200)).isEmpty();
        // guardians who kept their shares cannot use them: that key is dead
        call(post("/api/auth/recover/start"), null, Map.of("email", ada.email(), "recoveryVerifier", second), 401);
        call(post(MINE + "/remove"), ada, rotate, 404);
    }

    @Test
    void leavingTheProjectKeepsAGuardianButDeletingTheAccountDoesNot() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol"), dan = register("dan");
        String pid = team(ada, bob, carol, dan);
        call(post(MINE), ada, setUpBody(ada, key32(), 2, bob, carol, dan), 200);
        call(delete("/api/projects/" + pid + "/members/" + bob.id()), ada, null, 204);
        Request r = ask(ada.email(), "192.0.2.50");
        approve(bob, r, sealed(), 204);
        assertThat(call(get(MINE + "/candidates"), ada, null, 200)).hasSize(3); // bob can be chosen again

        call(post("/api/account/delete"), carol, Map.of("currentAuthKey", carol.authKey()), 204);
        JsonNode set = call(get(MINE), ada, null, 200).get("set");
        assertThat(set.get("usable").asInt()).isEqualTo(2);
        assertThat(set.at("/guardians/1/state").asText()).isEqualTo("DELETED");
        assertThat(set.at("/guardians/1/email").isNull()).isTrue();

        call(post(HELD + "/" + set.get("id").asText() + "/withdraw"), dan, null, 204);
        set = call(get(MINE), ada, null, 200).get("set");
        assertThat(set.get("usable").asInt()).isEqualTo(1); // below the threshold of 2
        assertThat(set.at("/guardians/2/state").asText()).isEqualTo("LEFT");
        approve(dan, r, sealed(), 404);
        assertThat(actions(ada).stream().filter("guardians.guardian_left"::equals)).hasSize(2);
        // an owner can go too, and takes the set with them
        call(delete("/api/projects/" + pid), ada, Map.of("confirmName", "team"), 204);
        call(post("/api/account/delete"), ada, Map.of("currentAuthKey", ada.authKey()), 204);
        assertThat(call(get(HELD), bob, null, 200)).isEmpty();
        assertThat(poll(r, 200).get("replies")).isEmpty();
    }

    @Test
    void onlyBraidedSealsAndKeysAreAccepted() throws Exception {
        Account ada = register("ada"), bob = register("bob"), carol = register("carol");
        team(ada, bob, carol);
        Map<String, Object> body = setUpBody(ada, key32(), 2, bob, carol);
        String big = "kv3s." + Codec.randomToken(8 * 1024);
        body.put("shares", List.of(Map.of("guardianId", bob.id(), "index", 1, "sealedShare", big), Map.of("guardianId", carol.id(), "index", 2, "sealedShare", big)));
        call(post(MINE), ada, body, 200);
        Map<String, Object> tooBig = setUpBody(ada, key32(), 2, bob, carol);
        tooBig.put("shares", List.of(Map.of("guardianId", bob.id(), "index", 1, "sealedShare", big), Map.of("guardianId", carol.id(), "index", 2, "sealedShare", "kv3s." + Codec.randomToken(10 * 1024))));
        call(post(MINE), ada, tooBig, 400);
        String id = uuid();
        call(post(PUBLIC), null, Map.of("id", id, "email", ada.email(), "publicKey", publicKey()), 200);
        assertThat(call(get(HELD), bob, null, 200).at("/0/sealedShare").asText()).isEqualTo(big);
        call(post(PUBLIC), null, Map.of("id", uuid(), "email", ada.email(), "publicKey", key32()), 400);
        body.put("shares", List.of(Map.of("guardianId", bob.id(), "index", 1, "sealedShare", big), Map.of("guardianId", carol.id(), "index", 2, "sealedShare", "kv2s." + Codec.randomToken(400))));
        call(post(MINE), ada, body, 400);
        call(post(PUBLIC), null, Map.of("id", id, "email", ada.email(), "publicKey", publicKey()), 409); // ids cannot be reused
    }
}
