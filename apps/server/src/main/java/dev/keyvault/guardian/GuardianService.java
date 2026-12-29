package dev.keyvault.guardian;

import dev.keyvault.audit.AuditService;
import dev.keyvault.audit.AuditService.Actor;
import dev.keyvault.audit.AuditService.ActorType;
import dev.keyvault.audit.AuditService.Event;
import dev.keyvault.auth.AuthDtos.RotateRecoveryRequest;
import dev.keyvault.auth.AuthService;
import dev.keyvault.auth.Principals.UserPrincipal;
import dev.keyvault.common.ApiException;
import dev.keyvault.common.ClientInfo;
import dev.keyvault.common.Codec;
import dev.keyvault.common.RateLimiter;
import dev.keyvault.common.RateLimiter.Policy;
import dev.keyvault.common.Rows;
import dev.keyvault.common.ServerCrypto;
import dev.keyvault.guardian.GuardianDtos.*;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Relays sealed shares between an owner, their guardians and a locked-out requester. It enforces who may do what
 * and how often; it cannot open anything, and clients do not trust it to be honest (see packages/crypto/src/guardians.ts).
 */
@Service
public class GuardianService {
    static final Duration REQUEST_TTL = Duration.ofHours(24);
    /** Mirrors MAX_OPEN_REQUESTS in the client. */
    static final int MAX_OPEN = 5;

    private final JdbcClient db;
    private final AuthService auth;
    private final GuardianSets sets;
    private final AuditService audit;
    private final RateLimiter limiter;
    private final ServerCrypto serverCrypto;

    public GuardianService(JdbcClient db, AuthService auth, GuardianSets sets, AuditService audit, RateLimiter limiter,
                           ServerCrypto serverCrypto) {
        this.db = db;
        this.auth = auth;
        this.sets = sets;
        this.audit = audit;
        this.limiter = limiter;
        this.serverCrypto = serverCrypto;
    }

    private static Actor actor(UserPrincipal p) { return Actor.user(p.userId(), p.email()); }

    // ------------------------------------------------------------------- owner

    /** People in the owner's projects, plus current guardians who may have left them. Exposes nothing a project page does not. */
    public List<Candidate> candidates(UserPrincipal p) {
        return db.sql("""
                SELECT u.id, u.display_name, u.email, u.public_key FROM users u
                WHERE u.id <> ? AND (
                  u.id IN (SELECT o.user_id FROM project_members m JOIN project_members o ON o.project_id = m.project_id WHERE m.user_id = ?)
                  OR u.id IN (SELECT g.guardian_id FROM guardian_shares g JOIN guardian_sets s ON s.id = g.set_id WHERE s.owner_id = ?))
                ORDER BY lower(u.display_name), u.email
                """)
                .params(p.userId(), p.userId(), p.userId())
                .query((rs, i) -> new Candidate(Rows.uuid(rs, "id"), rs.getString("display_name"), rs.getString("email"), rs.getString("public_key")))
                .list();
    }

    public Overview overview(UserPrincipal p) {
        SetView set = db.sql("SELECT * FROM guardian_sets WHERE owner_id = ?").param(p.userId()).query((rs, i) -> {
            boolean ended = rs.getObject("ended_at") != null;
            List<GuardianView> guardians = guardians(Rows.uuid(rs, "id"), ended);
            int usable = (int) guardians.stream().filter(g -> g.state() == GuardianState.READY || g.state() == GuardianState.INVITED).count();
            return new SetView(Rows.uuid(rs, "id"), rs.getInt("threshold"), rs.getInt("total"), ended ? 0 : usable,
                    Rows.instant(rs, "created_at"), rs.getString("end_reason"), guardians);
        }).optional().orElse(null);
        List<OwnRequestView> requests = set == null ? List.of() : db.sql("""
                SELECT r.*, (SELECT COUNT(sealed_reply) FROM guardian_replies WHERE request_id = r.id) AS approvals
                FROM guardian_requests r WHERE r.set_id = ? AND r.closed_at IS NULL AND r.expires_at > ? ORDER BY r.created_at DESC
                """)
                .params(set.id(), Rows.now())
                .query((rs, i) -> new OwnRequestView(Rows.uuid(rs, "id"), Rows.instant(rs, "created_at"), Rows.instant(rs, "expires_at"),
                        rs.getString("ip"), rs.getString("user_agent"), rs.getInt("approvals")))
                .list();
        return new Overview(set, requests);
    }

    private List<GuardianView> guardians(UUID setId, boolean ended) {
        return db.sql("""
                SELECT g.share_index, g.guardian_id, g.accepted_at, g.sealed_share IS NOT NULL AS usable, u.display_name, u.email, u.public_key
                FROM guardian_shares g LEFT JOIN users u ON u.id = g.guardian_id WHERE g.set_id = ? ORDER BY g.share_index
                """)
                .param(setId)
                .query((rs, i) -> {
                    UUID id = Rows.uuid(rs, "guardian_id");
                    GuardianState state = id == null ? GuardianState.DELETED : !rs.getBoolean("usable") && !ended ? GuardianState.LEFT
                            : rs.getObject("accepted_at") != null ? GuardianState.READY : GuardianState.INVITED;
                    return new GuardianView(rs.getInt("share_index"), id, rs.getString("display_name"), rs.getString("email"),
                            rs.getString("public_key"), state);
                }).list();
    }

    @Transactional
    public Overview setUp(UserPrincipal p, SetUpRequest req) {
        // Checks the password (and its rate limit) before anything else, and ends the previous set.
        auth.rotateRecovery(p, new RotateRecoveryRequest(req.currentAuthKey(), req.recoveryVerifier(), req.recoveryProtectedAccountKey()));
        int total = req.shares().size();
        Set<UUID> people = req.shares().stream().map(ShareInput::guardianId).collect(Collectors.toCollection(HashSet::new));
        Set<Integer> indexes = req.shares().stream().map(ShareInput::index).collect(Collectors.toSet());
        if (req.threshold() > total || people.size() != total || indexes.size() != total || indexes.stream().anyMatch(i -> i > total)) {
            throw ApiException.badRequest("Shares must cover each guardian once and be numbered from 1");
        }
        if (!candidates(p).stream().map(Candidate::userId).collect(Collectors.toSet()).containsAll(people)) {
            throw ApiException.badRequest("Guardians must be people you share a project with");
        }
        db.sql("DELETE FROM guardian_sets WHERE owner_id = ?").param(p.userId()).update();
        db.sql("INSERT INTO guardian_sets (id, owner_id, threshold, total, created_at) VALUES (?,?,?,?,?)")
                .params(req.setId(), p.userId(), req.threshold(), total, Rows.now()).update();
        for (ShareInput s : req.shares()) {
            db.sql("INSERT INTO guardian_shares (set_id, share_index, guardian_id, sealed_share) VALUES (?,?,?,?)")
                    .params(req.setId(), s.index(), s.guardianId(), s.sealedShare()).update();
        }
        audit.record(Event.of(actor(p), null, "guardians.set_up").details(Map.of("guardians", total, "needed", req.threshold())));
        return overview(p);
    }

    /** A guardian may have kept a copy of their opened share, so removing them has to replace the recovery key too. */
    @Transactional
    public void remove(UserPrincipal p, RotateRecoveryRequest req) {
        auth.rotateRecovery(p, req);
        if (db.sql("DELETE FROM guardian_sets WHERE owner_id = ?").param(p.userId()).update() == 0) throw ApiException.notFound("Guardians");
        audit.record(Event.of(actor(p), null, "guardians.removed"));
    }

    @Transactional
    public Map<String, Integer> cancelRequests(UserPrincipal p) {
        UUID setId = db.sql("SELECT id FROM guardian_sets WHERE owner_id = ? FOR UPDATE").param(p.userId()).query(UUID.class).optional().orElse(null);
        int n = setId == null ? 0 : sets.closeRequests(setId);
        if (n > 0) audit.record(Event.of(actor(p), null, "guardians.recovery_cancelled").details(Map.of("count", n)));
        return Map.of("cancelled", n);
    }

    // ---------------------------------------------------------------- guardian

    /** Everything this user holds for others. Depends on the share only, so it survives leaving the shared project. */
    public List<HeldShareView> held(UserPrincipal p) {
        return db.sql("""
                SELECT s.id, s.owner_id, s.threshold, s.total, s.created_at, g.share_index, g.sealed_share, g.accepted_at, g.quiet_until,
                       u.display_name, u.email
                FROM guardian_shares g JOIN guardian_sets s ON s.id = g.set_id JOIN users u ON u.id = s.owner_id
                WHERE g.guardian_id = ? AND g.sealed_share IS NOT NULL ORDER BY lower(u.display_name), u.email
                """)
                .param(p.userId())
                .query((rs, i) -> {
                    Instant quiet = Rows.instant(rs, "quiet_until");
                    return new HeldShareView(Rows.uuid(rs, "id"), Rows.uuid(rs, "owner_id"), rs.getString("display_name"), rs.getString("email"),
                            rs.getInt("share_index"), rs.getInt("threshold"), rs.getInt("total"), rs.getString("sealed_share"),
                            rs.getObject("accepted_at") != null, quiet != null && quiet.isAfter(Instant.now()),
                            Rows.instant(rs, "created_at"), openRequests(Rows.uuid(rs, "id"), p.userId()));
                }).list();
    }

    private List<OpenRequestView> openRequests(UUID setId, UUID guardianId) {
        return db.sql("""
                SELECT r.id, r.ephemeral_key, r.created_at, r.expires_at, p.guardian_id IS NOT NULL AS answered
                FROM guardian_requests r LEFT JOIN guardian_replies p ON p.request_id = r.id AND p.guardian_id = ?
                WHERE r.set_id = ? AND r.closed_at IS NULL AND r.expires_at > ? AND NOT COALESCE(p.declined, FALSE)
                ORDER BY EXISTS (SELECT 1 FROM guardian_replies c WHERE c.request_id = r.id AND c.sealed_reply IS NOT NULL) DESC, r.created_at DESC
                LIMIT ?
                """)
                .params(guardianId, setId, Rows.now(), MAX_OPEN)
                .query((rs, i) -> new OpenRequestView(Rows.uuid(rs, "id"), rs.getString("ephemeral_key"), Rows.instant(rs, "created_at"),
                        Rows.instant(rs, "expires_at"), rs.getBoolean("answered")))
                .list();
    }

    private record Held(UUID owner, String ownerEmail) {}

    /** Locks the share so it cannot be erased by a key change while it is being used. */
    private Held requireShare(UUID setId, UUID guardianId) {
        return db.sql("""
                SELECT s.owner_id, u.email FROM guardian_sets s JOIN guardian_shares g ON g.set_id = s.id JOIN users u ON u.id = s.owner_id
                WHERE s.id = ? AND g.guardian_id = ? AND s.ended_at IS NULL AND g.sealed_share IS NOT NULL FOR SHARE OF s
                """).params(setId, guardianId)
                .query((rs, i) -> new Held(Rows.uuid(rs, "owner_id"), rs.getString("email"))).optional()
                .orElseThrow(() -> ApiException.notFound("Share"));
    }

    @Transactional
    public void accept(UserPrincipal p, UUID setId) {
        Held h = requireShare(setId, p.userId());
        int n = db.sql("UPDATE guardian_shares SET accepted_at = ? WHERE set_id = ? AND guardian_id = ? AND accepted_at IS NULL")
                .params(Rows.now(), setId, p.userId()).update();
        if (n > 0) audit.record(Event.of(actor(p), null, "guardians.accepted"), "user:" + h.owner());
    }

    @Transactional
    public void withdraw(UserPrincipal p, UUID setId) {
        requireShare(setId, p.userId());
        sets.lost(setId, p.userId(), p.email(), "stepped down");
    }

    @Transactional
    public void approve(UserPrincipal p, UUID requestId, ReplyRequest req) {
        UUID setId = db.sql("SELECT set_id FROM guardian_requests WHERE id = ? AND set_id IS NOT NULL AND closed_at IS NULL AND expires_at > ?")
                .params(requestId, Rows.now()).query(UUID.class).optional().orElseThrow(() -> ApiException.notFound("Request"));
        Held h = requireShare(setId, p.userId());
        // Re-checks closed_at under a row lock: the owner may be cancelling right now.
        db.sql("SELECT id FROM guardian_requests WHERE id = ? AND closed_at IS NULL FOR UPDATE").param(requestId).query(UUID.class).optional()
                .orElseThrow(() -> ApiException.notFound("Request"));
        int n = db.sql("""
                INSERT INTO guardian_replies (request_id, guardian_id, sealed_reply, created_at) VALUES (?,?,?,?)
                ON CONFLICT (request_id, guardian_id) DO UPDATE SET sealed_reply = EXCLUDED.sealed_reply, declined = FALSE
                WHERE guardian_replies.declined
                """).params(requestId, p.userId(), req.sealedReply(), Rows.now()).update();
        if (n == 0) throw ApiException.conflict("already_answered", "You already helped with this request");
        audit.record(Event.of(actor(p), null, "guardians.recovery_approved").target("guardian_request", requestId), "user:" + h.owner());
        audit.recordAsync(Event.of(actor(p), null, "guardians.recovery_approved").target("guardian_request", requestId)
                .details(Map.of("account", h.ownerEmail())));
    }

    /** "That wasn't them": declines what is open now and mutes the banner, so repeated requests cannot nag. */
    @Transactional
    public void decline(UserPrincipal p, UUID setId) {
        Held h = requireShare(setId, p.userId());
        int n = db.sql("""
                INSERT INTO guardian_replies (request_id, guardian_id, declined, created_at)
                SELECT id, ?, TRUE, ? FROM guardian_requests WHERE set_id = ? AND closed_at IS NULL AND expires_at > ?
                ON CONFLICT DO NOTHING
                """).params(p.userId(), Rows.now(), setId, Rows.now()).update();
        if (n == 0) return;
        db.sql("UPDATE guardian_shares SET quiet_until = ? WHERE set_id = ? AND guardian_id = ?")
                .params(Rows.ts(Instant.now().plus(REQUEST_TTL)), setId, p.userId()).update();
        audit.record(Event.of(actor(p), null, "guardians.recovery_declined").details(Map.of("count", n)), "user:" + h.owner());
    }

    // --------------------------------------------------------------- requester
    // No session here, and no answer may depend on whether the account exists or has guardians.

    /**
     * Opens a request. A stranger who knows the email can do this too, so it must not lock the owner out:
     * each network holds one open request, and when an account has MAX_OPEN the oldest one that no guardian has
     * confirmed makes room. Once a guardian has typed the owner's code, nobody can push that request out.
     */
    @Transactional
    public StartResponse start(StartRequest req, ClientInfo client) {
        String network = network(client.ip());
        limiter.check(Policy.GUARDIAN_REQUEST, String.valueOf(network));
        String email = req.email().trim().toLowerCase(Locale.ROOT);
        String mac = Codec.b64u(serverCrypto.mac("guardian-request:" + email));
        db.sql("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))").param(mac).query((rs, i) -> 0).single();
        record Target(UUID set, UUID owner) {}
        Target target = db.sql("""
                SELECT s.id, s.owner_id FROM guardian_sets s JOIN users u ON u.id = s.owner_id WHERE u.email = ? AND s.ended_at IS NULL
                """).param(email).query((rs, i) -> new Target(Rows.uuid(rs, "id"), Rows.uuid(rs, "owner_id"))).optional().orElse(new Target(null, null));
        Instant now = Instant.now();
        db.sql("""
                UPDATE guardian_requests SET closed_at = ? WHERE id IN (
                  SELECT id FROM (
                    SELECT id, network, confirmed, row_number() OVER (ORDER BY confirmed DESC, created_at DESC) AS place FROM (
                      SELECT r.*, EXISTS (SELECT 1 FROM guardian_replies p WHERE p.request_id = r.id AND p.sealed_reply IS NOT NULL) AS confirmed
                      FROM guardian_requests r WHERE r.email_mac = ? AND r.closed_at IS NULL AND r.expires_at > ?) o) q
                  WHERE NOT confirmed AND (network = ? OR place >= ?))
                """).params(Rows.ts(now), mac, Rows.ts(now), network, MAX_OPEN).update();
        String secret = Codec.randomToken(32);
        Instant expires = now.plus(REQUEST_TTL);
        db.sql("""
                INSERT INTO guardian_requests (id, email_mac, set_id, ephemeral_key, secret_hash, created_at, expires_at, network, ip, user_agent)
                VALUES (?,?,?,?,?,?,?,?,?,?)
                """).params(req.id(), mac, target.set(), req.publicKey(), Codec.sha256Hex(secret), Rows.ts(now), Rows.ts(expires), network,
                        client.ip(), client.userAgent()).update();
        if (target.owner() != null) { // buffered, so it adds no measurable time
            audit.recordAsync(Event.of(new Actor(ActorType.ANONYMOUS, target.owner(), "someone who is not signed in"), null,
                    "guardians.recovery_requested").target("guardian_request", req.id()));
        }
        return new StartResponse(secret, expires);
    }

    public PollResponse poll(UUID id, PollRequest req, ClientInfo client) {
        limiter.check(Policy.GUARDIAN_POLL, client.ip());
        record Row(boolean closed, Instant expires, boolean confirmed) {}
        Row row = db.sql("""
                SELECT closed_at, expires_at, EXISTS (SELECT 1 FROM guardian_replies WHERE request_id = r.id AND NOT declined) AS confirmed
                FROM guardian_requests r WHERE id = ? AND secret_hash = ? AND expires_at > ?
                """).params(id, Codec.sha256Hex(req.secret()), Rows.now())
                .query((rs, i) -> new Row(rs.getObject("closed_at") != null, Rows.instant(rs, "expires_at"), rs.getBoolean("confirmed")))
                .optional().orElseThrow(() -> ApiException.notFound("Request"));
        List<String> replies = db.sql("SELECT sealed_reply FROM guardian_replies WHERE request_id = ? AND sealed_reply IS NOT NULL ORDER BY created_at")
                .param(id).query(String.class).list();
        return new PollResponse(replies, row.closed() && row.confirmed(), row.expires());
    }

    /** IPv4 address, or the /64 a single IPv6 customer controls. */
    static String network(String ip) {
        if (ip == null || !ip.contains(":")) return ip;
        try {
            return InetAddress.getByName(ip) instanceof Inet6Address a
                    ? Codec.hex(Arrays.copyOf(a.getAddress(), 8)) + "/64" : ip;
        } catch (UnknownHostException e) {
            return ip;
        }
    }

    @Scheduled(fixedDelayString = "PT15M", initialDelayString = "PT2M")
    public void purge() {
        db.sql("DELETE FROM guardian_requests WHERE expires_at < ?").param(Rows.now()).update();
    }
}
