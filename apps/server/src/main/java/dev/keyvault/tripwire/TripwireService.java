package dev.keyvault.tripwire;

import dev.keyvault.audit.AuditService;
import dev.keyvault.audit.AuditService.Actor;
import dev.keyvault.audit.AuditService.ActorType;
import dev.keyvault.audit.AuditService.Event;
import dev.keyvault.auth.Principals.ServiceTokenPrincipal;
import dev.keyvault.auth.Principals.UserPrincipal;
import dev.keyvault.common.ApiException;
import dev.keyvault.common.ClientInfo;
import dev.keyvault.common.KeyVaultMetrics;
import dev.keyvault.common.Rows;
import dev.keyvault.common.Validation;
import dev.keyvault.project.AccessService;
import dev.keyvault.project.Role;
import dev.keyvault.secret.SecretDtos.SecretView;
import dev.keyvault.webhook.WebhookService;
import jakarta.annotation.PreDestroy;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadLocalRandom;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Decoy access tokens. To whoever finds one it is an ordinary read-only token: ServiceTokenService answers
 * it with the same queries, record and errors as a real one. For the project's admins it is an alarm.
 *
 * Two things keep a tripwire secret from everyone else in the project:
 *  - it lives in its own tables, never in service_tokens;
 *  - its audit events go to a separate chain. Filtering them out of the project's chain would leave a gap in
 *    the numbering that any developer could notice.
 *
 * Hits are counted in full but alerted at most once per {@link #ALERT_INTERVAL} per tripwire.
 */
@Service
public class TripwireService {
    private static final Logger log = LoggerFactory.getLogger(TripwireService.class);
    public static final String EVENT = "tripwire.triggered";
    public static final int MAX_PER_PROJECT = 20;
    static final int MAX_HIT_ROWS = 200;
    static final Duration ALERT_INTERVAL = Duration.ofHours(1);
    /** Hits from the same address and client within this window extend one timeline row. */
    static final Duration BURST = Duration.ofMinutes(30);

    private final JdbcClient db;
    private final AccessService access;
    private final AuditService audit;
    private final WebhookService webhooks;
    private final KeyVaultMetrics metrics;
    private final TransactionTemplate tx;

    public TripwireService(JdbcClient db, AccessService access, AuditService audit, WebhookService webhooks, KeyVaultMetrics metrics,
                           PlatformTransactionManager txManager) {
        this.db = db;
        this.access = access;
        this.audit = audit;
        this.webhooks = webhooks;
        this.metrics = metrics;
        this.tx = new TransactionTemplate(txManager);
    }

    // ------------------------------------------------------------- management

    public record DecoySecret(
            @NotBlank @Pattern(regexp = Validation.UUID) String id,
            @NotBlank @Pattern(regexp = "^kv2\\.[A-Za-z0-9_-]+$") @Size(max = Validation.MAX_SMALL_CT) String nameCiphertext,
            @NotBlank @Pattern(regexp = "^kv2\\.[A-Za-z0-9_-]+$") @Size(max = 24_000) String valueCiphertext,
            @Min(1) @Max(50) int version) {}

    public record CreateTripwireRequest(
            @NotBlank @Pattern(regexp = "^[A-Za-z0-9_-]{22}$") String tokenId,
            @NotBlank @Size(max = 80) String name,
            @NotNull @Size(max = 200) String placement,
            @NotBlank @Pattern(regexp = Validation.KEY_32) String verifier,
            @NotBlank @Pattern(regexp = Validation.ENVELOPE) @Size(max = 400) String wrappedEnvKey,
            @NotBlank @Pattern(regexp = Validation.UUID) String decoyProjectId,
            @NotBlank @Pattern(regexp = Validation.UUID) String decoyEnvironmentId,
            @NotBlank @Size(max = 60) String environmentName,
            @NotBlank @Pattern(regexp = Validation.SLUG) String environmentSlug,
            @NotNull @Size(min = 1, max = 50) List<@NotNull @Valid DecoySecret> secrets) {}

    public record TripwireView(UUID id, String tokenId, String name, String placement, String environmentName, int secretCount,
                               String createdBy, Instant createdAt, long hitCount, long acknowledgedHits, Instant firstHitAt,
                               Instant lastHitAt, String lastHitIp, Instant acknowledgedAt, String acknowledgedBy) {}

    /** alertWebhooks: enabled webhooks that will receive tripwire alerts, so the UI can warn when there are none. */
    public record TripwireList(List<TripwireView> tripwires, int alertWebhooks) {}

    public record HitView(String ip, String userAgent, Instant firstAt, Instant lastAt, long hits, boolean overflow) {}

    public static String chainKey(UUID projectId) {
        return "tripwires:" + projectId;
    }

    private void admin(UserPrincipal p, UUID projectId) {
        access.requireRole(projectId, p.userId(), Role.ADMIN);
    }

    public TripwireList list(UserPrincipal p, UUID projectId) {
        admin(p, projectId);
        flushNow();
        var rows = db.sql("""
                SELECT t.*, c.email AS creator, a.email AS acknowledger,
                       (SELECT COUNT(*) FROM tripwire_secrets s WHERE s.tripwire_id = t.id) AS secret_count
                FROM tripwires t LEFT JOIN users c ON c.id = t.created_by LEFT JOIN users a ON a.id = t.acknowledged_by
                WHERE t.project_id = ? ORDER BY (t.hit_count > t.acknowledged_hits) DESC, t.created_at DESC
                """)
                .param(projectId)
                .query((rs, i) -> new TripwireView(Rows.uuid(rs, "id"), rs.getString("token_id"), rs.getString("name"),
                        rs.getString("placement"), rs.getString("environment_name"), rs.getInt("secret_count"), rs.getString("creator"),
                        Rows.instant(rs, "created_at"), rs.getLong("hit_count"), rs.getLong("acknowledged_hits"),
                        Rows.instant(rs, "first_hit_at"), Rows.instant(rs, "last_hit_at"), rs.getString("last_hit_ip"),
                        Rows.instant(rs, "acknowledged_at"), rs.getString("acknowledger")))
                .list();
        return new TripwireList(rows, webhooks.countSubscribed(projectId, EVENT));
    }

    public List<HitView> hits(UserPrincipal p, UUID projectId, UUID id) {
        admin(p, projectId);
        flushNow();
        requireName(projectId, id);
        return db.sql("SELECT * FROM tripwire_hits WHERE tripwire_id = ? ORDER BY last_at DESC, id DESC")
                .param(id)
                .query((rs, i) -> new HitView(rs.getString("ip"), rs.getString("user_agent"), Rows.instant(rs, "first_at"),
                        Rows.instant(rs, "last_at"), rs.getLong("hits"), rs.getBoolean("overflow")))
                .list();
    }

    @Transactional
    public UUID create(UserPrincipal p, UUID projectId, CreateTripwireRequest req) {
        admin(p, projectId);
        // Serialises creations per project so the limit holds.
        db.sql("SELECT id FROM projects WHERE id = ? FOR UPDATE").param(projectId).query(UUID.class).single();
        int count = db.sql("SELECT COUNT(*) FROM tripwires WHERE project_id = ?").param(projectId).query(Integer.class).single();
        if (count >= MAX_PER_PROJECT) throw ApiException.badRequest("A project can have at most " + MAX_PER_PROJECT + " tripwires");
        Set<String> ids = new HashSet<>();
        for (DecoySecret s : req.secrets()) {
            if (!ids.add(s.id().toLowerCase())) throw ApiException.badRequest("Duplicate secret id in request");
        }
        // A decoy must never share an id with a real token (the reverse is checked in ServiceTokenService.create).
        boolean taken = db.sql("SELECT EXISTS(SELECT 1 FROM service_tokens WHERE token_id = ?)").param(req.tokenId()).query(Boolean.class).single();
        if (taken) throw new DuplicateKeyException("token id in use");

        UUID id = UUID.randomUUID();
        String name = req.name().trim();
        db.sql("""
                INSERT INTO tripwires (id, project_id, token_id, name, placement, verifier, wrapped_env_key, decoy_project_id,
                  decoy_environment_id, environment_name, environment_slug, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                """)
                .params(id, projectId, req.tokenId(), name, req.placement().trim(), req.verifier(), req.wrappedEnvKey(),
                        UUID.fromString(req.decoyProjectId()), UUID.fromString(req.decoyEnvironmentId()), req.environmentName().trim(),
                        req.environmentSlug(), p.userId(), Rows.now())
                .update();
        // A pasted .env gives every secret the same creation time and later edits differ, so decoys look like that.
        // Set here and not by the client because real timestamps have microseconds, which JavaScript does not.
        Instant imported = ago(Duration.ofDays(90), Duration.ofDays(400));
        for (DecoySecret s : req.secrets()) {
            Instant updated = s.version() == 1 ? imported : ago(Duration.ofDays(3), Duration.ofDays(85));
            db.sql("""
                    INSERT INTO tripwire_secrets (id, tripwire_id, name_ciphertext, value_ciphertext, version, created_at, updated_at)
                    VALUES (?,?,?,?,?,?,?)
                    """)
                    .params(UUID.fromString(s.id()), id, s.nameCiphertext(), s.valueCiphertext(), s.version(), Rows.ts(imported), Rows.ts(updated))
                    .update();
        }
        audit.record(Event.of(Actor.user(p.userId(), p.email()), projectId, "tripwire.created").target("tripwire", id)
                .details(Map.of("name", name, "placement", req.placement().trim())), chainKey(projectId));
        return id;
    }

    private static Instant ago(Duration min, Duration max) {
        long micros = ThreadLocalRandom.current().nextLong(min.toNanos() / 1000, max.toNanos() / 1000);
        return Instant.now().minus(micros, ChronoUnit.MICROS).truncatedTo(ChronoUnit.MICROS);
    }

    /** Clears the alarm for the hits the admin has seen. Any later hit raises a new alert right away. */
    @Transactional
    public void acknowledge(UserPrincipal p, UUID projectId, UUID id, long seenHits) {
        admin(p, projectId);
        String name = requireName(projectId, id);
        int n = db.sql("""
                UPDATE tripwires SET acknowledged_hits = LEAST(?, hit_count), acknowledged_at = ?, acknowledged_by = ?, last_alert_at = NULL
                WHERE id = ? AND acknowledged_hits < LEAST(?, hit_count)
                """).params(seenHits, Rows.now(), p.userId(), id, seenHits).update();
        if (n == 0) return; // someone else already did
        audit.record(Event.of(Actor.user(p.userId(), p.email()), projectId, "tripwire.acknowledged").target("tripwire", id)
                .details(Map.of("name", name, "hits", seenHits)), chainKey(projectId));
    }

    @Transactional
    public void delete(UserPrincipal p, UUID projectId, UUID id) {
        admin(p, projectId);
        String name = requireName(projectId, id);
        db.sql("DELETE FROM tripwires WHERE id = ?").param(id).update();
        audit.record(Event.of(Actor.user(p.userId(), p.email()), projectId, "tripwire.deleted").target("tripwire", id)
                .details(Map.of("name", name)), chainKey(projectId));
    }

    private String requireName(UUID projectId, UUID id) {
        return db.sql("SELECT name FROM tripwires WHERE id = ? AND project_id = ?").params(id, projectId).query(String.class).optional()
                .orElseThrow(() -> ApiException.notFound("Tripwire"));
    }

    // ---------------------------------------------------------- machine API

    public record Decoy(String environmentName, String environmentSlug, String wrappedEnvKey, List<SecretView> secrets) {}

    /** Same two round trips, joins and ordering as the real path in ServiceTokenService.fetchForToken. */
    public Decoy load(ServiceTokenPrincipal t) {
        record Env(String name, String slug, String wrapped) {}
        Env env = db.sql("SELECT environment_name, environment_slug, wrapped_env_key FROM tripwires WHERE id = ?")
                .param(t.id()).query((rs, i) -> new Env(rs.getString(1), rs.getString(2), rs.getString(3))).single();
        var secrets = db.sql("""
                SELECT s.*, u.email AS updated_by_email FROM tripwire_secrets s JOIN tripwires t ON t.id = s.tripwire_id
                LEFT JOIN users u ON u.id = t.created_by WHERE s.tripwire_id = ? ORDER BY s.created_at, s.id
                """)
                .param(t.id())
                .query((rs, i) -> new SecretView(Rows.uuid(rs, "id"), rs.getString("name_ciphertext"), rs.getString("value_ciphertext"),
                        rs.getString("comment_ciphertext"), rs.getInt("version"), t.keyVersion(), Rows.instant(rs, "created_at"),
                        Rows.instant(rs, "updated_at"), rs.getString("updated_by_email")))
                .list();
        return new Decoy(env.name(), env.slug(), env.wrapped(), secrets);
    }

    // ----------------------------------------------------------------- alarm
    //
    // The request only puts the hit in a queue, like audit reads: writing and alerting inline would make a decoy
    // measurably slower than a real token. ServiceTokenService also stamps last_hit_at in the request, exactly as
    // it stamps last_used_at on a real token, so a crash before the flush still leaves a trace (see recoverLost).

    private record Hit(UUID tripwireId, ClientInfo client, Instant at) {}

    private final LinkedBlockingQueue<Hit> queue = new LinkedBlockingQueue<>(50_000);

    public void hit(UUID tripwireId, ClientInfo client) {
        Hit h = new Hit(tripwireId, client, Instant.now().truncatedTo(ChronoUnit.MICROS));
        if (!queue.offer(h)) record(tripwireId, List.of(h));
    }

    @Scheduled(fixedDelayString = "PT0.25S")
    public void scheduledFlush() {
        flushNow();
    }

    @PreDestroy
    public void shutdownFlush() {
        flushNow();
    }

    /** Counts queued hits and raises any alert that is due. Called before admins read, so they see current numbers. */
    public synchronized void flushNow() {
        List<Hit> batch = new ArrayList<>();
        queue.drainTo(batch);
        if (batch.isEmpty()) return;
        Map<UUID, List<Hit>> byTripwire = new LinkedHashMap<>();
        for (Hit h : batch) byTripwire.computeIfAbsent(h.tripwireId(), k -> new ArrayList<>()).add(h);
        byTripwire.forEach((id, hits) -> {
            try {
                record(id, hits);
            } catch (RuntimeException e) {
                log.warn("Could not record {} tripwire hit(s), will retry", hits.size(), e);
                hits.forEach(queue::offer);
            }
        });
        raiseDueAlerts();
    }

    private void record(UUID id, List<Hit> hits) {
        tx.executeWithoutResult(status -> {
            Hit first = hits.getFirst();
            Hit last = hits.getLast();
            int n = db.sql("""
                    UPDATE tripwires SET hit_count = hit_count + ?, first_hit_at = COALESCE(first_hit_at, ?), last_hit_at = ?, last_hit_ip = ?
                    WHERE id = ?
                    """)
                    .params(hits.size(), Rows.ts(first.at()), Rows.ts(last.at()), last.client().ip(), id).update();
            if (n == 0) return; // deleted meanwhile. Otherwise the row is locked now, so the row cap below is exact.
            Map<ClientInfo, List<Hit>> bySource = new LinkedHashMap<>();
            for (Hit h : hits) bySource.computeIfAbsent(h.client(), k -> new ArrayList<>()).add(h);
            bySource.forEach((source, group) -> addToTimeline(id, source, group));
        });
        metrics.tripwireHits(hits.size());
    }

    private void addToTimeline(UUID id, ClientInfo source, List<Hit> group) {
        Instant from = group.getFirst().at();
        Instant to = group.getLast().at();
        int merged = db.sql("""
                UPDATE tripwire_hits SET hits = hits + ?, last_at = ? WHERE id = (
                  SELECT id FROM tripwire_hits WHERE tripwire_id = ? AND NOT overflow AND ip IS NOT DISTINCT FROM ?
                    AND user_agent IS NOT DISTINCT FROM ? AND last_at > ? ORDER BY last_at DESC LIMIT 1)
                """)
                .params(group.size(), Rows.ts(to), id, source.ip(), source.userAgent(), Rows.ts(from.minus(BURST))).update();
        if (merged > 0) return;
        int rows = db.sql("SELECT COUNT(*) FROM tripwire_hits WHERE tripwire_id = ?").param(id).query(Integer.class).single();
        boolean overflow = rows >= MAX_HIT_ROWS - 1;
        if (overflow && db.sql("UPDATE tripwire_hits SET hits = hits + ?, last_at = ? WHERE tripwire_id = ? AND overflow")
                .params(group.size(), Rows.ts(to), id).update() > 0) return;
        db.sql("INSERT INTO tripwire_hits (tripwire_id, ip, user_agent, first_at, last_at, hits, overflow) VALUES (?,?,?,?,?,?,?)")
                .params(id, overflow ? null : source.ip(), overflow ? null : source.userAgent(), Rows.ts(from), Rows.ts(to), group.size(), overflow)
                .update();
    }

    /** Sends the follow-up for hits that arrived while an alert was throttled, and repairs hits lost in a crash. */
    @Scheduled(fixedDelayString = "PT1M", initialDelayString = "PT30S")
    public void sweep() {
        recoverLost();
        raiseDueAlerts();
    }

    private void recoverLost() {
        db.sql("UPDATE tripwires SET hit_count = 1, first_hit_at = last_hit_at WHERE hit_count = 0 AND last_hit_at < ?")
                .param(Rows.ts(Instant.now().minusSeconds(60))).update();
    }

    /**
     * One audit event and one webhook event per tripwire, at most once per interval, each carrying the number of
     * hits since the last one. The row lock makes that hold across several instances.
     */
    void raiseDueAlerts() {
        record Due(UUID id, UUID projectId, String name, String placement, long hits, long total, Instant firstAt, Instant lastAt, String ip) {}
        tx.executeWithoutResult(status -> {
            List<Due> due = db.sql("""
                    SELECT * FROM tripwires WHERE hit_count > GREATEST(alerted_hits, acknowledged_hits)
                      AND (last_alert_at IS NULL OR last_alert_at <= ?) ORDER BY id FOR UPDATE SKIP LOCKED
                    """)
                    .param(Rows.ts(Instant.now().minus(ALERT_INTERVAL)))
                    .query((rs, i) -> new Due(Rows.uuid(rs, "id"), Rows.uuid(rs, "project_id"), rs.getString("name"), rs.getString("placement"),
                            rs.getLong("hit_count") - Math.max(rs.getLong("alerted_hits"), rs.getLong("acknowledged_hits")),
                            rs.getLong("hit_count"), Rows.instant(rs, "first_hit_at"), Rows.instant(rs, "last_hit_at"), rs.getString("last_hit_ip")))
                    .list();
            for (Due d : due) {
                String agent = db.sql("SELECT user_agent FROM tripwire_hits WHERE tripwire_id = ? AND user_agent IS NOT NULL ORDER BY last_at DESC LIMIT 1")
                        .param(d.id()).query(String.class).optional().orElse(null);
                db.sql("UPDATE tripwires SET alerted_hits = hit_count, last_alert_at = ? WHERE id = ?").params(Rows.now(), d.id()).update();
                audit.record(new Event(new Actor(ActorType.SERVICE_TOKEN, d.id(), "tripwire:" + d.name()), d.projectId(), EVENT, "tripwire",
                                d.id().toString(), Map.of("placement", d.placement(), "hits", d.hits(), "total", d.total())),
                        chainKey(d.projectId()), new ClientInfo(d.ip(), agent));
                Map<String, Object> data = new LinkedHashMap<>();
                data.put("tripwireId", d.id().toString());
                data.put("name", d.name());
                data.put("placement", d.placement());
                data.put("hits", d.hits());
                data.put("totalHits", d.total());
                data.put("firstHitAt", d.firstAt().toString());
                data.put("lastHitAt", d.lastAt().toString());
                data.put("ip", d.ip());
                data.put("userAgent", agent);
                webhooks.enqueue(d.projectId(), null, EVENT, data);
            }
        });
    }
}
