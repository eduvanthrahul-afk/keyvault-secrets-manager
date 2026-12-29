package dev.keyvault.guardian;

import dev.keyvault.audit.AuditService;
import dev.keyvault.audit.AuditService.Actor;
import dev.keyvault.audit.AuditService.Event;
import dev.keyvault.common.Rows;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * What other parts of the app must tell guardians about: the recovery key changed, or an account is going away.
 * Separate from {@link GuardianService} because that one depends on AuthService, which calls this.
 */
@Component
public class GuardianSets {
    private final JdbcClient db;
    private final AuditService audit;

    public GuardianSets(JdbcClient db, AuditService audit) {
        this.db = db;
        this.audit = audit;
    }

    /**
     * The recovery key these shares add up to no longer works. Erases them and every pending reply, and keeps the
     * names so the owner can be asked to set guardians up again.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void recoveryKeyChanged(UUID ownerId, String ownerEmail, boolean recovered) {
        UUID setId = db.sql("SELECT id FROM guardian_sets WHERE owner_id = ? AND ended_at IS NULL FOR UPDATE")
                .param(ownerId).query(UUID.class).optional().orElse(null);
        if (setId == null) return;
        int helpers = db.sql("""
                SELECT COUNT(DISTINCT p.guardian_id) FROM guardian_replies p JOIN guardian_requests r ON r.id = p.request_id
                WHERE r.set_id = ? AND r.closed_at IS NULL AND p.sealed_reply IS NOT NULL
                """).param(setId).query(Integer.class).single();
        db.sql("UPDATE guardian_sets SET ended_at = ?, end_reason = ? WHERE id = ?")
                .params(Rows.now(), recovered ? "RECOVERED" : "KEY_CHANGED", setId).update();
        db.sql("UPDATE guardian_shares SET sealed_share = NULL WHERE set_id = ?").param(setId).update();
        closeRequests(setId);
        if (recovered && helpers > 0) {
            audit.record(Event.of(Actor.user(ownerId, ownerEmail), null, "guardians.recovery_completed")
                    .details(Map.of("guardiansHelped", helpers)));
        }
    }

    /** Closes all open requests of a set and erases their replies. */
    int closeRequests(UUID setId) {
        int n = db.sql("UPDATE guardian_requests SET closed_at = ? WHERE set_id = ? AND closed_at IS NULL AND expires_at > ?")
                .params(Rows.now(), setId, Rows.now()).update();
        db.sql("UPDATE guardian_replies SET sealed_reply = NULL WHERE request_id IN (SELECT id FROM guardian_requests WHERE set_id = ?)")
                .param(setId).update();
        return n;
    }

    /** Call before deleting a user. Replies meant for them are erased; shares they hold become useless, and each owner is told how many are left. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void accountDeleted(UUID userId, String email) {
        db.sql("SELECT id FROM guardian_sets WHERE owner_id = ?").param(userId).query(UUID.class).optional().ifPresent(this::closeRequests);
        List<UUID> sets = db.sql("""
                SELECT s.id FROM guardian_sets s JOIN guardian_shares g ON g.set_id = s.id
                WHERE g.guardian_id = ? AND g.sealed_share IS NOT NULL ORDER BY s.owner_id
                """).param(userId).query(UUID.class).list();
        for (UUID setId : sets) lost(setId, userId, email, "account deleted");
    }

    void lost(UUID setId, UUID guardianId, String email, String reason) {
        db.sql("UPDATE guardian_shares SET sealed_share = NULL WHERE set_id = ? AND guardian_id = ?").params(setId, guardianId).update();
        record Left(UUID owner, int threshold, int usable) {}
        Left left = db.sql("""
                SELECT s.owner_id, s.threshold, (SELECT COUNT(sealed_share) FROM guardian_shares WHERE set_id = s.id) AS usable
                FROM guardian_sets s WHERE s.id = ?
                """).param(setId).query((rs, i) -> new Left(Rows.uuid(rs, "owner_id"), rs.getInt("threshold"), rs.getInt("usable"))).single();
        audit.record(Event.of(Actor.user(guardianId, email), null, "guardians.guardian_left")
                .details(Map.of("reason", reason, "remaining", left.usable(), "needed", left.threshold())), "user:" + left.owner());
    }
}
