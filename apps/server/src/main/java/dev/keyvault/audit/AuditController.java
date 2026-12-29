package dev.keyvault.audit;

import dev.keyvault.audit.AuditService.EventView;
import dev.keyvault.audit.AuditService.VerifyResult;
import dev.keyvault.auth.Principals;
import dev.keyvault.project.AccessService;
import dev.keyvault.project.Role;
import dev.keyvault.tripwire.TripwireService;
import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/projects/{projectId}/audit")
public class AuditController {
    private final AuditService audit;
    private final AccessService access;
    private final TripwireService tripwires;

    public AuditController(AuditService audit, AccessService access, TripwireService tripwires) {
        this.tripwires = tripwires;
        this.audit = audit;
        this.access = access;
    }

    @GetMapping
    public List<EventView> list(@PathVariable UUID projectId, @RequestParam(required = false) Long before,
                                @RequestParam(defaultValue = "50") int limit) {
        Role role = access.requireRole(projectId, Principals.user().userId(), Role.DEVELOPER);
        if (!role.atLeast(Role.ADMIN)) return audit.list("project:" + projectId, before, limit);
        tripwires.flushNow();
        return audit.list(List.of("project:" + projectId, TripwireService.chainKey(projectId)), before, limit);
    }

    @GetMapping("/verify")
    public VerifyResult verify(@PathVariable UUID projectId) {
        Role role = access.requireRole(projectId, Principals.user().userId(), Role.DEVELOPER);
        VerifyResult main = audit.verify("project:" + projectId);
        if (!role.atLeast(Role.ADMIN) || !main.valid()) return main;
        // Admins also see the tripwire chain, so "verified" has to cover it. A chain without events adds nothing.
        VerifyResult hidden = audit.verify(TripwireService.chainKey(projectId));
        if (!hidden.valid()) return hidden;
        return new VerifyResult(true, main.eventsChecked() + hidden.eventsChecked(), null, main.headHash(), main.signed());
    }
}
