package dev.keyvault.guardian;

import dev.keyvault.auth.AuthDtos.RotateRecoveryRequest;
import dev.keyvault.auth.Principals;
import dev.keyvault.common.ClientInfo;
import dev.keyvault.guardian.GuardianDtos.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class GuardianController {
    private final GuardianService guardians;

    public GuardianController(GuardianService guardians) {
        this.guardians = guardians;
    }

    // --------------------------------------------------- the owner's guardians

    @GetMapping("/account/guardians")
    public Overview overview() { return guardians.overview(Principals.user()); }

    @GetMapping("/account/guardians/candidates")
    public List<Candidate> candidates() { return guardians.candidates(Principals.user()); }

    @PostMapping("/account/guardians")
    public Overview setUp(@Valid @RequestBody SetUpRequest req) { return guardians.setUp(Principals.user(), req); }

    @PostMapping("/account/guardians/remove")
    public ResponseEntity<Void> remove(@Valid @RequestBody RotateRecoveryRequest req) {
        guardians.remove(Principals.user(), req);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/account/guardians/requests/cancel")
    public Map<String, Integer> cancel() { return guardians.cancelRequests(Principals.user()); }

    // -------------------------------------------- shares held for other people

    @GetMapping("/guardian/shares")
    public List<HeldShareView> held() { return guardians.held(Principals.user()); }

    @PostMapping("/guardian/shares/{setId}/accept")
    public ResponseEntity<Void> accept(@PathVariable UUID setId) {
        guardians.accept(Principals.user(), setId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/guardian/shares/{setId}/withdraw")
    public ResponseEntity<Void> withdraw(@PathVariable UUID setId) {
        guardians.withdraw(Principals.user(), setId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/guardian/shares/{setId}/decline")
    public ResponseEntity<Void> decline(@PathVariable UUID setId) {
        guardians.decline(Principals.user(), setId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/guardian/requests/{id}/approve")
    public ResponseEntity<Void> approve(@PathVariable UUID id, @Valid @RequestBody ReplyRequest req) {
        guardians.approve(Principals.user(), id, req);
        return ResponseEntity.noContent().build();
    }

    // ------------------------------------------------- locked out, no session

    @PostMapping("/public/guardian-requests")
    public StartResponse start(@Valid @RequestBody StartRequest req, HttpServletRequest http) {
        return guardians.start(req, ClientInfo.of(http));
    }

    @PostMapping("/public/guardian-requests/{id}/poll")
    public PollResponse poll(@PathVariable UUID id, @Valid @RequestBody PollRequest req, HttpServletRequest http) {
        return guardians.poll(id, req, ClientInfo.of(http));
    }
}
