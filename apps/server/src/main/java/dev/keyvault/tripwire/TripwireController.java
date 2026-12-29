package dev.keyvault.tripwire;

import dev.keyvault.auth.Principals;
import dev.keyvault.tripwire.TripwireService.CreateTripwireRequest;
import dev.keyvault.tripwire.TripwireService.HitView;
import dev.keyvault.tripwire.TripwireService.TripwireList;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/** Admin only. Everyone else gets the same 403 or 404 whether or not a tripwire exists. */
@RestController
@RequestMapping("/api/projects/{projectId}/tripwires")
public class TripwireController {
    private final TripwireService tripwires;

    public TripwireController(TripwireService tripwires) {
        this.tripwires = tripwires;
    }

    public record AcknowledgeRequest(@Min(1) long hitCount) {}

    @GetMapping
    public TripwireList list(@PathVariable UUID projectId) {
        return tripwires.list(Principals.user(), projectId);
    }

    @PostMapping
    public Map<String, UUID> create(@PathVariable UUID projectId, @Valid @RequestBody CreateTripwireRequest req) {
        return Map.of("id", tripwires.create(Principals.user(), projectId, req));
    }

    @GetMapping("/{id}/hits")
    public List<HitView> hits(@PathVariable UUID projectId, @PathVariable UUID id) {
        return tripwires.hits(Principals.user(), projectId, id);
    }

    /** hitCount is the number the admin saw, so hits that arrive meanwhile keep the alarm on. */
    @PostMapping("/{id}/acknowledge")
    public ResponseEntity<Void> acknowledge(@PathVariable UUID projectId, @PathVariable UUID id, @Valid @RequestBody AcknowledgeRequest req) {
        tripwires.acknowledge(Principals.user(), projectId, id, req.hitCount());
        return ResponseEntity.noContent().build();
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable UUID projectId, @PathVariable UUID id) {
        tripwires.delete(Principals.user(), projectId, id);
        return ResponseEntity.noContent().build();
    }
}
