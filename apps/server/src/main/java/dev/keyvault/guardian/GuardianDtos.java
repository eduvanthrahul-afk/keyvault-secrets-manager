package dev.keyvault.guardian;

import dev.keyvault.common.Validation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class GuardianDtos {
    private GuardianDtos() {}

    /** Braided seals only: a recorded share is worth attacking years from now. */
    static final String SEALED = "^kv3s\\.[A-Za-z0-9_-]+$";
    static final int MAX_SEALED = 44_000; // 32 KB as base64url; a reply also carries the owner's public key

    public record ShareInput(@NotNull UUID guardianId, @Min(1) @Max(8) int index,
                             @NotBlank @Pattern(regexp = SEALED) @Size(max = MAX_SEALED) String sealedShare) {}

    /** Replaces the recovery key and stores its shares in one transaction. */
    public record SetUpRequest(
            @NotBlank @Pattern(regexp = Validation.KEY_32) String currentAuthKey,
            @NotBlank @Pattern(regexp = Validation.KEY_32) String recoveryVerifier,
            @NotBlank @Pattern(regexp = Validation.ENVELOPE) @Size(max = Validation.MAX_SMALL_CT) String recoveryProtectedAccountKey,
            @NotNull UUID setId, @Min(2) @Max(8) int threshold,
            @NotNull @Size(min = 2, max = 8) List<@Valid @NotNull ShareInput> shares) {}

    /** The key is sent as an opaque string; the request id is chosen by the client so the spoken code can cover it. */
    public record StartRequest(
            @NotNull UUID id, @NotBlank @Email @Size(max = 320) String email,
            @NotBlank @Pattern(regexp = Validation.BRAIDED_PUBLIC_KEY) String publicKey) {}

    public record StartResponse(String secret, Instant expiresAt) {}

    public record PollRequest(@NotBlank @Pattern(regexp = Validation.KEY_32) String secret) {}

    /** closed is only ever true after a guardian replied, so it tells a stranger nothing. */
    public record PollResponse(List<String> replies, boolean closed, Instant expiresAt) {}

    public record ReplyRequest(@NotBlank @Pattern(regexp = SEALED) @Size(max = MAX_SEALED) String sealedReply) {}

    public record Candidate(UUID userId, String displayName, String email, String publicKey) {}

    public enum GuardianState { INVITED, READY, LEFT, DELETED }

    public record GuardianView(int index, UUID userId, String displayName, String email, String publicKey, GuardianState state) {}

    /** ended is null while the set works, else KEY_CHANGED or RECOVERED. usable = guardians who can still help. */
    public record SetView(UUID id, int threshold, int total, int usable, Instant createdAt, String ended, List<GuardianView> guardians) {}

    public record OwnRequestView(UUID id, Instant createdAt, Instant expiresAt, String ip, String userAgent, int approvals) {}

    public record Overview(SetView set, List<OwnRequestView> requests) {}

    public record OpenRequestView(UUID id, String publicKey, Instant createdAt, Instant expiresAt, boolean answered) {}

    public record HeldShareView(UUID setId, UUID ownerId, String ownerName, String ownerEmail, int index, int threshold, int total,
                                String sealedShare, boolean accepted, boolean quiet, Instant createdAt, List<OpenRequestView> requests) {}
}
