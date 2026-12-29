# Security model

KeyVault is designed so that **the server and database never hold anything that decrypts a secret**, and so that a compromised server which starts lying to clients is caught rather than believed. The one exception is the web app's own code, which the server delivers (see "Trusting the code"). This document states exactly what that means, how it is achieved, and where the limits are.

## Goals and non-goals

| The server **cannot**… | The server **can**… |
|---|---|
| read secret names, values or notes | see project/environment names, member emails, timestamps, sizes |
| decrypt with anything stored in the DB | deny service (delete data, refuse requests) |
| log in as you with a stolen DB dump | see which user read which environment, and when |
| silently move ciphertext between slots, or relabel an old value as a newer version | serve a *malicious web app* (see "Trusting the code") |

## Key hierarchy

```
master password
  └─ Argon2id(salt, m=64 MiB, t=3, p=1)                          [client, Web Worker]
       └─ master key (32 B, never stored, never sent)
            ├─ HKDF-SHA256 "auth" ─► authKey  ──► server stores Argon2id(authKey)  (m=12 MiB, t=3)
            └─ HKDF-SHA256 "kek"  ─► KEK      ──► wraps Account Key (XChaCha20-Poly1305)

recovery key (32 B random, shown once as KV1-XXXXX-…, with checksum)
  ├─ HKDF "recovery-auth" ─► verifier ──► server stores SHA-256(verifier)
  └─ HKDF "recovery-kek"  ─► second wrap of the Account Key

Account Key (32 B random)
  └─ wraps the braided identity: X25519 and X-Wing (X25519 + ML-KEM-768) private keys

Environment Key (32 B random, one per environment, versioned)
  ├─ sealed to each member's identity           (braided seal, see below; AAD = project | env | key version)
  ├─ wrapped by each access token's wrapKey
  ├─ encrypts secret name / value / note        (AAD = project | env | secret id | field | version)
  └─ HKDF "blind-index" ─► HMAC-SHA256(name)    (lets the server enforce unique names blindly)
```

### Why each choice

- **Argon2id on the client, again on the server.** A database leak yields `Argon2id(authKey)`; brute-forcing a password from it costs two memory-hard derivations per guess. The authKey alone cannot decrypt anything, because the KEK comes from a separate HKDF branch.
- **Client-enforced KDF minimums.** The server supplies KDF parameters at login. A compromised server could hand out `m=1 KiB` to make the next captured authKey cheap to crack; the client refuses anything below 19 MiB / t=2 (`assertSafeKdf`).
- **XChaCha20-Poly1305.** The 192-bit nonce can be generated randomly at any volume with no collision risk, unlike AES-GCM's 96-bit nonce.
- **AEAD context binding.** Every ciphertext carries `kv|v1|secret-v2|<project>|<env>|<secretId>|<field>|<version>` as associated data. A server that moves a production value into development, or swaps a name and a value, causes authentication to fail. The client shows "Integrity check failed".
- **Client-generated ids.** Secret, project and environment ids are UUIDv4s generated on the client so they can be bound into the AAD before the server sees them.
- **Public key self-check.** On unlock, the client recomputes its public key from the decrypted private key and refuses a server-supplied public key that doesn't match.
- **Identity seals and fingerprints.** When adding a member, the server provides their public key. A malicious server could substitute its own. The UI shows a fingerprint and guilloché seal derived from the key and asks the inviter to confirm it out-of-band (the same idea as Signal safety numbers). Verified keys are remembered in a keyring encrypted under the Account Key; every later grant and rotation checks against it, and a key that changed is refused, because a user's key never changes (except for the one upgrade described below, which must be verified again). If the server withholds the keyring, the user is asked to verify again.
- **Authenticated grants.** Anyone who knows a public key can encrypt to it, so an anonymous sealed key could have been planted by the server, which would then read everything saved under it. Grants therefore prove who made them, and the client only uses a key sent by itself or by someone in its keyring. Otherwise it asks the user to confirm the sender first.
- **Rollback detection.** Each browser remembers the highest secret and key versions it has seen (ids and counters in localStorage, no names or values). Older data is hidden and reported. After a genuine database restore the user can accept it.

## Braided sharing (post-quantum)

Passwords, secrets, access tokens, passkeys and one-time links use only symmetric cryptography and hashes with 256-bit keys, which quantum computers do not meaningfully threaten. Sharing an environment key with a person is the one step that needs public-key cryptography, so it is the one step where an attacker could record data today and open it once the maths falls. Version 3 no longer bets that step on a single idea:

```
                      ┌─ X-Wing = X25519 + ML-KEM-768 (FIPS 203)   reading a recorded seal takes a break of BOTH
 environment key ◄────┼─ X25519 with the sender's long-term key    proves who shared it
   sealed under       └─ offline phrase (optional, 128 bits)       no public-key maths at all
   HKDF-SHA256(all shared secrets, salt = hash of the whole transcript), then XChaCha20-Poly1305
```

- **Two unrelated kinds of maths.** X25519 is well studied but falls to a large quantum computer. ML-KEM is made to resist one but is young, and results published in November 2026 reduced confidence in lattices without coming near the real parameters. If one falls, the other still protects what was recorded.
- **A published recipe.** The two are combined by [X-Wing](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10), which has a security proof and test vectors. The sender's key and the phrase are added the way HPKE (RFC 9180) does in its auth and PSK modes. Nothing here is a home-made cipher.
- **No post-quantum signature, on purpose.** Data recorded today can be attacked later, so secrecy has to be ready now. Faking a sender only works live, with a quantum computer that breaks X25519 while the seal is in use, so it can wait. A signature would add algorithms, code and about 24 KB to every shared key for an attack nobody can run.
- **Offline phrase.** An admin can rotate an environment key with a phrase that members pass on in person or by phone. It is mixed into every seal, so public-key cryptography alone can no longer open the key. Clients remember, in the encrypted keyring, that an environment requires it and refuse a key that arrives without it. Most teams don't need it.
- **Upgrading.** An account from before v3 gets new keys the next time its owner signs in with their password. The X25519 part stays so existing grants open, and teammates are asked to verify the new fingerprint. Seals recorded *before* the upgrade are still protected by X25519 alone, so rotate each environment key once afterwards and replace long-lived secrets at their source.

Limits: ML-KEM and X-Wing come from `@noble/post-quantum`, which its author has reviewed but which has had no independent audit; because X25519 stays in the braid, a flaw there cannot make sharing weaker than it was in v2. JavaScript cannot promise constant-time execution. The way the sender's key and the phrase are added has not been independently reviewed. Whoever can break X25519 while a team is using KeyVault could pose as a member, except where an offline phrase is required. TLS and sign-in are outside the braid: use a proxy with post-quantum TLS (the bundled Caddy supports it). Someone who leaves still knows the offline phrase, but not the rotated key it protects.

## Guardians
Guardians are an optional way back in. Your browser splits the recovery key with Shamir's scheme, so any `t` of `n` shares rebuild it and fewer reveal nothing. Each share is sealed to a guardian whose key you verified. Setting this up replaces the recovery key, and replacing the key again makes every share useless.

To recover, your browser makes a one-time key and a 20-digit code. You read the code to each guardian, who types it in. Five digits are random and never reach the server; fourteen are an Argon2id hash over the request, your email, the one-time key and those five. A server that swaps in its own key has one chance in 10^14 of matching the code. Guardians send the code back inside the seal, so the server cannot invent replies either. Your browser then checks that the vault it gets belongs to the key your guardians hold shares for. Shares and replies are always sealed with X25519 and ML-KEM-768 together, so a recording made today does not open to a future quantum computer unless both are broken.

Limits: `t` guardians acting together can recover your account, so choose people who would not. Two-step verification still applies when you sign in afterwards. An old database backup together with `t` old shares still opens your account key. The server can see who your guardians are. If one guardian works with a malicious server and has heard your code, they can show you an empty vault, but not your secrets.

## Passkey unlock (WebAuthn PRF)

```
authenticator secret ──PRF(credential, 32-byte salt)──► prfOutput      (only after fingerprint/face/PIN)
prfOutput ──HKDF "passkey-kek"──► KEK ──wraps──► Account Key           (AAD binds the credential id)
server stores: credential id, salt, wrapped Account Key
```

- The PRF output is computed inside the authenticator and never leaves the browser tab, so the server cannot unwrap the Account Key.
- Passkeys **unlock** the vault; they don't replace sign-in. The session (password and optional TOTP) is still required, so a stolen passkey without a session is useless, and vice versa.
- Registering a passkey requires re-entering the master password, because it creates a new way to decrypt the vault. Each passkey can be removed individually and is listed with its last use.
- Authenticators without PRF support are rejected at registration with a clear message instead of silently falling back to something weaker.

## Change requests (four-eyes)

A developer's browser encrypts the proposed values with the environment key and submits them as a request. The reviewer's browser decrypts both the current and the proposed values to show a real diff; values that fail AEAD verification block approval. The server enforces that the approver is an admin and is **not** the author, applies the request under the environment row lock, and refuses to overwrite a secret whose version changed since the request was opened (the request becomes `CONFLICT`). Rotating the environment key invalidates open requests, because they were encrypted under the old key.

## Webhooks

- Payloads carry ids, versions and the actor's email only. They contain no names, values or ciphertext.
- Signature: `X-KeyVault-Signature: t=<unix>,v1=hex(HMAC-SHA256(secret, "<t>.<body>"))`. Receivers should reject timestamps older than five minutes (replay protection). The signing secret is shown once and stored encrypted with the server key, because the server has to sign.
- **SSRF:** only `https://`, no userinfo in the URL, redirects are not followed, and every resolved address must be public: loopback, RFC 1918, link-local (including `169.254.169.254` cloud metadata), CGNAT, multicast and IPv6 unique-local addresses are rejected. The check runs again at delivery time inside the HTTP client's own DNS resolver, so the address that was checked is the address that is dialled and DNS rebinding gets no second chance.
- Endpoints that fail repeatedly are disabled automatically after 20 consecutive failures.

## Client-side analysis

Health checks, environment compare and `${REFERENCE}` resolution all run on decrypted values on the client (`packages/crypto/src/insights.ts`), shared by the web app and `kv doctor` / `kv run`. Running them server-side would require the server to read values, which would break the model.

## Authentication and sessions

- **Opaque server-side sessions** (not JWTs): 256-bit random token in a `__Host-kv_session` cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, path `/`). Only `SHA-256(token)` is stored. 30-minute idle and 12-hour absolute timeout. Sessions are listable and revocable, and all others are revoked on a password change.
- **CSRF**: SameSite=Strict, plus a required `X-KV-Request` header (forces a CORS preflight that is never allowed cross-origin), plus an `Origin` check against the configured app origin.
- **TOTP (RFC 6238)** with ±1 step tolerance, atomic replay protection (`UPDATE … WHERE last_step < ?`), 10 single-use recovery codes stored as SHA-256, and a 5-attempt cap per login challenge. Seeds are encrypted at rest with a server key (AES-256-GCM), because the server must be able to verify codes.
- **Re-authentication** (password re-entry) for enabling or disabling 2FA, rotating the recovery key, changing the password and deleting the account.
- **No user enumeration at login.** Unknown emails get a deterministic fake salt (`HMAC(serverKey, email)`) and an equal-cost Argon2 verification. Registration does reveal that an email is taken; that tradeoff is documented and is the same as most products.
- **Rate limits** (token bucket): per IP and per account on login, MFA, recovery and registration; per token on the machine API.

## Access tokens (machine identities)

```
token = kvs_<tokenId>.<secret>           (tokenId 128-bit, secret 256-bit, both random)
authSecret = HKDF(secret, "st-auth")     → sent as  Authorization: KV-Service-Token <tokenId>.<authSecret>
wrapKey    = HKDF(secret, "st-wrap")     → never leaves the CLI; unwraps the environment key
server stores SHA-256(authSecret) and Enc(wrapKey, envKey)
```

Tokens are read-only, scoped to one environment, can expire, record last-use IP and time, and are revoked automatically when that environment's key is rotated. The CLI strips `KEYVAULT_TOKEN` from the child process environment and refuses plain HTTP to non-local hosts.

## Tripwires
A tripwire is a decoy access token. It has the same format as a real one and works on the same endpoint, but its key is random and opens only fake secrets made in the admin's browser. It never contains or wraps a real environment key. Any use is recorded, and project admins see an alert. Webhooks subscribed to `tripwire.triggered` are called at most once an hour per tripwire while the hit count stays exact.

Members below admin are not told that tripwires exist: the endpoints refuse them, and the events are kept on a separate audit chain that only admins can read and verify. Requests for real and decoy tokens go through the same query, checks and rate limits. We have not measured timing differences.

Limits: the server has to know which tokens are decoys, so its operator, or someone who steals the database, can tell them apart. A tripwire detects the use of a stolen token, not the theft itself. Send alerts to a channel that only admins can read.

## Lockfile
The CLI keeps no state, so by itself it cannot tell that a malicious server replays an old secret or leaves one out. `kv lock` writes `keyvault.lock`, which you commit: the environment id, the key version and, per secret, its id, version and `HMAC(HKDF(environment key, "lockfile"), project | env | id | version | name | value)`. The digests are keyed with the environment key, so the file reveals no names or values and even short values cannot be guessed. Each environment's entry has a MAC over all its fields. `kv verify` and `--locked` refuse a missing secret, an older version, other contents under the same version, a deleted secret that comes back, a changed key and an edited entry. Newer versions are accepted only if their ciphertext proves the version number (`kv2`); `--frozen` refuses any difference.

Limits: the first lock trusts the server, and freshness is guaranteed back to the lock, not to this moment. A server can still hide newer versions and secrets that were never locked. After a key rotation the old digests cannot be checked, so `kv lock --accept-rotation` is needed; it still refuses missing or older secrets. The file shows how many secrets there are and how often they change.

## Leak scan and redaction
`kv scan` decrypts the environment and searches for the values themselves, raw and in common encodings, in the working tree, the staged files or all of git history. It runs locally, prints names and positions but never a value, and lists the values it did not search for because they are too short or too common. `kv run --redact` applies the same matching to a command's output. It is a safety net against accidents, not a barrier against a program that wants to leak a secret.

## Access map
The map is drawn from the key grants and access tokens the server reports. A compromised server could leave someone out. It cannot show values that were copied, people who kept an old key, or who holds a token. Rotating a key and replacing the values at their source is what ends access.

## Offboarding and rotation

Removing a member deletes their sealed keys, but they may have kept a copy of an environment key or of the plaintext. So:
1. Every environment they could decrypt is flagged `rotation_needed`, and admins see a banner.
2. **Rotate** runs entirely in the admin's browser: decrypt every secret and every historical version, generate a new key, re-encrypt, and re-seal for the chosen members. The server validates that the payload covers exactly the stored secrets and versions (no orphaned data), checks `expectedKeyVersion` (no concurrent rotation), swaps everything in one transaction, and revokes the environment's tokens.
3. Rotation protects future values. Anything the person could already read should be changed at its source; the UI says this explicitly.

## Audit log

Each event is appended to a per-project (or per-user) chain: `hash_n = SHA-256(hash_{n-1} ‖ length-prefixed fields of event n)`. The chain head row is locked with `SELECT … FOR UPDATE`, so writers serialise. Verification recomputes the chain and detects edits, deletions, reordering and tail truncation. A DB administrator could rewrite the *entire* chain consistently; to detect that, record the head hash shown in the UI periodically (or publish it). That is a standard limit of hash chains without an external anchor.

## Web hardening

- CSP: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. No inline scripts, no third-party origins, fonts self-hosted. `wasm-unsafe-eval` permits WebAssembly compilation (Argon2) and does **not** allow JS `eval`.
- `Referrer-Policy: no-referrer`, HSTS, `X-Content-Type-Options`, `X-Frame-Options: DENY`, COOP/CORP same-origin, a restrictive `Permissions-Policy`.
- Decrypted keys live only in JS memory: never in localStorage, sessionStorage, IndexedDB or cookies. Reloading the tab locks the vault; 15 minutes of inactivity locks it too.
- Copied secrets are cleared from the clipboard after 30 s when the browser allows it.
- Request bodies are capped at 8 MiB, every ciphertext field has a size and format limit, and errors use RFC 9457 problem responses with no stack traces.

## Known limits (honest list)

- **Trusting the code.** As with every browser-based E2E product, whoever controls the server can serve modified JavaScript. Mitigations are self-hosting, Subresource-Integrity-pinned builds, or using the CLI only. This is the main reason the CLI exists.
- **Rollback on a first visit.** A new browser has no memory of earlier versions, so a malicious server could still show it a secret as it was at an older version (with that version's number), or leave secrets out. The CLI has the same limit unless you use `--locked` with a committed [lockfile](#lockfile), which is an independent record outside the server.
- **Data from before `kv2`.** Older ciphertexts have no version bound to them until the secret is next saved or its environment key is rotated, so rotate each environment once after upgrading. Older grants need one confirmation from each member, because nothing in them proves who sent them.
- **Metadata** (who is in which project, when secrets change, approximate sizes) is visible to the server.
- **JS memory** cannot be reliably zeroised. Keys are wiped best-effort.
- **Metrics** are exposed only with `Authorization: Bearer $KEYVAULT_METRICS_TOKEN` (constant-time compare; endpoint locked when unset). Labels are low-cardinality and contain no emails, ids or names.
- **Rate limits are per instance** (in-memory). For horizontal scaling, move Bucket4j to its PostgreSQL or Redis backend; the call sites don't change.
- **No email verification** in v2. Registration is open by default; set `KEYVAULT_REGISTRATION_ENABLED=false` for a private instance.

## What changed from v1

v1 sent `authHash` to the server and derived the encryption key *from that same authHash*, so the server held everything needed to decrypt. It also stored the JWT in localStorage, allowed the `"null"` CORS origin, had OTP disabled, and committed a database password to git. v2 is a clean-room redesign with the separation described above.
