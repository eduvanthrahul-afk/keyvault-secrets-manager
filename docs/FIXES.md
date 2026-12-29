# Security review fixes: what was wrong, why, and how it was fixed

Every flaw found in KeyVault's own security reviews has a section that answers the same questions, so you can learn the underlying idea and not just the patch:

1. **The flaw**: what the code did.
2. **The attack**: a concrete way someone could abuse it.
3. **The concept**: the general class of bug, so you can spot it elsewhere.
4. **Mitigation options**: what the industry does, and the trade-offs.
5. **What we did**: the change, with file pointers.
6. **How it's tested**: the test that reproduces the attack.
7. **What's left**: residual risk and further hardening.

Fixes come with tests that reproduce the problem. For #1 and #2 this was checked by reverting the fix and
re-running the tests; #11, #12, #14 and #15 were reproduced on the old code before being fixed. For #1 to #10,
search the code for `FIX #n` to find each change.

**#11 to #15 are on `main` but not in the v2.0.0 release.** See "Upgrading from 2.0" in the README. These were
internal reviews: KeyVault has not had an independent security audit.

| # | Flaw | Severity | Status |
|---|------|----------|--------|
| 1 | Key rotation races with secret writes | High | Fixed |
| 2 | Rotation fails forever after 100 versions | High (availability) | Fixed |
| 3 | Removed members keep access through their CI tokens | High | Fixed |
| 4 | TOTP brute force from many IPs, and account lockout DoS | Medium | Fixed |
| 5 | Client IP spoofable through `X-Forwarded-For` (Render) | Medium | Fixed (verify after deploy) |
| 6 | Webhook SSRF via DNS rebinding and IPv6 tunnel addresses | Medium | Fixed |
| 7 | Body-size limit bypassed by chunked uploads | Medium (DoS) | Fixed |
| 8 | Any user can check whether an email has an account | Low | Mitigated |
| 9 | Audit chain can be rewritten by someone with DB access | Low/Medium | Mitigated |
| 10 | Smaller items (retention, CLI token, Caddy, and others) | Low | Mixed, see section |
| 11 | A hacked server could plant its own environment key | High | Fixed (old grants need one confirmation) |
| 12 | A hacked server could serve an old secret value | Medium | Fixed in the browser, partly in the CLI |
| 13 | Teammates' keys were only checked when they were added | High | Fixed |
| 14 | `.env` import swallowed lines after a quoted value with a comment | Medium (data loss) | Fixed |
| 15 | `.env` export changed values containing backslashes | Medium (data corruption) | Fixed |

---

## 1. Key rotation raced with secret writes

**The flaw.** Rotation (`SecretService.rotate`) locks the environment row with `SELECT … FOR UPDATE`,
re-encrypts every secret with a new key, and bumps `key_version`. The docs promised that "writes with an
old keyVersion get 409 stale_key". But:

- `update()` and `rollback()` never took that lock. They compared the client's `keyVersion` with a value
  read **before** any lock, in `AccessService.requireEnv`.
- `insertNew()` did take the lock, then still compared against the version read before the lock
  (`env.keyVersion()`) and ignored the fresh value the lock returned.

**The attack / failure.** An admin removes a developer and rotates the key, because the developer might have
kept a copy of the old one. At the same moment another developer saves a secret:

```
T1 (update)                         T2 (rotation)
read env: key_version = 1  ✓
                                    lock env, UPDATE all secrets (row locks), key_version = 2
UPDATE secrets … WHERE version = 1  → blocks on T2's row lock
                                    COMMIT
→ unblocks. Postgres re-checks only "version = 1": still true (rotation doesn't bump version)
→ writes ciphertext under the OLD key, key_version = 1, into an environment now on key 2
```

The new key can't decrypt that secret, but the old key, the one we rotated away from, can. Rotation
silently failed at its one job.

**The concept: time-of-check to time-of-use (TOCTOU), and READ COMMITTED semantics.** Postgres' default
isolation re-evaluates the `WHERE` of a blocked `UPDATE` against the *new* row version, but only the
columns in that `WHERE`. Anything you checked earlier in Java is stale by then. Rule: **every invariant
must be checked under the same lock that protects it, after taking it.**

**Mitigation options.**

| Option | Pros | Cons |
|---|---|---|
| Lock the env row in every key-dependent write (pessimistic) | Simple, matches the existing rotation design | Writes in one environment serialise (cheap here: short transactions) |
| Add `AND key_version = ?` to the `UPDATE secrets` (optimistic) | No extra lock | Rotation updates `secrets.key_version`, so it works for updates but not inserts. Two mechanisms to reason about |
| `SERIALIZABLE` isolation | Catches all such anomalies | Retry logic everywhere, more aborts under load |

**What we did.** Pessimistic locking, consistently:

- `AccessService.lockKeyVersion(envId)` is one helper that locks and returns the **current** version.
- `SecretService.update`, `rollback` and `insertNew` lock first, then compare against the locked value and
  write `key_version` from it.
- `ProjectService.grantInternal` had the same pattern (a grant for the old key could be written after a
  rotation) and now does the same.

**How it's tested.** `ApiIntegrationTest.updateRacingRotationIsRejectedAsStale` and
`createRacingRotationIsRejectedAsStale` start a fake rotation in another thread that holds the env lock
and bumps the version, fire the write, then commit the rotation. Old code: `200` and a corrupted secret.
New code: `409 stale_key` and nothing written.

**What's left.** Nothing known for this path. `ChangeRequestController.approve` already used the lock
correctly through `applyChangeRequest`.

---

## 2. Rotation failed forever once a secret had more than 100 versions

**The flaw.** `rotationSnapshot()` built the history by calling `versions()`, which has `LIMIT 100` (meant for the
UI). `rotate()` then insists the payload contains **exactly** every stored version, so it doesn't orphan
old-key ciphertext. With 101+ versions the client re-encrypted 100, the server counted 101, and the result was
`409 rotation_mismatch`, permanently. History is never pruned, so busy secrets would hit this.

**The concept.** *A limit added for one consumer leaked into another with stricter needs.* When a function
is reused, check whether the callers want the same contract. "Show recent versions" and "give me all
versions" are different functions.

**What we did.** `rotationSnapshot()` now loads the full history in **one** query for the whole
environment. That also removes an N+1 query pattern: it was one query per secret. The UI endpoint keeps its cap.

**Tested by.** `rotationSnapshotIncludesFullHistoryBeyond100Versions` seeds 130 versions, checks the
snapshot has 130, checks the UI list still returns 100, and completes a real rotation.

**What's left.** Rotation payload size grows with history (the body limit is 8 MB). A version-retention policy
(keep the last N or N days) would bound it. That's a product decision, so it was **not** added.

---

## 3. Removed members kept access through service tokens

**The flaw.** A service token carries its own wrapped copy of the environment key. Removing a member,
revoking their grant, demoting them to viewer, or deleting their account never touched tokens they had
created. `service_tokens.created_by` doesn't even have a foreign key. Only a full rotation (flagged, never
forced) revoked tokens.

**The attack.** A developer creates a CI token for `production`, gets offboarded, and keeps running
`kv export` from home indefinitely.

**The concept: credentials derived from a person's access must follow that person's lifecycle.** This is
OWASP's *broken access control* (A01), specifically "authorization checked at issue time but not at use time".

**Mitigation options.**

1. **Revoke on every lifecycle event** (remove, demote, grant revoked, account deleted). This is explicit and
   visible in the UI, but every path must remember to do it.
2. **Check at use time**: when a token authenticates, require its creator to *still* be a member with
   DEVELOPER+ and the environment grant. This is robust against forgotten paths, but a dead token looks active
   in the list.
3. **Machine identities not owned by people** (GitHub Actions OIDC, workload identity). This is the ideal, and
   it's how Vault/Infisical/cloud providers do it at scale, but it's a feature, not a fix.

**What we did.** Both 1 and 2, which is defence in depth:

- `ProjectService.revokeTokensCreatedBy()` is called from `removeMember`, `revokeGrant`, and `changeRole`
  (demotion below DEVELOPER, who can't create tokens).
- `AccountController.deleteAccount` revokes all of the user's tokens.
- `ServiceTokenService.authenticate` now requires the creator's current membership (DEVELOPER+) and grant.

**Trade-off to know.** CI pipelines using a departed person's token **will break**. That's intended:
issue team tokens from a current admin. The audit log records `tokensRevoked` counts.

**Tested by.** `removedOrDemotedMembersLoseTokenAccess` covers removal, demotion, and a grant deleted directly in
SQL, which proves the use-time check works on its own.

**What's left.** Long term, consider OIDC federation for CI (no long-lived secret at all).

---

## 4. TOTP brute force from many IPs, and account-lockout DoS

**The flaws.**

- *TOTP:* a correct password called `limiter.reset(LOGIN_ACCOUNT)`, and MFA guesses were limited only per IP
  (6 per 5 minutes) and per challenge (5). Someone holding the password (phished, reused) could loop
  "password, then 5 guesses, then password again" from many IPs, with no ceiling on the account.
- *Lockout DoS:* the per-account login bucket was keyed by email alone. Anyone could send 8 wrong passwords
  and lock the real user out for 15 minutes, repeatedly. Re-authentication for sensitive actions used that
  same bucket, so the attacker could also block a signed-in user's settings changes.

**The concept.** Rate limits need the right **key**. Ask "who is the attacker, and who is the victim?":

- Guessing a *second factor* is an attack on the **account**, so the limit must follow the account and must
  not be reset by the first factor.
- A lockout keyed only by account lets *anyone* deny service to the victim. OWASP's guidance is to prefer
  throttling over hard lockout, and to scope strict limits so a stranger can't trigger them for you.

**The maths.** 6-digit TOTP with ±1 step tolerance gives about 3 valid codes in 10⁶. At 10 guesses per 15
minutes per account, that's about 3×10⁻⁵ per window, roughly one success expected per 9 years of
continuous attack. Before the fix it was unbounded with enough IPs.

**What we did** (`RateLimiter`, `AuthService`):

| Policy | Key | Limit | Reset |
|---|---|---|---|
| `LOGIN_ACCOUNT` | email + client IP | 8 / 15 min | on successful password from that IP |
| `LOGIN_ACCOUNT_GLOBAL` *(new)* | email | 50 / 15 min | never; it caps distributed guessing |
| `MFA_ACCOUNT` *(new)* | user id | 10 / 15 min | **only** on successful MFA |
| `REAUTH` *(new)* | signed-in user id | 8 / 15 min | n/a; attackers can't spend it |

**Tested by.** The new `RateLimitIntegrationTest` (rate limiting switched on):
`totpGuessingFromManyIpsHitsThePerAccountCeiling` uses a fresh IP every round and gets 429 within 12
rounds. `failedLoginsFromOneIpDoNotLockOutTheOwnerElsewhere` blocks the attacker's IP while the owner logs
in from another.

**What's left.**

- A determined attacker with 50+ IPs can still lock the global bucket. Next steps, in order of value:
  **WebAuthn as a second factor** (phishing-resistant, not guessable), a CAPTCHA/proof-of-work after N
  failures, and "device cookies" (OWASP) so known devices skip the global bucket.
- The limiter is in-memory, see #10 (multi-instance).

---

## 5. Client IP spoofable through `X-Forwarded-For`

**The flaw.** On Render, `FORWARD_HEADERS_STRATEGY=framework` enabled Spring's `ForwardedHeaderFilter`,
which takes the **leftmost** `X-Forwarded-For` entry as the client IP. Render's proxy **appends** to a
client-supplied header instead of replacing it (confirmed by community reports and a demo repo). So
`curl -H 'X-Forwarded-For: 1.2.3.4'` made the app believe the client was `1.2.3.4`. Every per-IP limit
(login, MFA, share-link opening) could be bypassed with a new fake IP per request, which made #4 much worse.
The IP is also what the audit log and session list record.

**The concept.** `X-Forwarded-For` is a list where **each hop appends**. Only entries added by proxies
*you* control are trustworthy, and those are at the **right-hand** end. The correct algorithm walks
right to left, skips addresses of your own trusted proxies, and the first address that is *not* yours
is the client.

**Mitigation options.**

| Option | Notes |
|---|---|
| `native` strategy: Tomcat `RemoteIpValve` | Right-to-left walk; only honours the header when the TCP peer is a trusted proxy (private ranges by default). **Chosen.** |
| Read a header the edge *overwrites* (`True-Client-IP` / `CF-Connecting-IP` on Render's Cloudflare) | Single value, unforgeable on Render, but platform-specific |
| Count N hops from the right | Fragile when the topology changes |

**What we did.** `render.yaml`, `deploy/install.sh` (including migrating existing `.env` files on upgrade),
`.env.example`, `application.yml` and `ARCHITECTURE.md` now use `native` and warn never to use `framework`.
Caddy (self-host) already strips client-sent forwarding headers unless `trusted_proxies` is set, so the
self-hosted path was safe. `native` keeps it safe.

**Verify after deploying (important).** We could not test Render's proxy from here.

1. Sign in, open *Account → Sessions*, and check the IP is your real public IP.
2. Run `curl -s -X POST https://<app>/api/auth/prelogin -H 'X-Forwarded-For: 1.2.3.4' -H 'Content-Type: application/json' -d '{"email":"x@example.com"}'` and confirm `1.2.3.4` doesn't show up in logs or limits.
3. If the IP shown is a Render-internal or Cloudflare address, Render's proxy connects from outside the
   default trusted ranges. Set `SERVER_TOMCAT_REMOTEIP_INTERNALPROXIES` (a Java regex), or set
   `SERVER_TOMCAT_REMOTEIP_REMOTEIPHEADER=true-client-ip`, which Render overwrites.

---

## 6. Webhook SSRF: DNS rebinding and IPv6 tunnels

**The flaw.** `validateUrl` resolved the hostname to check it was public, then `java.net.http.HttpClient`
resolved it **again** to connect.

**The attack.** An admin, or an attacker who phished one, registers `https://rebind.attacker.example/`. The
attacker's DNS server answers `93.184.216.34` (public, passes the check) with TTL 0, then answers
`127.0.0.1` or `169.254.169.254` for the connect. KeyVault POSTs to its own internal network. The
delivery log shows the response status, which is enough to map internal services. IPv6 forms that
embed IPv4 (`64:ff9b::7f00:1` NAT64, `2002::/16` 6to4, Teredo) also got past the IPv4-only checks.

**The concept: SSRF and TOCTOU on DNS.** OWASP's SSRF cheat sheet: validate **every** resolved address,
and make sure the client connects to the **same** validated address. "Check, then let the library
resolve again" is not safe.

**Mitigation options.**

| Option | Notes |
|---|---|
| Resolve once, validate, connect to that IP | Needs a client that accepts a custom DNS resolver. **Chosen** (Apache HttpClient 5 `DnsResolver`) |
| Egress proxy (e.g. Smokescreen, Squid with ACLs) | Best at scale: one place enforces policy for all outbound traffic. Needs infrastructure |
| Network-level block (no route from the app to metadata or internal ranges) | Strongest. Do it too if you run on a cloud VM (IMDSv2, firewall) |
| JDK global `InetAddressResolverProvider` | Affects *all* lookups, including the database host. Too blunt |

**What we did** (`WebhookService`):

- Webhooks are now sent with **Apache HttpClient 5**, using `PublicOnlyDnsResolver` as the connection
  manager's resolver. The addresses it vets are the addresses the socket connects to. If **any** address
  in an answer is internal, the whole answer is refused, so a mixed answer can't steer the client.
- Redirects disabled, automatic retries disabled, cookies disabled, no system proxy, connect timeout 5 s,
  socket and response timeout 10 s, and the response body is discarded.
- `isInternal` now also blocks NAT64 (`64:ff9b::/96`, `/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`),
  and IPv4-compatible/mapped `::/96`.

**Tested by.** `UnitTests.webhookResolverRejectsRebindingAnswers` (public first, loopback second; and a mixed
answer), and `ipv6TunnelsToIpv4AreInternal`. The existing end-to-end webhook tests still pass on the new client.

**What's left.** On a cloud VM, also enforce at the network layer: IMDSv2 / hop limit 1, and egress
firewall rules. Code-level checks are one layer.

---

## 7. Body-size limit bypassed by chunked uploads

**The flaw.** The 8 MB limit checked only `Content-Length`. With `Transfer-Encoding: chunked` there is no
length (`-1`), so the filter let it through, including on unauthenticated endpoints like `/api/auth/register`.

**The concept.** Never trust what a request *claims* about itself. Enforce limits on what is **actually
read**. This is a classic resource-exhaustion (CWE-400) pattern.

**What we did.**

- `web/RequestSizeLimitFilter` rejects a declared oversize `Content-Length` immediately (413), **and**
  wraps every request in a counting `ServletInputStream`/`Reader` that throws `PayloadTooLargeException`
  the moment the cap is crossed. `GlobalExceptionHandler` maps that to a clean `413 payload_too_large`.
- `deploy/Caddyfile` adds `request_body { max_size 8MB }`, so oversized bodies are stopped one hop
  earlier, before they reach the JVM.

**Tested by.** `UnitTests.bodyLimitAppliesToChunkedRequestsWithoutContentLength` (no length plus a 4 KB body
against a 1 KB cap, then a declared oversize, then a small body that passes).

---

## 8. Any signed-in user could check whether an email has an account

**The flaw.** `/api/users/lookup` returned 200 or 404 per email (60/min). That undid the careful anti-enumeration
in `prelogin`, which returns a fake salt for unknown emails.

**The concept.** *User enumeration* helps phishing and credential stuffing. The difficulty: in an
end-to-end-encrypted app, inviting someone **requires** their public key, so some lookup must exist.

**Mitigation options.**

1. **Invite, accept, confirm** (what Bitwarden does). The admin invites an email; the server sends a
   link without revealing whether an account exists; the invitee accepts; the admin then confirms by comparing
   fingerprints and seals the key. This is ideal, but a sizable feature (needs email delivery and a pending-member state).
2. **Restrict and observe** the existing lookup. Cheap, and it reduces both scale and stealth.

**What we did (option 2).** `ProjectController.lookup` now requires the caller to be ADMIN or OWNER in at
least one project (only admins can add members anyway), the limit dropped to **20 per hour** per user and per IP,
and every lookup is written to the caller's audit chain (`user.lookup`).

**Tested by.** `userLookupRequiresAdminSomewhere`.

**What's left.** Anyone can create a project and become an admin, so on an instance with **open registration**
this only slows enumeration. On private instances (`KEYVAULT_REGISTRATION_ENABLED=false`, recommended) it's
effective. Build option 1 if the app goes multi-tenant.

---

## 9. Audit chain could be rewritten by someone with database access

**The flaw.** Each event's hash covers the previous hash, so editing one event breaks the chain. But the
chain and its head live in the same database, so a DBA (or a SQL-injection attacker) could edit an event
**and recompute every later hash and the head**. Deleting the newest events and moving the head back was
even simpler, and both passed verification.

**The concept.** A hash chain is **tamper-evident only against people who can't recompute it**.
To exclude the database operator, bind the chain to something they don't control: a secret key, or
an external, append-only record.

**Mitigation options** (strongest last):

| Option | Protects against | Cost |
|---|---|---|
| HMAC the head with a key **not in the DB** | DB-only attacker (dump, SQLi, rogue DBA) | Tiny. **Chosen** |
| Periodically copy head + count to WORM storage (S3 Object Lock, append-only bucket) | Rollback to an older signed head; attacker who also has the server key | Infrastructure |
| RFC 3161 timestamp authority or a transparency log (Sigstore Rekor) on the head | Backdating; gives third-party-verifiable proof | External dependency |

**What we did.** Migration `V5__audit_head_mac.sql` adds `audit_chain_heads.head_mac =
HMAC(KEYVAULT_SERVER_KEY, "audit-head|chain|index|hash")`, written on every append. `verify()` recomputes
the chain from the events and checks the MAC against the **recomputed** index and hash. Any consistent
rewrite or truncation changes those, and the attacker can't produce the matching MAC.
`VerifyResult.signed` is new. Chains created before this change are reported as unsigned (the UI shows
an "unsigned head" badge) until their next event re-signs them.

**Tested by.** `auditHeadMacDetectsConsistentRewriteByDatabaseAdmin` deletes the newest event and moves
the head back consistently, which the old verifier accepted, and the new one reports `valid: false`.

**What's left.**

- *Rollback*: an attacker with only the DB could restore an **old, validly signed** head plus a
  correspondingly truncated chain. Copying `headHash` and the event count off-box regularly (the UI
  already shows the head for this reason), or a scheduled job to WORM or RFC 3161, closes it.
- An attacker who has **both** the DB and `KEYVAULT_SERVER_KEY` can still rewrite. That's what external
  anchoring is for.
- Rotating `KEYVAULT_SERVER_KEY` now also invalidates audit MACs (on top of breaking TOTP). Don't rotate
  it casually.

---

## 10. Smaller items

**Retention (fixed).** `webhook_deliveries` grew forever. The housekeeping job now deletes finished
deliveries older than 30 days; pending ones are never touched. `audit_events` are **deliberately** kept forever,
because it's an audit log. `secret_versions` retention is a product decision, see #2.

**CLI `--token` leaks (fixed).** Arguments are readable by every local user (`ps`, `/proc/<pid>/cmdline`)
and end up in shell history and CI logs. `kv` now warns when `--token` is used, and supports
`KEYVAULT_TOKEN_FILE` (fits Docker/Kubernetes secrets mounted as files).

**Service tokens that never expire (already mitigated).** The UI defaults to 90 days, and "never" is an explicit
opt-in. With #3, a token also dies with its creator's access.

**Four-eyes review bypassable by admins (not changed, design decision).** Protected environments force
*developers* through change requests, but admins can still write directly. True separation of duties
would require review for everyone, with a logged "break-glass" override. That changes the workflow for
admins, so it was left for you to decide. The direct writes are in the audit log.

**In-memory state means one instance only (documented, not changed).** MFA challenges, recovery tickets and
rate-limit buckets live in Caffeine. On two instances, limits would be per instance and challenges could
miss. When scaling: Bucket4j's PostgreSQL or Redis backend for limits, and a small table for challenges.
The call sites don't need to change.

**Prelogin and non-default KDF (no change needed).** Unknown emails get a fake salt and the default KDF.
All accounts are created and re-keyed with the default today, so the responses are indistinguishable.
If `DEFAULT_KDF` is ever raised, existing users would differ. At that point, migrate users on next
login or derive fake parameters per email.

**JavaScript delivery trust (inherent, documented).** In any browser-based end-to-end-encrypted app the server
ships the code that holds the keys, so a compromised server could ship a key-stealing bundle. Bitwarden and
1Password web vaults share this limit. Mitigations: use the `kv` CLI or a signed desktop app or browser
extension for high-value environments; keep strict CSP (already in place); consider publishing
build hashes so users can verify the served bundle (Meta's "Code Verify" pattern).

---

## 11. A hacked server could plant its own environment key

**The flaw.** Environment keys were shared as anonymous sealed boxes (`kv1s.`). Sealing needs only the
recipient's **public** key, so opening a box proves it was meant for you, not who made it.

**The attack.** A compromised server generates its own environment key, seals it to your public key, and
returns it in place of the real one. Your browser opens it without complaint, and everything you save from
then on is encrypted under a key the server knows. No cryptography is broken, yet zero knowledge is gone.

**The concept.** *Encryption is not authentication.* "Only I can read this" and "this came from Alice" are
separate guarantees, and a key-sharing scheme needs both.

**Mitigation options.**

| Option | Notes |
|---|---|
| Mix the sender's private key into the sealed box (as in libsodium `crypto_box` or Noise) | Works with the X25519 keys users already have. **Chosen** |
| Sign each grant with Ed25519 | Also gives third-party proof, but every existing user would need a second key pair |

**What we did.** New grants (`kv2s.`, `sealFrom` / `openSealedFrom` in `packages/crypto/src/primitives.ts`)
derive the key from two exchanges: an ephemeral one and the sender's own. They are also bound to the project,
environment and key version. The web app only uses a key sent by you or by someone you verified (#13). For
anything else, `KeyTrust.tsx` replaces the project page until you confirm the sender.

**Tested by.** `refuses an environment key planted by the server` (crypto), and `an environment key planted by the
server is not used` (browser test that rewrites the API responses).

**What's left.** Grants made before this change can't prove their sender, so each member confirms them once per
project. That step relies on the user's judgement. Someone who steals *your* private key can also forge
grants addressed to you, but they could already read everything shared with you.

---

## 12. A hacked server could serve an old secret value

**The flaw.** A secret's ciphertext was bound to its project, environment, id and field, but not its version.

**The attack.** You rotate a leaked API key. The server keeps returning the old ciphertext, labelled as the
current version. It decrypts cleanly, and you keep using the leaked key.

**The concept: replay / rollback.** Authenticated encryption proves data is *genuine*, not that it's
*current*. Freshness needs a version inside the authenticated data **and** a reader who remembers the last one.

**What we did.** Both halves:

- `kv2.` ciphertext includes the version in its associated data, so an old value relabelled as new fails to decrypt.
- `apps/web/src/lib/freshness.ts` remembers the highest version seen in this browser (ids and counters only).
  An older one is hidden with a warning. After a genuine database restore, the user can accept it.
- Rollback changed as a result: the server can no longer copy old ciphertext forward, so the browser
  re-encrypts the old value as the new version. Key rotation refuses to re-encrypt a rolled-back secret.

**Tested by.** `binds ciphertext to its version` (crypto) and `an old secret value replayed by the server is refused`
(browser), which covers replay, relabelling and the restore path.

**What's left.** A new browser and the CLI have no memory, so they can still be shown an old value with its
old version number. A server can also leave secrets out. Closing this needs a record outside the server.
Secrets written before this change get the binding when next saved or when the environment key is rotated.

---

## 13. Teammates' keys were only checked when they were added

**The flaw.** The app asked you to compare a teammate's fingerprint when adding them, then forgot the answer.
Later grants and key rotations used whatever public key the server returned.

**The attack.** You verify Bob in January. In March the server swaps his public key for its own. The next time
you rotate a key, your browser seals the new one to the attacker.

**The concept: key pinning.** SSH's `known_hosts` works the same way: verify once, remember, and refuse if it changes.

**What we did.** Verified keys go into a keyring encrypted under your account key (`V6__keyring.sql`), so the
server can store it but can't add to it. Grants and rotations check it first. A changed key is always
refused, with no "accept anyway" button, because a KeyVault user's key never changes.
Since 3.0 there is one exception: the upgrade to a post-quantum key. It keeps the old key as its first part, so it is
recognised as an upgrade, and it still has to be verified again.

**Tested by.** `keyring round-trips and cannot be forged` (crypto), `a member whose key changes after verification
cannot be given access` (browser), and `confirmingOwnGrantAndKeyring` (API).

**What's left.** The server can withhold the keyring or return an older copy. You are then asked to verify
again, which is a nuisance and a warning sign, but nothing is trusted silently.

---

## 14. `.env` import swallowed lines after a quoted value with a comment

**The flaw.** In `API_KEY="abc" # production`, the parser didn't accept a comment after the closing quote. It kept
looking for the end of the value and took the following lines with it.

**Why it matters.** Imported secrets went missing or merged into one, and it might only show up at deploy time.

**What we did.** `readQuoted` in `packages/crypto/src/vault.ts` accepts a closing quote followed by spaces or a
comment. A stray or unclosed quote now stays on its own line and can't affect the next ones.

**Tested by.** `a comment after a quoted value does not swallow the following lines` and `an unclosed or stray quote
stays on its own line`.

---

## 15. `.env` export changed values containing backslashes

**The flaw.** The exporter and the parser disagreed on escaping. `C:\new\path` was exported and re-imported with
its `\n` turned into a line break.

**The concept.** A writer and its reader are one contract, so test them together: `parse(write(x)) == x`.

**What we did.** Such values are written in single quotes, where backslashes are literal. When double quotes are
needed, backslashes are escaped, and unknown escapes such as `\U` are kept as written.

**Tested by.** `round-trips awkward values unchanged`.

---

## Should you use Caddy?

You already do: `deploy/Caddyfile` with the `https` profile in `deploy/docker-compose.yml`. Keep it for self-hosting:

- **Automatic HTTPS** (Let's Encrypt and ZeroSSL, renewal, OCSP stapling) with no certbot cron.
- **Safe forwarding headers by default.** It doesn't trust client-sent `X-Forwarded-For` unless you
  configure `trusted_proxies`, which is exactly what #5 needs.
- **Small config.** HTTP/3 is on by default.

It also sets `request_body max_size 8MB` (fix #7) and removes the `Server` header.

**Don't** add Caddy to the Render deployment: Render already terminates TLS.

**Alternatives:** Traefik if you route many containers using Docker labels; Nginx if your team already runs
it (more manual TLS work); Cloudflare Tunnel if the host shouldn't expose ports 80/443 at all.

---

## Sources

- OWASP Server-Side Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- DNS-rebinding defence by pinning the resolved address (ADR example): https://docs.typo3.org/p/netresearch/nr-vault/0.7/en-us/Developer/Adr/ADR-026-DnsRebindingDefence.html
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- OWASP WSTG, Testing for Weak Lock Out Mechanism: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism
- OWASP, Slow Down Brute Force Attacks with Device Cookies: https://wiki.owasp.org/index.php/Slow_Down_Brute_Force_Attacks_with_Device_Cookies
- Render community report on `X-Forwarded-For` appending: https://community.render.com/t/accessing-client-ips-in-a-node-express-app/36282
- Header behaviour demo behind Render: https://github.com/johnbeynon/header-test
- Tomcat `RemoteIpValve` (right-to-left processing, internal and trusted proxies): https://tomcat.apache.org/tomcat-11.0-doc/api/org/apache/catalina/valves/RemoteIpValve.html
- Spring Boot `ForwardHeadersStrategy`: https://docs.spring.io/spring-boot/api/java/org/springframework/boot/autoconfigure/web/ServerProperties.ForwardHeadersStrategy.html
- Tamper-evident logs need external anchoring: https://dev.to/sahiee-dev/your-tamper-evident-log-can-still-be-backdated-heres-what-closes-that-5ddo
- Bitwarden invite, accept, confirm and fingerprint phrases: https://bitwarden.com/help/managing-users/ and https://bitwarden.com/help/fingerprint-phrase/
