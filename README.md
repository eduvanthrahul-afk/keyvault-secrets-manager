<div align="center">

# KeyVault

**Zero-knowledge secrets management for teams, with source code you can check.**
Your server stores ciphertext. Nothing else.

[![CI](https://github.com/eduvanthrahul-afk/keyvault-secrets-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/eduvanthrahul-afk/keyvault-secrets-manager/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-ED8B00?logo=openjdk&logoColor=white)
![Spring Boot 4](https://img.shields.io/badge/Spring_Boot-4-6DB33F?logo=springboot&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
[![License: free trial, then paid](https://img.shields.io/badge/License-free_trial%2C_then_paid-blue.svg)](COMMERCIAL.md)

![KeyVault landing page: a secret encrypted in the browser, and what the server stores](docs/media/landing.png)

</div>

---

KeyVault stores your team's API keys and environment variables **encrypted in the browser and the CLI** before they leave your machine. Share them per environment, require reviews for production, inject them into CI without a `.env` file, and keep a tamper-evident record of every read, all without trusting the server or the database.

> A full dump of KeyVault's database yields ciphertext, wrapped keys and one-way verifiers. Nothing in it decrypts a secret.

## What sets it apart

- **A server that can't rewind.** `kv lock` records keyed digests of your secrets in `keyvault.lock`. Commit it, and `kv run --locked` refuses to start if the server serves an older secret or leaves one out.
- **Tripwires.** Leave a decoy access token in an old backup or a wiki page. Whoever tries it gets believable fake secrets, and you get an alert that says where it was planted.
- **Guardians.** Lost your password and your recovery key? Pick a few teammates in advance, and any two of three can help you back in over the phone. No single guardian can open your vault, and neither can the server.
- **A leak scanner that knows your secrets.** `kv scan --history` searches for the real values, also inside base64, hex, URL and JSON encoding. `kv hook install` checks every commit.
- **Sharing that is ready for quantum computers.** Environment keys are sealed with X25519 *and* ML-KEM-768, combined by the published [X-Wing](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-10) recipe. For your most sensitive environments, add a phrase that people pass on in person and the server never sees.
- **An access map.** See who can open what, and what changes when someone leaves.

## Screenshots

| Secrets: inline editing, references, bulk actions | Health check: catches mistakes on decrypted values |
|---|---|
| ![Secrets table](docs/media/secrets.png) | ![Health check](docs/media/health.png) |
| **Compare environments: what's missing where** | **Command palette (⌘K / Ctrl+K)** |
| ![Environment compare](docs/media/compare.png) | ![Command palette](docs/media/command-palette.png) |
| **Access map: who can open what** | **Offboarding: what changes when someone leaves** |
| ![Access map](docs/media/access-map.png) | ![Offboarding plan](docs/media/offboarding.png) |
| **Tripwires: a stolen decoy raises the alarm** | **Guardians: teammates who can help you back in** |
| ![Tripwires](docs/media/tripwires.png) | ![Choosing guardians](docs/media/guardians.png) |

## Features

**Security**
- **End-to-end encryption.** Names, values and notes are encrypted client-side with XChaCha20-Poly1305. Each value is bound to its project, environment, secret, field and version, so a malicious server can't move a production value into development, or pass off an old value as the current version, without decryption failing.
- **Cryptographic access control.** Every environment has its own key, sealed to each member's public key and authenticated by whoever shared it, so the server can't plant a key of its own. Roles decide what the server allows; keys decide what you can decrypt.
- **Zero-knowledge key rotation.** When someone leaves, an admin's browser re-encrypts every secret *and its whole history* under a fresh key, and the server swaps it in atomically.
- **Passkey unlock (WebAuthn PRF).** Unlock with Touch ID or Windows Hello. The key is derived inside your device.
- **Account security.** TOTP 2FA with replay protection and recovery codes, an Emergency Kit recovery key, revocable server-side sessions, and an auto-locking in-memory vault.
- **Tamper-evident audit log.** Every read and change is hash-chained; verify the whole history in one click.

**Team workflow**
- **Protected environments and change requests.** Developers propose; a *different* admin reviews a diff decrypted in their own browser and approves. Stale requests become conflicts instead of overwriting.
- **Secret references.** `DATABASE_URL=postgres://app@${DB_HOST}:${DB_PORT}/db`, resolved after decryption in both the browser and the CLI, with cycle detection.
- **Health check.** Flags live Stripe/AWS/GitHub keys outside production, test keys in production, credentials shared with production, placeholders, `localhost` in production and stale secrets. The checks run on decrypted values, which the server can't see.
- **Environment compare.** See which variables are missing in production *before* the deploy fails, and copy them across with one click (re-encrypted for the target environment).
- **Versions and rollback** with optimistic concurrency: concurrent edits are rejected, not lost.

**Developer experience**
- **`kv` CLI.** `kv run -- npm start` decrypts in memory and injects secrets into the process without writing anything to disk; `kv doctor` fails CI on critical findings.
- **Masked output.** `kv run --redact -- npm test` keeps secret values out of CI logs.
- **CI/CD access tokens.** Read-only, environment-scoped and expiring. The server stores only a hash and a wrapped key it can't open.
- **Signed webhooks.** Redeploy when secrets change, with HMAC signatures, retries with backoff and SSRF protection.
- **Slack notifications.** Paste a Slack incoming-webhook URL and the channel gets a readable message for every change, rotation and review request. Like every webhook, it carries metadata only, never a secret's name or value.
- **Fast UI.** Click-to-edit values, multi-select with shift-click, undo for deletes, paste a `.env` anywhere to import, keyboard shortcuts (`/` `n` `i` `r` `?`), dark and light themes.
- **One-time share links.** Burn-after-reading, with the key kept in the URL fragment (never sent to the server).

## How it works

```mermaid
flowchart LR
  P[Master password] -->|Argon2id| MK[Master key]
  MK -->|HKDF| AK[Auth key] -->|Argon2id again| S[(Server)]
  MK -->|HKDF| KEK[Key-encryption key] --> ACC[Account key]
  ACC --> PRIV[Identity: X25519 + X-Wing]
  ENV[Environment key] -->|sealed to each member| S
  ENV -->|XChaCha20-Poly1305 + AAD| CT[Secret ciphertext] --> S
  PRIV -. opens .-> ENV
```

| Layer | Primitive |
|---|---|
| Password stretching | Argon2id (64 MiB, t=3) in a Web Worker; the client refuses weak server-supplied parameters |
| Key derivation | HKDF-SHA256, with separate branches for login and encryption |
| Encryption | XChaCha20-Poly1305, AAD binds project, environment, secret, field and version |
| Sharing | X-Wing (X25519 + ML-KEM-768) with X25519 sender authentication and an optional offline phrase, plus remembered identicons and fingerprints for out-of-band verification |
| Unlock | WebAuthn PRF passkeys |
| Sessions | Opaque `__Host-` cookie, HttpOnly, Secure, SameSite=Strict; only its hash is stored |
| Libraries | `@noble/*` (same code in the browser and the CLI), `hash-wasm`. Earlier versions of the curves, ciphers and hashes packages were audited independently; `@noble/post-quantum` has not |

Read the full threat model, including the honest limitations, in **[docs/SECURITY.md](docs/SECURITY.md)**. Every flaw found so far, with the attack, the fix and what's left, is in **[docs/FIXES.md](docs/FIXES.md)**. KeyVault has not had an independent security audit, so reviews are welcome.

## Tech stack

| | |
|---|---|
| **Backend** | Java 21+, Spring Boot 4, Spring Security, PostgreSQL 18, Flyway, JdbcClient (explicit SQL), Bucket4j, Caffeine, Micrometer/Prometheus |
| **Frontend** | React 19, TypeScript 7, Vite 8, TanStack Query, Geist |
| **Crypto** | One shared TypeScript package used by both the web app and the CLI |
| **CLI** | Node.js, no runtime dependencies beyond the crypto package |
| **Testing** | Vitest, JUnit with embedded PostgreSQL, Playwright, k6 |
| **Ops** | Docker (one image serves the API and the UI), GitHub Actions, Prometheus and Grafana |

## Quick start

Requirements: **Java 21+** and **Node 22.12+** (24 LTS recommended). PostgreSQL is optional locally: the dev server starts an embedded instance.

```bash
git clone https://github.com/eduvanthrahul-afk/keyvault-secrets-manager.git
cd keyvault-secrets-manager
npm install
npm run build:web      # builds the UI into the server's static folder
npm run dev:server     # API + UI on http://localhost:8080 with embedded PostgreSQL
```

For hot-reloading UI work, also run `npm run dev:web` and open http://localhost:5173.

### CLI

```bash
npm run build:cli && npm install -g ./apps/cli
export KEYVAULT_URL=http://localhost:8080
export KEYVAULT_TOKEN=kvs_…            # Project → Access tokens

kv run -- npm start                    # inject secrets into a process
kv export --format dotenv              # or json / shell
kv get DATABASE_URL
kv doctor                              # exit code 2 on critical findings
kv lock                                # write keyvault.lock, then commit it
kv run --locked -- npm start           # refuse old or missing secrets
kv scan --history                      # find your real secrets in git
```

## Self-host in one command

On any Linux server or Mac with Docker:

```bash
curl -fsSL https://github.com/eduvanthrahul-afk/keyvault-secrets-manager/releases/latest/download/install.sh | bash
```

The installer asks for your domain, generates the database password and server key, and starts KeyVault, PostgreSQL and [Caddy](https://caddyserver.com) (automatic HTTPS from Let's Encrypt). Point the domain's DNS at the server and open ports 80 and 443 first. Answer `localhost` to try it on your own machine at http://localhost:8080.

- **Non-interactive:** `curl -fsSL …/install.sh | KEYVAULT_DOMAIN=vault.example.com bash`
- **Upgrade:** run the same command again. Your `.env` (and keys) are kept.
- **Backups:** a `backup` container dumps the database daily into `~/keyvault/backups` (7 daily, 4 weekly, 6 monthly kept). Copy that folder and `~/keyvault/.env` off the server. Restore: `gunzip -c backups/last/keyvault-latest.sql.gz | docker compose exec -T db psql -U keyvault keyvault`
- **Sizing:** the defaults fit one 2 vCPU / 4 GB server, which comfortably handles 1–2k active users. On a bigger machine raise `APP_MEM`, `DB_MEM` and `PG_SHARED_BUFFERS` in `.env`. See [docs/SCALING.md](docs/SCALING.md).
- **Docker image only:** `ghcr.io/eduvanthrahul-afk/keyvault-secrets-manager:latest` (amd64 and arm64)

**Upgrading from 2.x to 3.0:** update the `kv` CLI everywhere first, then the server. Each account gets its post-quantum key the next time its owner signs in with the master password, and teammates are asked to verify the new fingerprint. Then rotate every environment key once, because copies recorded earlier are protected by X25519 alone.

**Upgrading from 2.0:** update the `kv` CLI everywhere (including CI) before the server, because 2.0 can't read secrets saved by newer versions. Each member then confirms their existing access once per project. Rotating every environment key once moves old data to the new format; that revokes its access tokens, so issue new ones.

**CLI:** `npm install -g https://github.com/eduvanthrahul-afk/keyvault-secrets-manager/releases/latest/download/keyvault-cli.tgz`

## Deploy from source

One container serves both the API and the UI (same origin, so no CORS). You need PostgreSQL and HTTPS.

```bash
cp .env.example .env    # set DATABASE_PASSWORD and KEYVAULT_SERVER_KEY (openssl rand -base64 32)
docker compose up -d
docker compose --profile monitoring up -d   # optional Prometheus + Grafana dashboard
```

It runs on free tiers: a Docker web service (Render, Koyeb) plus free PostgreSQL (Neon, Supabase). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#deployment).

**Releasing:** pushing a tag such as `v3.0.0` runs [`release.yml`](.github/workflows/release.yml), which publishes the Docker image to GHCR and a GitHub Release containing `install.sh`, the compose bundle and the CLI.

## Testing

| Suite | What it covers | Command |
|---|---|---|
| Crypto (111) | Round trips, tampering, ciphertext substitution, KDF downgrade, public-key substitution, post-quantum sharing, guardian shares, decoys, leak scanning | `npm test` |
| CLI (34) | Local decryption, lockfile, leak scan, git hook, output redaction, safe process spawning on Windows | `npm test` |
| API (63) | Real PostgreSQL: auth, CSRF, RBAC, versioning, rotation, audit-chain tampering, change requests, signed webhooks, SSRF, tripwires, guardians | `cd apps/server && ./mvnw verify` |
| End-to-end (20 checks) | Two users, sharing, the CLI binary, rotation, token revocation | `npm run e2e` |
| Browser (26) | Full UI flows, a server that replays old secrets or plants its own keys, guardian recovery, a stolen decoy, upgrading an old account, passkeys via a virtual authenticator, phone layout, no CSP violations | `npm run test:ui` |

**Performance** (`npm run load:bench`, 32 connections, 60 secrets per response, single laptop):

| Scenario | Throughput | p95 |
|---|---|---|
| CI token fetch | 621 req/s | 68 ms |
| Developer list | 646 req/s | 60 ms |

The first load test managed 20 req/s with a 1.9 s p95. Profiling found that audit-log appends serialised every read in a project; reads are now batched per chain while writes stay transactional. Details in [ARCHITECTURE.md](docs/ARCHITECTURE.md#audit-write-path).

## Project structure

```
packages/crypto   Shared crypto: the security core (browser + CLI)
apps/server       Spring Boot API, Flyway migrations, integration tests
apps/web          React UI
apps/cli          kv command-line tool
tests/ui          Playwright browser tests
scripts/          End-to-end script and load tests (k6 + Node bench)
monitoring/       Prometheus config and Grafana dashboard
docs/             Security model, architecture, media
```

## License

Free to try for less than 32 days in a row, under the [PolyForm Free Trial License](LICENSE). After that, using KeyVault or anything built on it needs a [paid licence](COMMERCIAL.md). Distributing copies is not allowed without one.
