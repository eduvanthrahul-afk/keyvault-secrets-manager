# CI hardening and production readiness for 1–2k active users

This document explains what changed in the `ci-and-scaling` branch, **why** each change was made, and the trade-offs behind it. It is written so I can walk an interviewer through the reasoning, not just the diff.

> **Update (December 2026):** later dependency upgrades (PR #16) moved the stack to Spring Boot 4 and Postgres 18. The Postgres 16 backup image and the Tomcat 10.1 override described below were replaced: backups now use `postgres-backup-local:18`, and Spring Boot 4 manages Tomcat 11 itself.

**Goal:** deploy KeyVault (a zero-knowledge secrets manager: Spring Boot 3 on Java 21, PostgreSQL, React and a Node CLI) for 1–2k active users. The CI pipeline should make sure that what ships is tested, scanned and actually boots.

**Headline decision:** stay on **one server** (2 vCPU / 4 GB, app and Postgres on the same host) instead of reaching for Kubernetes or several instances. At this scale, the problems are bad defaults and missing operations basics, not raw capacity. Fixing those is cheaper, simpler and more reliable than spreading the app across machines.

---

## 1. Capacity: does one server really handle 2k users?

A rough estimate of the load:

| Assumption | Value |
|---|---|
| Active users | 2,000 |
| Online at the peak hour (25%) | ~500 |
| Requests per online user | ~1 every 10 s (page loads, secret lists) |
| **Peak user traffic** | **~50 req/s** |
| CI/CD pipelines fetching secrets with service tokens | bursty, tens of req/s |

The repo's k6 load test (`scripts/load/k6.js`) already drives **200 req/s** (150 token fetches plus 50 secret lists) with p95 targets of 150–200 ms. That is roughly 4× the expected peak. Each request is one or two indexed lookups (the session lookup uses the `UNIQUE token_hash` index), so CPU and the database are not the limit.

**The real risks were three bad defaults** (§2.1–2.3) **and missing operations basics** (§2.4–2.5).

---

## 2. Scaling and production changes

### 2.1 Database connection pool: 5 → 20

**File:** `apps/server/src/main/resources/application.yml`

**Problem.** The server runs on **virtual threads** (`spring.threads.virtual.enabled: true`), so it accepts hundreds of requests at once. Every authenticated request needs a DB connection, because the session check is a SQL query. With Hikari's pool at **5**, request 6 waits for a connection. The pool, not the CPU, became the throughput ceiling and the cause of latency spikes.

**Change.** `maximum-pool-size: 20` (env `DATABASE_POOL_SIZE`), `minimum-idle: 5`, `connection-timeout: 5000`. That way a stuck pool fails fast with an error instead of hanging requests for the default 30 s.

**Why 20 and not 200.** By Little's law, connections in use = throughput × time per query. At 200 req/s × ~5 ms ≈ 1 connection on average, so 20 gives a lot of headroom for bursts and slower queries. Going much higher hurts: Postgres runs one process per connection, and too many active connections cause contention, not speed. 20 is also well below Postgres's `max_connections=100`, which leaves room for the backup job and admin sessions.

> **Interview point:** with virtual threads, the connection pool becomes your concurrency limit. Thread pools used to cap concurrency; now the bounded resources (DB connections, CPU-heavy work) must be capped explicitly.

### 2.2 Cap concurrent Argon2id hashes

**Files:** new `common/BoundedPasswordHasher.java`, wired into `auth/AuthService.java`, plus 2 unit tests in `UnitTests.java`.

**Problem.** Login runs **Argon2id with 12 MiB of memory and 3 passes** (the OWASP baseline). That cost is deliberate, because it makes password cracking expensive. But it also means a 9 a.m. login spike of 200 people needs about **2.4 GB of RAM and every core at once**. Virtual threads don't stop this; they make it more likely, because nothing queues the requests. The likely result is an out-of-memory crash (the JVM is set to `ExitOnOutOfMemoryError`), which logs **everyone** out, not just the people logging in.

**Change.** A decorator around Spring Security's `PasswordEncoder` with a **fair `Semaphore`** of `2 × CPU cores` permits:
- Extra login attempts **queue** (cheap on virtual threads) for up to 10 s.
- If they still can't get a permit, the server returns **HTTP 429 with `Retry-After`**, using the existing `RateLimitedException`. That is a clean, retryable error instead of a crash.
- Peak hashing memory becomes bounded: 4 permits × 12 MiB = **48 MiB on 2 vCPU**, no matter how many logins arrive.
- Throughput stays high. One hash takes ~30–80 ms on a core, so 2 cores clear ~25–60 logins/s, and a 200-login burst drains in a few seconds.

**Why a decorator.** It doesn't touch the hashing logic or the timing-equalisation path (`dummyHash` for unknown emails still takes the same route). It's easy to unit-test, and it reuses the existing 429 handling.

**Trade-offs.** The semaphore is per process, which is fine for one instance. A fair semaphore costs slightly more than an unfair one, but it prevents unlucky users from being starved during a spike.

### 2.3 Per-IP login rate limit: 20 → 200 per 5 minutes

**File:** `common/RateLimiter.java`

**Problem.** If the 1–2k users work at one company, many of them share **one public IP** (office NAT or VPN). At 20 attempts per 5 minutes per IP, the 21st colleague logging in on a Monday morning was locked out. That's a self-inflicted outage.

**Change.** Raised `LOGIN_IP` to 200 per 5 minutes. **This does not weaken brute-force protection**, because protection is layered:
- `LOGIN_ACCOUNT`: 8 attempts per 15 min **per account**. This is what actually stops password guessing.
- Client-side Argon2id, then server-side Argon2id, so every guess is expensive.
- The per-IP limit is now about stopping one host from spraying many accounts, not about guessing.

> **Interview point:** pick the rate-limit key by what you're defending against. Key by IP for volume abuse, by account for credential guessing, and expect NAT to lump many users together.

### 2.4 Automated, rotated database backups

**Files:** `deploy/docker-compose.yml` (new `backup` service), `deploy/install.sh`, `README.md`

**Problem.** Backups were a manual `pg_dump` command in the README. For a secrets manager, losing the database means every team loses every secret. That's the worst possible failure, worse than downtime.

**Change.** A `postgres-backup-local` container (matching Postgres 16) runs `pg_dump` **daily** into `~/keyvault/backups`. It keeps 7 daily, 4 weekly and 6 monthly copies. The installer creates the folder owned by uid 999 with `chmod 700`. The README documents a one-line restore.

**Still needed by whoever operates it:** copy `backups/` **off the server** (S3, B2, rsync), because a backup on the same disk doesn't survive losing that disk. Also keep `.env`: `KEYVAULT_SERVER_KEY` encrypts 2FA seeds. And **test a restore once**: a backup you've never restored is only a hope.

**Why no point-in-time recovery (WAL archiving) yet.** Daily dumps can lose up to 24 h of changes. Secrets change rarely and users still have their working values, so that loss is acceptable at this stage. PITR (for example pgBackRest) is the next step if that window becomes too large.

### 2.5 Container resource limits, log rotation, Postgres tuning

**File:** `deploy/docker-compose.yml`

| Change | Why |
|---|---|
| `mem_limit` on app (1.5 GB), db (1.5 GB), backup (256 MB) | The JVM's `MaxRAMPercentage=75` only means something with a real limit. Without one, the JVM sizes itself from the *host's* RAM and can push Postgres into the kernel's OOM killer. Limits make memory use predictable and add up to a 4 GB budget. |
| Log rotation (`json-file`, 10 MB × 5) on every service | Docker's default log driver grows **without limit**. A full disk takes Postgres down, a common real-world outage. |
| `shared_buffers=512MB` (default 128 MB), `effective_cache_size=1GB`, `work_mem=16MB` | Postgres defaults assume a tiny machine. About 25% of the DB container's memory goes to `shared_buffers` (standard guidance). `work_mem` is per sort/hash operation, so it stays modest: 20 connections × 16 MB fits the budget. |
| `log_min_duration_statement=500` | Logs any query slower than 500 ms. This is the cheapest way to find the query that needs an index *before* users complain. |
| `shm_size: 256m` | Docker's default 64 MB `/dev/shm` can break Postgres parallel queries. |

Every value can be overridden in `.env` (`APP_MEM`, `DB_MEM`, `PG_SHARED_BUFFERS`, `DATABASE_POOL_SIZE`) for bigger machines.

### 2.6 What I deliberately did *not* do

- **Multiple app instances or Kubernetes.** These aren't needed at 2k users, and they'd add real work: the rate limiter is in memory (Caffeine and Bucket4j), and the audit and webhook schedulers would run on every instance. To scale out later: move Bucket4j to its Postgres or Redis proxy manager (the call sites already allow this), add ShedLock or `SELECT … FOR UPDATE SKIP LOCKED` for scheduled jobs, and put a load balancer in front. Sessions are already in the database, so no sticky sessions are needed.
- **Caching session lookups.** That would save one indexed query per request, but revoking a session would then take up to the cache's lifetime to apply. For a secrets manager, **instant revocation is worth more** than a millisecond saved.

---

## 3. CI/CD changes

### Before

`ci.yml` ran typecheck, tests, the server build, e2e and Playwright, and a `docker build` that threw the image away. `release.yml` ran on any `v*` tag **without depending on CI**. There was no security scanning, no dependency updates, no timeouts, and actions were referenced by movable tags.

### 3.1 Releases are gated on the full CI suite

**Problem.** Pushing a tag published a Docker image and a GitHub Release, even if tests were failing on that commit.

**Change.** `ci.yml` now also supports `workflow_call`. `release.yml` calls it as its first job, and the image job has `needs: ci`. **Nothing is published unless every check passes on that exact commit.** I added a release `concurrency` group with `cancel-in-progress: false`, so two pushes of the same tag can't publish at the same time, and a half-finished publish is never cancelled.

### 3.2 Test the image that actually ships

**Problem.** CI tested the app via `mvn spring-boot:test-run` with embedded Postgres. The **Docker image** users run was only built, never started. A broken entrypoint, a missing static file, a read-only filesystem problem or a migration that fails on real Postgres 16 would all pass CI.

**Change.** The `docker` job now:
1. Builds with **Buildx and the GitHub Actions layer cache** (`cache-from/to: type=gha`), which is much faster when only app code changed.
2. **Smoke-tests the real image** next to a real `postgres:16-alpine`, configured like production (`--read-only`, tmpfs `/tmp`, rate limits on). It checks that health returns `UP` (so Flyway migrations ran), that `/` serves the web UI, and that `POST /api/auth/prelogin` answers through the CSRF guard.
3. **Scans the image with Trivy** and fails on **CRITICAL** CVEs **that have a fix** (`ignore-unfixed`). Failing on unfixable base-image CVEs would just teach everyone to ignore the check.

### 3.3 Security scanning, which matters more for a secrets manager

| Check | Where | Catches |
|---|---|---|
| **gitleaks** (full git history) | every push and PR | API keys or passwords committed by accident. The config (`.gitleaks.toml`) allowlists only the known fake fixtures in tests, so the scan stays strict everywhere else. Verified locally: 10 hits, all fixtures, and 0 after the allowlist. |
| **CodeQL** `security-extended` (Java and TypeScript) | PRs, `main`, weekly | Injection, unsafe deserialisation, XSS, path traversal, weak crypto use. The weekly run catches new queries against unchanged code. |
| **Dependency review** | PRs | Blocks PRs that *add* a dependency with a known high or critical vulnerability. |
| **Trivy** | every image build | OS and library CVEs in the shipped container. |

#### What the new scan found on its first run

On its very first run, the Trivy step **failed the build with 12 CRITICAL CVEs** in the shipped image. All were in libraries, none in the OS layer:

| Library | Was | Now | How |
|---|---|---|---|
| Tomcat (`tomcat-embed-core`) | 10.1.48 | **10.1.62** | Spring Boot 3.5.7 → 3.5.16, plus a `tomcat.version` override because even Boot 3.5.16's Tomcat had open CVEs |
| Spring Security Web | 6.5.6 | **6.5.11** | Spring Boot upgrade |
| BouncyCastle | 1.82 | **1.87** | `bouncycastle.version` property |
| Spring Web MVC | 6.2.12 | 6.2.19 | Upgraded, but 2 CVEs are only fixed in **Spring Framework 7** (Spring Boot 4) |

Several of the Tomcat CVEs were authentication and authorisation bypasses. These had been in the image the whole time, and CI was green. **That's exactly why you scan the artifact you ship, not just the source.**

For the 2 Spring MVC CVEs I **documented a risk acceptance instead of hiding them**. They affect `XsltView` and view-rendered Server-Sent Events, and KeyVault uses neither (its API returns JSON only; grep confirms no `XsltView` or `SseEmitter`). The fix is a major framework migration. `.trivyignore` lists them **with the reason and an expiry date** (`exp:2027-03-01`). After that date the scan fails again and forces a re-review, so the acceptance can't quietly become permanent.

> **Interview point:** a vulnerability scanner gives you a list, not a decision. For each finding: upgrade if a fix exists. If it doesn't, check whether the vulnerable code path is reachable. If you accept the risk, write down why and give it an expiry. Never just lower the severity threshold until the check goes green.

### 3.4 Supply-chain hygiene

- **Every third-party action is pinned to a full commit SHA** (with the version in a comment). Tags can be moved by whoever controls the action's repo; the March 2025 `tj-actions/changed-files` compromise worked that way. Pinned SHAs can't change underneath you.
- **Dependabot** (`.github/dependabot.yml`) checks weekly for updates to GitHub Actions, npm, Maven, the Dockerfile base images and the compose images. Minor and patch updates are **grouped**, so updates arrive as a few PRs instead of dozens. Each update PR runs the full suite above.
- `permissions: contents: read` by default, raised per job only where needed (for example `security-events: write` for CodeQL).

### 3.5 Faster, cheaper, more reliable pipeline

- **`concurrency` with `cancel-in-progress` on PRs:** a new push cancels the outdated run. Never on `main` or tags, so a merge is always fully verified.
- **`timeout-minutes` on every job:** a hung server start no longer burns the default **6 hours** of runner time.
- **Build once, reuse:** the `typescript` job uploads the built web and CLI bundles, and `e2e` downloads them instead of rebuilding.
- **Playwright browsers are cached** between runs.
- The server start loop now **fails loudly with the last 100 log lines** if the server never becomes healthy. Before, it silently fell through and failed later with a confusing test error.

### 3.6 Nightly load test

**File:** `.github/workflows/load-test.yml`

Runs every night (and on demand). It seeds a project with 60 encrypted secrets and a service token, then runs the k6 scenario at 200 req/s. It **fails if p95 latency or the error rate breach the thresholds** in `k6.js`, and uploads the k6 summary.

**Why nightly and not on every PR:** shared CI runners have noisy performance, and a load test adds minutes. Nightly is frequent enough that a slowdown is noticed **the day after it lands**, when the cause is obvious from one day of commits.

---

## 4. How it was verified

- `./mvnw verify`: all server unit and integration tests pass, including 2 new tests. One checks that the bounded hasher delegates and releases permits. The other saturates it and asserts it returns 429 instead of blocking forever.
- `docker compose config` validates the new compose file. `bash -n` passes on `install.sh`.
- `actionlint` (with shellcheck) passes on all workflows.
- gitleaks run locally over the full history: clean with the allowlist.
- On GitHub (PR #2): typecheck, unit, server, e2e and Playwright, gitleaks, CodeQL and the **image smoke test all passed on the first push**. Trivy failed with 12 CRITICAL CVEs (§3.3), which were fixed by upgrading. Dependency review failed until the repo's dependency graph was enabled (it's required by that action).

## 5. Before going live (operator checklist)

1. Run `k6` against the **production server over HTTPS** (`KEYVAULT_URL=https://… npm run load:seed && k6 run scripts/load/k6.js`).
2. Set up an off-server copy of `~/keyvault/backups` and `.env`, then **do one test restore**.
3. Add an uptime check on `https://<domain>/actuator/health` (UptimeRobot or Better Stack) and point Grafana or Prometheus at `/actuator/prometheus` (set `KEYVAULT_METRICS_TOKEN`).
4. Turn on branch protection for `main` on GitHub so these checks must pass before merging.
5. After creating accounts, set `KEYVAULT_REGISTRATION_ENABLED=false` if the instance is private.

## 6. Likely interview questions

**"Why not Kubernetes?"** 2k users is about 50 req/s, and one 2 vCPU box handles 4× that in the load test. Kubernetes would add operations work (networking, storage for Postgres, upgrades) to solve a problem I don't have. I documented the exact steps to scale out (§2.6) so the decision can be revisited with data.

**"Did the new checks find anything real?"** Yes. On its first run, Trivy found 12 CRITICAL CVEs in the image we were shipping, including Tomcat authentication bypasses. I upgraded everything that had a fix, and documented with an expiry date the two that only Spring Boot 4 fixes, after confirming their code paths aren't used.

**"What was the most important change?"** Backups. Every other failure is downtime, which you recover from. Losing the database of a secrets manager is permanent.

**"Why do virtual threads make the system *more* fragile here?"** They remove the implicit concurrency limit a thread pool gave you. Anything bounded, like DB connections or memory-hard hashing, then has to be limited explicitly, or a spike runs straight into it (pool exhaustion, OOM).

**"How do you stop a malicious dependency or action?"** SHA-pinned actions, a dependency-review gate on PRs, Dependabot for timely patches, Trivy on the image, least-privilege `GITHUB_TOKEN` permissions, and releases that require the full suite to pass.

**"How would you know it's getting slow?"** The nightly k6 thresholds, slow-query logging at 500 ms, and Prometheus latency histograms (`percentiles-histogram` is already enabled on `http.server.requests`).
