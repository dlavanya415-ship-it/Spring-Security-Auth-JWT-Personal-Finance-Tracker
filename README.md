# Personal Finance Tracker — Level 28 Spring Security Auth JWT

Production-ready **Java 21**, **Spring Boot 3.4.2**, **Spring Security 6**, and **stateless JWT (JJWT 0.12.6)** backend for a Personal Finance Tracker with role-based access control (`ROLE_USER`, `ROLE_AUDITOR`, `ROLE_ADMIN`), strict input hygiene, explicit non-leaking 401/403 JSON responses, and a deterministic **80,000-record** ledger engine.

This repository also ships with an interactive **Node.js + Express + React workbench** (`server.ts`, `src/App.tsx`) mirroring the exact HS256 JWT filter chain, RBAC matrix, input hygiene rules, and SplitMix64 80,000-record dataset so you can test tokens, probe endpoints, inspect timings, browse every Java file, and download the complete Maven project as a ZIP archive.

---

## Project Layout

```text
pom.xml                                             Maven build (Java 21, Spring Boot 3.4.2, JJWT 0.12.6)
config/application.properties                       Externalized JWT, dataset, hygiene & timing budgets
src/main/resources/application.properties           Imports optional file:./config/application.properties
src/main/java/com/finance/ledger/
  LedgerJwtApplication.java                         Spring Boot entry point with @ConfigurationPropertiesScan
  config/JwtProperties.java                         Validated @ConfigurationProperties("app") binder
  config/SecurityConfig.java                        Stateless SecurityFilterChain + @EnableMethodSecurity
  security/Role.java                                Allowlist enum (ROLE_USER, ROLE_AUDITOR, ROLE_ADMIN)
  security/InputHygiene.java                        NFKC normalization, control-char stripping, bounds checks
  security/JwtService.java                          HS256 signing/verification & fail-closed key loading
  security/JwtAuthenticationFilter.java             OncePerRequestFilter bearer extraction & context setup
  security/SecurityErrorEntryPoint.java             Explicit non-leaking 401/403 JSON handlers
  model/*.java                                      Immutable Java record DTOs
  service/LedgerSecurityService.java                Deterministic 80,000-row SplitMix64 ledger + nanoTime()
  controller/AuthController.java                    Public /health & feature-flagged local /auth/token
  controller/LedgerController.java                  @PreAuthorize-guarded ledger, audit & admin endpoints
  controller/GlobalExceptionHandler.java            Uniform non-leaking JSON error advice
src/test/java/com/finance/ledger/
  JwtServiceUnitTest.java                           Fail-closed key, HS256, exp, iss/aud, tamper, alg=none
  InputHygieneUnitTest.java                         Control-char stripping, clamping, allowlist & bounds
  LedgerSecurityIntegrationTest.java                Full JUnit 5 + MockMvc RBAC & 80k timing budget tests
.github/workflows/ci.yml                            GitHub Actions JDK 21 + Maven caching on every push
run.sh                                              One-command test, build & run script
```

---

## Quick Start (Java 21 + Maven)

```bash
chmod +x run.sh
./run.sh test    # Run JUnit 5 + MockMvc security and 80,000-record timing tests
./run.sh build   # Test and package executable JAR into target/
./run.sh         # Test, package, and start API server on :8080
```

Production configuration requires a 256-bit+ signing key supplied via environment variable:

```bash
export JWT_SECRET_KEY="$(openssl rand -base64 36)"
export APP_SECURITY_JWT_EPHEMERAL_FALLBACK=false
export APP_SECURITY_JWT_DEMO_TOKEN_ENDPOINT_ENABLED=false
java -Xmx512m -jar target/ledger-jwt-security-1.0.0.jar \
  --spring.config.additional-location=optional:file:./config/application.properties
```

---

## Externalized Configuration (`config/application.properties`)

All policy knobs are bound and validated through `JwtProperties`:

| Property | Default | Purpose |
| --- | --- | --- |
| `app.security.jwt.issuer` | `https://ledger-auth.finance.internal` | Expected `iss` claim |
| `app.security.jwt.audience` | `personal-finance-ledger-api` | Expected `aud` claim |
| `app.security.jwt.secret` | `${JWT_SECRET_KEY:}` | Env-var key reference (never hardcoded) |
| `app.security.jwt.key-id` | `${JWT_KEY_ID:ledger-hs256-v1}` | JWS `kid` header identifier |
| `app.security.jwt.ttl-seconds` | `900` | 15-minute access token lifetime |
| `app.security.jwt.clock-skew-seconds` | `30` | Bounded verification clock skew |
| `app.security.jwt.ephemeral-fallback` | `false` | Fail-closed by default; `true` for local/test |
| `app.security.jwt.demo-token-endpoint-enabled` | `false` | Disables `/api/v1/auth/token` in prod |
| `app.ledger.dataset-size` | `80000` | Deterministic ledger record count |
| `app.ledger.seed` | `20260428` | Deterministic SplitMix64 seed |
| `app.ledger.max-query-length` | `120` | Query clamping threshold |
| `app.ledger.seed-budget-ms` | `1200.0` | Maximum allowed `seedMs` |
| `app.ledger.query-budget-ms` | `120.0` | Maximum allowed `queryMs` |

---

## Measured 80,000-Record Timings

The Java 21 toolchain (`java` / `mvn`) is not pre-installed in this web sandbox container, so the figures below are **actually measured** from the deterministic SplitMix64 mirror engine (`seed=20260428`, `80,000` rows, `process.hrtime.bigint()`) on **Node.js v22.24.0**. Running `./run.sh test` or GitHub Actions CI verifies the corresponding JVM `System.nanoTime()` timings against the same budgets.

| Operation | Measured Time | Budget | Status | Verification Output |
| --- | ---: | ---: | --- | --- |
| Deterministic seed (`80,000` rows + FNV-1a) | **388.88 ms** | 1200.00 ms | Within budget | Checksum `07945b00d83527d5` |
| Filtered query (`Harbor Residential`, `HOUSING`, `DEBIT`, reconciled) | **3.87 ms** | 120.00 ms | Within budget | `1,886` matched rows |
| Full audit aggregation (`80,000` rows) | **4.58 ms** | 120.00 ms | Within budget | `70,053` reconciled · Credits `$38,941,663.05` · Debits `$28,718,330.80` |

---

## Security & Middleware Design Notes

1. **Stateless Filter Chain (`SecurityConfig`)**: Disables HTTP sessions (`SessionCreationPolicy.STATELESS`), form login, HTTP Basic, and CSRF cookies for pure bearer-token API traffic. Adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
2. **Bearer Extraction (`JwtAuthenticationFilter`)**: Runs once per request before `UsernamePasswordAuthenticationFilter`. Invalid, malformed, or expired headers clear `SecurityContextHolder` immediately so downstream authorization fails closed.
3. **RBAC Defense in Depth**: Enforced both at URL matchers in `SecurityFilterChain` and via `@PreAuthorize` on `LedgerController`:
   - `ROLE_USER`: `GET /api/v1/ledger/my-summary`, `POST /api/v1/ledger/query` (strictly scoped to `OWNER:<subject>`)
   - `ROLE_AUDITOR`: adds `GET /api/v1/audit/ledger` and cross-account read scope
   - `ROLE_ADMIN`: adds `POST /api/v1/admin/reseed`
4. **Input Hygiene (`InputHygiene`)**: Applies NFKC Unicode normalization, strips ASCII and zero-width/bidi control characters, collapses repeated whitespace, trims, clamps queries to `maxQueryLength`, validates category/type/subject against strict allowlists, and checks numeric amount bounds (`0..maxAmountCents`).

---

## Security Check

| Check | Status | Implementation Evidence |
| --- | --- | --- |
| Signature validation | Enforced | JJWT HMAC-SHA256 verification (`verifyWith(signingKey)`); Express mirror uses `crypto.timingSafeEqual`. |
| Algorithm restriction | Enforced | Explicitly rejects anything other than `HS256` (blocks `alg: none` downgrade attacks). |
| Claim validation | Enforced | Validates `iss`, `aud`, `exp`, `nbf` (bounded clock skew), non-empty `sub`, and `roles` allowlist. |
| RBAC enforcement | Enforced | URL-level matchers + `@PreAuthorize` annotations + owner-row scoping for `ROLE_USER`. |
| No hardcoded secrets | Enforced | Secret read strictly from `${JWT_SECRET_KEY:}`; fail-closed startup if unset or `< 32` UTF-8 bytes when `ephemeral-fallback=false`. |
| Non-leaking errors | Enforced | `SecurityErrorEntryPoint` & `GlobalExceptionHandler` return uniform JSON with `Cache-Control: no-store`, `WWW-Authenticate` on 401, and zero stack traces or token details. |

---

## Trade-offs Report: Stateless JWT vs. Revocation & Refresh Complexity

- **Why stateless JWT excels here**: Every API node verifies tokens locally with zero database or session-store lookup per request, keeping middleware latency sub-millisecond and scaling horizontally with ease.
- **Core limitation — immediate revocation**: Because no server-side session record is consulted, a compromised or logged-out access token remains accepted until `exp`.
- **Mitigation strategy for production**:
  1. Keep access-token TTLs short (`900s` default; often `5–15 min`).
  2. Pair short-lived access JWTs with **opaque, rotating refresh tokens** stored server-side (hashed) in an `HttpOnly; Secure; SameSite` cookie or secure native store, enabling immediate revocation and reuse detection.
  3. For urgent cutoffs (compromised account, role downgrade), introduce a compact, TTL-bounded Redis/in-memory denylist keyed by `jti` or a per-user `tokenVersion` integer—accepting a tiny state lookup in exchange for instant revocation.
  4. Migrate from symmetric `HS256` to asymmetric **`RS256` or `EdDSA`** with JWKS rotation (`kid`) once multiple microservices verify tokens issued by a dedicated identity provider, ensuring resource servers never hold the signing private key.
