# passkey-auth-api

[![CI](https://github.com/Shreyashsalv2/passkey-auth-api/actions/workflows/ci.yml/badge.svg)](https://github.com/Shreyashsalv2/passkey-auth-api/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Shreyashsalv2/passkey-auth-api/actions/workflows/codeql.yml/badge.svg)](https://github.com/Shreyashsalv2/passkey-auth-api/actions/workflows/codeql.yml)

A passwordless sign-in microservice: WebAuthn/FIDO2 passkeys, rotating JWT sessions, rate limiting, and a CI pipeline with security scanning.

**Live demo:** https://passkey-auth-api.vercel.app · **API reference:** https://passkey-auth-api.vercel.app/docs.html

![Demo page after signing in with a passkey](docs/screenshot.png)

## Features

- **Passkey sign-up and sign-in (WebAuthn/FIDO2).** Challenges are generated on the server, expire after 5 minutes and can be used only once. Works with Touch ID, Windows Hello, Android/iOS phones and security keys. Sign-in works with a username or without one (discoverable passkeys).
- **JWT sessions.** Short-lived (15 min) ES256 access tokens, verifiable with the published JWKS. Opaque refresh tokens in an `httpOnly`, `SameSite=Strict` cookie that rotate on every use. Reusing an old refresh token revokes the whole session family.
- **Account endpoints.** `/api/me`, list passkeys, add another passkey, remove a passkey (never the last one).
- **Hardening.** Per-IP rate limits on sign-in routes, strict input validation (zod) on every request, security headers (helmet + CSP), an origin allow-list for CORS and CSRF, a 16 KB body limit, and one error format that never leaks internals.
- **Docs.** OpenAPI 3.1 at `/api/openapi.json`, rendered at `/docs.html`.
- **Tests and CI.** 50 tests that drive real WebAuthn verification through a software authenticator (real P-256 keys, CBOR attestation objects and ECDSA signatures). GitHub Actions runs lint, type check and tests on Node 22 and 24, `npm audit`, and CodeQL code scanning; Dependabot keeps dependencies current.

## Architecture

```
Browser (public/)                      API (Express, src/)
──────────────────                     ───────────────────────────────────────────
index.html + app.js        ──JSON──▶   originGuard ─ helmet ─ json(16kb) ─ cookies
@simplewebauthn/browser                │
(self-hosted, no CDN)                  ├─ /api/auth   (rate-limited)
                                       │    register/options → register/verify
navigator.credentials                  │    login/options    → login/verify
  .create() / .get()                   │    refresh (rotate) · logout (revoke)
                                       ├─ /api/me     (Bearer JWT required)
                                       │    me · passkeys · add · remove
                                       └─ health · jwks.json · openapi.json
                                                 │
                                   TokenService (jose, ES256)   Store interface
                                                                 └─ MemoryStore
```

| Path | What it holds |
|---|---|
| `src/routes/auth.ts` | Registration, sign-in, refresh and logout flows |
| `src/routes/me.ts` | Signed-in account and passkey management |
| `src/security/tokens.ts` | ES256 access tokens, refresh-token rotation and reuse detection |
| `src/security/validation.ts` | zod schemas for every request body |
| `src/security/origin.ts` | CORS allow-list and CSRF origin check |
| `src/security/middleware.ts` | Bearer-token guard and rate limiter |
| `src/store/` | `Store` interface and the in-memory implementation |
| `api/index.ts` | Vercel serverless entry point |
| `tests/helpers/softAuthenticator.ts` | Software WebAuthn authenticator used by the tests |

## Security decisions

| Threat | Mitigation |
|---|---|
| Phishing site relays a sign-in | WebAuthn binds signatures to the origin and RP ID; both are fixed in config and checked on every response |
| Replayed sign-in or sign-up | Each challenge is stored server-side, deleted when used, and expires after 5 minutes |
| Cloned authenticator | Signature counters that go backwards are rejected |
| Stolen refresh token | Tokens rotate on every use; presenting a used token revokes the whole family |
| Database leak exposing tokens | Only SHA-256 hashes of refresh tokens are stored |
| XSS stealing tokens | Access token lives in memory only; refresh token is `httpOnly`; strict CSP with no inline or third-party scripts |
| CSRF on cookie endpoints | `SameSite=Strict` cookie plus an Origin check on state-changing requests |
| Username enumeration | Sign-in options look the same for known and unknown usernames |
| Brute force / flooding | Per-IP rate limits, 16 KB body limit, capped challenge store |
| JWT forgery (`alg: none`, wrong key) | Algorithm pinned to ES256; issuer, audience, type and expiry all checked |
| Mass assignment | Strict schemas reject unknown fields |
| Vulnerable dependencies | `npm audit` and CodeQL in CI, weekly Dependabot updates |

## Limitations (by design, for a free demo)

- **In-memory storage.** Accounts reset when the server restarts. Storage sits behind the `Store` interface, so a Postgres implementation can be added without changing routes.
- **Per-instance state on serverless.** Rate-limit counters, challenges and the generated signing key live in one function instance. A production setup would use a shared store (e.g. Redis/Postgres) and a fixed `SIGNING_JWK`.
- **User verification is preferred, not required**, so security keys without a PIN still work.
- No account recovery, email verification or social login.

## Run locally

Requires Node.js 22 or newer.

```bash
git clone https://github.com/Shreyashsalv2/passkey-auth-api.git
cd passkey-auth-api
npm ci
npm run dev          # http://localhost:3000
```

Passkeys need a secure context; `localhost` counts as one, so no HTTPS setup is needed locally. Optional settings are listed in [`.env.example`](.env.example).

## Tests

```bash
npm test             # 50 tests (vitest + supertest)
npm run lint
npm run typecheck
```

The tests use `tests/helpers/softAuthenticator.ts`, which creates real P-256 credentials, encodes attestation objects in CBOR and signs assertions, so the server's WebAuthn verification runs for real. They cover the happy paths plus wrong origin, wrong RP ID, wrong challenge, replay, expiry, tampered signatures, counter rollback, token expiry, `alg: none`, refresh-token reuse, rate limiting, CSRF, CORS, oversized and malformed bodies, and unknown fields.

## Stack

TypeScript · Node.js · Express · @simplewebauthn · jose · zod · helmet · express-rate-limit · Vitest · supertest · GitHub Actions · CodeQL · Vercel

## License

[MIT](LICENSE)
