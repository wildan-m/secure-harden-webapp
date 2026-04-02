# TaskGuard API

A multi-tenant task management REST API built with Node.js, Express, and TypeScript. Every layer of the API is designed around the principle of least privilege: requests are rejected as early as possible if they fail any security check, and no sensitive detail is ever leaked in an error response.

## Security Architecture

### 1. Redis-backed Sliding-Window Rate Limiting

Three independent rate limiters are applied in sequence using [`rate-limiter-flexible`](https://github.com/animir/node-rate-limiter-flexible):

| Limiter | Key | Default budget | Purpose |
|---|---|---|---|
| `globalLimiter` | Client IP | 200 req / 60 s | Blocks unauthenticated floods before any auth work is done |
| `userLimiter` | Authenticated user ID | 60 req / 60 s | Per-account fairness after JWT verification |
| `uploadLimiter` | Authenticated user ID | 10 req / 60 s | Tighter budget on file-upload endpoints to prevent storage abuse |

All three use the **sliding-window algorithm** (`RateLimiterRedis` with `inMemoryBlockOnConsumed`). Unlike fixed-window counters, the sliding window spreads cost evenly over time, eliminating the "double-rate" burst that is possible at fixed-window boundaries.

Every response that goes through a limiter carries standard headers so clients can implement proper back-off:

```
X-RateLimit-Limit: 60
X-RateLimit-Remaining: 42
X-RateLimit-Reset: 1717000860
Retry-After: 18        # only on 429 responses
```

### 2. Input Validation with Zod

All request bodies and query strings are parsed through strict [Zod](https://zod.dev/) schemas before reaching any handler. If a field fails validation the request is rejected with `422 Unprocessable Entity` and a structured list of per-field errors. Nothing from the raw request body is ever used without first passing through a schema.

Key policies enforced by the schemas:

- String fields have explicit `max()` lengths — oversized payloads never reach the database layer.
- Resource IDs must be UUIDs (`z.string().uuid()`), making sequential-ID enumeration attacks structurally impossible.
- Enum fields are closed — an unknown `status` or `priority` value is rejected, not silently coerced.
- Pagination uses cursors rather than `OFFSET` to prevent full-table-scan abuse.

### 3. IDOR Prevention — Ownership Checks on Every Resource

Every endpoint that accesses a specific resource (GET, PATCH, DELETE, file upload) calls `assertOwnership()` from [`src/utils/ownershipCheck.ts`](src/utils/ownershipCheck.ts) **before** returning or mutating any data.

```
request arrives
  → authenticate (JWT)
  → tenantIsolation (tenant_id in URL must match JWT claim)
  → fetch resource from storage
  → assertOwnership(resource, user)   ← 403 if owner_id ≠ user.userId
  → proceed
```

`assertOwnership` checks both `owner_id` and `tenant_id` unconditionally (no short-circuit), so the error message does not reveal which specific check failed. Cross-tenant access attempts are logged server-side with full context for audit purposes.

### 4. Multi-Tenant Isolation Middleware

The `tenantIsolation` middleware ([`src/middleware/tenantIsolation.ts`](src/middleware/tenantIsolation.ts)) enforces the tenant boundary at the routing layer, before any business logic runs.

- The `tenant_id` claim is extracted from the **verified JWT** — it is never taken from the request body or query string.
- The `:tenantId` path parameter must match the JWT claim exactly; any mismatch returns `403 Access Denied`.
- The error message is intentionally generic to prevent tenant enumeration.
- Mismatches are logged with the requesting user's ID and IP for security monitoring.

### 5. File Upload Limits

File uploads are handled by [Multer](https://github.com/expressjs/multer) with the following policies enforced in [`src/middleware/uploadLimits.ts`](src/middleware/uploadLimits.ts):

- **Hard size ceiling**: configurable via `MAX_FILE_SIZE_BYTES` (default 5 MB). Multer rejects the stream before it is fully buffered if the limit is exceeded.
- **MIME-type whitelist**: the `fileFilter` callback rejects any MIME type not present in `ALLOWED_MIME_TYPES` before the file data is read.
- **In-memory storage only**: files are buffered in RAM via `multer.memoryStorage()` and never written to the container filesystem, which eliminates path-traversal risks from attacker-controlled filenames.
- **Field limits**: the number of non-file form fields is capped at 20 to prevent header-inflation style denial-of-service.
- Upload endpoints also go through the dedicated `uploadLimiter` (10 req / 60 s per user) before multer processes the request.

### 6. Secure API Proxy

The `/api/proxy/ai/*` endpoints ([`src/routes/proxy.ts`](src/routes/proxy.ts)) forward requests to the OpenAI API server-side, keeping the `OPENAI_API_KEY` entirely out of the client.

Security properties of the proxy:

- The API key is read only from the server environment and injected into the `Authorization` header of the outbound request.
- The client-supplied payload is validated with Zod before forwarding — malformed or oversized messages are rejected without hitting the upstream API.
- OpenAI error responses are sanitised before being relayed; internal details (quota status, account information) are never passed through.
- The `system_fingerprint` field is stripped from responses to avoid leaking implementation details.
- A 30-second outbound timeout prevents hung upstream connections from accumulating.
- Proxy routes are subject to the same JWT authentication and per-user rate limit as all other routes.

### 7. Security Headers

Every response carries a baseline set of security headers applied before any routing:

```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
X-XSS-Protection: 0
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

### 8. Environment-Based Configuration

All secrets and tunable limits live in environment variables, validated at startup. If a required variable (e.g. `JWT_SECRET`, `OPENAI_API_KEY`) is missing the process exits immediately with a descriptive error rather than starting in a broken state. See [`.env.example`](.env.example) for the full list.

---

## Prerequisites

- Node.js 18+
- A running Redis instance (used for rate limiting)

## Getting Started

```bash
# Install dependencies
npm install

# Create your environment file
cp .env.example .env
# Edit .env — at minimum set JWT_SECRET and OPENAI_API_KEY

# Start in development mode (ts-node, no compile step)
npm run dev

# Or build and run
npm run build
npm start
```

## API Reference

All endpoints (except `GET /health`) require a `Bearer` JWT in the `Authorization` header.

### Health

```
GET /health
```

### Tasks

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/:tenantId/tasks` | List tasks (supports `status`, `priority`, `assignee_id`, `cursor`, `limit`) |
| `POST` | `/:tenantId/tasks` | Create a task |
| `GET` | `/:tenantId/tasks/:taskId` | Get a task |
| `PATCH` | `/:tenantId/tasks/:taskId` | Partial update |
| `DELETE` | `/:tenantId/tasks/:taskId` | Delete a task |
| `POST` | `/:tenantId/tasks/:taskId/attachment` | Upload a file attachment (`multipart/form-data`, field name: `attachment`) |

### AI Proxy

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/proxy/ai/chat` | Proxied chat completion (OpenAI) |
| `POST` | `/api/proxy/ai/embed` | Proxied text embedding (OpenAI) |

## Project Layout

```
src/
├── index.ts                  Entry point, Express app wiring
├── config.ts                 Typed env-var loading with fail-fast validation
├── middleware/
│   ├── auth.ts               JWT verification, attaches user to res.locals
│   ├── rateLimiter.ts        Redis sliding-window limiters (global, user, upload)
│   ├── tenantIsolation.ts    Tenant boundary enforcement
│   └── uploadLimits.ts       Multer configuration and error handler
├── routes/
│   ├── tasks.ts              Task CRUD + file attachment
│   └── proxy.ts              Secure OpenAI proxy
├── validators/
│   └── taskSchemas.ts        Zod schemas + validateBody / validateQuery factories
└── utils/
    └── ownershipCheck.ts     IDOR prevention helpers
```

## Environment Variables

See [`.env.example`](.env.example) for the complete reference with inline documentation.
