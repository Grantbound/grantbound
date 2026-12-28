# API & Contract Lifecycle Management

Load this reference under `architect` (`SYSTEM` / `MICRO`), `implement` (`FEATURE` / `REFACTOR`), or `verify` whenever designing, evolving, versioning, or deprecating HTTP, gRPC, GraphQL, or webhook interfaces.

---

## 1. Schema-First Authoritative Contracts

Never hand-maintain divergent client/server types. Pick one machine-readable contract as the single source of truth and generate/validate types from it:

| Protocol | Authoritative Contract | Breaking-Change Diff Tool (CI Gate) |
|---|---|---|
| **REST / HTTP JSON** | OpenAPI 3.1 (`openapi.yaml`) + RFC 9457 Problem Details (`application/problem+json`) | `oasdiff breaking base.yaml head.yaml` |
| **gRPC / RPC** | Protobuf (`*.proto`) | `buf breaking --against '.git#branch=main'` |
| **GraphQL** | SDL (`schema.graphql`) | `graphql-inspector diff` |
| **Webhooks / Events** | JSON Schema / AsyncAPI (`events/*.schema.json`) + HMAC-SHA256 signature + `event_id` | JSON Schema backward-compatibility check (additive fields only) |

### Core API Design Standards
- **Idempotency:** Support `Idempotency-Key` on all retryable mutating endpoints (`POST` payments, jobs, orders) with key + response persisted transactionally.
- **Cursor pagination:** Return `{ items, next_cursor, has_more }` with bounded `limit` (e.g., default `50`, hard max `200`).
- **Typed error envelope (RFC 9457):** Return `{ type, title, status, detail, code, request_id }` — never leak raw stack traces, SQL errors, or internal hostnames.
- **Rate limits & headers:** Return `RateLimit-*` / `Retry-After` headers and enforce per-tenant/per-key quotas at the gateway.

---

## 2. Additive Evolution & Breaking-Change Prevention

Treat every published endpoint, field, enum value, and webhook payload as a permanent contract:

### Safe (Additive — Non-Breaking)
- Adding a new optional request field with a clean default.
- Adding a new response field (clients MUST ignore unknown fields).
- Adding a new endpoint or webhook event type.
- Relaxing an input validation constraint (making a required field optional).

### Breaking (Forbidden Without a Version Bump & Deprecation Window)
- Removing or renaming any field, endpoint, query parameter, or webhook property.
- Changing a field's type, nullability (non-null -> nullable on response; nullable -> required on request), or semantic meaning.
- Adding a new required request field or tightening validation on existing inputs.
- Changing HTTP status codes or error `code` strings relied upon by clients.
- Reusing a deleted Protobuf field number (always `reserved <num>;`).

**Shift-Left CI Gate:** Run `oasdiff breaking`, `buf breaking`, or schema-diff in PR CI so any accidental breaking change fails before review.

---

## 3. Versioning, Deprecation & Sunset Policy

1. **Versioning strategy:**
   - Prefer **additive evolution on `/v1/`** for as long as possible; bump major path/header version (`/v2/` or `API-Version: 2026-06-01`) only for fundamental domain reshapes.
   - Version webhook payloads explicitly (`schema_version` or dated API version pinned per webhook subscription).
2. **Deprecation protocol (never silently delete an active endpoint):**
   - Mark the operation/field `deprecated: true` in the OpenAPI/Proto/GraphQL schema.
   - Emit standard HTTP headers on deprecated responses:
     - `Deprecation: true` (or `@<unix-timestamp>`)
     - `Sunset: <HTTP-date>` (minimum 90 days for external APIs; 1-2 release cycles for internal APIs)
     - `Link: <https://docs.example.com/migrations/v2>; rel="deprecation"`
   - **Verify zero traffic before removal:** Query production telemetry (`operate` `MONITOR`) to confirm caller traffic on the deprecated route/field hit zero (or notified all remaining callers) before deleting the code.

---

## 4. Consumer-Driven Contract Testing

When multiple services, SDKs, or frontends depend on an API:
1. **Provider conformance tests:** Validate every live route response in CI against the OpenAPI/JSON Schema contract (catch schema-vs-implementation drift automatically).
2. **Consumer contract tests:** Pin consumer expectations (Pact or golden request/response fixtures) so provider PRs cannot silently break downstream consumers without booting the entire microservice mesh.
3. **Webhook contract proof:** Verify signature validation, timestamp replay window (`<= 5m`), duplicate delivery idempotency, and unknown-field tolerance in automated tests.
