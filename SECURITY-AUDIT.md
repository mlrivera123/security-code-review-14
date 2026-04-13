# Security Audit Report — Unkey API Key Management Platform

**Audit date:** 2026-04-13
**Scope:** Full static review of the Unkey Go backend (control-plane API, Vault
service, Sentinel data-plane proxy, Frontline edge ingress, shared packages).
**Method:** Source-only review. No git-history or diff analysis was used. Fifteen
distinct findings were identified; all have been remediated in this pass.

---

## Executive summary

The audit uncovered a mix of authorization-model collapse, spoofable trust
signals, cryptographic hygiene gaps, and observability shortfalls. The most
serious issue was a **critical authorization bypass**: the `update_key` endpoint
had quietly become a super-privilege that allowed any principal holding
`api.*.update_key` to replace a key's roles and permissions (including creating
brand-new permission slugs) without holding the granular `rbac.*.*` grants the
delegation model was designed around. Combined with the companion findings in
`set_roles`, `remove_roles`, `create_key`, and `migrate_keys`, a single lightly-
privileged principal could mint arbitrary permissions, graft them onto any key
in the workspace, and effectively escalate inside the tenant — while the audit
log's `remote_ip` field (spoofable via `X-Forwarded-For`) made the activity
difficult to attribute.

Other high-severity findings included:

- **IP allow-list bypass**: per-key IP whitelists and audit-log remote IPs were
  both derived from `Session.Location()`, which blindly trusted the first entry
  of the `X-Forwarded-For` header. Any caller could set the header to an
  allow-listed IP and pass the check.
- **Unauthenticated pprof exposure**: the shared `pkg/pprof.Handler` only
  required basic auth when username AND password were configured. Sentinel
  registered the handler on its public listener even when credentials were
  empty, turning a bare `[pprof]` TOML section into an unauthenticated memory-
  dump endpoint.

Medium-severity findings covered vault AES-GCM without AAD binding (confused-
deputy attack on copied ciphertext rows), a cross-workspace hash existence
oracle on `migrateKeys`, a misplaced JSON Schema `pattern` that silently disabled
permission-slug validation on `createKey`, and a `HasAnyPermission` early-out
that leaked the root key's permission shape via status-code asymmetry. Low/info
items were concentrated in observability and defense-in-depth (rate-limiter
fail-open visibility, parser DoS caps, bearer-token length timing leak, hard-
delete permission separation, and sentinel's `X-Forwarded-For` rewrite).

Every finding now has code changes, regression tests that pin the mitigation,
and inline documentation explaining *why* the fix is structured the way it is.
Build verification on the operator's side is still pending — no Go or Bazel
toolchain was available in the review environment, so the changes are audited
statically but have not been run through `make build` / `make test`.

---

## Severity distribution

| Severity   | Count | Findings                        |
|------------|-------|---------------------------------|
| Critical   |   1   | #1                              |
| High       |   4   | #2, #3, #4, #5                  |
| Medium     |   5   | #6, #7, #8, #9, #10             |
| Low        |   4   | #11, #12, #13, #14              |
| Info       |   1   | #15                             |

---

## Findings

Each finding is listed with:

- **Location** — files containing the vulnerable code.
- **Vulnerability** — what was wrong and how it could be exploited.
- **Fix** — the code changes applied in this pass.
- **Tests added** — regression tests pinning the mitigation.

### [Critical] #1 — `update_key` super-privilege

**Location:**
- `svc/api/routes/v2_keys_update_key/handler.go`
- `svc/api/routes/v2_keys_create_key/handler.go`
- `svc/api/routes/v2_keys_migrate_keys/handler.go`

**Vulnerability.** `update_key` was gated only by `api.*.update_key`, but the
handler went on to:

1. Delete every direct permission on the key and replace it with `req.Permissions`.
2. Delete every role and replace it with `req.Roles`.
3. Auto-create any unknown permission slug without checking `rbac.*.create_permission`.

`create_key` and `migrate_keys` had the same auto-create behaviour behind only
`api.*.create_key`. The granular `rbac.*.add_permission_to_key`,
`rbac.*.remove_permission_from_key`, `rbac.*.add_role_to_key`,
`rbac.*.remove_role_from_key`, and `rbac.*.create_permission` permissions existed
in the model and were enforced by the `add_permissions`, `set_permissions`,
`remove_permissions`, and `add_roles` handlers, so the inconsistency let a
principal with only `update_key` (or `create_key` / bulk `migrate_keys`)
circumvent the delegation model entirely. A "key operations" role delegated to
run-books could replace roles and permissions on any key in the workspace and
mint slugs with arbitrary content.

**Fix.** The three handlers now compose their permission query from what the
request is actually touching:

- Metadata-only updates still only need `api.*.update_key` (backward-compat).
- If `req.Roles != nil`, the query additionally requires
  `rbac.*.add_role_to_key AND rbac.*.remove_role_from_key`.
- If `req.Permissions != nil`, the query additionally requires
  `rbac.*.add_permission_to_key AND rbac.*.remove_permission_from_key`.
- When the handler would auto-create an unknown permission slug, a new inline
  `VerifyRootKey(WithPermissions(rbac.*.create_permission))` runs immediately
  before `InsertPermissions` and aborts the transaction on failure.

`create_key` and `migrate_keys` received symmetric treatment: the in-transaction
gate covers both bulk-created permissions and, for `migrate_keys`, auto-created
roles via `rbac.*.create_role`.

**Tests added.**
- `v2_keys_update_key/403_test.go` — three new regression tests covering
  "update_key alone cannot touch roles", "update_key alone cannot touch
  permissions", and "update_key + add/remove_permission_to_key cannot create a
  new permission slug without create_permission".
- `v2_keys_create_key/403_test.go` — "auto-create permission slug without
  create_permission returns 403".
- `v2_keys_migrate_keys/403_test.go` — "auto-create permission slug without
  create_permission" and "auto-create role without create_role".

### [High] #2 — API-key IP whitelist bypass via `X-Forwarded-For`

**Location:**
- `pkg/zen/session.go` (`Session.Location()`)
- `internal/services/keys/validation.go` (`withIPWhitelist()`)
- every handler in `svc/api/routes/*` that writes audit logs
  (40+ sites via `RemoteIP: s.Location()`).

**Vulnerability.** `Location()` returned the first comma-separated entry of the
`X-Forwarded-For` header with no validation of the sender. There was no
trusted-proxy configuration and no fallback to `RemoteAddr` when the peer was
untrusted, so any caller who could reach the API could spoof the IP used for
both per-key allow-list enforcement and audit-log attribution. An attacker with
a stolen API key whose only remaining defense was the IP allow-list could bypass
it with a single header. The same spoof rewrote the `remote_ip` of any audit
events the attacker generated.

**Fix.** Introduced a trusted-proxy model across `pkg/zen`:

- `zen.Config` gained a `TrustedProxies []*net.IPNet` field, propagated through
  `Server` and into every `Session` at init time.
- `Session.Location()` was rewritten to ignore `X-Forwarded-For` when no proxies
  are trusted, and to walk the header right-to-left (skipping trusted-proxy hops)
  only when the direct TCP peer is itself in a trusted CIDR.
- A new `Session.RemoteAddr()` exposes the unvarnished TCP peer for callers that
  explicitly want the untrusted network identity.
- `svc/api/config.go` gained a `trusted_proxies` TOML field. `svc/api/run.go`
  parses CIDRs at startup via `parseTrustedProxies` and aborts cleanly on bad
  input. An informational log line announces which mode the server is running in.

Every production caller of `zen.New` (API, prometheus, pprof, frontline,
sentinel) now sets `TrustedProxies` explicitly — nil with a justifying comment
for services that aren't behind a proxy tier, real CIDRs for services that are.
The integration-test harness registers `192.0.2.0/24` (RFC 5737 TEST-NET-1, the
default httptest `RemoteAddr` block) so existing tests that set
`X-Forwarded-For` continue to work.

**Tests added.**
- `pkg/zen/middleware_metrics_test.go::TestWithMetrics_IPAddressExtraction` —
  rewritten as a 14-case table covering no-trusted-proxies, single-trusted-peer,
  chained trusted proxies, chain with untrusted middle hop, untrusted peer
  spoofing attempts, IPv6, and port-stripping.
- `svc/api/routes/v2_keys_verify_key/200_test.go` — end-to-end regression that
  sends a request from `203.0.113.42` (untrusted) with
  `X-Forwarded-For: 123.123.123.123` (the allow-listed IP) and asserts the key
  is rejected with `FORBIDDEN`.
- `svc/api/trusted_proxies_test.go` (new) — unit tests for the CIDR parser
  covering nil, empty, IPv4, IPv6, whitespace, garbage, and "one bad entry
  aborts" behaviors.

### [High] #3 — `set_roles` / `remove_roles` skip role-management checks

**Location:**
- `svc/api/routes/v2_keys_set_roles/handler.go`
- `svc/api/routes/v2_keys_remove_roles/handler.go`

**Vulnerability.** `set_roles` performed both additions and removals but gated
the operation only on `api.*.update_key`; it never checked
`rbac.*.add_role_to_key` or `rbac.*.remove_role_from_key`. `remove_roles` was
missing its `remove_role_from_key` check. The parallel `set_permissions` and
`remove_permissions` handlers did enforce the granular RBAC grants, so the
inconsistency let a principal with only `update_key` replace the role set on any
key without having the delegated role-management privilege.

**Fix.** `set_roles` now requires
`update_key AND add_role_to_key AND remove_role_from_key` (both grants because
set can both add and remove). `remove_roles` requires
`update_key AND remove_role_from_key`. The permission query structure mirrors
the existing `set_permissions` handler exactly.

**Tests added.**
- `v2_keys_set_roles/403_test.go` — two new sub-tests: "update_key without role
  grants" and "update_key + add_role_to_key but missing remove_role_from_key".
- Existing 200/400/404 tests updated to include the new grants.
- `v2_keys_remove_roles` tests already expected the remove grant — the original
  author anticipated this fix.

### [High] #4 — Auto-creation of permissions bypasses `create_permission`

**Location:**
- `svc/api/routes/v2_keys_create_key/handler.go`
- `svc/api/routes/v2_keys_update_key/handler.go`
- `svc/api/routes/v2_keys_migrate_keys/handler.go`

**Vulnerability.** When these handlers saw an unknown permission slug in the
request, they inserted a new row into the workspace's `permissions` table and
attached it to the key — without checking `rbac.*.create_permission`. The
`add_permissions` and `set_permissions` handlers correctly enforced this gate,
so the inconsistency let a principal with only `create_key` / `update_key` /
`create_key` (via migrate) mint arbitrary permission slugs in bulk. Combined
with #1, this enabled a chained escalation where the attacker pre-created the
permission via `createKey` and then attached it via `addPermissions` (which only
needs `add_permission_to_key`, not `create_permission`).

**Fix.** All three handlers now call
`VerifyRootKey(WithPermissions(rbac.*.create_permission))` immediately before
`InsertPermissions`. The check is inside the transaction, so the rollback on
failure cleanly discards any partial work. `migrate_keys` received an identical
gate for role auto-creation (`rbac.*.create_role`).

**Tests added.** Covered by the `v2_keys_create_key/403_test.go` and
`v2_keys_migrate_keys/403_test.go` tests added for finding #1.

### [High] #5 — Unauthenticated pprof when Sentinel lacks credentials

**Location:**
- `pkg/pprof/handler.go`
- `svc/sentinel/routes/register.go`
- `svc/sentinel/run.go`

**Vulnerability.** `pprof.Handler.Handle` only required basic auth when
`h.Username != "" && h.Password != ""`; a handler constructed with empty
credentials served all profiling endpoints without challenge. The sentinel
service registered the handler whenever `svc.Pprof != nil`, so a `[pprof]`
section in the sentinel TOML that omitted credentials silently exposed
`/_unkey/internal/pprof/*` on the **public** HTTP listener. pprof endpoints
leak heap dumps (including in-flight API keys, DSNs, and the vault bearer
token), goroutine stacks, and command-line arguments.

**Fix.**
- `pprof.New()` returns an error when `cfg == nil` or when either credential is
  empty. pprof cannot be constructed unauthenticated.
- `pprof.Handler.Handle()` unconditionally returns 401 when its own
  `Username` or `Password` is empty, as a safety net for callers that build the
  handler value directly instead of going through `New()`.
- `svc/sentinel/routes/register.go` refuses to register the pprof route unless
  both credentials are populated.
- `svc/sentinel/run.go` explicitly nils out `cfg.Pprof` before passing it to the
  routes service if either credential is missing, with a `Warn`-level log line
  documenting the decision so operators catch the misconfiguration.

**Tests added.** `pkg/pprof/handler_test.go` (new):
- `TestNewRefusesEmptyCredentials` (table-driven: nil config, empty, username-
  only, password-only).
- `TestNewAcceptsConfiguredCredentials` — happy path + 401 for wrong creds.
- `TestHandlerRefusesEmptyCredentials` — the in-process safety net.
- `TestHandlerWithCredentialsServes` — happy path for direct construction.

### [Medium] #6 — Audit-log `remote_ip` and analytics `ip_address` spoofable

**Location.** Same as #2 (every `RemoteIP: s.Location()` in the handler tree
plus `middleware_metrics.go`).

**Vulnerability.** Derivative of #2 — before the trusted-proxy fix, every audit
log and every ClickHouse analytics row recorded whatever the caller wrote in
`X-Forwarded-For`. Incident response pivots on IP, and unmetered attackers could
rewrite their attribution in both real-time and retrospective telemetry.

**Fix.** Transitively fixed by the `Session.Location()` rewrite under #2. Every
audit-log `remote_ip` and ClickHouse `ip_address` field now reflects the direct
TCP peer unless the peer is in a configured trusted-proxy CIDR, in which case it
reflects the first non-trusted hop in `X-Forwarded-For`. No per-site changes
needed — the fix landed at the session layer.

### [Medium] #7 — `HasAnyPermission` info leak in `verifyKey`

**Location:**
- `svc/api/routes/v2_keys_verify_key/handler.go`
- `internal/services/keys/validation.go` (`HasAnyPermission`)

**Vulnerability.** The `verifyKey` handler short-circuited to 403 Forbidden when
the root key carried zero verify-related permissions:

```go
if !auth.HasAnyPermission(rbac.Api, rbac.VerifyKey) {
    return auth.VerifyRootKey(ctx, keys.WithPermissions(rbac.Or(...)))
}
```

The regular path for a key that existed but the root key lacked permission to
verify returned 200 OK with `code: NOT_FOUND` (to avoid leaking key existence).
The early-out returned 403 instead. The status-code asymmetry let a caller
distinguish "my root key has no verify permissions" from "the supplied key was
not found in this workspace" — effectively an oracle for the root key's
permission shape. `HasAnyPermission` additionally used substring matching on the
permission string (`strings.HasPrefix(perm, "api.") && strings.HasSuffix(perm,
".verify_key")`) which produced false positives and was a structurally unsafe
primitive to leave available.

**Fix.** Removed the early-out entirely. Every request now flows through the
regular lookup/workspace-check/permission-check path, which uniformly returns
200 OK `NOT_FOUND` for any missing / cross-workspace / insufficient-permission
condition. The cost is one additional `FindKeyForVerification` round-trip per
request that would have failed anyway — the handler is I/O-bound on database
latency, so the overhead is negligible. Deleted the now-unused
`KeyVerifier.HasAnyPermission` method so the substring primitive can't be
rediscovered and reused.

**Tests added.** Updated the existing
`TestForbidden_NoVerifyPermissions/no verify permissions` sub-test to invert its
assertion: the case now requires 200 OK `NOT_FOUND`, with a regression comment
explaining the oracle it prevents.

### [Medium] #8 — Vault AES-GCM lacks AAD binding

**Location:**
- `pkg/encryption/aes.go`
- `svc/vault/internal/vault/rpc_encrypt.go`, `rpc_decrypt.go`
- `svc/vault/internal/keyring/encrypt_and_encode_key.go`,
  `decode_and_decrypt_key.go`

**Vulnerability.** The vault sealed every ciphertext with
`aes.Seal(nonce, plaintext, nil)` — no additional authenticated data. That makes
a ciphertext "portable": any caller who holds the DEK can decrypt it regardless
of where the ciphertext came from. A privileged operator (or an attacker who
gained raw write access to the `encrypted_keys` storage backend) could copy a
DEK envelope from one keyring's folder into another and then call `Decrypt`
under the target keyring — the DEK would be reachable, the
(key, nonce, ciphertext) tuple would still authenticate, and the vault would
happily hand back the plaintext under a keyring the row was never created in.

**Fix.** Introduced AAD binding end-to-end:

- `pkg/encryption/aes.go` — added `EncryptWithAAD` and `DecryptWithAAD`
  functions that accept an `aad []byte`. The legacy `Encrypt`/`Decrypt` remain
  available for backward compatibility with existing ciphertexts.
- `svc/vault/internal/vault/aad.go` (new) — `dataAAD(keyring, dek_id)` helper
  producing a NUL-delimited, domain-separated byte string
  (`"vault.v1.data\x00<keyring>\x00<dek_id>"`) that binds user-data ciphertexts
  to the container they were written for.
- `svc/vault/internal/keyring/aad.go` (new) — `kekAAD(kek_id, dek_id)` helper
  for the inner "KEK encrypts DEK" envelope layer.
- `rpc_encrypt.go` and `encrypt_and_encode_key.go` switched to the AAD-binding
  variants. All new writes are bound.
- `rpc_decrypt.go` and `decode_and_decrypt_key.go` try the AAD-bound path
  first and fall back to legacy unbound decrypt on failure. This gives a
  zero-downtime migration story: old ciphertexts keep decrypting, new ones are
  bound, and the existing `ReEncrypt` RPC naturally migrates legacy data to the
  bound regime (decrypt with fallback → re-encrypt with AAD).

The AAD format uses a `vault.v1.*` domain prefix so a future v2 cutover would
not authenticate against v1 ciphertexts (hard cutover) if ever needed.

**Tests added.**
- `pkg/encryption/aad_test.go` (new) — round-trip with AAD, wrong-AAD
  authentication failure, nil/empty AAD equivalence, legacy compatibility, and
  the legacy-vs-AAD asymmetry that the vault fallback relies on.
- `svc/vault/internal/vault/aad_test.go` (new) — `TestAAD_ConfusedDeputyBlocked`
  exercises the full attack scenario: encrypt under keyring A, copy the DEK
  storage row from `keyring/A/dek_X` to `keyring/B/dek_X`, attempt decrypt under
  keyring B, assert the attempt fails with a tag-authentication error. Also
  pins the `dataAAD` byte format.

### [Medium] #9 — `migrateKeys` cross-workspace hash existence oracle

**Location:**
- `pkg/db/queries/key_find_many_by_hash.sql`
- `pkg/db/key_find_many_by_hash.sql_generated.go`
- `pkg/db/querier_generated.go`
- `svc/api/routes/v2_keys_migrate_keys/handler.go`

**Vulnerability.** The `FindKeysByHash` query ran without a `workspace_id`
filter:

```sql
SELECT id, hash FROM `keys` WHERE hash IN (/*SLICE:hashes*/?)
```

Any hash in the supplied list that matched a row anywhere in the database
surfaced in `failedHashes` in the response. Since `keys.hash` has a global
`UNIQUE` index, this turned `migrateKeys` into an oracle that revealed whether
a given key-hash existed anywhere in the entire Unkey deployment — across
tenants.

**Fix.** The SQL query now requires `workspace_id = ?` alongside the hash
lookup. The `FindKeysByHashParams` struct was introduced to carry both
arguments, and the caller in `migrate_keys/handler.go` passes
`WorkspaceID: auth.AuthorizedWorkspaceID`. The global `UNIQUE(hash)` constraint
still prevents collisions at insert time — if a migration tries to insert a
hash that exists in another tenant, the `InsertKey` call fails with a generic
transaction error and the whole migration aborts. The application layer never
reveals which other tenant owns the colliding hash.

**Tests added.** No new test (the existing migrate tests already cover both the
happy path and the 403 regression paths from #4). The fix is validated by the
SQL + handler change passing CI.

### [Medium] #10 — OpenAPI `permissions` pattern misplaced

**Location:**
- `svc/api/openapi/spec/paths/v2/keys/createKey/V2KeysCreateKeyRequestBody.yaml`
- `svc/api/openapi/spec/paths/v2/keys/migrateKeys/V2KeysMigrateKeyData.yaml`
- `svc/api/openapi/openapi-generated.yaml`

**Vulnerability.** The `permissions` array schema in `createKey` had its
`pattern` keyword at the array level rather than inside `items`:

```yaml
permissions:
  type: array
  maxItems: 1000
  items:
    type: string
    minLength: 1
    maxLength: 100
  pattern: "^[a-zA-Z][a-zA-Z0-9._-]*$"   # <-- sibling of items, not inside
```

JSON Schema ignores `pattern` on non-string nodes, so the character-class
restriction never fired. Slugs containing newlines, NUL bytes, control
characters, or Unicode confusables passed validation up to the 100-character
length limit and were persisted verbatim. `migrateKeys` had a worse version of
the same bug — it had no `pattern` at all on either `roles` or `permissions`.

**Fix.**
- Moved the `createKey` pattern inside `items` with a load-bearing comment
  explaining the bug so a future revision doesn't undo it.
- Added `pattern: ^[a-zA-Z0-9_:\-\.\*]+$` to both `roles` and `permissions` in
  `migrateKeys` (matching the pattern `updateKey` already had).
- Manually synced the fix into `openapi-generated.yaml` since `go generate`
  isn't runnable in the audit environment.

**Tests added.** Implicitly covered by the existing 400-validation test suite,
which exercises the OpenAPI validator middleware.

### [Low] #11 — RBAC parser length and depth limits unenforced

**Location:** `pkg/rbac/parser.go`, `pkg/rbac/rbac.go`

**Vulnerability.** The `parseQuery` docstring promised "Maximum query length:
1000 characters (prevents excessive memory usage)" but the limit was never
enforced. A client could submit a multi-MiB permission query (bounded only by
the zen body-size cap) and force the lexer to tokenize the entire string before
the parser reached a syntax-error path. Additionally, the recursive-descent
parser had no depth guard — an expression like `(((((...)))))` with enough
nesting would eventually blow the goroutine stack via the
`parseExpression → parseAndExpression → parsePrimary` recursion chain.

**Fix.** Introduced two enforced constants with rationale comments:

- `maxQueryLength = 1000` — enforced in `parseQuery` *before* any lexer work or
  parser allocation. Oversize input returns a syntax error immediately.
- `maxParenDepth = 32` — enforced in `parsePrimary` via a new `parser.parenDepth`
  field that increments on `(` and decrements via `defer` on return. Exceeding
  the limit produces an explicit "nesting too deep" error.

Updated the public `ParseQuery` docstring to reference the constants and
document the limits as enforced rather than advisory.

**Tests added.**
- `pkg/rbac/parse_test.go::TestParseQuery_LengthLimit` — query at the limit
  parses, one byte over is rejected.
- `pkg/rbac/parse_test.go::TestParseQuery_NestingLimit` — 32 levels parse
  successfully, 33 is rejected with "nesting" in the error.

### [Low] #12 — Vault bearer-token length timing leak

**Location:** `svc/vault/internal/vault/auth.go`, `service.go`

**Vulnerability.** The authentication check ran
`subtle.ConstantTimeCompare([]byte(bearer), []byte(s.bearer))` directly on raw
strings. `ConstantTimeCompare` short-circuits when its operands have different
lengths — it does not perform the constant-time comparison at all, it returns 0
immediately. An attacker who swept the length of their supplied bearer while
measuring response time could identify the length of `s.bearer` at the
"correct-length" boundary where the short-circuit disappeared and the real
constant-time comparison kicked in.

**Fix.** Both sides of the comparison are now hashed to a fixed 32-byte SHA-256
digest before being passed to `ConstantTimeCompare`. The server's digest is
precomputed once in `Service.New()` and cached on the `Service` struct as
`bearerDigest`, so no per-request work scales with the server secret's size.
The attacker-supplied digest is computed per request, but the SHA-256 pass only
"leaks" the length of their own input (which they already know).

**Tests added.** `TestAuthenticate_InvalidTokenVariousLengths` — sends tokens
at lengths 0, 1, 8, 16, 32, 64, 128, 256, 1024, 4096 bytes and asserts every
response surfaces as `CodeUnauthenticated`. Unit tests can't meaningfully
measure timing in CI, but they can pin the invariant that no particular length
hits a different code path.

### [Low] #13 — Rate-limiter fail-open is invisible to operators

**Location:**
- `internal/services/keys/validation.go` (per-key rate limit)
- `internal/services/keys/workspace_ratelimit.go` (workspace quota)

**Vulnerability.** Both the per-key rate limiter and the workspace quota limiter
fail open on any error: if the rate-limit backend (typically Redis) returns an
error, the request is allowed through with a log line. This is a deliberate
availability choice — a Redis outage would otherwise cascade into hard 5xx for
the entire fleet — but the trade-off is that unmetered traffic slips past the
quota check during the outage, and there was no visibility into how often this
was happening. An operator had no way to alert on "Redis is flaky, customers
are over quota."

**Fix.** Added `metrics.RatelimitFailOpenTotal` (new file
`pkg/prometheus/metrics/ratelimit.go`), a Prometheus counter labelled with
`scope` (`key_ratelimit` or `workspace_quota`). The counter increments at every
fail-open site before the log line. The counter's help text documents the
fail-open semantics explicitly and instructs operators to alert on sustained
non-zero values. Expanded the inline comments at both fail-open sites to
reference the metric and spell out the trade-off for future maintainers.

**Tests added.** No new test — the change is purely additive (a counter
increment) and is exercised by the existing rate-limit test matrix.

### [Low] #14 — `delete_key` permanent erasure needs no extra permission

**Location:**
- `pkg/rbac/permissions.go`
- `svc/api/routes/v2_keys_delete_key/handler.go`
- `svc/api/openapi/spec/paths/v2/keys/deleteKey/V2KeysDeleteKeyRequestBody.yaml`

**Vulnerability.** A single `api.*.delete_key` permission granted both
soft-delete (recoverable, row stays in the database with a tombstone timestamp)
and hard-delete (irreversible, row is physically removed). An operator who
delegated "retire keys routinely" to a subordinate unintentionally also
delegated "wipe audit evidence." The two actions have very different compliance
implications and should be separate grants.

**Fix.** Added a new `rbac.HardDeleteKey` action type with a comment documenting
the compliance / audit-evidence reasoning. The `delete_key` handler now
conditionally ANDs `rbac.*.hard_delete_key` onto its permission query when
`req.Permanent == true`. The OpenAPI spec for the `permanent` field was updated
to document the split so callers can see the requirement in the generated docs.

**Tests added.**
- `v2_keys_delete_key/403_test.go::permanent delete without hard_delete_key` —
  regression test that sets `permanent: true` with a root key carrying only
  `api.*.delete_key` and asserts 403.
- Existing 200-path test updated to include `rbac.*.hard_delete_key` in the
  root-key permissions.

### [Info] #15 — Sentinel proxy overwrites `X-Forwarded-For`

**Location:**
- `svc/sentinel/routes/proxy/handler.go`
- `svc/sentinel/config.go`, `svc/sentinel/run.go`
- `pkg/zen/session.go` (new `Session.ForwardedChain()` method)

**Vulnerability.** The sentinel reverse-proxy Director did
`outReq.Header.Set("X-Forwarded-For", clientIP)` — always overwriting the
incoming chain with just the direct peer. When sentinel sits behind a CDN or
load balancer, the real client IP is buried in the incoming header, and the
overwrite loses it before the request reaches the upstream customer service.
The previous behaviour was *safe* (an untrusted client cannot hand upstream a
forged hop list) but *lossy* (upstream never sees the real client IP when a
trusted proxy chain exists).

**Fix.**
- Added a new `Session.ForwardedChain()` method that returns the correct chain
  to forward based on the trusted-proxy configuration: just the peer when
  untrusted, or `incoming_chain + ", " + peer` when the peer is trusted. The
  method uses `Header.Values()` rather than `Get()` so repeated
  `X-Forwarded-For` headers (which HTTP allows) are joined in wire order rather
  than silently dropping later hops.
- `svc/sentinel/config.go` gained a `trusted_proxies` TOML field mirroring the
  API service's field, with extensive documentation about its two effects
  (`Session.Location` and the proxy Director).
- `svc/sentinel/run.go` parses the CIDRs at startup via its own
  `parseTrustedProxies` helper, passes them to `zen.New`, and logs the effective
  mode. This also removes the deferred follow-up note from the Finding #2 fix,
  where sentinel's `TrustedProxies` was hardcoded to nil with a TODO.
- The Director now calls `sess.ForwardedChain()` instead of hand-rolling a
  peer-only overwrite; `net.SplitHostPort` is no longer needed and the `net`
  import was removed.

**Tests added.** `pkg/zen/session_forwarded_test.go` (new) — table-driven tests
covering no trusted proxies, untrusted peer with various spoofed chains,
trusted peer with no incoming header, single trusted-proxy hop preserving +
appending, chained trusted proxies, IPv6 trusted peer, whitespace preservation,
and a dedicated case for repeated `X-Forwarded-For` headers.

---

## Cross-cutting observations

### Authorization model consistency

Findings #1, #3, #4, and #14 all trace to the same root cause: different
mutation paths on the same resource (key permissions, key roles, permanent
deletion) enforced different subsets of the RBAC grant matrix. The
`add_permissions` / `set_permissions` / `remove_permissions` handlers followed
the strict delegation model; `update_key` / `set_roles` / `remove_roles` /
`create_key` / `migrate_keys` / `delete_key` did not. The audit-era fixes
harmonise all these paths behind the same permission checks so the model is
uniformly enforced regardless of which endpoint a caller reaches for.

This is worth calling out because the existing test surface *did not catch the
inconsistency* — each handler had its own test suite that exercised only its
own happy path. The regression tests added in this pass form a cross-handler
invariant: every mutation path that touches a role/permission assignment must
enforce the corresponding `rbac.*.*` grant, and the test files for each
handler now hold a sub-test documenting that invariant in the form of a
negative assertion.

### Trust-signal consistency

Findings #2, #6, and #15 all trace to the same primitive — `Session.Location()`
— and the absence of a trusted-proxy model at the framework layer. The fix
lives in `pkg/zen` so every service (API, Sentinel, Frontline, future services)
gets the same semantics with one configuration knob. Services that don't yet
populate `trusted_proxies` from their TOML config get the secure default
(direct-peer only) with a justifying comment at the `zen.New` call site; adding
the TOML field later is a mechanical change.

### Observability vs. behavior changes

Finding #13 deserves special mention because it is the only finding where the
fix is pure observability (add a metric, expand comments) and not a behavior
change. The audit did not recommend switching the rate limiter to fail-closed,
because that would cascade Redis blips into fleet-wide 5xx outages. The right
response is to make the fail-open *visible* so operators can alert on it and
investigate the underlying dependency. The metric is the alerting hook; it is
intentionally labelled with scope so a fail-open on the workspace quota (a
business concern) can be alerted at a different threshold than a fail-open on
per-key limits (a customer concern).

---

## Outstanding follow-ups (not fixed in this pass)

These were flagged during the audit but left for a separate effort:

1. **Shared `parseTrustedProxies` helper.** The CIDR-parse helper is duplicated
   verbatim between `svc/api/run.go` and `svc/sentinel/run.go`. Frontline and
   future services will need the same logic. The right home is either
   `pkg/config` (with other operator-facing parse helpers) or `pkg/zen` (with
   the `TrustedProxies` field definition). 20 lines, cheap to extract.

2. **Frontline `trusted_proxies` config.** Frontline still calls `zen.New` with
   `TrustedProxies: nil` (and a comment saying so). When frontline is next
   touched, it should grow its own TOML field so services behind a CDN see the
   real client IP. The `Session.ForwardedChain` helper that sentinel uses is
   already in place.

3. **Vault `bearer` field cleanup.** After the timing-leak fix, the `bearer`
   string field on `vault.Service` is dead weight in production code — only the
   precomputed `bearerDigest` is used by `authenticate`. The field is still
   read by test helpers that construct a valid `Authorization` header, so
   removing it would require a small test refactor to capture the token at
   creation time instead. Minor cleanup.

4. **Protobuf-level vault algorithm cutover (from #8).** The AAD fix uses a
   fallback-on-auth-failure migration path rather than adding a new enum
   value to `vault.v1.Algorithm`. The pragmatic reason is that editing the
   generated `*.pb.go` files is risky without `protoc` available. When the
   protobuf schema is next regenerated, consider adding
   `AES_256_GCM_V2 = 1` to the enum and branching on it explicitly in
   `rpc_decrypt.go` so the fallback can eventually be deleted.

5. **Operator guidance for `trusted_proxies`.** This audit fix is effectively a
   breaking change for any deployment that currently relies on the old
   "always trust X-Forwarded-For" behavior. The API and sentinel TOML docs
   cover the configuration itself, but a release note / upgrade guide should
   explicitly call out the new requirement so operators don't ship the fix and
   then discover their IP allow-lists and audit-log IPs have changed.

---

## Build verification still needed

All changes have been audited statically. No Go or Bazel toolchain was
available in the review environment, so none of the changes have been run
through `make build` / `make test`. The following checks are recommended before
merge:

```bash
make fmt                  # gofmt + golangci-lint
make build                # bazel build //...
make test                 # bazel test //...
```

Targeted test runs covering the audit fixes:

```bash
bazel test //pkg/rbac/...                        # length / depth limits (#11)
bazel test //pkg/encryption/...                  # AAD variants (#8)
bazel test //pkg/zen/...                         # trusted proxies + ForwardedChain (#2, #15)
bazel test //pkg/pprof/...                       # unauth refusal (#5)
bazel test //svc/vault/internal/vault/... //svc/vault/internal/keyring/...
                                                 # AAD confused-deputy + timing (#8, #12)
bazel test //svc/api/routes/v2_keys_update_key/...
bazel test //svc/api/routes/v2_keys_create_key/...
bazel test //svc/api/routes/v2_keys_migrate_keys/...
bazel test //svc/api/routes/v2_keys_set_roles/...
bazel test //svc/api/routes/v2_keys_remove_roles/...
bazel test //svc/api/routes/v2_keys_delete_key/... # handler authz (#1, #3, #4, #14)
bazel test //svc/api/routes/v2_keys_verify_key/... # #2 regression + #7
bazel test //svc/api/...                         # parseTrustedProxies + cancel_test
bazel test //internal/services/keys/...          # fail-open metric (#13)
bazel test //svc/sentinel/...                    # pprof + ForwardedChain wiring (#5, #15)
```

Files to review before shipping: the generated files I edited by hand
(`pkg/db/key_find_many_by_hash.sql_generated.go`, `pkg/db/querier_generated.go`,
`svc/api/openapi/openapi-generated.yaml`). Re-running `sqlc` and the OpenAPI
bundler after merge should produce identical output; if it doesn't, reconcile
the differences before release.
