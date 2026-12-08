# Huma Adoption and OpenAPI Publication

Date: 2026-12-08
Status: Approved design, not yet implemented
Sub-project: 2 of 3
Depends on: `2026-12-08-monorepo-restructure-design.md`
Followed by: `2026-12-08-ios-client-design.md`

## Purpose

Replace the hand-rolled `net/http` handler layer with [Huma v2](https://huma.rocks)
so that the OpenAPI 3.1 description of the Boveda API is generated from the Go
types that implement it, and can never drift from them.

The description is the build input for the generated Swift client in `ios/`. It
is not a documentation nicety: a wrong description produces a client that
compiles and then fails at runtime.

## Goals

- Every `/v1/*` operation is declared as a typed Huma operation.
- OpenAPI 3.1 documents are generated from those declarations, served at
  runtime and checked into the repository.
- CI fails if the checked-in documents disagree with the handlers.
- The HTTP wire format does not change in any observable way.

## Non-goals

- No change to `server/internal/vault`, `server/internal/policy`,
  `server/internal/crypto`, `server/internal/storage`, or
  `server/internal/audit`.
- No change to any URL, HTTP status code, JSON field name, or error body.
- No adoption of Huma's security-scheme enforcement. The description declares
  `bearerAuth`; authentication stays in existing middleware.
- No new endpoints, no request or response restructuring.

## Why Huma rather than a hand-written specification

A hand-written OpenAPI document is a second source of truth that must be
updated by hand whenever a handler changes, and nothing fails when it is not.
Huma derives the document from the same structs and tags that drive request
decoding, so the only way to change the wire format without changing the
document is to not change the wire format.

`humago` adapts `http.ServeMux`, which the server already uses, so the existing
middleware chain, rate limiting, trusted-proxy IP extraction, telemetry and
graceful shutdown are unaffected. Huma v2.38 requires Go 1.26, which `go.mod`
already declares.

## Architecture

### Package boundaries

A new package `server/internal/api/` owns the API contract.
`server/internal/server/` keeps owning transport.

| Package | Responsibility |
| --- | --- |
| `server/internal/api` | Huma operation declarations, input/output types, error mapping, document generation |
| `server/internal/server` | Listener construction, middleware chain, rate limiting, TLS, graceful shutdown |

This is a real improvement to existing structure, not incidental churn.
`server/internal/server/handlers.go` is 940 lines across 38 functions, each of which
currently interleaves four concerns: request decoding, input validation, the
vault call, and response or error serialization. Huma removes three of the four.
What remains in each handler is the vault call, which is the only part that was
ever specific to the operation.

### Operation groups and listeners

The existing wiring is not one route set per listener, and the migration must
preserve its actual shape:

- The workload mux registers the workload operation group, and additionally the
  admin group when `cfg.Server.AllowAdminOnWorkload` is set.
- The admin mux registers **both** groups.
- Each group is registered with a `model.ListenerKind`, which flows into policy
  evaluation — `network_scope=private_only` denies a request only when the
  listener is `workload` (`server/internal/policy/evaluator.go`). The same operation is
  therefore registered twice, once per listener kind, and behaves differently.

So `server/internal/api` exposes two registration functions,
`RegisterWorkloadOperations(api huma.API, listener model.ListenerKind)` and
`RegisterAdminOperations(...)`, and `server/internal/server` builds one `humago.New`
API per mux and calls the same combinations it calls today. The listener kind
stays an explicit parameter rather than becoming implicit in the API instance,
because it changes authorization behaviour.

### Documents are per operation group, not per listener

Describing listeners rather than groups has two problems: the admin listener
serves the union, so its document would duplicate every workload operation
(producing duplicate types in a generated client), and
`AllowAdminOnWorkload` would make the workload document configuration-dependent.

The two committed documents therefore describe the two **operation groups**:

- `api/workload.openapi.yaml` — the workload group
- `api/admin.openapi.yaml` — the admin group

Each declares its own `servers` entry. Both derive from the same operation
declarations the server registers, so they cannot drift from the handlers. The
documents state in their `description` that the admin listener serves the union
of both groups, since that fact is not expressible in either document alone.

### Operation declaration

Wire types stay defined once, in `server/internal/model`. Huma input and output types
are thin wrappers that add routing and parameter metadata:

```go
type GetSecretInput struct {
	Project      string `path:"project" doc:"Project slug"`
	Environment  string `path:"env" doc:"Environment slug"`
	Name         string `path:"name" doc:"Secret name"`
	Path         string `query:"path" doc:"Folder path, defaults to /"`
	IncludeValue bool   `query:"include_value" doc:"Include the decrypted value"`
}

type GetSecretOutput struct {
	Body model.SecretResponse
}
```

Operation IDs are chosen deliberately, because they become the generated Swift
method names: `listSecrets`, `getSecret`, `putSecret`, `deleteSecret`,
`listSecretVersions`, `rollbackSecret`, and so on.

### Authentication and the request principal

Authentication remains `net/http` middleware wrapped around each mux. It
resolves the bearer token once, evaluates network scope, and places the
authenticated principal in the request `context.Context`. Huma handlers read the
principal from the context they are given.

This is a deliberate choice over Huma's own middleware mechanism. The existing
rate-limit, trusted-proxy, audit and telemetry middleware are already
`net/http` handlers; introducing a second middleware abstraction for
authentication alone would mean two layers with different ordering semantics
around the same request.

## Wire compatibility

This is the section that governs the migration. Every item here is an
invariant, and a test exists for each.

### Error body

Boveda returns:

```json
{"error": "secret not found", "code": "not_found", "request_id": "01JF..."}
```

`sdk/go` parses exactly this shape. `APIError.Code` drives `IsNotFound`,
`IsUnauthorized`, `IsForbidden` and `IsConflict`, which the CLI, the broker
daemon (`server/internal/broker`), and the Infisical importer
(`server/internal/importer`) all
depend on for control flow.

Huma defaults to RFC 7807 `application/problem+json` with `status`, `title`,
`detail` and `errors`. Adopting that default silently breaks every existing
client.

Resolution: `server/internal/api/errors.go` defines a Boveda error type implementing
`huma.StatusError`, reporting `application/json` as its content type and
marshalling to the existing shape. `huma.NewError` is overridden to return it.
A single table maps `server/internal/model` typed error codes to HTTP status plus
`code` string.

### Validation failures

Huma validates against the generated JSON Schema before the handler runs, and
produces its own error for a missing required field or a type mismatch. These
must be coerced into the Boveda error shape with a stable code rather than
leaking Huma's `errors[]` array, which no existing client can parse.

### Query parameter parsing

Huma parses `bool` and `int` query parameters by its own rules. The current
handlers accept whatever `strconv.ParseBool` accepts, which includes `1`, `t`,
`T`, `TRUE`. A client sending `recursive=1` today must keep working.

Resolution: a table test enumerating the accepted and rejected forms for every
boolean and integer query parameter in the API — `include_value`,
`include_values`, `recursive`, `create_folders`, `expected_version`,
`target_version`, and the audit query filters — asserting status and parsed
value for each.

### The regression gate

`server/internal/server/server_test.go` and `sdk/go/client_test.go` must pass
**unmodified**. If a test requires modification to pass, that modification
describes a wire break, and the production change is wrong.

This gate is intentionally expensive. It is the reason the migration is worth
doing incrementally rather than in one rewrite.

## Document generation and the drift gate

### Nothing is served at runtime

Both `config.OpenAPIPath` and `config.DocsPath` are set to `""`, so the server
exposes no `/openapi.yaml`, no `/openapi.json` and no documentation UI.

Three reasons. The only consumer of the documents is the Swift build, which
reads committed files. Huma's bundled UI loads Stoplight Elements from a public
CDN, and a secrets server should not invite an authenticated operator's browser
to fetch executable code from a third party. And an unauthenticated description
of the full admin surface is free reconnaissance for anyone who finds the port.

This also removes a discrepancy that would otherwise need explaining: a
runtime-served document would describe a listener (the admin listener serving
the union of both groups), while the committed documents describe groups.
With no runtime endpoint there is exactly one form of the document.

### Checked in

Two documents are committed:

- `api/workload.openapi.yaml`
- `api/admin.openapi.yaml`

They are written by a new `task openapi` target, which runs a small generator
that constructs one Huma API per operation group against a throwaway mux and
marshals its document, without starting a listener.

`task ci` gains a step that regenerates both documents and fails on any diff.
This is the drift gate: a handler change that alters the wire format without
regenerating the documents cannot merge.

The committed documents, not a running server, are the build input for the
generated Swift client. This keeps the iOS build reproducible and offline.

## Testing

| Concern | Approach |
| --- | --- |
| Wire compatibility | Existing `server/internal/server` and `sdk/go` suites, unmodified |
| Error shape | Table test: every `server/internal/model` error code to exact status and JSON body |
| Validation errors | Table test: malformed requests produce the Boveda error shape |
| Query parsing | Table test: accepted and rejected forms per parameter |
| Operation behaviour | `humatest` per-operation tests for new input/output types |
| Document stability | Golden-file comparison against the committed documents |
| Cross-language contract | JSON fixtures exported for the Swift suite (below) |

### Fixtures for the Swift client

The handler tests gain a mode that writes their response bodies to
`api/testdata/fixtures/*.json`, one per operation, covering success and the
common error cases. These files are committed.

Sub-project 3 decodes these fixtures through the generated Swift types.
Code generation guarantees the client matches the description; it cannot
guarantee the description matches what the server actually emits. The fixtures
close that gap, and they are the strongest argument for keeping both
sub-projects in one repository.

## Risks

| Risk | Mitigation |
| --- | --- |
| Silent error-shape change breaks CLI, broker, importer | Error table test plus unmodified `sdk/go` suite |
| Query parsing tightened, breaking existing callers | Per-parameter acceptance table test |
| Huma validation rejects a request the vault previously accepted | Operation-level tests derived from existing handler tests |
| Large single commit becomes unreviewable | Sequenced below; workload and admin migrate separately |
| Generated document leaks internal detail | Review both documents by hand before committing them the first time |

## Sequence

1. Add the Huma dependency to `server/go.mod`. Create `server/internal/api`
   with both API constructors,
   the Boveda error type, and the `huma.NewError` override. No operations yet.
   Error table test passes.
2. Migrate workload operations: health, auth, folders, secrets, versions,
   rollback. Existing suites pass unmodified at each step.
3. Migrate admin operations: status, projects, environments, identities, client
   secrets, policy check, OIDC simulate, audit, backup, restore, rekey.
4. Delete `server/internal/server/handlers.go`. Reduce
   `server/internal/server/server.go` to transport wiring.
5. Add `task openapi`, commit both documents, add the CI diff gate.
6. Add the fixture export mode and commit `api/testdata/fixtures/`.

Steps 2 and 3 are each several commits. Steps 1, 5 and 6 are one each.

## Prerequisite for sub-project 3

Sub-project 3 additionally requires a new CLI command, `boveda identity
provision --qr`, which creates a device identity and renders its enrollment
payload as a terminal QR code. It is specified in the iOS design document
because its payload format is an iOS concern, but it is implemented in this
repository and should land after step 6.

## Acceptance criteria

- [ ] All 38 `/v1/*` operations are declared as Huma operations.
- [ ] `server/internal/server/handlers.go` is deleted.
- [ ] `server/internal/server/server_test.go` and `sdk/go/client_test.go` pass
      with no modifications relative to the pre-migration revision.
- [ ] Error shape, validation error, and query parsing table tests pass.
- [ ] `api/workload.openapi.yaml` and `api/admin.openapi.yaml` are committed and
      validate as OpenAPI 3.1.
- [ ] `task ci` fails when a handler changes without document regeneration.
- [ ] Neither listener serves a description or documentation UI: `/openapi.yaml`,
      `/openapi.json` and `/docs` all return 404.
- [ ] `AllowAdminOnWorkload` still registers the admin group on the workload
      listener, and the listener kind still reaches policy evaluation.
- [ ] `api/testdata/fixtures/` is committed, one file per operation outcome.
- [ ] `task ci` passes, including `CGO_ENABLED=0` build and race tests.
