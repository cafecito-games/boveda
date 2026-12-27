# Migrating from Infisical to Boveda

This runbook describes a project-neutral migration from Infisical to Boveda. It is suitable for an operator or coding agent, but deployment-specific project IDs, repository names, hostnames, secret paths, and credentials belong in a private migration plan rather than this document.

The migration follows four rules:

1. Inventory first and preserve exact secret bytes and folder paths.
2. Build and test least-privilege identities before moving consumers.
3. Run a dry-run before every import and require byte-for-byte verification.
4. Keep a rollback path until every consumer has passed an observation window.

## 1. Build a private migration plan

Record one row for each source project and migration root:

| Source project ID | Target slug | Environments | Root path | Consumers | Owner | Cutover window |
|---|---|---|---|---|---|---|
| `<infisical-project-id>` | `app` | `dev`, `prod` | `/` | CI, services, operators | `<team>` | `<date/time>` |

Also inventory:

- every Infisical identity, token, agent, credential bridge, and CI variable;
- every application or script that reads or writes secrets;
- any key-routing logic that sends certain paths to a separate project;
- exact output formats required by file-based consumers;
- protected GitHub environments, branches, tags, and reusable workflows;
- folders that broad CI or service identities must never read;
- retention, rollback, and source-deletion requirements.

Do not export secret values into the plan. Use source metadata, counts, names, paths, and digests when available.

## 2. Verify the destination

Before importing anything, confirm that the Boveda server is ready:

```sh
curl -fsS https://boveda.example.com/v1/healthz
curl -s -o /dev/null -w '%{http_code}\n' \
  https://boveda.example.com/v1/admin/status
boveda admin status --json
```

The Workload URL should return `200` for health and `404` for the Admin route. The final command must use the private Admin Listener and succeed with an authorized admin identity.

For production, also verify:

- the Master Key is backed up offline and the recovery copy is readable;
- S3 Bucket Versioning is enabled;
- the public listener terminates TLS directly and does not expose Admin routes;
- audit archival is healthy;
- the current encrypted backup can be restored in a non-production environment.

## 3. Design projects and identities

Map each source project to a stable Boveda slug. Preserve environment names unless a deliberate rename is documented. Keep especially sensitive material in a separate project when that simplifies the access boundary.

Create separate identities for distinct trust domains:

- GitHub Actions OIDC identities for CI, constrained by repository and protected environment or ref;
- Universal Auth identities for services and brokers, one per host or workload;
- private operator identities for write-capable maintenance;
- separate identities for highly sensitive control-plane or signing material.

Example read-only CI identity:

```yaml
id: app-ci
name: app-ci
description: Read-only GitHub Actions identity
auth_type: oidc
network_scope: any
token_ttl_seconds: 3600
max_ttl_seconds: 7200
oidc:
  provider: github
  issuer: https://token.actions.githubusercontent.com
  audience: https://boveda.example.com
  subject: "repo:example-org/example-app:environment:*"
  claims:
    repository: ["example-org/example-app"]
    ref: ["refs/heads/main"]
    environment: ["production"]
policies:
  - effect: allow
    projects: ["app"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["app"]
    environments: ["prod"]
    paths: ["/signing/**", "/backups/**"]
    actions: ["*"]
```

Apply the manifest through the private Admin Listener, then test both expected access and expected denial:

```sh
boveda identity apply -f app-ci.yaml --json
boveda identity oidc test app-ci \
  --claim iss=https://token.actions.githubusercontent.com \
  --claim aud=https://boveda.example.com \
  --claim sub=repo:example-org/example-app:environment:production \
  --claim repository=example-org/example-app \
  --claim ref=refs/heads/main \
  --claim environment=production --json
boveda identity policy check app-ci --action read \
  --project app --env prod --path /deploy/token \
  --listener workload --json
boveda identity policy check app-ci --action read \
  --project app --env prod --path /signing/private-key \
  --listener workload --json
```

The first policy check should be allowed and the second denied. Add negative OIDC tests for an untrusted repository, ref, and environment.

## 4. Authenticate without leaking credentials

Point the Boveda CLI at the private Admin Listener. Supply Infisical authentication through protected environment variables:

```sh
export INFISICAL_HOST=https://app.infisical.com
export INFISICAL_PROJECT_ID=<source-project-id>
```

Set either `INFISICAL_TOKEN` or the `INFISICAL_CLIENT_ID` and `INFISICAL_CLIENT_SECRET` pair in the operator's protected environment. Do not put credentials in command arguments, committed files, chat, migration reports, or CI logs.

## 5. Dry-run, import, and verify

Run a separate dry-run for each source project and root:

```sh
boveda import infisical \
  --source-project "$INFISICAL_PROJECT_ID" \
  --target-project app \
  --env dev,prod \
  --root-path / \
  --dry-run --json
```

Review the discovered environment, folder, and secret counts. Resolve warnings and unexpected scope before writing anything.

Then run the import with verification enabled:

```sh
boveda import infisical \
  --source-project "$INFISICAL_PROJECT_ID" \
  --target-project app \
  --env dev,prod \
  --root-path / \
  --verify --json
```

`--verify` reads every written secret back from Boveda and compares its SHA-256 digest for byte-for-byte parity. Any mismatch or warning requires investigation before cutover.

Inspect the result without revealing values:

```sh
boveda folder list --project app --env prod --recursive --json
boveda secret list --project app --env prod --path / --recursive --json
```

Compare names, paths, byte lengths, versions, and digests with the private inventory.

## 6. Migrate consumers

Move consumers in increasing order of risk.

### Applications and Go tools

Use the public Go SDK when an application needs direct access. Preserve existing key names and exact bytes. Prefer a token-file source for hosts running the broker:

```go
import client "github.com/cafecito-games/boveda/sdk/go"

apiClient, err := client.New(
	"https://boveda.example.com",
	client.WithTokenFile("/run/boveda/app-token"),
)
```

Keep the old backend selectable during the observation window so rollback is a configuration change.

### Processes that accept environment variables

Avoid materializing a dotenv file:

```sh
boveda run --project app --env prod --path /runtime -- ./start-service
```

### File-based consumers

Use a mode-`0600` output and verify the destination is ignored by version control:

```sh
git check-ignore config/app.local.cfg
boveda export --project app --env dev --path /client \
  --format ini --section app \
  --merge-file config/app.local.cfg \
  --out-file config/app.local.cfg --mode 0600
```

Preserve machine-local settings with `--merge-file` when appropriate. Add `--quote-values` when the consumer parses values as typed literals, as Godot's `ConfigFile` does: by default INI values are quoted only when they contain a quote, a line break, or surrounding whitespace. Store the secret itself without quotes. Compare generated files locally without printing their contents to logs.

### Long-running hosts

Use `boveda agent` with one Universal Auth identity per host. Store the long-lived client credential in a root- or service-owned protected file and expose only the rotating token sink to the consumer group:

```text
/etc/boveda/app.client-id       0440, owned by the broker service
/etc/boveda/app.client-secret   0440, owned by the broker service
/run/boveda/app-token           0640, rotating tmpfs sink
```

Consumers should set `BOVEDA_TOKEN_FILE=/run/boveda/app-token`.

### GitHub Actions

Use OIDC instead of stored client credentials. Set non-secret repository variables such as `BOVEDA_URL`, `BOVEDA_PROJECT`, and `BOVEDA_IDENTITY_ID`, then generate the authentication snippet:

```sh
boveda identity snippet app-ci --format github-actions-curl
```

Test protected-environment and pull-request behavior independently. A workflow that does not match the identity's repository, ref, environment, or audience must fail closed.

## 7. Cut over and observe

For each consumer:

1. verify its Boveda identity and policy with positive and negative checks;
2. switch only that consumer to Boveda;
3. exercise normal reads, writes, renewals, and restart behavior as applicable;
4. inspect recent audit events with `boveda audit list --actor <identity> --since 1h --json`;
5. keep Infisical read-only and available for rollback during the agreed observation window.

Rollback means switching the consumer to its previous backend configuration. Do not copy values through terminal output or temporary plaintext files.

## 8. Retire Infisical access

After every consumer completes the observation window:

- revoke Infisical machine identities, service tokens, and CI credentials;
- stop and disable legacy agents and credential bridges;
- remove legacy environment variables, repository secrets, and local credential files;
- verify no deployment manifests or workflows still reference Infisical;
- archive the private migration report and verification output according to policy;
- delete the Infisical project only when retention and rollback requirements permit it.

## Completion checklist

- [ ] Every source project, environment, and root is represented in the private plan.
- [ ] Every import dry-run was reviewed before writes occurred.
- [ ] Every completed import reports zero byte-for-byte verification mismatches.
- [ ] Metadata-only folder and secret inventories match expectations.
- [ ] CI trust is constrained by repository and protected environment or ref.
- [ ] Sensitive paths have explicit negative policy tests.
- [ ] Write-capable identities are private unless public access is explicitly required.
- [ ] Each host or workload has its own revocable identity.
- [ ] Public requests cannot reach Admin routes.
- [ ] Consumers survive token renewal and restart.
- [ ] Audit events contain the expected identities and no secret values.
- [ ] Legacy agents, credentials, variables, and files are retired.
- [ ] The source remains available until the rollback window closes.
