# Agent Playbook: Migrating from Infisical to Boveda

Use this playbook when moving any project from Infisical to Boveda. Gather the source project IDs, environments, folder roots, consumers, identity requirements, and cutover constraints before changing either system. Follow the [authorization checks](../SKILL.md#before-using-the-cli) at each stage. A dry run does not authorize an import, cutover or retirement.

## Plan the target

Create a mapping for every source project before importing:

| Source project ID | Boveda project slug | Environments | Root path | Consumers | Required policy |
|---|---|---|---|---|---|
| `<infisical-project-id>` | `app` | `dev`, `prod` | `/` | CI, services, operators | CI read-only; operators write-capable |

Do not copy source UUIDs, repository names, hostnames, credentials, or internal paths into reusable documentation. Keep deployment-specific values in a private migration plan.

## Execution sequence

1. **Verify Boveda readiness.** Confirm the public Workload Listener serves `/v1/healthz` but not `/v1/admin/status`; confirm `boveda admin status --json` succeeds through the private Admin Listener; confirm the Master Key is backed up and storage versioning is enabled.
2. **Model least-privilege access.** Create target projects and environments. Define separate identities for CI, services, agents, and operators. Default write-capable identities to `private_only`; explicitly deny sensitive folders that a broad read rule should not expose.
3. **Dry-run each import.** Authenticate to Infisical through environment variables or a protected credential file, never through shell arguments. Run one dry-run per source project and root:
   ```sh
   boveda import infisical \
     --source-project "$INFISICAL_PROJECT_ID" \
     --target-project app \
     --env dev,prod \
     --root-path / \
     --dry-run --json
   ```
4. **Import and verify.** Review the dry-run counts, destination conflicts and rollback plan with the user. Once the exact import is approved, repeat without `--dry-run` and add `--verify`. Treat any mismatch or warning as a failed migration:
   ```sh
   boveda import infisical \
     --source-project "$INFISICAL_PROJECT_ID" \
     --target-project app \
     --env dev,prod \
     --root-path / \
     --verify --json
   ```
5. **Update consumers incrementally.** Prefer `BOVEDA_TOKEN_FILE` for hosts using `boveda agent`, GitHub OIDC for Actions, `boveda run` for process injection, and `boveda export --out-file ... --mode 0600` only when a consumer requires a file. Preserve existing key names, folder paths, and exact bytes.
6. **Prove access boundaries.** Run positive and negative `boveda identity oidc test` and `boveda identity policy check` cases before switching workloads. Verify expected reads, expected denials, token renewal, and audit entries without revealing secret values.
7. **Cut over with rollback available.** Move a low-risk consumer first, then production consumers. Keep Infisical read-only during the observation window. Roll back by restoring the old consumer configuration, not by copying secrets through logs or temporary plaintext files.
8. **Plan source retirement.** After the observation window, give the operator an inventory of legacy consumers, credentials and services. Leave shutdown, cleanup and source deletion to the operator after retention and rollback requirements are satisfied.

## Completion checks

- Every planned source project, environment, and root has a successful `--verify` report with zero mismatches.
- Metadata-only listings in Boveda match the expected names, folders, versions, and byte lengths.
- CI, services, agents, and operators can perform only their intended actions.
- Public requests cannot reach Admin routes; `private_only` identities fail on the Workload Listener.
- Migrated consumers no longer depend on Infisical credentials or agents.
- Audit events identify the new Boveda identities and contain no secret values.
