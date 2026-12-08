# Boveda GitHub Action (`cafecito-games/boveda/action`)

Official zero-install GitHub Action for consuming scoped secrets from a self-hosted
[Boveda](https://github.com/cafecito-games/boveda) server using GitHub Actions OIDC
(with Universal Auth fallback).

- **Secretless by default:** exchanges a GitHub Actions OIDC JWT (`permissions: id-token: write`) for a short-lived Boveda bearer token.
- **Safe multiline & binary handling:** masks every fetched secret value, every non-empty line of multiline PEM keys, and both base64 and decoded forms before exporting to `GITHUB_ENV` or writing files.
- **Confined mode-`0600` temp files:** decodes UTF-8 or base64 binary secrets (`.p8`, `.p12`, SSH keys) directly to `$RUNNER_TEMP` while rejecting path traversal and symlinks.
- **Automatic `post:` cleanup:** revokes the Boveda session token and deletes every written temp file even if the job fails or is cancelled.

## Quickstart (GitHub OIDC)

Create a GitHub OIDC identity in Boveda (`boveda identity create-github-oidc` or `boveda identity apply`),
then add the action to your workflow:

```yaml
permissions:
  id-token: write
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Fetch secrets from Boveda
        uses: cafecito-games/boveda/action@action/v1
        with:
          url: https://boveda.example.com
          identity-id: app-deploy-ci
          project: my-app
          environment: prod
          path: /deploy
```

## Multiline Keys & Binary Files (`write-files`)

Write PEM keys or base64-encoded binary certificates to mode-`0600` files inside `$RUNNER_TEMP`.
Every file recorded in `outputs.written-files` is automatically removed in the action's `post:` step:

```yaml
      - name: Fetch signing material
        id: boveda
        uses: cafecito-games/boveda/action@action/v1
        with:
          url: https://boveda.example.com
          identity-id: ios-release-ci
          project: mobile
          environment: prod
          path: /apple-signing
          export-env: false
          write-files: |
            asc_api_key: apple/AuthKey.p8
            dist_certificate: apple/dist.p12

      - name: Use temporary signing files
        env:
          WRITTEN_FILES: ${{ steps.boveda.outputs.written-files }}
        run: |
          P8_PATH="$(jq -r '.asc_api_key' <<< "${WRITTEN_FILES}")"
          P12_PATH="$(jq -r '.dist_certificate' <<< "${WRITTEN_FILES}")"
          test -f "${P8_PATH}" && test -f "${P12_PATH}"
```

## Key Mapping, Prefixes & Selective Fetching

```yaml
      - name: Fetch selected secrets
        uses: cafecito-games/boveda/action@action/v1
        with:
          url: https://boveda.example.com
          identity-id: backend-ci
          project: api
          environment: prod
          path: /runtime
          secrets: |
            database_url
            signing_key
          env-prefix: APP_
          key-map: |
            database_url: DATABASE_URL
```

- Unmapped secret names are exported as `${env-prefix}${secret_name}` (for example, `APP_signing_key`).
- Explicit `key-map` entries override the exported variable name verbatim (not prefixed by `env-prefix`).
- When `secrets` is set and `recursive` is `false`, each secret is fetched individually via `GET /v1/projects/{project}/envs/{env}/secrets/{name}`, allowing least-privilege identities without folder `list` permission.

## Universal Auth Fallback

For environments where GitHub OIDC cannot be used, supply `client-id` and `client-secret`:

```yaml
      - name: Fetch secrets via Universal Auth
        uses: cafecito-games/boveda/action@action/v1
        with:
          url: https://boveda.example.com
          client-id: ${{ vars.BOVEDA_CLIENT_ID }}
          client-secret: ${{ secrets.BOVEDA_CLIENT_SECRET }}
          project: my-app
          environment: staging
          path: /ci
```

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `url` | yes | — | HTTPS base URL of the Boveda workload listener. |
| `identity-id` | OIDC | — | Boveda OIDC identity ID. |
| `audience` | no | normalized `url` | OIDC JWT audience claim. |
| `client-id` | Universal | — | Universal Auth client ID. |
| `client-secret` | Universal | — | Universal Auth client secret (masked immediately). |
| `project` | yes | — | Boveda project slug. |
| `environment` | yes | — | Boveda environment slug. |
| `path` | no | `/` | Secret folder path. |
| `recursive` | no | `false` | Fetch secrets recursively under `path`. |
| `secrets` | no | — | Optional newline- or comma-separated list of specific secret names to fetch. |
| `export-env` | no | `true` | Export fetched secrets to `GITHUB_ENV`. |
| `env-prefix` | no | — | Optional prefix prepended to unmapped exported environment variable names. |
| `key-map` | no | — | Multiline `secret_name: ENV_VAR_NAME` overrides for `GITHUB_ENV` export. |
| `write-files` | no | — | Multiline `secret_name: relative/path` entries written with mode `0600` inside `$RUNNER_TEMP`. |
| `export-token` | no | `false` | Export the masked `BOVEDA_TOKEN` to `GITHUB_ENV` for downstream CLI steps. |
| `revoke-token` | no | `true` | Revoke the session token in the `post:` hook. |
| `allow-insecure-http` | no | `false` | Permit `http://` URLs (intended for local or CI tests only). |

## Outputs

Outputs contain metadata only — secret values are never written to outputs.

| Output | Description |
| --- | --- |
| `secret-count` | Number of secrets fetched from Boveda. |
| `exported-keys` | JSON array of exported environment variable names. |
| `written-files` | JSON object mapping secret names to written `$RUNNER_TEMP` file paths. |

## Security & Error Handling

- **Fail-closed configuration:** rejects missing or ambiguous auth inputs, rejects non-HTTPS URLs unless `allow-insecure-http: true` is explicitly set, and rejects `write-files` paths that escape `$RUNNER_TEMP` or traverse symlinks.
- **Zero-leak logging:** secret values, OIDC JWTs, bearer tokens, and client secrets are never logged or embedded in error messages.
- **Bounded retries:** retries only idempotent `GET` requests on `429` (honoring `Retry-After`) and `5xx`; never retries `401`, `403`, or `POST` requests.
- **Verbatim policy diagnostics:** `403` denials surface Boveda's API `code` and policy evaluator reason verbatim.
- **Resilient `post:` cleanup:** removes all recorded temp files and revokes the session token on `always()`, tolerating already-expired tokens gracefully without failing the job.

## Development

Requires Node.js 24+ and [Task](https://taskfile.dev):

```sh
task action:install     # install npm dependencies in action/
task action:build       # bundle action/dist/{main,post}.js via esbuild
task action:test        # run TypeScript typecheck and node:test suite (including API fixture contract tests)
task action:check-dist  # rebuild and verify committed action/dist/ has zero drift
```
