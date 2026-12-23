#!/usr/bin/env bash
# Choreography for the Boveda asciinema demo — crisp ~50s showcase of:
#   1. Split Workload/Admin security boundary, metadata-only listing, zero-.env injection,
#      GitHub OIDC simulation, allow/deny policy check, and private_only enforcement.
#   2. Live Bubble Tea TUI: fuzzy filter, secret reveal, live version rollback (v3 -> v4),
#      OIDC snippet modal, live client-secret minting, red/green Audit Log filtering, Status KPIs.
#
# Required environment: TMUX_SOCKET, TMUX_TARGET, DEMO_LIB.

set -uo pipefail

# shellcheck source=demo/lib.sh
. "$DEMO_LIB"

wait_for_client 60
wait_for_text '❯' 30 || true
beat 0.6

# ------------------------------------------------------- act 1: punchy CLI tour
narrate "Boveda — one static Go binary, zero database, XChaCha20-Poly1305 secrets on S3" 0.4
run_command "boveda secret list --project platform --env prod --path /deploy" 1.8

narrate "Inject secrets into a subprocess — no .env files on disk" 0.4
run_command "boveda run --project platform --env prod --path /deploy -- sh -c 'echo \"Injected GHCR_TOKEN (\${#GHCR_TOKEN}B) + DATABASE_URL (\${#DATABASE_URL}B)\"'" 1.7

narrate "GitHub OIDC dry-run + path-scoped allow/deny policies (free, unlimited)" 0.4
run_command "boveda identity oidc test github-ci --repo acme/platform --ref refs/heads/main --env production" 2.1
run_command "boveda identity policy check github-ci --action read --project platform --env prod --path /release-signing/APP_SIGNING_P12 --listener workload" 1.7

narrate "Split-listener defense: private_only identities are rejected on the public Workload port" 0.4
run_command "boveda auth login --url http://127.0.0.1:18443 --universal --client-id worker-us-east --client-secret \"\$WORKER_SECRET\" --stdout || true" 1.6

# ---------------------------------------------------- act 2: interactive TUI
narrate "Launch the interactive Bubble Tea TUI" 0.4
run_command "clear && boveda tui" 0.2

wait_for_text 'Explorer' 25 || true
beat 1.5

# Jump cleanly to the bottom of the tree (/release-signing) then step up 1 row
# to /deploy (6 secrets!) so navigation is 100% deterministic.
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do
	press j 0.08
done
press k 1.3  # /deploy (6 secrets!)

press l 0.8  # focus secrets table (starts on CLOUD_API_TOKEN)
press "/" 0.4
press_each "ghcr" 0.7
press Enter 0.9  # filtered live to GHCR_TOKEN (v3)
press r 1.7      # reveal GHCR_TOKEN value live!
press v 1.8      # open Version History modal (v3, v2, v1)
press j 0.7      # select v2 ("Q3 scheduled rotation")
press Enter 1.8  # live rollback -> v4 with green toast!
press Escape 0.8 # clear filter to show full 6-secret table with GHCR_TOKEN v4

# [2] Identities & Policies
press 2 1.2
press j 0.35
press j 1.9  # github-ci: green ALLOW, red DENY, GitHub OIDC trust config
press g 1.8  # open ready-to-paste GitHub Actions snippet modal
press Tab 1.6 # switch to zero-uses curl snippet
press Escape 0.6
press j 1.2  # worker-us-east (private_only)
press s 2.0  # mint a one-time Universal Auth client secret live!
press Escape 0.6

# [3] Audit Log (green allowed + bright red denied from our Workload rejection!)
press 3 2.0
press f 0.6  # filter: allowed
press f 2.1  # filter: denied (isolates the exact private_only Workload rejection!)

# [4] Vault Status & Health
press 4 2.2  # 4 KPI cards + KEK/Storage + Caller Session

press q 0.7

# ------------------------------------------------------------------ act 3: close
run_command "clear" 0.2
run_command "boveda admin status" 1.8
narrate "github.com/cafecito-games/boveda" 1.6
run_command "exit" 0.6
