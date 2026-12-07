# Boveda Demo

A reproducible, fully automated asciinema recording of Boveda: split Workload/Admin server startup,
isolated project encryption, exact-byte secret storage, zero-`.env` `boveda run` injection,
declarative GitHub OIDC + allow/deny path policies, and the interactive Bubble Tea TUI.

Nothing in the recording is staged. `demo/record.sh` builds `boveda` with `CGO_ENABLED=0`,
generates a throwaway 256-bit Master Key (KEK), starts a real `boveda serve` against a temporary
vault directory, pre-seeds sample projects and identities with `demo/seed.sh`, and drives a real
terminal session in headless `tmux` while `asciinema` records it and `agg` renders the GIF.

## Replay

```sh
asciinema play demo/boveda-demo.cast
```

## Re-record

Requires `go`, `tmux`, `asciinema`, `openssl`, and optionally `agg` (`brew install agg`) for the GIF.

```sh
demo/record.sh                 # produces demo/boveda-demo.cast and demo/boveda-demo.gif
demo/record.sh --no-gif        # cast only
demo/record.sh --pace 1.25     # 25% slower pauses
demo/record.sh --out /tmp/demo # write artifacts elsewhere
```

Edit `demo/scenes.sh` to adjust the storyboard without touching the recording plumbing.
