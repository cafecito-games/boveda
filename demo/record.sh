#!/usr/bin/env bash
# Record a scripted, fully reproducible asciinema demo of Boveda.
#
# Everything shown in the recording really happens: this script builds the
# binary, starts a real `boveda serve` against a throwaway vault directory with
# a freshly generated 256-bit Master Key (KEK), seeds realistic projects and
# identities, then drives a tmux pane while asciinema records it headlessly.
#
# Usage:
#   demo/record.sh                 # record demo/boveda-demo.cast (+ .gif)
#   demo/record.sh --no-gif        # skip the agg GIF render
#   demo/record.sh --keep          # keep the run directory for inspection
#   demo/record.sh --pace 1.2      # slow every pause down by 20%
#   demo/record.sh --out /tmp/demo # choose where the .cast/.gif land

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_DIR="$REPO_ROOT/demo"
OUT_DIR="$DEMO_DIR"
COLUMNS_SIZE=128
ROWS_SIZE=30
RENDER_GIF=1
KEEP_RUN_DIR=0
PACE_FACTOR=1.0
TYPE_DELAY_SECONDS=0.015

WORKLOAD_PORT=18443
ADMIN_PORT=18444
BOOTSTRAP_ADMIN_TOKEN="bvd_adm_demo_bootstrap_token_0123456789abcdef"

while [ $# -gt 0 ]; do
	case "$1" in
	--no-gif) RENDER_GIF=0 ;;
	--keep) KEEP_RUN_DIR=1 ;;
	--pace)
		PACE_FACTOR="$2"
		shift
		;;
	--type-delay)
		TYPE_DELAY_SECONDS="$2"
		shift
		;;
	--size)
		COLUMNS_SIZE="${2%x*}"
		ROWS_SIZE="${2#*x}"
		shift
		;;
	--out)
		OUT_DIR="$2"
		shift
		;;
	-h | --help)
		sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "record.sh: unknown argument: $1" >&2
		exit 2
		;;
	esac
	shift
done

for tool in go tmux asciinema openssl python3 curl; do
	command -v "$tool" >/dev/null 2>&1 || {
		echo "record.sh: required tool not found: $tool" >&2
		exit 1
	}
done
if [ "$RENDER_GIF" -eq 1 ] && ! command -v agg >/dev/null 2>&1; then
	echo "record.sh: agg not found; rendering the .cast only (install with 'brew install agg')" >&2
	RENDER_GIF=0
fi

listening_pids() {
	lsof -t -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null || true
}
for port in "$WORKLOAD_PORT" "$ADMIN_PORT"; do
	if [ -n "$(listening_pids "$port")" ]; then
		echo "record.sh: port $port is already in use by PID(s) $(listening_pids "$port" | tr '\n' ' ')" >&2
		echo "record.sh: stop that process (a leaked demo server?) and try again" >&2
		exit 1
	fi
done

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/boveda-demo.XXXXXX")"
TMUX_SOCKET="$RUN_DIR/tmux.sock"
SESSION_NAME="boveda-demo"
TMUX_TARGET="$SESSION_NAME:0.0"
CAST_FILE="$OUT_DIR/boveda-demo.cast"
GIF_FILE="$OUT_DIR/boveda-demo.gif"
SERVER_PID=""

cleanup() {
	tmux -S "$TMUX_SOCKET" kill-server 2>/dev/null || true
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
	for port in "$WORKLOAD_PORT" "$ADMIN_PORT"; do
		for pid in $(listening_pids "$port"); do
			kill "$pid" 2>/dev/null || true
		done
	done
	pkill -f "$RUN_DIR/bin/boveda" 2>/dev/null || true
	if [ "$KEEP_RUN_DIR" -eq 1 ]; then
		echo "record.sh: run directory kept at $RUN_DIR" >&2
	else
		rm -rf "$RUN_DIR"
	fi
}
trap cleanup EXIT

echo "record.sh: run directory $RUN_DIR"
mkdir -p "$RUN_DIR/bin" "$RUN_DIR/data" "$OUT_DIR"

echo "record.sh: building boveda (CGO_ENABLED=0)"
DEMO_COMMIT="$(cd "$REPO_ROOT" && git rev-parse --short HEAD 2>/dev/null || echo unknown)"
DEMO_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
DEMO_VERSION="$(cd "$REPO_ROOT" && git describe --tags --abbrev=0 2>/dev/null || echo 0.1.0)"
(cd "$REPO_ROOT/server" && CGO_ENABLED=0 go build \
	-ldflags "-X main.version=$DEMO_VERSION -X main.commit=$DEMO_COMMIT -X main.date=$DEMO_DATE" \
	-o "$RUN_DIR/bin/boveda" ./cmd/boveda)

openssl rand -hex 32 >"$RUN_DIR/master.kek"
chmod 0400 "$RUN_DIR/master.kek"
sed -e "s|__DATA_DIR__|$RUN_DIR/data|g" \
	-e "s|__KEK_FILE__|$RUN_DIR/master.kek|g" \
	"$DEMO_DIR/boveda.demo.yaml.template" >"$RUN_DIR/boveda.yaml"
cp "$DEMO_DIR/github-ci.yaml" "$RUN_DIR/github-ci.yaml"

echo "record.sh: starting boveda serve and seeding demo vault"
BOVEDA_BOOTSTRAP_ADMIN_TOKEN="$BOOTSTRAP_ADMIN_TOKEN" \
	"$RUN_DIR/bin/boveda" serve --config "$RUN_DIR/boveda.yaml" >"$RUN_DIR/serve.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 40); do
	if curl -fsS "http://127.0.0.1:$ADMIN_PORT/v1/healthz" >/dev/null 2>&1; then
		break
	fi
	sleep 0.1
done

PATH="$RUN_DIR/bin:$PATH" RUN_DIR="$RUN_DIR" ADMIN_PORT="$ADMIN_PORT" \
	BOOTSTRAP_ADMIN_TOKEN="$BOOTSTRAP_ADMIN_TOKEN" \
	bash "$DEMO_DIR/seed.sh"

cat >"$RUN_DIR/bashrc" <<'BASHRC'
shopt -s checkwinsize
PS1='\[\033[1;36m\]❯\[\033[0m\] '
PS2='> '
unset PROMPT_COMMAND
export HISTFILE=/dev/null
set +o history
BASHRC

cat >"$RUN_DIR/profile.sh" <<ENVFILE
export PATH="$RUN_DIR/bin:\$PATH"
export BOVEDA_URL="http://127.0.0.1:$ADMIN_PORT"
export BOVEDA_TOKEN="$BOOTSTRAP_ADMIN_TOKEN"
export WORKER_SECRET="\$(cat '$RUN_DIR/worker-us-east.secret')"
export TERM=xterm-256color
export CLICOLOR_FORCE=1
export BASH_SILENCE_DEPRECATION_WARNING=1
cd "$RUN_DIR"
ENVFILE

echo "record.sh: starting tmux session ${COLUMNS_SIZE}x${ROWS_SIZE}"
cat "$RUN_DIR/profile.sh" "$RUN_DIR/bashrc" >"$RUN_DIR/demo.bashrc"
tmux -S "$TMUX_SOCKET" -f /dev/null new-session -d \
	-s "$SESSION_NAME" -x "$COLUMNS_SIZE" -y "$ROWS_SIZE" \
	"bash --noprofile --rcfile '$RUN_DIR/demo.bashrc' -i"
tmux -S "$TMUX_SOCKET" set-option -t "$SESSION_NAME" -g status off
tmux -S "$TMUX_SOCKET" set-option -t "$SESSION_NAME" -g default-terminal xterm-256color
tmux -S "$TMUX_SOCKET" set-option -t "$SESSION_NAME" -g history-limit 5000

export TMUX_SOCKET TMUX_TARGET
export DEMO_LIB="$DEMO_DIR/lib.sh"
export PACE="$PACE_FACTOR"
export TYPE_DELAY="$TYPE_DELAY_SECONDS"

bash "$DEMO_DIR/scenes.sh" &
DRIVER_PID=$!

echo "record.sh: recording to $CAST_FILE"
TERM=xterm-256color asciinema rec \
	--overwrite \
	--headless \
	--quiet \
	--window-size "${COLUMNS_SIZE}x${ROWS_SIZE}" \
	--idle-time-limit 1.8 \
	--title "Boveda — Minimal self-hosted secrets in one Go binary" \
	--command "tmux -S '$TMUX_SOCKET' attach-session -t '$SESSION_NAME'" \
	"$CAST_FILE"
REC_STATUS=$?

kill "$DRIVER_PID" 2>/dev/null || true
wait "$DRIVER_PID" 2>/dev/null || true

if [ "$REC_STATUS" -ne 0 ] || [ ! -s "$CAST_FILE" ]; then
	echo "record.sh: recording failed (exit $REC_STATUS)" >&2
	exit 1
fi

if [ "$RENDER_GIF" -eq 1 ]; then
	echo "record.sh: rendering $GIF_FILE"
	agg \
		--font-size 16 \
		--line-height 1.35 \
		--theme github-dark \
		--speed 1.15 \
		--fps-cap 24 \
		--idle-time-limit 1.8 \
		"$CAST_FILE" "$GIF_FILE"
fi

echo
echo "record.sh: done"
echo "  cast: $CAST_FILE"
[ "$RENDER_GIF" -eq 1 ] && echo "  gif:  $GIF_FILE"
echo "  play: asciinema play $CAST_FILE"
