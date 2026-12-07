#!/usr/bin/env bash
# Helpers for driving a tmux pane as if a human were typing into it.
#
# Expects TMUX_SOCKET and TMUX_TARGET to be exported by the caller.

: "${TYPE_DELAY:=0.032}"
: "${TYPE_CHUNK:=3}"
: "${PACE:=1.0}"

tmux_demo() {
	tmux -S "$TMUX_SOCKET" "$@"
}

# beat <seconds> — pause, scaled by PACE.
beat() {
	sleep "$(awk -v seconds="$1" -v pace="$PACE" 'BEGIN { printf "%.3f", seconds * pace }')"
}

# send_keys <key>... — forward tmux key names (Enter, Escape, Up, C-c, ...).
send_keys() {
	tmux_demo send-keys -t "$TMUX_TARGET" "$@"
}

# send_text <text> — type text so playback shows it appearing keystroke by
# keystroke via raw hex bytes so tmux never misinterprets metacharacters or UTF-8.
send_text() {
	local bytes chunk count byte
	bytes="$(printf '%s' "$1" | od -An -v -tx1 | tr '\n' ' ')"
	chunk=""
	count=0
	# shellcheck disable=SC2086
	for byte in $bytes; do
		chunk="$chunk $byte"
		count=$((count + 1))
		if [ "$count" -ge "$TYPE_CHUNK" ]; then
			# shellcheck disable=SC2086
			tmux_demo send-keys -t "$TMUX_TARGET" -H $chunk
			chunk=""
			count=0
			sleep "$TYPE_DELAY"
		fi
	done
	if [ -n "$chunk" ]; then
		# shellcheck disable=SC2086
		tmux_demo send-keys -t "$TMUX_TARGET" -H $chunk
		sleep "$TYPE_DELAY"
	fi
}

# run_command <text> [settle_seconds] — type a command, run it, wait for output.
run_command() {
	send_text "$1"
	beat 0.35
	send_keys Enter
	beat "${2:-1.6}"
}

# narrate <comment> [settle_seconds] — type a shell comment as an on-screen caption.
narrate() {
	send_text "# $1"
	beat 0.3
	send_keys Enter
	beat "${2:-0.5}"
}

# press <key> [settle_seconds] — single keystroke into a full-screen program.
press() {
	case "$1" in
	Enter | Escape | Space | Tab | BSpace | Up | Down | Left | Right | Home | End | PageUp | PageDown | C-* | M-* | S-* | F[0-9]*)
		send_keys "$1"
		;;
	*)
		send_text "$1"
		;;
	esac
	beat "${2:-0.9}"
}

# press_each <chars> [settle_seconds] — type into a TUI prompt (e.g. filter).
press_each() {
	send_text "$1"
	beat "${2:-0.6}"
}

# wait_for_text <pattern> [timeout_seconds] — poll the pane until a pattern shows up.
wait_for_text() {
	local pattern="$1" timeout="${2:-20}" waited=0
	while [ "$waited" -lt "$((timeout * 4))" ]; do
		if tmux_demo capture-pane -p -t "$TMUX_TARGET" 2>/dev/null | grep -q -- "$pattern"; then
			return 0
		fi
		sleep 0.25
		waited=$((waited + 1))
	done
	echo "demo: timed out waiting for pane text: $pattern" >&2
	return 1
}

# wait_for_client [timeout_seconds] — block until a client (the recorder) attaches.
wait_for_client() {
	local timeout="${1:-30}" waited=0
	while [ "$waited" -lt "$((timeout * 4))" ]; do
		if [ -n "$(tmux_demo list-clients -t "${TMUX_TARGET%%:*}" 2>/dev/null)" ]; then
			return 0
		fi
		sleep 0.25
		waited=$((waited + 1))
	done
	echo "demo: no recorder attached to the tmux session" >&2
	return 1
}
