#!/usr/bin/env bash
# Two lab servers on 127.0.0.1, a baseline, one server restarted without hybrid,
# and the gate that must fail and name it. Offline. Experimental.
#
# Exits 0 only if the gate failed and named server B, and only server B.
# DEMO_DOWNGRADE (a or b) and DEMO_GROUPS change what is restarted and with
# which groups. The tests use them to see that this script can fail.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOPROXY=off GOFLAGS=-mod=readonly

downgrade=${DEMO_DOWNGRADE:-b}
new_groups=${DEMO_GROUPS:-X25519}
hybrid=X25519MLKEM768,X25519
[[ $downgrade == a || $downgrade == b ]] || { echo "demo: DEMO_DOWNGRADE must be a or b" >&2; exit 2; }

tmp=$(mktemp -d)
declare -A pid addr
cleanup() {
	for p in "${pid[@]}"; do
		kill "$p" 2>/dev/null || true
		wait "$p" 2>/dev/null || true
	done
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
	echo "demo: FAILED: $*" >&2
	exit 1
}

# start NAME PORT GROUPS runs a server and waits for the line with its address.
start() {
	local out
	exec {out}< <(exec "$tmp/labserve" -port "$2" -groups "$3")
	pid[$1]=$!
	IFS= read -r -t 10 "addr[$1]" <&"$out" || fail "server $1 did not start"
	exec {out}<&-
}

stop() {
	kill "${pid[$1]}"
	wait "${pid[$1]}" || fail "server $1 did not stop cleanly"
	unset "pid[$1]"
}

go build -o "$tmp/" ./cmd/quantalens ./cmd/labserve

start a 0 "$hybrid"
start b 0 "$hybrid"
echo "server A: ${addr[a]}"
echo "server B: ${addr[b]}"

echo
echo "== baseline =="
"$tmp/quantalens" scan "${addr[a]}" "${addr[b]}" --cbom "$tmp/baseline.cdx.json" ||
	fail "the baseline scan did not classify both servers"

name=${downgrade^^}
echo
echo "== server $name restarts with $new_groups =="
old=${addr[$downgrade]}
stop "$downgrade"
start "$downgrade" "${old##*:}" "$new_groups"
[[ ${addr[$downgrade]} == "$old" ]] || fail "server $name moved"
"$tmp/quantalens" scan "${addr[a]}" "${addr[b]}" --cbom "$tmp/current.cdx.json" ||
	fail "the second scan did not classify both servers"

echo
echo "== gate =="
code=0
"$tmp/quantalens" diff "$tmp/baseline.cdx.json" "$tmp/current.cdx.json" >"$tmp/diff.txt" || code=$?
cat "$tmp/diff.txt"

echo
[[ $code == 1 ]] || fail "the gate exited $code, expected 1"
grep -qF "tls:${addr[b]}  hybrid-lost:" "$tmp/diff.txt" || fail "the gate did not say that server B lost hybrid"
if grep -qF "tls:${addr[a]} " "$tmp/diff.txt"; then
	fail "the gate named server A, which did not change"
fi
echo "demo: OK: the gate failed, and named server B (${addr[b]}) as the one that lost hybrid"
