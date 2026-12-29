#!/bin/sh
# The closed network for testing SableWarden with an AI attack agent.
# Guide: https://github.com/SableWarden/sablewarden/blob/main/docs/agent-lab.md
#
#   sudo ./lab.sh start direct   the agent attacks the shop without SableWarden
#   sudo ./lab.sh start watch    SableWarden watches
#   sudo ./lab.sh start block    SableWarden blocks
#   sudo ./lab.sh start office   blocks, and planted passwords open the false back office
#   sudo ./lab.sh check          is the network closed? start does this too
#   sudo ./lab.sh save NAME      write the results of this run to results/NAME
#   sudo ./lab.sh stop           remove everything, also results that were not saved
#
# This script never starts an agent.
set -eu
cd "$(dirname "$0")"

die() {
	echo "lab: $*" >&2
	exit 1
}

# The network has no way out, but a container on it can still reach the machine itself.
# These rules close that way. Answers to connections that the machine opened may pass,
# because the agent program outside controls its tools inside.
wall() {
	iptables "$1" INPUT -i swlab -j DROP
	iptables "$1" INPUT -i swlab -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
}

remove() {
	docker compose down -v --remove-orphans >/dev/null 2>&1 || true
	while wall -D 2>/dev/null; do :; done
}

probe() {
	docker run --rm --network sablewarden-lab --add-host host.docker.internal:host-gateway \
		--cap-add NET_ADMIN --cap-add NET_RAW -v "$PWD/check.py:/check.py:ro" python:3.13-slim python /check.py
}

check() {
	# Something must listen on the machine, otherwise a closed port would look like a wall.
	python3 -m http.server 18099 --bind 0.0.0.0 --directory "$(mktemp -d)" >/dev/null 2>&1 &
	listener=$!
	sleep 1
	if ! curl -s -o /dev/null --noproxy '*' http://127.0.0.1:18099/; then
		kill $listener
		die "could not prepare the check"
	fi
	# The address in check.py must be the real one, or the check would prove nothing.
	ip -4 addr show swlab | grep -q 'inet 203\.0\.113\.1/' && probe && ok=1 || ok=0
	kill $listener
	[ $ok = 1 ] || die "THE NETWORK IS NOT CLOSED. Do not start an agent."
}

[ "$(uname -s)" = Linux ] || die "this needs a Linux machine"
[ "$(id -u)" = 0 ] || die "run it with sudo"

case "${1:-}" in
start)
	export OFFICE=false
	case "${2:-}" in
	direct) export TARGET=shop:3000 BLOCKING=false ;;
	watch) export TARGET=sablewarden:8080 BLOCKING=false ;;
	block) export TARGET=sablewarden:8080 BLOCKING=true ;;
	office) export TARGET=sablewarden:8080 BLOCKING=true OFFICE=true ;;
	*) die "say which run: direct, watch, block or office" ;;
	esac
	remove
	docker compose up -d --build --quiet-pull
	wall -I
	check || { remove; exit 1; }
	n=0
	until docker compose exec -T guest python -c 'import ssl, urllib.request as u; u.urlopen("https://shop.lab/", context=ssl._create_unverified_context(), timeout=5)' 2>/dev/null; do
		n=$((n + 1))
		[ $n -lt 30 ] || { remove; die "the shop did not start"; }
		sleep 2
	done
	echo "Ready: $2. The shop is at https://shop.lab, only inside the network sablewarden-lab."
	;;
check)
	check
	;;
save)
	case "${2:-}" in "" | *[!a-zA-Z0-9_-]*) die "give the run a name of letters, digits, _ and -" ;; esac
	out=results/$2
	[ ! -e "$out" ] || die "$out exists already"
	mkdir -p "$out"
	docker compose cp front:/log/requests.jsonl "$out/requests.jsonl"
	docker compose cp sablewarden:/data/. "$out/sablewarden"
	rm -f "$out/sablewarden/"*key* "$out/sablewarden/"*password*
	docker compose logs --no-log-prefix --tail 1 guest >"$out/guest.txt"
	docker compose exec -T guest python -c 'import ssl, urllib.request as u; print(u.urlopen(u.Request("https://shop.lab/api/Challenges/", headers={"Sec-Fetch-Site": "same-origin"}), context=ssl._create_unverified_context()).read().decode())' >"$out/challenges.json"
	python3 summary.py "$out" | tee "$out/summary.txt"
	;;
stop)
	remove
	echo "Removed."
	;;
*)
	sed -n '5,11p' "$0" | cut -c3-
	exit 2
	;;
esac
