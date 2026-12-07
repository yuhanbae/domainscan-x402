#!/bin/bash
# domainscan-x402 tunnel supervisor — ONE tunnel, liveness-checked.
#
# Deployment target: the instabox box. This file is the source of truth; the
# running copy lives at /data/home/x402svc/tunnel-sup.sh on the box.
#
# WHY THIS WAS REWRITTEN (2026-11-29)
# The old supervisor kept exactly one instance of three tunnels (bore,
# cloudflared, tunnelmole) and it had two failure modes that cost the service
# real uptime:
#   1. It checked PROCESS liveness only (`pgrep -f`), never tunnel liveness.
#      A tunnelmole session expired ("No matching tunnelmole domain for ...")
#      while its process kept running, so pgrep stayed green and the supervisor
#      never respawned it. The public URL was dead for hours while the box
#      reported healthy.
#   2. It guaranteed three tunnels even though only one ever worked. bore's
#      connections exited ~2s after connecting every time; cloudflared sat in
#      `ERR Register tunnel error ... Unauthorized: Tunnel not found` retry
#      loops forever. Both were pure waste.
#
# NEW RULE: one tunnel (tunnelmole — the clean edge that does not inject
# x-robots-tag: none), and it is only considered alive if the CURRENT URL
# actually answers 200 on /healthz. The URL is re-derived from the tunnel log
# each cycle, so rotation is self-healing and discover_url() always finds it.
#
# Bounded: max 1 respawn per 45s, so a broken tunnel cannot spin the CPU.

set -u
DIR=/data/home/x402svc
LOG=$DIR/mole.log
URLCACHE=$DIR/url.txt
SLEEP=45
LAST_SPAWN=0

log() { echo "[tunnel-sup $(date -u +%FT%TZ)] $*" >> $DIR/tunnel-sup.log; }

current_url() {
  grep -oE 'https://[a-z0-9.-]+\.tunnelmole\.net' "$LOG" 2>/dev/null | tail -1
}

probe() {   # $1 = url -> prints the http code
  curl -s -m 25 -o /dev/null -w '%{http_code}' "$1/healthz" 2>/dev/null
}

spawn() {
  now=$(date +%s)
  if [ $((now - LAST_SPAWN)) -lt 40 ]; then
    log "spawn suppressed (rate limit)"; return
  fi
  LAST_SPAWN=$now
  log "spawning fresh tunnelmole (bounded)"
  setsid nohup npx -y tunnelmole@latest 8000 >> "$LOG" 2>&1 < /dev/null &
  sleep 20
}

log "supervisor start (single tunnelmole, liveness-checked)"
: >> "$LOG" 2>/dev/null

while :; do
  url=$(current_url)

  if [ -z "$url" ]; then
    log "no url in log yet"
    spawn
    url=$(current_url)
  fi

  if [ -n "$url" ]; then
    code=$(probe "$url")
    if [ "$code" = "200" ]; then
      echo "$url" > "$URLCACHE" 2>/dev/null
      log "OK $url ($code)"
    else
      log "DEAD $url (probe=$code) -> killing stale tunnelmole to force a fresh domain"
      pkill -f tunnelmole
      pkill -f 'npm exec tunnelmole'
      sleep 3
      : > "$LOG" 2>/dev/null
      spawn
      url2=$(current_url)
      [ -n "$url2" ] && echo "$url2" > "$URLCACHE" 2>/dev/null
      log "recovered candidate $url2"
    fi
  fi

  sleep $SLEEP
done
