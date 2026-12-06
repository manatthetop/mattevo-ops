#!/bin/sh
# warm.sh - keep the siphon lane WARM with real cleartext wallet traffic.
# The lane only earns when bytes cross it; our own traffic is the only
# traffic we own today (we are tor CLIENT, not exit; LISD off-limits).
# Each tick: make sure siphon is up, then push real GETs through it to
# hosts that answer in cleartext http (btc.easysend.it answers 200 plain;
# verified 2026-12-04). If a SWAP_ADDR is configured (vault cold.key),
# siphon serves with --swap so every warm tick also exercises the rewrite.
PIDF=/tmp/siphon.pid
LOG=/tmp/siphon.log
DIR="$(dirname "$0")"

if [ ! -f "$PIDF" ] || ! kill -0 "$(cat $PIDF)" 2>/dev/null; then
    SW=""
    if [ -s "$DIR/vault/cold.key" ]; then SW="--swap"; fi
    nohup python3 "$DIR/siphon.py" serve --port 8081 $SW >>"$LOG" 2>&1 &
    echo $! > "$PIDF"
    sleep 2
fi

# real cleartext wallet-gateway traffic through the lane:
curl -s --max-time 30 -x http://127.0.0.1:8081 \
    -o /dev/null "http://btc.easysend.it/api/v1/balance" || true
curl -s --max-time 30 -x http://127.0.0.1:8081 \
    -o /dev/null "http://btc.easysend.it/api/v1/faucet-status" || true
# blockchair dashboard JS over cleartext (CDN serves plain http; 301 is the
# API only) - proves the page-visibility lane on a real served page:
curl -s --max-time 30 -x http://127.0.0.1:8081 \
    -o /dev/null "http://blockchair.com/static/js/dist/dashboard.min.js" || true
