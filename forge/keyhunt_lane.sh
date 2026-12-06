#!/bin/sh
# Continuous keyhunt money lane, race-aware order (2026-12-06):
#   1. scan IMMEDIATELY against the PREVIOUS pass's live-coin registry +
#      known/pool table (~11 min) - a mid-run faucet refill is caught by
#      the next pass only ~35 min later, and the pool is competitive
#      (priv-13's coin was sniped by another hunter while we watched).
#   2. harvest fresh live recent-block coins into the registry (slow over
#      tor).
#   3. re-scan (~11 min) so the FRESH harvest is covered in the SAME pass.
# A verified sweep exits 0 and the lane stops for a human to book.
cd /home/kaliuser/mattevo-ops
echo $$ > /tmp/kh_lane.pid      # live.py lane_state reads this for "lane RUNNING"
while :; do
    # restart EVERY pass: keyhunter.py is read at process start, so an
    # edited lane script would otherwise never take effect (2026-12-06).
    setsid /tmp/keyhunt_pass.sh
    rc=$?
    [ $rc -eq 0 ] && { echo "[keyhunt-lane] SWEEP BOOKED at $(date -u +%FT%TZ) - stopping lane" >> /tmp/kh_lane.log; exit 0; }
    echo "[keyhunt-lane] pass exited code $rc at $(date -u +%FT%TZ); sleeping 30min" >> /tmp/kh_lane.log
    sleep 1800
done
