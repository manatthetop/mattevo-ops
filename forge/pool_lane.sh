#!/bin/sh
# Continuous faucet-pool sweep lane (poolsweep.py). Restart-on-death,
# own pidfile so live.py could watch it later, own log. A verified sweep
# exits 0 and the lane stops for a human to book at confirmation.
cd /home/kaliuser/mattevo-ops
echo $$ > /tmp/kh_pool_lane.pid
while :; do
    python3 -I -u poolsweep.py >> /tmp/kh_pool.log 2>&1
    rc=$?
    [ $rc -eq 0 ] && { echo "[pool-lane] SWEEP BOOKED at $(date -u +%FT%TZ) - stopping lane" >> /tmp/kh_pool.log; exit 0; }
    echo "[pool-lane] poolsweep exited code $rc at $(date -u +%FT%TZ); sleeping 300" >> /tmp/kh_pool.log
    sleep 300
done
