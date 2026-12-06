#!/bin/sh
# One race-aware pass of the keyhunt money lane. Exit 0 = sweep booked
# (lane stops); exit 1 = honest zero, do another pass later. Restarted
# fresh every pass so an edited copy takes effect immediately.
#   1. rescan vs the PREVIOUS pass's registry + known/pool table (~11 min)
#      - a mid-run refill is hunted ~35 min later, and the pool is
#      contested (priv-13's coin was sniped by another hunter live).
#   2. scan: harvest fresh recent-block coins (slow over tor), rebuild
#      the table, re-scan - fresh harvest covered in the SAME pass.
# Since 2026-12-06 late: keyhunter.py also DRAINS HITS MID-SCAN - a pool
# coin refilled while the engine is still running is swept the second the
# hit lands, not after the remaining minutes.
cd /home/kaliuser/mattevo-ops
if [ -s /tmp/kh_targets.txt ]; then
    # rebuild targets from registry+pool only (no harvest): cheap,
    # instant, and puts last pass's live coins in front of the engine.
    python3 -I -u keyhunter.py rescan >> /tmp/kh_lane.log 2>&1
    rc=$?
    [ $rc -eq 0 ] && exit 0
fi
python3 -I -u keyhunter.py scan --blocks 12 --txs 250 --limit 50000000 >> /tmp/kh_lane.log 2>&1
