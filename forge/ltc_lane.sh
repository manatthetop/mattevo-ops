#!/bin/sh
# Real-Litecoin candidate lane (ltcpool.py). One pass, then a long sleep:
# the funded set barely moves, and Blockchair 430-blacklists a spammy IP.
# Never exits; re-checks every LTC_REPASS seconds (default 6h).
cd /home/kaliuser/mattevo-ops
echo $$ > /tmp/kh_ltc_lane.pid
LTC_REPASS=${LTC_REPASS:-21600}
while :; do
    python3 -I -u ltcpool.py >> /tmp/kh_ltc.log 2>&1
    echo "[ltc-lane] pass exited code $? at $(date -u +%FT%TZ); sleeping ${LTC_REPASS}s" >> /tmp/kh_ltc.log
    sleep "$LTC_REPASS"
done
