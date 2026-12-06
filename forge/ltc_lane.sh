#!/bin/sh
# Real-Litecoin candidate lane (ltcpool.py). One pass, then a long sleep:
# the funded set barely moves, and Blockchair 430-blacklists a spammy IP.
# Never exits; re-checks every LTC_REPASS seconds. ONE PASS PER DAY:
# 1..500 both forms = 745 addresses, blockchair's free tier is ~1000
# calls/IP/DAY, and every address is now one call (batch form 430s).
# Two 6h passes would need ~1490 calls and live at the cap forever.
cd /home/kaliuser/mattevo-ops
echo $$ > /tmp/kh_ltc_lane.pid
LTC_REPASS=${LTC_REPASS:-86400}
while :; do
    python3 -I -u ltcpool.py >> /tmp/kh_ltc.log 2>&1
    echo "[ltc-lane] pass exited code $? at $(date -u +%FT%TZ); sleeping ${LTC_REPASS}s" >> /tmp/kh_ltc.log
    sleep "$LTC_REPASS"
done
