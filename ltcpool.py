#!/usr/bin/env python3
"""ltcpool: the same small-priv idea, on REAL Litecoin. Zero simulation.

The BTC faucet pool (privs 1..500-ish) is contested - other hunters watch
it too. Litecoin's chainz page shows a long list of small-priv range
winners, which means the game exists there, and far fewer bots run the
LTC version. This script scans privs 1..LTC_TO, derives each key's LTC
P2PKH address (version byte 0x30, same secp256k1 curve - reuse of the
BTC math is exact), and asks a REAL public LTC API for every balance.
Any non-zero answer is printed live and appended to /tmp/ltc_hits.txt;
balances are never fabricated - an address the API does not answer for
is recorded as no-answer, not as zero.

API: api.blockchair.com/litecoin/dashboards/addresses/a1,a2,... - up to
100 addresses per call, real JSON, live-verified 2026-12-06. Blockchair
429/430s if we spam it, so this lane keeps a slow, polite cadence: one
call per BATCH addresses, BATCH_PAUSE between calls.

Sweep: detection only for now. The report prints the priv so the sweep
can go through the repo's tx primitives once the LTC fee format is
proven against a real tx; a hit is money ONLY after it is spent to cold
and confirmed - never before.

Run:  python3 -I -u ltcpool.py            (one pass over 1..LTC_RANGE)
Env:  LTC_RANGE LTC_BATCH LTC_PAUSE
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # -I imports
from crypto import pub_uncompressed, pub_compressed              # noqa: E402
from tx import hash160, b58check                                 # noqa: E402

LTC_RANGE = int(os.environ.get("LTC_RANGE", "500"))
BATCH     = int(os.environ.get("LTC_BATCH", "100"))
PAUSE     = float(os.environ.get("LTC_PAUSE", "20"))
HITS      = "/tmp/ltc_hits.txt"
STATE     = "/tmp/kh_ltc_state.json"
API       = "https://api.blockchair.com/litecoin/dashboards/addresses/"
UA = {"User-Agent": "mattevo-ltc/1.0 (polite single-user lane)"}


def ltc_addr(priv, compressed=False):
    pub = pub_compressed(priv) if compressed else pub_uncompressed(priv)
    return b58check(bytes([0x30]) + hash160(pub))


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def batch_balances(addrs):
    """Real balances for <=100 addresses in one call. Returns dict
    addr -> {'bal': int litoshi or None, 'spent': bool} or None if the
    WHOLE call failed (None is never read as zero anywhere)."""
    url = API + ",".join(addrs)
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers=UA)
            d = json.loads(urllib.request.urlopen(req, timeout=30).read().decode())
            data = d.get("data")
            if data is None:                      # 430 blacklist / transient
                print("[%s] blockchair answered %s - backing off" %
                      (now(), (d.get("context") or {}).get("code")), flush=True)
                time.sleep(120 * (attempt + 1))
                continue
            out = {}
            for a in addrs:
                rec = data.get(a) or data.get(a.lower()) or {}
                bal = rec.get("balance")
                out[a] = {"bal": int(bal) if bal is not None else None,
                          "addr": rec.get("address", a)}
            return out
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                json.JSONDecodeError, OSError, ValueError) as e:
            print("[%s] batch fetch failed (%s) - retry %d" % (now(), e, attempt + 1),
                  flush=True)
            time.sleep(120 * (attempt + 1))
    return None                                   # no answer: never zero


def main():
    print("[%s] ltcpool starting: privs 1..%d, batches of %d, %ss pause"
          % (now(), LTC_RANGE, BATCH, int(PAUSE)), flush=True)
    # Build every candidate address (both forms, same convention as BTC pool)
    cands = []                                    # [(addr, priv, form)]
    for p in range(1, LTC_RANGE + 1):
        cands.append((ltc_addr(p), p, "u"))
        if p >= 256:
            cands.append((ltc_addr(p, True), p, "c"))
    st = {"lane": "ltcpool", "started": now(), "updated": now(),
          "range": LTC_RANGE, "candidates": len(cands), "checked": 0,
          "no_answer_batches": 0, "funded": [], "status": "running"}
    funded_total = 0
    for i in range(0, len(cands), BATCH):
        chunk = cands[i:i + BATCH]
        res = batch_balances([a for a, _, _ in chunk])
        if res is None:
            st["no_answer_batches"] += 1
            print("[%s] batch %d: NO ANSWER for %d addresses (not zero)" %
                  (now(), i // BATCH, len(chunk)), flush=True)
        else:
            st["checked"] += len(chunk)
            for a, p, form in chunk:
                rec = res.get(a) or {}
                bal = rec.get("bal")
                if bal:
                    line = ("LTC-HIT priv=%d form=%s addr=%s balance_litoshi=%d"
                            % (p, form, a, bal))
                    print("[%s] %s" % (now(), line), flush=True)
                    with open(HITS, "a") as fh:
                        fh.write(line + "\n")
                    funded_total += bal
                    st["funded"].append({"priv": p, "form": form, "addr": a,
                                         "litoshi": bal})
        st["updated"] = now()
        st["funded_litoshi"] = funded_total
        try:
            tmp = STATE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(st, f)
            os.replace(tmp, STATE)
        except OSError:
            pass
        time.sleep(PAUSE)
    st["status"] = "pass-complete"
    try:
        with open(STATE + ".tmp", "w") as f:
            json.dump(st, f)
        os.replace(STATE + ".tmp", STATE)
    except OSError:
        pass
    print("[%s] pass done: %d checked, %d funded, %s litoshi total, %d no-answer batches"
          % (now(), st["checked"], len(st["funded"]), f"{funded_total:,}",
             st["no_answer_batches"]), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
