#!/usr/bin/env python3
"""ltcpool: the same small-priv idea, on REAL Litecoin. Zero simulation.

The BTC faucet pool (privs 1..500-ish) is contested - other hunters watch
it too. Litecoin's small-priv range winners prove the game exists there
too, and far fewer bots run the LTC version. This script scans
privs 1..LTC_RANGE, derives each key's LTC P2PKH address (version byte
0x30, same secp256k1 curve - reuse of the BTC math is exact), and asks a
REAL public LTC explorer for every balance. Any non-zero answer is
printed live and appended to /tmp/ltc_hits.txt; balances are never
fabricated - an address the explorer does not answer for is recorded as
no-answer, not as zero.

API (primary): litecoinspace.org/api/address/<addr> - mempool.space's
Litecoin fork, same JSON shape as blockstream. No key, no daily cap;
current balance = funded_txo_sum - spent_txo_sum on chain PLUS the same
difference in mempool_stats (an unconfirmed faucet coin is still sweep
money, and the sweep path re-verifies against the live UTXO set anyway).
Live-verified 2026-12-06: real JSON, privs 1..265 sampled, all answered.

API (backup): api.blockchair.com/litecoin/dashboards/addresses/<addr>,
ONE address per call - the 100-wide comma-batch form 430'd this IP, and
the free tier is ~1000 calls/IP/DAY. Used only when litecoinspace stops
answering a whole chunk; a 429 there means the day's budget is spent, so
the pass STOPS and reports the rest as unprobed (never read as zero).

Sweep: detection only for now. The report prints the priv so the sweep
can go through the repo's tx primitives once the LTC fee format is
proven against a real tx; a hit is money ONLY after it is spent to cold
and confirmed - never before.

Run:  python3 -I -u ltcpool.py            (one pass over 1..LTC_RANGE)
Env:  LTC_RANGE LTC_BATCH LTC_PAUSE LTC_CALL_SPACING
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # -I imports
from crypto import pub_uncompressed, pub_compressed              # noqa: E402
from tx import hash160, b58check                                 # noqa: E402

LTC_RANGE = int(os.environ.get("LTC_RANGE", "500"))
BATCH     = int(os.environ.get("LTC_BATCH", "100"))       # reporting chunks
CALL_SPACING = float(os.environ.get("LTC_CALL_SPACING", "0.5"))  # per addr
PAUSE     = float(os.environ.get("LTC_PAUSE", "20"))      # between chunks
HITS      = "/tmp/ltc_hits.txt"
STATE     = "/tmp/kh_ltc_state.json"
LSPACE    = "https://litecoinspace.org/api/address/"
BCAIR     = "https://api.blockchair.com/litecoin/dashboards/addresses/"
UA = {"User-Agent": "mattevo-ltc/1.0 (polite single-user lane)"}


class DailyCap(Exception):
    """blockchair answered 429: this IP's ~1000 calls/day are spent."""


def ltc_addr(priv, compressed=False):
    pub = pub_compressed(priv) if compressed else pub_uncompressed(priv)
    return b58check(bytes([0x30]) + hash160(pub))


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _space_balance(addr):
    """Current (on-chain + mempool) balance in litoshi from
    litecoinspace.org, or None for NO ANSWER (never zero)."""
    for attempt in range(3):
        try:
            r = subprocess.run(
                ["curl", "-s", "--max-time", "25", LSPACE + addr],
                capture_output=True, text=True, timeout=40)
            d = json.loads(r.stdout)
            if d.get("address") != addr:       # "Invalid ... address" text
                return None
            cur = sum(d[s]["funded_txo_sum"] - d[s]["spent_txo_sum"]
                      for s in ("chain_stats", "mempool_stats"))
            return int(cur)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError,
                OSError, subprocess.TimeoutExpired):
            time.sleep(5 * (attempt + 1))
    return None


def _blockchair_balance(addr):
    """Backup: blockchair per-address JSON. int litoshi, or None for no
    answer. Returns ('cap', True) marker via exception-free channel:
    raises DailyCap so the caller can stop the whole pass."""
    for attempt in range(3):
        try:
            req = urllib.request.Request(BCAIR + addr, headers=UA)
            d = json.loads(urllib.request.urlopen(req, timeout=30).read().decode())
            ctx = d.get("context") or {}
            if d.get("data") is None:
                if ctx.get("code") == 429:
                    raise DailyCap(addr)
                time.sleep(150 * (attempt + 1))       # 430: back off hard
                continue
            rec = d["data"].get(addr) or {}
            bal = rec.get("balance")
            return int(bal) if bal is not None else None
        except DailyCap:
            raise
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                json.JSONDecodeError, OSError, ValueError):
            time.sleep(150 * (attempt + 1))
    return None


def batch_balances(addrs):
    """Balances for one chunk: litecoinspace first, one call per address;
    any address it did not answer gets ONE blockchair retry (and if that
    is the daily cap, the whole pass stops - honest and polite).
    Returns dict addr -> {'bal': int or None}."""
    out = {}
    for a in addrs:
        bal = _space_balance(a)
        if bal is None:
            try:
                bal = _blockchair_balance(a)
            except DailyCap:
                print("[%s] blockchair DAILY CAP reached at %s - ending "
                      "pass (rest unprobed, not zero)" % (now(), a),
                      flush=True)
                out[a] = {"bal": None}
                return out, True
        out[a] = {"bal": bal}
        time.sleep(CALL_SPACING)
    return out, False


def main():
    print("[%s] ltcpool starting: privs 1..%d via litecoinspace (blockchair "
          "backup), chunks of %d reported per line" % (now(), LTC_RANGE, BATCH),
          flush=True)
    # Build every candidate address (both forms, same convention as BTC pool)
    cands = []                                    # [(addr, priv, form)]
    for p in range(1, LTC_RANGE + 1):
        cands.append((ltc_addr(p), p, "u"))
        if p >= 256:
            cands.append((ltc_addr(p, True), p, "c"))
    st = {"lane": "ltcpool", "started": now(), "updated": now(),
          "range": LTC_RANGE, "candidates": len(cands), "checked": 0,
          "no_answer_addrs": 0, "funded": [], "status": "running"}
    funded_total = 0
    stopped = False
    for i in range(0, len(cands), BATCH):
        chunk = cands[i:i + BATCH]
        res, stopped = batch_balances([a for a, _, _ in chunk])
        na = sum(1 for a, _, _ in chunk if (res.get(a) or {}).get("bal") is None)
        if na == len(chunk):
            print("[%s] chunk %d: NO ANSWER for %d addresses (not zero)" %
                  (now(), i // BATCH, len(chunk)), flush=True)
        st["checked"] += len(chunk) - na
        st["no_answer_addrs"] += na
        for a, p, form in chunk:
            bal = (res.get(a) or {}).get("bal")
            if bal:
                line = ("LTC-HIT priv=%d form=%s addr=%s balance_litoshi=%d"
                        % (p, form, a, bal))
                print("[%s] %s" % (now(), line), flush=True)
                with open(HITS, "a") as fh:
                    fh.write(line + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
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
        if stopped:
            break                              # daily cap: rest stays unprobed
        time.sleep(PAUSE)
    st["status"] = "daily-cap" if stopped else "pass-complete"
    try:
        with open(STATE + ".tmp", "w") as f:
            json.dump(st, f)
        os.replace(STATE + ".tmp", STATE)
    except OSError:
        pass
    print("[%s] pass %s: %d confirmed-read, %d funded, %s litoshi total, "
          "%d no-answer addrs"
          % (now(), "stopped-at-cap" if stopped else "done",
             st["checked"], len(st["funded"]), f"{funded_total:,}",
             st["no_answer_addrs"]), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
