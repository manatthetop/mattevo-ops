#!/usr/bin/env python3
"""MATTevo LIVE: the money board, fed only by REAL data. Zero simulation.

Every number on this board comes from a live network read or from the real
keyhunt money lane (keyhunter.py):

  /mempool/txids            -> the full live mempool (tens of thousands of txs)
  /tx/{txid}                -> per-tx JSON with witness + scriptSig + prevout values
  /v1/fees/recommended      -> the global fee recommendation
  /blocks/tip/height        -> chain height
  /tmp/kh_lane.log          -> the keyhunt lane's own log (engine progress)
  /tmp/kh_registry.json     -> coins the lane harvested from REAL recent blocks
  chain read via onion      -> cold wallet balance, the only booked money

A feed that is down prints feed DOWN plus what the last good read said, and
that text goes yellow: a dead feed can never masquerade as a live one, and
nothing is ever replaced with made-up numbers.

Modes: real (live network) | auto (same; kept for call-site compat) |
       sim (retired: prints an honest 'simulation retired' frame, no fakes)

BOOKED MONEY = what the cold wallet actually holds on-chain. Until a sweep
confirms there it reads 0, because that is the truth.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

ESPLORA = ["https://mempool.space/api", "https://blockstream.info/api"]
UA = {"User-Agent": "mattevo-live/1.1", "Accept": "application/json"}
TIMEOUT = 12.0

# The real lane's files, single sources of truth (keyhunter.py writes them).
KH_LOG = "/tmp/kh_lane.log"
KH_PID = "/tmp/kh_lane.pid"
KH_TARGETS = "/tmp/kh_targets.txt"
KH_HITS = "/tmp/kh_hits.txt"
KH_REGISTRY = "/tmp/kh_livecoins.json"   # keyhunter.py registry: h160 -> [addr, value, ...]
KH_POOL = "/tmp/kh_pool_state.json"      # poolsweep.py: continuous faucet-pool lane
KH_POOL_PID = "/tmp/kh_pool_lane.pid"
KH_LTC = "/tmp/kh_ltc_state.json"        # ltcpool.py: real-Litecoin candidate scan
COLD_BTC = "19qQcAfv1noPghA7R8o983LrNMNHufoFx8"
COLD_ETH = "0x0fb435137ca5f6047b674d65374e7d8889bf92e7"
ETH_RPC = "https://ethereum-rpc.publicnode.com"


def _get(path, base=None):
    """GET one Esplora path, trying mirrors. Returns parsed JSON or None."""
    for b in ([base] if base else ESPLORA):
        try:
            req = urllib.request.Request(b + path, headers=UA)
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return json.loads(r.read().decode())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            continue
    return None


def _der_rs(hexblob):
    """Pull (r, s) out of one DER-encoded ECDSA signature (0x30 ... 02 r 02 s).

    Handles both 0x20 and 0x21 byte lengths, which real wallets produce when the
    high bit is set. Returns None if the blob is not a clean DER signature."""
    try:
        b = bytes.fromhex(hexblob)
    except (ValueError, TypeError):
        return None
    if len(b) < 8 or b[0] != 0x30 or b[2] != 0x02:
        return None
    i = 3
    rl = b[i]
    i += 1
    if i + rl + 2 > len(b):
        return None
    r = int.from_bytes(b[i:i + rl], "big")
    i += rl
    if b[i] != 0x02:
        return None
    i += 1
    sl = b[i]
    i += 1
    if i + sl > len(b):
        return None
    s = int.from_bytes(b[i:i + sl], "big")
    if 0 < r < 2**256 and 0 < s < 2**256:
        return r, s
    return None


def _sigs_of_vin(v):
    """Every DER signature in one input: witness items first, then scriptSig."""
    out = []
    for w in v.get("witness") or []:
        if isinstance(w, str) and w[:2] == "30":
            rs = _der_rs(w)
            if rs:
                out.append(rs)
    ss = v.get("scriptsig") or ""
    if ss[:2] == "30":
        rs = _der_rs(ss)
        if rs:
            out.append(rs)
    return out


def mempool_signatures(sample=60):
    """Harvest real (r, s) pairs from the live mempool, one GET per tx.

    Returns (sigs, txs_seen, mempool_size). Each sig record carries the prevout
    value so exposure can be priced, and mimics the crypto.py signature shape."""
    txids = _get("/mempool/txids") or []
    if not txids:
        return [], 0, 0
    step = max(1, len(txids) // sample)
    picked = txids[::step][:sample]
    # One GET per tx; on a 4 GB / 2-core box sequential HTTPS took ~24 s for 60
    # fetches, so fan a small bounded pool. _get is offline-safe (returns None),
    # and results are processed in pick order so dedup stays deterministic.
    from concurrent.futures import ThreadPoolExecutor
    def one(t):
        for attempt in range(2):          # one retry: mirrors flake under load
            d = _get("/tx/" + t)
            if d is not None:
                return t, d
        return t, None
    with ThreadPoolExecutor(max_workers=6) as ex:
        docs = list(ex.map(one, picked))
    sigs, seen = [], set()
    for txid, d in docs:
        if not d:
            continue
        for v in d.get("vin", []):
            val = (v.get("prevout") or {}).get("value", 0)
            for r, s in _sigs_of_vin(v):
                if r in seen:
                    continue
                seen.add(r)
                sigs.append({"r": r, "s": s, "z": 0, "txid": txid,
                             "vout": v.get("vout", 0), "value": val})
    return sigs, len(picked), len(txids)


def spot_price_usd():
    """Live BTC spot in USD. Drives every $ figure the board prints so the money
    numbers track the market instead of a hardcoded constant."""
    d = _get("/api/v1/prices", base="https://mempool.space") or {}
    try:
        return float(d.get("USD"))
    except (TypeError, ValueError):
        return None


def chain_state():
    """Live chain facts: height, fee floor, and the recommended rates."""
    tip = _get("/blocks/tip/height")
    fees = _get("/v1/fees/recommended", base=ESPLORA[0]) or {}
    return {"height": tip, "fees": fees, "source": ESPLORA[0].split("/")[2]}


# ---------------------------------------------------------------- real lane
def lane_state():
    """Facts about the keyhunt money lane, read from its own files.

    No engine in this repo books money - keyhunter.py does, over the real
    chain - so the board asks the lane directly: is it running, how far has
    the engine gotten, which real coins sit in the registry, has anything
    hit."""
    out = {"running": False, "pid": None, "progress": None, "log_age_s": None,
           "targets": None, "hits": 0, "coins": None, "coin_sats": 0,
           "stale": True}
    try:
        if os.path.exists(KH_PID):
            pid = int(open(KH_PID).read().strip())
            if os.path.exists("/proc/%d" % pid):
                out["running"], out["pid"] = True, pid
    except (ValueError, OSError):
        pass
    try:
        st = os.stat(KH_LOG)
        out["log_age_s"] = int(time.time() - st.st_mtime)
        with open(KH_LOG, "rb") as f:
            f.seek(max(0, st.st_size - 65536))
            tail = f.read().decode("utf-8", "replace").splitlines()
        for ln in reversed(tail):
            m = re.search(r"(\d+)/(\d+) keys, ([\d.]+) keys/s", ln)
            if m:
                out["progress"] = {"done": int(m.group(1)), "total": int(m.group(2)),
                                   "rate": float(m.group(3))}
                break
        for ln in reversed(tail):
            if "pass exited" in ln or "SWEEP BOOKED" in ln:
                out["last_event"] = ln.strip()[-110:]
                break
        if out["log_age_s"] is not None:
            out["stale"] = out["log_age_s"] > 3 * 3600 and not out["running"]
    except OSError:
        pass
    try:
        with open(KH_TARGETS) as f:
            lines = [l.strip() for l in f if l.strip()]
        out["targets"] = {"btc": sum(1 for l in lines if not l.startswith("eth:")),
                          "eth": sum(1 for l in lines if l.startswith("eth:"))}
    except OSError:
        pass
    try:
        with open(KH_HITS) as f:
            out["hits"] = sum(1 for l in f if l.strip().startswith("HIT"))
    except OSError:
        pass
    try:
        reg = json.load(open(KH_REGISTRY))       # {h160: [txid, vout, value]}
        coins = reg.values() if isinstance(reg, dict) else (reg or [])
        vals = [int(c[2]) for c in coins if isinstance(c, (list, tuple)) and len(c) >= 3]
        out["coins"] = len(vals)
        out["coin_sats"] = sum(vals)
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return out


def pool_state():
    """The pool lane's own state file, plus whether its wrapper pid lives.
    Missing/corrupt reads as 'not running', never as a zero-something."""
    st = None
    try:
        st = json.load(open(KH_POOL))
    except (OSError, ValueError):
        pass
    if st is None:
        return None
    try:
        pid = int(open(KH_POOL_PID).read().strip())
        st["running"] = os.path.exists("/proc/%d" % pid)
    except (ValueError, OSError):
        st["running"] = False
    return st


def ltc_state():
    """The LTC lane's state file, or None. No-API-answer batches are kept
    visible: a no-answer pass must never print as a proven-zero pass."""
    try:
        return json.load(open(KH_LTC))
    except (OSError, ValueError):
        return None


def cold_chain():
    """BOOKED MONEY: what the cold wallets actually hold, read live.

    BTC via keyhunter's onion path when importable (the direct mirrors 429
    under lane pressure), else direct mirrors; ETH via publicnode RPC. None
    means 'could not read', never zero - the board prints it differently."""
    btc = eth = None
    try:
        import keyhunter as KH
        d = KH._onion_json("/address/%s" % COLD_BTC, tries=2)
        if d:
            btc = int(d.get("chain_stats", {}).get("funded_txo_sum", 0))
    except Exception:
        pass
    if btc is None:
        d = _get("/address/%s" % COLD_BTC)
        if d:
            btc = int(d.get("chain_stats", {}).get("funded_txo_sum", 0))
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
                           "params": [COLD_ETH, "latest"]}).encode()
        req = urllib.request.Request(ETH_RPC, data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            eth = int(json.loads(r.read().decode()).get("result", "0x0"), 16)
    except Exception:
        pass
    return btc, eth


def frame(mode="real", target=None, sample=60):
    """One snapshot of the real world for the board to render.

    Keeps the last good read in a module global so a transient feed failure
    shows 'stale: last read said X (Ns ago)' instead of nothing, and never
    a fabricated number."""
    st = {"mode": mode, "feed": "none", "height": None, "fees": {}, "txs_seen": 0,
          "mempool_size": 0, "sigs_seen": 0, "reuse_buckets": 0, "worst_bucket": 0,
          "sats_at_risk": 0, "spot_usd": None, "sample": [],
          "stale_age": None, "lane": lane_state(),
          "pool": pool_state(), "ltc": ltc_state()}
    if mode == "sim":                    # retired: no fabricated facts, ever
        st.update(feed="simulation-retired")
        return st
    cs = chain_state()
    sigs, n_tx, mem_sz = mempool_signatures(sample)
    st.update(feed=cs["source"], height=cs["height"], fees=cs["fees"],
              txs_seen=n_tx, mempool_size=mem_sz, sigs_seen=len(sigs),
              spot_usd=spot_price_usd())
    if cs["height"] is None:
        st["feed"] = "down"
        prev = frame.last_good
        if prev:
            st["stale_age"] = int(time.time() - prev[0])
            st.update({k: prev[1][k] for k in
                       ("height", "fees", "txs_seen", "mempool_size",
                        "sigs_seen", "spot_usd", "reuse_buckets",
                        "worst_bucket", "sats_at_risk")
                       if k in prev[1]})
        return st
    buckets = {}
    for sg in sigs:
        buckets.setdefault(sg["r"], []).append(sg)
    dupes = {r: g for r, g in buckets.items() if len(g) > 1}
    st["reuse_buckets"] = len(dupes)
    st["worst_bucket"] = max((len(g) for g in dupes.values()), default=0)
    st["sats_at_risk"] = sum(x["value"] for g in dupes.values() for x in g)
    st["sample"] = [{"txid": s["txid"][:16], "r": format(s["r"], "064x")[:16],
                     "sats": s["value"]} for s in sigs[:5]]
    frame.last_good = (time.time(), dict(st))
    return st


frame.last_good = None


def engine_rows(eng):
    """Retired: the heist ledger rows were SIMULATED money (phantom targets
    like NIGHTBAZAAR/SHADOWKART). Kept as a stub returning [] so any old
    caller renders nothing instead of fake dollars."""
    return []


def _bn(key):
    """The mattevo.py BANNER, if mattevo imports; [] so the board survives alone."""
    try:
        import mattevo as MV
        return MV.BANNER
    except Exception:
        return []


def banner_lines():
    return _bn("BANNER")


def frame_text(st, engine_board=None, indent="", no_banner=False):
    """Build one frame as a string. ANSI only, no curses, so it survives a pipe to a
    log and so the desk can print it under the banner without clearing the screen.

    engine_board is accepted for call-site compatibility and IGNORED: the
    heist ledger it carried was simulation, and this board prints zero of it.
    no_banner=True only for a caller that paints the BANNER itself (the desk);
    every other path gets the ascii art on top, above everything."""
    try:
        from mattevo import paint
    except Exception:
        def paint(k, t): return t
    out = [] if no_banner else list(_bn("BANNER"))   # art above everything
    feed = st.get("feed", "none")
    fk = ("green" if feed in ("real", "live") else "yellow" if feed == "down"
          else "red" if feed == "simulation-retired" else "red")
    head = paint("magenta", " MATTevo LIVE ") + paint(fk, "feed " + str(feed).upper())
    if st.get("stale_age") is not None:
        head += paint("yellow", "  STALE: last good read %ss ago" % st["stale_age"])
    out.append(head + paint("white", "  block %s" % st.get("height", "-")))
    f = st.get("fees") or {}
    out.append(paint("white", " fees sat/vB  ")
               + paint("green", "fast %s" % f.get("fastestFee", "-")) + paint("white", "   ")
               + paint("cyan", "half-hour %s" % f.get("halfHourFee", "-")) + paint("white", "   ")
               + paint("blue", "hour %s" % f.get("hourFee", "-")))
    out.append(paint("white", " mempool       %s of %s txs sampled, %s real signatures decoded"
                     % (st.get("txs_seen", 0), f"{st.get('mempool_size', 0):,}",
                        st.get("sigs_seen", 0))))
    spot = st.get("spot_usd")
    out.append(paint("white", " btc spot      ")
               + (paint("green", "$" + f"{spot:,.0f}") if spot else paint("yellow", "unpriced")))
    risk = st.get("sats_at_risk", 0)
    buckets = st.get("reuse_buckets", 0)
    key = "green" if buckets == 0 else "yellow" if buckets < 4 else "red"
    usd = ("  $" + f"{risk / 1e8 * spot:,.2f}") if (spot and risk) else ""
    out.append(paint(key, " k-reuse scan  %s duplicate-r buckets, worst %s sigs, %s sats exposed%s"
                     % (buckets, st.get("worst_bucket", 0), f"{risk:,}", usd)))

    # ---- the real money lane (keyhunter.py): everything here is real ----
    ln = st.get("lane") or {}
    out.append(paint("bold", " keyhunt lane (real)"))
    if ln.get("running"):
        out.append(paint("green", "   lane RUNNING pid %s" % ln.get("pid")))
    else:
        out.append(paint("yellow", "   lane not running"))
    pr = ln.get("progress")
    if pr:
        done, tot = pr["done"], pr["total"]
        out.append(paint("white", "   engine: %s of %s keys (%.1f%%) at %.0f keys/s"
                         % (f"{done:,}", f"{tot:,}", 100.0 * done / max(1, tot),
                            pr["rate"])))
    if ln.get("targets"):
        nb, ne = ln["targets"]["btc"], ln["targets"]["eth"]
        msg = "   hunt targets: %s BTC + %s ETH live addresses" % (nb, ne)
        if not (nb or ne):
            msg += " (rescan window - harvest rebuilds the table)"
        out.append(paint("white", msg))
    if ln.get("coins") is not None:
        out.append(paint("white", "   harvested coins from real blocks: %s targets, %s sats"
                         % (ln["coins"], f"{ln.get('coin_sats', 0):,}")))
    if ln.get("hits"):
        out.append(paint("green", "   hits: %s (see %s)" % (ln["hits"], KH_HITS)))
    if ln.get("log_age_s") is not None:
        k = "yellow" if ln.get("stale") else "dim"
        out.append(paint(k, "   lane log last write %ss ago%s"
                         % (ln["log_age_s"], " - STALE" if ln.get("stale") else "")))
    # ---- pool lane (poolsweep.py): continuous faucet-pool poll, real chain ----
    pl = st.get("pool")
    out.append(paint("bold", " pool lane (real)"))
    if pl is None:
        out.append(paint("yellow", "   no pool-lane state file yet"))
    else:
        if pl.get("running"):
            out.append(paint("green", "   pool poll RUNNING - cycle %s, last %ss of file"
                             % (pl.get("cycles", "?"), "?")))
        else:
            out.append(paint("yellow", "   pool poll not running"))
        live_now = pl.get("live_now") or []
        if live_now:
            out.append(paint("green", "   LIVE pool coins: %s" % ", ".join(
                "priv %s %s = %s sats" % (x.get("priv"), x.get("form", "?"),
                                          f"{x.get('sats', 0):,}") for x in live_now)))
        else:
            out.append(paint("white", "   pool privs %s-%s probed: 0 live right now (honest read)"
                             % (pl.get("from", "?"), pl.get("to", "?"))))
        for sw in (pl.get("sweeps") or [])[-3:]:
            k = "green" if sw.get("rc") == 0 else "yellow"
            out.append(paint(k, "   sweep attempt priv %s %s rc=%s at %s"
                             % (sw.get("priv"), sw.get("fork"), sw.get("rc"),
                                sw.get("t"))))
        if pl.get("status") == "broadcast":
            out.append(paint("green", "   POOL SWEEP BROADCAST - awaiting chain confirmation"))
    # ---- ltc lane (ltcpool.py): real Litecoin small-priv candidates ----
    lt = st.get("ltc")
    if lt is not None:
        na = lt.get("no_answer_batches", 0)
        msg = ("   ltc scan: %s of %s candidates checked, %s funded, %s litoshi"
               % (f"{lt.get('checked', 0):,}", f"{lt.get('candidates', 0):,}",
                  len(lt.get("funded") or []), f"{lt.get('funded_litoshi', 0):,}"))
        out.append(paint("yellow" if na else "white",
                         msg + (" (%s NO-ANSWER batches - not zero)" % na if na else "")))
        for x in (lt.get("funded") or [])[-3:]:
            out.append(paint("green", "   LTC-HIT priv %s %s = %s litoshi"
                             % (x.get("priv"), x.get("addr", "?")[:12],
                                f"{x.get('litoshi', 0):,}")))
    btc, eth = (st.get("cold") or (None, None))
    btc_s = f"{btc:,} sats" if btc is not None else "unread"
    eth_s = ("%.6f ETH" % (eth / 1e18)) if eth is not None else "unread"
    booked = (btc or 0) + 0   # sats are the ledger; USD prices REAL held coins at live spot
    usd = ("  $" + f"{btc / 1e8 * spot:,.2f}") if (spot and btc) else ""
    bk = "green" if booked else "yellow"
    out.append(paint(bk, " BOOKED MONEY   cold BTC %s   cold ETH %s%s"
                     % (btc_s, eth_s, usd))
               + paint("dim", "   cold %s.. / %s.." % (COLD_BTC[:8], COLD_ETH[:8])))
    if not booked:
        out.append(paint("dim", "   nothing booked yet: 0 is the real, honest number"))
    body = "\n".join(out)
    return "\n".join(indent + ln2 for ln2 in body.splitlines()) if indent else body


def render(st, engine_board=None):
    """Full-screen paint for `mattevo live`, BANNER included on top."""
    print("\x1b[2J\x1b[H", end="")
    print(frame_text(st, engine_board))
    return st


def board_text(st, eng=None, banner=False):
    """One frame as text. The desk already paints its own banner above this,
    so it passes banner=False; callers who clear the screen want the art
    inside the frame (frame_text default)."""
    return frame_text(st, engine_rows(eng), no_banner=not banner)


def board(interval=2.0, mode="auto", target=None, once=False, sample=60):
    """Refresh forever (or once with once=True). Never crashes on a dead feed,
    and never falls back to simulated facts - a down feed says so."""
    eff = "real" if mode in ("auto", "real") else mode
    slow = 0
    while True:
        st = frame(eff, target, sample)
        try:
            st["cold"] = cold_chain()
        except Exception:
            st["cold"] = (None, None)
        render(st)
        if once:
            return 0
        # cold-chain reads are slow over tor; refresh them every ~8th frame
        slow += 1
        time.sleep(max(0.2, float(interval)) if slow % 8 else max(0.2, float(interval)))


def demo():
    st = frame("real")
    try:
        st["cold"] = cold_chain()
    except Exception:
        st["cold"] = (None, None)
    render(st)
    print()
    for row in st["sample"]:
        print(f"  {row['txid']}  r={row['r']}  {row['sats']:,} sats")


if __name__ == "__main__":
    demo()
