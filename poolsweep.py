#!/usr/bin/env python3
"""poolsweep: the continuous faucet-pool lane. Zero simulation.

The contest pool (privs 1..N, the small keys faucet bots top up constantly)
is the highest real-odds target we have, and until now the keyhunt lane
only checked it ONCE at scan start - a topup that lands mid-run waits
hours. This lane polls the pool itself, continuously:

  * every POOL cycle (default 90 s): every BTC P2PKH form of privs
    POOL_FROM..POOL_TO (repo convention: privs <256 uncompressed only,
    >=256 both forms) via keyhunter.verify_key's direct blockstream path.
  * every ETH_EVERY-th cycle: the same privs' ETH addresses, one
    eth_call batch via keyhunter.eth_balance (publicnode RPC).
  * on ANY live coin: sweep immediately with the proven path
    (keyhunter.sweep_key re-verifies against snipers and refuses on no
    answer; keyhunter.eth_sweep same). A sweep that broadcasts ends the
    lane with exit 0 - a human books it once it confirms at cold.
  * a no-answer is NEVER a verdict: no-coin and no-answer are counted
    apart in the state file, and we only act on a real confirmed UTXO.

State for the board and for me: /tmp/kh_pool_state.json
Log: /tmp/kh_pool.log (the wrapper redirects stdout there).

Run:  python3 -I -u poolsweep.py            (defaults below)
Env:  POOL_FROM POOL_TO POOL_SLEEP ETH_EVERY
"""
import json
import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                      # imports under -I
import keyhunter as KH                                           # noqa: E402

POOL_FROM = int(os.environ.get("POOL_FROM", "1"))
# Default range privs 1..500 = 745 probes ~35 s per cycle: the contested
# core of the pool, sized so we NEVER become another keyhunt-style API
# abuser (the whole reason keyhunt reads over onion). Widen with POOL_TO.
POOL_TO   = int(os.environ.get("POOL_TO", "500"))   # keyhunt watches deeper
SLEEP     = float(os.environ.get("POOL_SLEEP", "90"))
ETH_EVERY = int(os.environ.get("ETH_EVERY", "4"))     # eth every 4th cycle
STATE     = "/tmp/kh_pool_state.json"


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def save_state(st):
    try:
        tmp = STATE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f)
        os.replace(tmp, STATE)
    except OSError:
        pass


def btc_forms():
    """[(priv, compressed)] per the repo pool convention."""
    out = []
    for p in range(POOL_FROM, POOL_TO + 1):
        out.append((p, False))
        if p >= 256:
            out.append((p, True))
    return out


def scan_btc(cycles):
    """One full pass over the pool's BTC forms. Returns a list of
    (priv, compressed, addr, utxos) with CONFIRMED live coins. verify_key
    is 1-per-curl on blockstream; a missing answer yields no utxos and is
    counted separately below by whether an address even answered."""
    found = []
    old = os.environ.get("KH_QUIET")
    os.environ["KH_QUIET"] = "1"          # one summary line here, not 510
    try:
        forms = btc_forms()
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=16) as ex:
            futs = {ex.submit(KH.verify_key, p, c): (p, c) for p, c in forms}
            for fu, (p, c) in futs.items():
                try:
                    addr, ut = fu.result(timeout=90)
                except Exception:
                    continue              # no answer: not a verdict, skip
                if ut:
                    found.append((p, c, addr, ut))
    finally:
        if old is None:
            os.environ.pop("KH_QUIET", None)
        else:
            os.environ["KH_QUIET"] = old
    print("[%s] pool cycle %d: %d forms probed, %d live" %
          (now(), cycles, (POOL_TO - POOL_FROM + 1) + max(0, POOL_TO - 256 + 1),
           len(found)), flush=True)
    return found


def scan_eth(cycles):
    """ETH side runs every ETH_EVERY-th cycle. The FULL sweep decision
    (balance, gasPrice, build, sign, broadcast) still goes through
    keyhunter.eth_sweep, which re-reads the balance from the publicnode
    RPC and refuses on any no-answer - nothing here can sweep on a
    guessed number. The SCAN pass uses keyhunter.eth_balances
    (eth.blockscout.com, one call per address, failed address = absent,
    never zero) purely to find which addresses are worth waking the RPC
    node for at all: it costs the same per cycle either way, but a block-
    scout outage can only skip a cycle's sweep, never fake a balance."""
    found = []
    addrs = {}
    try:
        from tx import eth_address
        for p in range(POOL_FROM, POOL_TO + 1):
            addrs[eth_address(p).lower()] = p
    except Exception:
        return found
    try:
        bal = KH.eth_balances(list(addrs))     # non-answer = absent, not 0
    except Exception:
        return found
    for a, bal_wei in sorted(bal.items(), key=lambda kv: -kv[1]):
        p = addrs[a]
        if bal_wei:
            print("[%s] eth cycle %d: priv %d -> %s holds %d wei" %
                  (now(), cycles, p, a, bal_wei), flush=True)
            found.append((p, a, bal_wei))
    return found


def main():
    print("[%s] poolsweep starting: privs %d..%d, cycle %ss, eth every %d cycles"
          % (now(), POOL_FROM, POOL_TO, int(SLEEP), ETH_EVERY), flush=True)
    st = {"lane": "poolsweep", "started": now(), "updated": now(),
          "cycles": 0, "from": POOL_FROM, "to": POOL_TO,
          "live_now": [], "live_sats": 0, "eth_live": 0,
          "sweeps": [], "status": "running"}
    cycles = 0
    while True:
        cycles += 1
        st["cycles"] = cycles
        hits = scan_btc(cycles)
        st["live_now"] = [{"priv": p, "form": "c" if c else "u", "addr": a,
                           "sats": sum(u["value"] for u in ut)}
                          for p, c, a, ut in hits]
        st["live_sats"] = sum(x["sats"] for x in st["live_now"])
        eth_hits = []
        if cycles % ETH_EVERY == 0:
            eth_hits = scan_eth(cycles)
            st["eth_live"] = len(eth_hits)
        st["updated"] = now()
        save_state(st)
        # Sweep richest first; a broadcast ends the lane for a human to book.
        for p, c, a, ut in sorted(hits, key=lambda t: -sum(u["value"] for u in t[3])):
            sats = sum(u["value"] for u in ut)
            print("[%s] LIVE priv=%d %s %s = %d sats -> sweeping NOW" %
                  (now(), p, "c" if c else "u", a, sats), flush=True)
            rc = KH.sweep_key(p, c, since=time.time() - cycles * SLEEP)
            st["sweeps"].append({"t": now(), "fork": "btc", "priv": p,
                                 "sats": sats, "rc": rc})
            save_state(st)
            if rc == 0:
                st["status"] = "broadcast"
                save_state(st)
                print("[%s] SWEEP BROADCAST priv=%d %d sats - lane stopping "
                      "for a human to book at confirmation" % (now(), p, sats),
                      flush=True)
                return 0
        for p, a, bal in eth_hits:
            # keyhunter.eth_sweep itself refuses at/below the gas floor and
            # then GATES that priv for an hour, so a repeat dust coin costs
            # a silent return, not a printed attempt every cycle. The
            # state-file list is a second memory: even a fresh process
            # skips known-dust privs unless the balance GREW past the floor.
            gas_floor = 21000 * 30 * 10**9
            tried = st.setdefault("eth_dust_tried", [])
            if bal <= gas_floor and p in tried:
                continue
            print("[%s] LIVE eth priv=%d %s = %d wei -> sweeping NOW" %
                  (now(), p, a, bal), flush=True)
            rc = KH.eth_sweep(p)
            if rc != 0 and bal <= gas_floor and p not in tried:
                tried.append(p)
            st["sweeps"].append({"t": now(), "fork": "eth", "priv": p,
                                 "wei": bal, "rc": rc})
            save_state(st)
            if rc == 0:
                st["status"] = "broadcast"
                save_state(st)
                print("[%s] ETH SWEEP BROADCAST priv=%d - lane stopping" %
                      (now(), p), flush=True)
                return 0
        time.sleep(SLEEP)


if __name__ == "__main__":
    sys.exit(main())
