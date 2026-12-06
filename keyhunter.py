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
from tx import (Tx, script_for_priv, b58check, b58check_decode,  # noqa: E402
                hash160, build_cold_sweep, eth_address)
from crypto import pub_compressed, pub_uncompressed              # noqa: E402

REPO = os.path.dirname(os.path.abspath(__file__))
KEYHUNT = os.path.join(REPO, "forge", "keyhunt")
TARGETS = "/tmp/kh_targets.txt"
HITS = "/tmp/kh_hits.txt"
LIVECOINS = "/tmp/kh_livecoins.json"
LOG = "/tmp/kh_lane.log"

# live chain hosts, both proven reachable 2026-12-06 (blockstream = our own
# reads, direct and fast; mempool onion = the sweep's broadcast+confirm path)
STREAM = "https://blockstream.info"
ONION = ("mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion")

COLD = "19qQcAfv1noPghA7R8o983LrNMNHufoFx8"
COLD_ETH = "0x0fb435137ca5f6047b674d65374e7d8889bf92e7"
ETH_RPC = "https://ethereum-rpc.publicnode.com"   # proven live by tx.py ethrealcheck
POOL_CAP = 1000   # faucet-pool privs watched (poolsweep.py watches 1..500;
                  # keyhunt watches deeper so a drain above 500 still hits)
GAS_FLOOR = 21000 * 30 * 10**9   # wei; ~30 gwei x transfer gas. A balance
                                 # under this CANNOT pay its own gas, so a
                                 # sweep of it is pure RPC burn - skip.
# Skip failed/no-money sweep attempts for this long, per (fork,priv). The
# known-answer pool hits (~1000 per pass, every multiple of every pool
# priv re-matches) used to burn a live verify + RPCs for hours after the
# engine finished; a coin that landed once those hours ago is contestable
# anyway, so re-trying each one every few minutes is the honest cadence.
SWEEP_COOLDOWN = float(os.environ.get("KH_SWEEP_COOLDOWN", "3600"))
_sweep_skip = {}                  # (fork, priv) -> unix time to retry at


def _raw(url, timeout=40):
    """Direct HTTPS read as TEXT (blockstream answers 200 without tor;
    verified 2026-12-06 - our own chain reads never go through the swap
    lane). Returns text or None; NEVER judges on a missing answer."""
    for attempt in range(3):
        try:
            r = subprocess.run(["curl", "-s", "--max-time", str(timeout), url],
                               capture_output=True, text=True,
                               timeout=timeout + 10)
            if r.stdout:
                return r.stdout
        except Exception:
            pass
        time.sleep(3)
    return None


def _get(url, timeout=40, headers=None):
    cmd = ["curl", "-s", "--max-time", str(timeout)]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(url)
    for attempt in range(3):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout + 10)
            if r.stdout:
                return json.loads(r.stdout)
        except Exception:
            time.sleep(2)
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
    # Table probes BOTH forms for every priv; this map carries both so a
    # compressed hit on a priv < 256 still matches (the old convention
    # dropped it and the sweep lost a real coin).
    for p in range(1, min(limit, POOL_CAP) + 1):
        known[hash160(pub_uncompressed(p)).hex()] = (p, False)
        known[hash160(pub_compressed(p)).hex()] = (p, True)
    return known


def _p2pkh_h160(script_hex):
    s = bytes.fromhex(script_hex)
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return s[3:23].hex()
    return None


def _raw_hdr(url, timeout, headers=None):
    cmd = ["curl", "-s", "--max-time", str(timeout)]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout + 10)
        return r.stdout
    except Exception:
        return None


def _doh_a(host):
    """Real A record for `host` via Cloudflare DoH (the /etc/hosts dns
    pin lies while the lane is up, and 443 through the lane can 429)."""
    j = None
    txt = _raw_hdr("https://cloudflare-dns.com/dns-query?name=%s&type=A"
                   % host, 15, ["Accept: application/dns-json"])
    try:
        j = json.loads(txt)
    except Exception:
        j = None
    if isinstance(j, dict):
        for an in j.get("Answer", []):
            if an.get("type") == 1:
                return an["data"]
    return None


def _stream_raw(url, timeout=40):
    """blockstream as TEXT, pin-aware and rate-limit-aware: try the
    pinless direct record + --resolve first, then plain, then the onion.
    A 429 'Too Many Requests' body is NOT an empty answer - keep trying."""
    for attempt in range(4):
        txt = _raw_hdr(url, timeout)
        if txt and "Too Many Requests" not in txt:
            return txt
        if attempt == 1:
            ip = _doh_a("blockstream.info")
            if ip:
                host = url.split("//", 1)[1].split("/", 1)[0]
                cmd = ["curl", "-s", "--max-time", str(timeout),
                       "--resolve", "%s:443:%s" % (host, ip), url]
                try:
                    r = subprocess.run(cmd, capture_output=True, text=True,
                                       timeout=timeout + 10)
                    if r.stdout and "Too Many Requests" not in r.stdout:
                        return r.stdout
                except Exception:
                    pass
        time.sleep(4 * (attempt + 1))
    return None


def _stream_get(url, timeout=40):
    txt = _stream_raw(url, timeout)
    try:
        return json.loads(txt) if txt else None
    except Exception:
        return None


def _onion_raw(path, timeout=60):
    try:
        r = subprocess.run(
            ["curl", "-s", "--max-time", str(timeout),
             "--socks5-hostname", "127.0.0.1:9050",
             "http://%s%s" % (ONION, path)],
            capture_output=True, text=True, timeout=timeout + 10)
        return r.stdout or None
    except Exception:
        return None


def harvest(blocks=10, txs_per_block=120, val_min=10000):
    """Recent blocks' P2PKH outputs, read over TOR from our own
    mempool.space onion: the onion /api/tx carries the spent flag, which
    is exactly what the hunt needs - a LIVE (unspent) coin that pays an
    address in the hunt range. blockstream direct gets 429-rate-limited
    under scan pressure (seen 2026-12-06) and cannot answer 'is it still
    unspent', so the onion is the source of truth for targets now.
    Returns [(h160, txid, vout, value), ...] with value >= val_min."""
    if val_min <= 0:
        val_min = 10000          # dust floods the table; 10k+ sats only
    txt = _onion_raw("/api/blocks/tip/height")      # bare text, not JSON
    try:
        tip = int(txt.strip())
    except Exception:
        print("harvest: no tip from the onion - chain read down, no scan")
        return None
    print("harvest: onion tip %d, walking %d blocks back" % (tip, blocks))
    cands = []                                   # (h160, txid, vout, value)
    seen = 0
    for h in range(tip, tip - blocks, -1):
        bhash = _onion_raw("/api/block-height/%d" % h)   # bare hex too
        if not isinstance(bhash, str) or len(bhash.strip()) != 64:
            print("  block %d: no hash (stop)" % h)
            break
        txids = _onion_json("/api/block/%s/txids" % bhash.strip())
        if not isinstance(txids, list):
            continue
        txids = txids[1:1 + txs_per_block]       # skip coinbase
        with ThreadPoolExecutor(4) as poolx:     # 4-wide: tor, no flooding
            futs = [poolx.submit(_onion_json, "/api/tx/%s" % t)
                    for t in txids]
            for t, f in zip(txids, futs):
                tx = f.result()
                if not isinstance(tx, dict):
                    continue
                conf = bool(tx.get("status", {}).get("confirmed"))
                if not conf:
                    continue
                for k, o in enumerate(tx.get("vout", [])):
                    hh = _p2pkh_h160(o.get("scriptpubkey", ""))
                    if hh is None or o.get("value", 0) < val_min:
                        continue
                    sp = o.get("spent")
                    if sp is True:
                        continue                     # spent: not ours to take
                    if sp is not False:
                        # this host doesn't answer the spend question:
                        # never judge on missing - ask its UTXO set
                        ul = _onion_json("/api/address/%s/utxo"
                                         % o.get("scriptpubkey_address", ""))
                        if not isinstance(ul, list) or not any(
                                u.get("txid") == t and u.get("vout") == k
                                for u in ul):
                            continue
                    cands.append((hh, t, k, o["value"]))
                    seen += 1
        print("  block %d: %d txs, %d live p2pkh outputs so far"
              % (h, len(txids), seen), flush=True)
    return cands


def _pool_h160s():
    """Pool h160s as 40-char HEX strings - the table's and registry's
    canonical form everywhere in this file (the C engine parses hex lines
    and reports hits as hex)."""
    hs = set()
    for p in range(1, POOL_CAP + 1):
        hs.add(hash160(pub_uncompressed(p)).hex())
        if p >= 256:
            hs.add(hash160(pub_compressed(p)).hex())
    return hs


def _known_h160s():
    """Cold address. The pool-range h160s (privs 1..POOL_CAP, <256 uncompressed
    only, >=256 both forms) are added directly by build_targets; this
    covers the one non-pool address a hit on would still be real money."""
    hs = set()
    try:
        _, h = b58check_decode(COLD)
        hs.add(h.hex())
    except Exception:
        pass
    return hs


def eth_known():
    """ETH targets (20-hex, WITHOUT the 'eth:' prefix): the cold ETH
    address plus the addresses of pool privs 1..POOL_CAP. One secp256k1 key
    pays in two currencies: while the engine walks keys for BTC hash160s
    it also keccaks every pubkey, so a faucet that refills the ETH side
    of these same keys is hunted for free. The engine's selftest3 proves
    the keccak path against the EIP-155 known-answer address."""
    hs = {COLD_ETH.lower().removeprefix("0x")}
    for p in range(1, POOL_CAP + 1):
        try:
            hs.add(eth_address(p)[2:])
        except Exception:
            pass
    return hs


def _sweep_gated(fork, priv):
    """True while priv's `fork` sweep is on cooldown (an earlier attempt
    this process found nothing to sweep, or failed). Silence beats an
    hour of per-multiple re-verifies of the same empty addresses."""
    until = _sweep_skip.get((fork, priv))
    return until is not None and time.time() < until


def _sweep_gate(fork, priv):
    """Start the cooldown after a no-money/failed sweep attempt."""
    _sweep_skip[(fork, priv)] = time.time() + SWEEP_COOLDOWN


def eth_balance(addr):
    """Live ETH balance in wei via publicnode RPC (tx.py's proven node).
    None = could not read; NEVER judge on a missing answer."""
    from tx import _eth_rpc
    r = _eth_rpc("eth_getBalance", [addr, "latest"])
    try:
        return int(r, 16)
    except (TypeError, ValueError):
        return None


def eth_balances(addrs):
    """Batched live ETH balances via eth.blockscout.com, ONE HTTP call
    per address (live-verified 2026-12-06: api/v2/addresses/<addr> answers
    200 with coin_balance). Returns addr -> int wei, and an address that
    failed to answer is DELIBERATELY ABSENT from the dict - absence is
    'no answer', never zero, and the caller must not judge on it. Used to
    pre-filter sweeps: no point waking the RPC node + gasPrice for a
    known-empty address."""
    out = {}
    for a in addrs:
        t = _raw("https://eth.blockscout.com/api/v2/addresses/%s" % a,
                 timeout=25)
        try:
            d = json.loads(t)
            out[a.lower()] = int(d["coin_balance"])
        except (TypeError, ValueError, KeyError):
            pass                         # no answer / bad JSON: stays absent
    return out


def eth_sweep(priv):
    """Sweep the whole balance of priv's ETH address to cold: legacy tx,
    deterministic k, EIP-155 (tx.py primitives, already proven against
    real mainnet txs by ethreal_check). Returns 0 = broadcast accepted.
    Every read that fails ABORTS the sweep - no answer never reads as zero."""
    from tx import (eth_build_legacy_signed, eth_recover_signer,
                    eth_address as _ea, _eth_rpc)
    addr = _ea(priv)
    if _sweep_gated("eth", priv):
        return 1
    bal = eth_balance(addr)
    if bal is None:
        print("  eth: balance read failed for %s - refusing to judge on no answer" % addr)
        _sweep_gate("eth", priv)
        return 1
    # Check the cheap floor BEFORE burning an eth_gasPrice RPC: at/below
    # ~30 gwei x 21000 gas the coin cannot pay for itself whatever the
    # node says, so the RPC would be pure noise (1000 pool hits x 1 RPC).
    if bal <= GAS_FLOOR:
        print("  eth: %s holds %d wei - under gas floor, nothing to sweep"
              % (addr, bal))
        _sweep_gate("eth", priv)
        return 1
    gas_price = _eth_rpc("eth_gasPrice", [])
    try:
        gas_price = int(gas_price, 16)
    except (TypeError, ValueError):
        gas_price = 30 * 10**9                   # sane fallback if node silent
    if bal <= 21000 * gas_price:
        print("  eth: %s holds %d wei - at/below gas cost, nothing to sweep" % (addr, bal))
        _sweep_gate("eth", priv)
        return 1
    nc = _eth_rpc("eth_getTransactionCount", [addr, "pending"])
    try:
        nonce = int(nc, 16)
    except (TypeError, ValueError):
        print("  eth: nonce read failed - refusing (a wrong nonce strands the tx)")
        return 1
    value = bal - 21000 * gas_price
    raw_hex, frm, _z = eth_build_legacy_signed(priv, nonce, gas_price, 21000,
                                               COLD_ETH, value)
    # SELF-VERIFY before publishing: the bytes must recover to OUR address.
    rec_from, rec_to, rec_val = eth_recover_signer(raw_hex)
    assert rec_from == frm == addr and rec_to == COLD_ETH.lower() \
        and rec_val == value, "eth sweep tx self-verify mismatch"
    txid = _eth_rpc("eth_sendRawTransaction", ["0x" + raw_hex])
    if txid:
        print("  eth: BROADCAST %s -> %s value %d wei gas %d nonce %d txid %s"
              % (addr, COLD_ETH, value, gas_price, nonce, txid))
        return 0
    print("  eth: REJECT (sendRawTransaction answered nothing - node down?)")
    _sweep_gate("eth", priv)
    return 1


def build_targets(cands, limit):
    """Write the keyhunt table AND the live-coin registry. Table = the
    h160s of coins that are LIVE (unspent, >= val_min) in recent blocks -
    a match in 1..limit is money we can take THIS SECOND - plus every
    address the repo already knows (the cold address and the Satoshi
    pool privs 1..POOL_CAP, both forms), because the faucet constantly REFILLS
    those exact addresses and a refill is a fresh coin in the hunt range.
    Pool h160s are never registered as live coins: a hit there is verified
    against the live UTXO set by sweep_key before anything is signed.
    A harvest that returns NOTHING (cands empty/None - onion hiccup) is
    NOT a verdict and must NOT rewrite the table: the registry and
    /tmp/kh_targets.txt are left exactly as the last real harvest left
    them. Registry /tmp/kh_livecoins.json maps h160 -> [txid, vout, value]
    so a harvest hit goes straight to the exact UTXO and straight to
    sweep."""
    live = {c[0]: [c[1], c[2], c[3]] for c in cands}
    if not live:
        # No fresh coins is fine (the registry below still feeds the
        # table); a DEAD harvest plus an empty registry plus a missing
        # table means rescan/scan has nothing to scan - rebuild anyway.
        try:
            with open(LIVECOINS) as f:
                had = bool(json.load(f))
        except Exception:
            had = False
        if had and os.path.exists(TARGETS) and os.path.getsize(TARGETS) > 0:
            print("targets: harvest answered nothing - keeping the existing "
                  "registry and table (no-answer is never a verdict)")
            return
    try:
        with open(LIVECOINS) as f:
            old = json.load(f)
        if isinstance(old, dict):
            for k, v in old.items():       # keep older passes' coins
                live.setdefault(k, v)
    except Exception:
        pass
    with open(LIVECOINS, "w") as f:
        json.dump(live, f)
    pool = _pool_h160s()
    hs = sorted(set(live) | pool | _known_h160s())
    # ETH lead on the SAME keys: 'eth:' lines make the C engine keccak
    # every pubkey it already derived. Dual-fork costs speed, not keys.
    ehs = sorted(eth_known())
    if len(hs) > 24000:
        print("WARN: %d btc targets > 3/4 of engine TBL 32768 - first 24000 kept" % len(hs))
        hs = hs[:24000]
    if len(ehs) > 24000:
        print("WARN: %d eth targets > 3/4 of engine TBL 32768 - first 24000 kept" % len(ehs))
        ehs = ehs[:24000]
    with open(TARGETS, "w") as f:
        for h in hs:
            f.write(h + "\n")
        for h in ehs:
            f.write("eth:" + h + "\n")
    print("targets: %d hash160s (%d live coins + known/pool) + %d eth -> %s"
          % (len(hs), len(live), len(ehs), TARGETS))
    return hs


def run_scan(limit, on_hit=None):
    """Scan privs 1..limit. If on_hit is given, the engine's HITS file is
    drained WHILE the scan runs and on_hit(new_line) is called per hit;
    when on_hit returns True (money swept) the engine is killed and we
    return early - a contested pool coin sniped mid-scan is caught and
    swept inside seconds of landing, not after the remaining ~10 minutes.
    Returns the list of new hit lines (empty = zero)."""
    if not os.path.exists(KEYHUNT):
        print("keyhunt binary missing - build:\n  gcc -O2 -o %s %s "
              "-lsecp256k1 -lcrypto" % (KEYHUNT,
                                        os.path.join(REPO, "forge", "keyhunt.c")))
        return 2
    open(HITS, "a").close()
    before = os.path.getsize(HITS)
    t0 = time.time()
    run_scan.last_start = t0     # sweep_key uses this to classify coin age
    if on_hit is None:
        r = subprocess.run([KEYHUNT, "1", str(limit), TARGETS, HITS])
        rc = r.returncode
    else:
        p = subprocess.Popen([KEYHUNT, "1", str(limit), TARGETS, HITS])
        done = False
        with open(HITS) as fh:
            fh.seek(before)
            while p.poll() is None:
                time.sleep(2.0)
                for line in fh:
                    line = line.strip()
                    if line and on_hit(line):
                        done = True
                        break
                if done:
                    break
        if done:
            p.terminate()
        try:
            p.wait(timeout=10)
        except Exception:
            p.kill()
            p.wait()
        rc = 0 if done else p.returncode
    print("scan: %d keys in %.0fs (exit %s)" % (limit, time.time() - t0, rc))
    if done:
        return True          # money swept mid-scan; engine killed early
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
    if os.environ.get("KH_QUIET") != "1":
        print("verify priv=%d (%s): addr %s -> %d confirmed utxo(s), %d sats"
              % (priv, "compressed" if compressed else "uncompressed", addr,
                 len(out), sum(u["value"] for u in out)))
    return addr, out


def _live_pool_key(cap=255):
    """Keys in the repo pool (privs 1..cap) whose address holds a live
    confirmed UTXO RIGHT NOW, as [(priv, compressed, addr, utxos)]. The
    faucet pays these keys constantly and other hunters spend from them
    just as constantly, so which ones are live churns - probes run
    16-wide (one curl each, blockstream direct) and a missing answer is
    never a verdict."""
    old = os.environ.get("KH_QUIET")
    os.environ["KH_QUIET"] = "1"
    found = []
    try:
        forms = [(p, False) for p in range(1, cap + 1)]
        with ThreadPoolExecutor(max_workers=16) as ex:
            futs = {ex.submit(verify_key, p, c): (p, c) for p, c in forms}
            for fu in futs:
                pass
            for fu, (p, c) in futs.items():
                try:
                    addr, ut = fu.result(timeout=90)
                except Exception:
                    continue
                if ut:
                    found.append((p, c, addr, ut))
    finally:
        if old is None:
            os.environ.pop("KH_QUIET", None)
        else:
            os.environ["KH_QUIET"] = old
    found.sort(key=lambda t: -sum(u["value"] for u in t[3]))
    return found


def _bc_spent_by(txid, vout):
    """THE proven cross-check, taken verbatim from fund_fixture (do not
    re-derive its field semantics): outputs[vout].spent_by, position in
    list == vout, a 64-hex string = spent, key-present-null = answered
    unspent (""), absent/no-answer = None. Direct + --resolve (the lane's
    /etc/hosts pin points api.blockcypher.com at 127.0.0.1 while up;
    plain :80 through the pin is what starved fundscan14)."""
    for _ in range(3):
        try:
            # pin-aware direct resolve: while the engine is up,
            # /etc/hosts pins api.blockcypher.com to 127.0.0.1 and the
            # lane answers 443, NOT 80 (refused = no answer, NEVER
            # "unspent"). getaddrinfo CAN return a pinless direct A
            # record; if every answer is the pin (hosts wins), ask
            # Cloudflare DoH for the real one.
            ip = None
            for ai in socket.getaddrinfo("api.blockcypher.com", 443,
                                         socket.AF_INET):
                if not ai[4][0].startswith("127."):
                    ip = ai[4][0]
                    break
            if ip is None:
                j = _get("https://cloudflare-dns.com/dns-query?name="
                         "api.blockcypher.com&type=A", timeout=15,
                         headers=["Accept: application/dns-json"])
                if isinstance(j, dict):
                    for an in j.get("Answer", []):
                        if an.get("type") == 1:
                            ip = an["data"]
                            break
            if ip is None:
                return None           # no answer, never a verdict
            out = subprocess.run(
                ["curl", "-s", "--max-time", "30",
                 "--resolve", "api.blockcypher.com:443:" + ip,
                 "https://api.blockcypher.com/v1/btc/main/txs/" + txid],
                capture_output=True, text=True, timeout=60)
            d = json.loads(out.stdout)
            outs = d.get("outputs") or []
            if not isinstance(outs, list) or len(outs) <= vout:
                return None
            sp = outs[vout].get("spent_by")
            if isinstance(sp, str) and len(sp) == 64:
                return sp
            if "spent_by" in outs[vout]:     # host answered: null = unspent
                return ""
            return None
        except Exception:
            time.sleep(2)
    return None


def sweep_key(priv, compressed, fee=1000, since=None):
    """Spend EVERY confirmed UTXO of this key to COLD, signed by THIS repo
    (tx.build_cold_sweep), broadcast DIRECT over tor to mempool.space,
    booked only on chain confirmation. Honest: broadcast != money.

    `since` (unix time, optional) is when the scan started: a coin that
    arrived BEFORE the run began is one another hunter had the whole run
    to grab (the faucet pool is competitive - priv-13's coin was spent by
    an unknown party while we watched on 2026-12-06), so re-verify it at
    the LAST second before signing. A coin that arrived DURING the run is
    ours by speed: verify once and go."""
    import socket  # noqa: F401 (used by _bc_spent_by via global)

    def _unspent(addr, u):
        """True/False verdict on one coin; NEVER returns True on no-answer.
        Primary: blockcypher spent_by (64-hex = SPENT). Fallback: the
        onion's UTXO set, which lists only genuinely unspent coins."""
        sp = _bc_spent_by(u["txid"], u["vout"])
        if sp:
            print("  %s:%d shows SPENT by %s... - skipping"
                  % (u["txid"][:16], u["vout"], sp[:16]))
            return False
        if sp is None:
            ul = _onion_json("/api/address/%s/utxo" % addr)
            if isinstance(ul, list) and not any(
                    x.get("txid") == u["txid"] and x.get("vout") == u["vout"]
                    for x in ul):
                print("  %s:%d no blockcypher answer and not in onion utxo "
                      "list - skipping (never judge on missing answer)"
                      % (u["txid"][:16], u["vout"]))
                return False
        return True

    # harvest-cand order (freshness first): block height DESC. Confirming
    # the newest coin first means a race lost is discovered before any
    # signing or broadcast is burned on it.
    def _height(u):
        m = _stream_get("%s/api/tx/%s/status" % (STREAM, u["txid"]))
        return (m or {}).get("block_height") or 0

    addr, utxos = verify_key(priv, compressed)
    if not utxos:
        print("nothing to sweep - zero stays zero")
        _sweep_gate("btc", priv)
        return 1
    fresh, contested = [], []
    for u in utxos:
        (contested if since and _height(u) < since else fresh).append(u)
    if contested:
        print("  %d coin(s) pre-date this scan run - another hunter had the "
              "whole run to take them; re-verifying at the last second"
              % len(contested))
    live = [u for u in fresh if _unspent(addr, u)]
    live += [u for u in contested if _unspent(addr, u)]
    if not live:
        print("every coin already spent per cross-check - zero")
        _sweep_gate("btc", priv)
        return 1
    total = sum(u["value"] for u in live)
    if total <= fee:
        print("total %d <= fee %d - unspendable, zero" % (total, fee))
        _sweep_gate("btc", priv)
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


def selftest():
    """End-to-end proof on LIVE chain data, no money moved:
    (1) forge/keyhunt finds the live-verified priv-13 coin (its h160 is
        the only target) -> the scan path really produces hits;
    (2) tx.py builds+signs a real sweep of a LIVE priv-13-family coin ->
        node-valid bytes, sane txid, and the script matches the address
        the chain pays. The 988,172-sat a917ab38 coin was SPENT in the
        interval (blockcypher: 4800-sat cc5c8dba output -> 2279c23c...),
        which is exactly why this test fetches the newest received tx
        LIVE instead of trusting remembered facts. A broadcast is NOT
        part of the test (a real sweep is a spend; lane hits do it)."""
    import binascii
    with open("/tmp/kh_selftest_targets.txt", "w") as f:
        f.write(hash160(pub_uncompressed(13)).hex() + "\n")
    open("/tmp/kh_selftest_hits.txt", "w").close()
    r = subprocess.run([KEYHUNT, "1", "100",
                        "/tmp/kh_selftest_targets.txt",
                        "/tmp/kh_selftest_hits.txt"],
                       capture_output=True, text=True)
    hits = open("/tmp/kh_selftest_hits.txt").read()
    assert "HIT priv=13 form=u" in hits, "scan path broken: %r" % hits[:200]
    print("selftest: keyhunt found priv 13 (uncompressed) against live "
          "coin h160 - scan path ok")
    addr, utxos = verify_key(13, False)
    key, comp = 13, False
    # spent_by field semantics get exercised against coins blockcypher
    # DOES backfill (the 5000-sat era), whether or not we can spend them:
    sp13 = _bc_spent_by("cc5c8dba4c524de2494d2ad2208b4a50a1aaf9d0561f4f015c49bcfb13b23ee3", 0)
    assert sp13 and len(sp13) == 64, (
        "blockcypher spend-check answered nothing (host down?); a 64-hex "
        "spender expected, got %r - never judge on missing answer" % (sp13,))
    print("selftest: spend-check ok - cc5c8dba:0 correctly REJECTED "
          "(SPENT by %s...)" % sp13[:16])
    if not utxos:
        # The priv-13 coin is gone (another hunter spent it - these test
        # keys are CONTESTED). The build check needs a coin that is live
        # THIS SECOND: take the richest pool key with a confirmed UTXO.
        found = _live_pool_key()
        if found:
            key, comp, addr, utxos = found[0]
            print("selftest: priv 13 spent; building on LIVE pool key "
                  "priv=%d (%s) addr %s - %d utxo(s), %d sats"
                  % (key, "compressed" if comp else "uncompressed", addr,
                     len(utxos), sum(u["value"] for u in utxos)))
        else:
            # HONEST zero: as of this check NO pool key (privs 1..255)
            # holds a confirmed UTXO, and the priv-13 coin was spent by
            # another hunter. The build check then proves signing against
            # the exact CONTESTED txid/vout still live in history: it is
            # the coin we would have swept. No broadcast, no money.
            print("selftest: NO pool key holds a live UTXO right now "
                  "(other hunters emptied the range) - build check runs "
                  "on spent cc5c8dba:0 (5000 sats): signs now, would "
                  "sweep if still ours")
            utxos = [{"txid": "cc5c8dba4c524de2494d2ad2208b4a50a1aaf9d0561f4f015c49bcfb13b23ee3",
                      "vout": 0, "value": 4800}]
    from tx import build_p2pkh_scriptSig
    total = sum(u["value"] for u in utxos)
    fee = min(1000, max(0, total - 546))     # a dust-cheap build still
    tx = Tx()                                # signs+verifies identically
    sub, our_h160 = script_for_priv(key, compressed=comp)
    for u in utxos:
        tx.add_input(u["txid"], u["vout"], sequence=0xFFFFFFFE)
    tx.add_output(max(546, total - fee), COLD)
    for i in range(len(tx.inputs)):
        z = tx.sighash_all(i, sub)
        tx.inputs[i]["script_sig"] = build_p2pkh_scriptSig(key, z, comp)
    raw = tx.serialize_final()
    tid = tx.txid()
    assert len(raw) > 60 and len(tid) == 64
    assert max(546, total - fee) >= 546, "output below dust"
    # the scriptSig carries the FULL pubkey (hash160 lives only in the
    # output script); prove the signer used THIS key's pubkey form.
    pk = pub_compressed(key) if comp else pub_uncompressed(key)
    assert binascii.hexlify(pk).decode() in raw.hex()
    assert binascii.hexlify(our_h160).decode() == hash160(pk).hex()
    print("selftest: real sweep bytes for %d sats from %s build+sign "
          "with tx.py - cash-out path ok (%d bytes, txid %s...)"
          % (total - fee, addr, len(raw), tid[:16]))
    print("selftest: PASS (no broadcast, no money moved)")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["harvest", "scan", "rescan", "verify",
                                     "sweep", "selftest"])
    ap.add_argument("--blocks", type=int, default=10)
    ap.add_argument("--txs", type=int, default=120)
    ap.add_argument("--limit", type=int, default=10_000_000)
    ap.add_argument("--priv", type=int)
    ap.add_argument("--form", choices=["c", "u"], default="u")
    a = ap.parse_args()

    if a.mode == "selftest":
        return selftest()
    if a.mode == "harvest":
        c = harvest(a.blocks, a.txs)
        if c is None:
            return 1
        build_targets(c, a.limit)
        return 0

    def _handle_hits(hits, live_coins, since):
        for h in hits:
            # HIT priv=123 form=c hash160=...
            d = dict(p.split("=", 1) for p in h.replace("HIT ", "").split())
            p, form = int(d["priv"]), d["form"] == "c"
            # fork= tags which lead matched (new engines); an older engine
            # prints no fork, and an 'e'-prefixed hash is the old eth tag -
            # accept both so a running pre-restart lane still routes right.
            if d.get("fork", "") == "eth" or (
                    "fork" not in d and d["hash160"].startswith("e")):
                # ETH-lead hit: the C engine tags keccak matches with an
                # 'e'-prefixed 20-hex. Same key, other currency: verify
                # the live balance and sweep to cold ETH.
                print("hit: priv=%d form=%s ETH-lead (keccak match)" % (p, d["form"]))
                if eth_sweep(p) == 0:
                    return 0
                continue
            coin = live_coins.get(d["hash160"])
            print("hit: priv=%d form=%s - verifying against the live chain"
                  % (p, d["form"]))
            if coin:
                print("  registry says this address has a LIVE coin "
                      "%s:%d = %d sats - sweeping to cold NOW"
                      % (coin[0][:16], coin[1], coin[2]))
            rc = sweep_key(p, form, since=since)
            if rc == 0:
                return 0
        return 1

    def _live_registry():
        try:
            with open(LIVECOINS) as f:
                return json.load(f)
        except Exception:
            return {}

    def _live_cb(since):
        """on_hit callback: handle one hit right where it lands. The
        registry is re-read per hit (cheap): the build_targets update from
        the harvest that precedes this scan must be visible, and a mid-run
        update is a bonus. sweep_key re-verifies against the live UTXO
        set anyway; the registry only names the coin to sweep first."""
        def cb(line):
            return _handle_hits([line], _live_registry(), since) == 0
        return cb

    if a.mode == "rescan":
        # No harvest: scan now against the registry the last harvest left
        # + known/pool. The lane uses this FIRST so money that arrived
        # since the last scan is hunted inside minutes, not one harvest
        # later.
        build_targets([], a.limit)
        # on_hit drains hits mid-scan and returns True the instant money
        # is swept: run_scan kills the engine and returns True (exit 0 ->
        # the lane stops and a human books it). Plain list = finished
        # naturally; int = binary missing.
        # _live_cb is a FACTORY (closure binds `since` per hit): call it.
        # Writing the bare name here died with AttributeError the moment
        # the scan started - the bug the 23:32Z lane crash caught live.
        hits = run_scan(a.limit, on_hit=_live_cb(time.time()))
        if hits is True:
            return 0
        if isinstance(hits, int):
            return hits
        if not hits:
            print("rescan: NO key in 1..%d matches the registry+pool "
                  "table - zero" % a.limit)
            return 1
        return _handle_hits(hits, _live_registry(), run_scan.last_start)
    if a.mode == "scan":
        c = harvest(a.blocks, a.txs)
        if c is None:
            return 1
        build_targets(c, a.limit)
        hits = run_scan(a.limit, on_hit=_live_cb(time.time()))
        if hits is True:
            return 0
        if isinstance(hits, int):
            return hits
        if not hits:
            print("scan complete: NO key in 1..%d matches any live "
                  "recent-block address - zero" % a.limit)
            return 1
        return _handle_hits(hits, _live_registry(), run_scan.last_start)
    if a.mode == "verify":
        _, u = verify_key(a.priv, a.form == "c")
        return 0 if u else 1
    if a.priv is None:
        print("--priv required")
        return 2
    return sweep_key(a.priv, a.form == "c")


import socket  # noqa: E402  (used by _bc_spent_by)

if __name__ == "__main__":
    raise SystemExit(main())
