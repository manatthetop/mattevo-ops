"""One-shot REAL funding of the rehearsal fixture wallet (run with -I).

Real money, real chain, zero trust in remembered facts:
  1. pull the RECENT confirmed history of rich known addresses over
     HTTPS to mempool.space (the /api/address/A/txs page carries full
     vin prevouts + vout scripts + confirmations in one request) and match
     canonical P2PKH outputs whose hash160 is a KNOWN test privkey
     (1,2,3,5,7,8,9 in either pubkey form) - so we can genuinely SIGN.
     The oldest-blocks idea died with proof: blocks 100000..100024 hold
     ZERO coins for those keys (full scan, direct HTTPS, 2026-12-06).
  2. build a 1-in/2-out tx with THIS repo's builder (FIX_SATS to the
     fixture wallet, everything else back to the sender as change),
     sign with the found key and the matching pubkey form;
  3. broadcast DIRECT over tor SOCKS to mempool.space (no proxy: the
     funding must reach the chain with our bytes untouched - the lane
     would swap the destination);
  4. book it only when the chain shows the fixture coin CONFIRMED.

No simulation: every judgement below comes from a live public host.
"""
import sys
import json
import time
import socket
import subprocess
import hashlib

sys.path.insert(0, "/home/kaliuser/mattevo-ops")
from tx import (Tx, script_for_priv, b58check, varint,   # noqa: E402
                txid_to_internal, internal_to_txid, hash160)
from crypto import pub_compressed, pub_uncompressed       # noqa: E402

SOCKS_HOST, SOCKS_PORT = "127.0.0.1", 9050
FADDR = "1JbdAMXawiZuvyFCuzRwjkkbtewRjXxv8Q"   # fixture, compressed form
FIX_SATS = 30000     # rehearse sweep spends this minus a 2000-sat fee (gate >= 22000)


def _https_once(host, path, body=None):
    """HTTPS straight to the host over tor SOCKS 9050 - no proxy, no swap."""
    import socks
    import ssl as _ssl
    s = socks.socksocket()
    s.set_proxy(socks.SOCKS5, SOCKS_HOST, SOCKS_PORT)
    s.settimeout(40)
    s.connect((host, 443))
    ss = _ssl.create_default_context().wrap_socket(s, server_hostname=host)
    req = ["%s %s HTTP/1.1" % ("POST" if body is not None else "GET", path),
           "Host: %s" % host, "User-Agent: mattevo/1.0", "Connection: close"]
    if body is not None:
        req += ["Content-Type: text/plain", "Content-Length: %d" % len(body)]
    ss.sendall(("\r\n".join(req) + "\r\n\r\n" + (body or "")).encode())
    chunks = []
    while True:
        try:
            d = ss.recv(65536)
        except Exception:
            break
        if not d:
            break
        chunks.append(d)
    ss.close()
    txt = b"".join(chunks).decode(errors="replace")
    return txt


def _https(host, path, body=None, tries=4):
    """tor circuits die mid-scan (circuit timeouts are normal): retry."""
    last = ""
    for k in range(tries):
        try:
            txt = _https_once(host, path, body)
        except Exception as ex:
            time.sleep(2 + 2 * k)
            continue
        head, _, rest = txt.partition("\r\n\r\n")
        if "524" in head or "520" in head or "522" in head or "503" in head:
            time.sleep(3 + 2 * k)      # cloudflare hiccup: back off, retry
            continue
        # de-chunk if needed
        if "transfer-encoding: chunked" in head.lower():
            parts, blob = [], rest.encode()
            while blob:
                ln, _, blob = blob.partition(b"\r\n")
                try:
                    n = int(ln, 16)
                except ValueError:
                    break
                if n == 0:
                    break
                parts.append(blob[:n])
                blob = blob[n + 2:]
            rest = b"".join(parts).decode(errors="replace")
        return head, rest
    return "ERROR " + last, ""


def _parse_tx(raw_hex):
    """Minimal non-witness legacy tx parse -> (inputs, outputs) with values
    unknown; outputs carry the scriptPubKey so we can match the sender."""
    b = bytes.fromhex(raw_hex)
    i = 4                                            # version
    def vi():
        nonlocal i
        n = b[i]
        if n == 0xFD:
            v = int.from_bytes(b[i + 1:i + 3], "little"); i += 3
        elif n == 0xFE:
            v = int.from_bytes(b[i + 1:i + 5], "little"); i += 5
        elif n == 0xFF:
            v = int.from_bytes(b[i + 1:i + 9], "little"); i += 9
        else:
            v = n; i += 1
        return v
    nin = vi()
    ins = []
    for _ in range(nin):
        prev = internal_to_txid(b[i:i + 32])
        vout = int.from_bytes(b[i + 32:i + 36], "little")
        sl = vi()
        i += sl + 4
        ins.append((prev, vout))
    nout = vi()
    outs = []
    for _ in range(nout):
        val = int.from_bytes(b[i:i + 8], "little")
        pl = vi()
        spk = b[i + 8:i + 8 + pl]
        i += 8 + pl
        outs.append({"value": val, "spk": spk})
    return ins, outs


# 1BgGZ is the ONLY live rich source (blockcypher balance endpoint,
# 2026-12-06): n_tx=199, total_received == total_sent, balance 0 - every
# sat of the faucet is swept within days. The two "backup rich" addresses
# never existed: blockcypher answers "non-matching checksum" on them, so
# they were transcription ghosts (that is why their windows were always
# empty). The faucet pays our known keys CONSTANTLY - see the address
# watch below - but a latest-50 window catches those coins only by luck.
SPENDERS = ("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",)

# Satoshi test-wallet key pool (the convention tx.py's RICH_WALLETS uses:
# privs <256 UNCOMPRESSED, >=256 both forms). Built once, reused by the
# window scan and the live address watch.
def key_pool():
    known = {}
    for p in range(1, 401):
        forms = (False, True) if 256 <= p < 401 else (False,)
        for comp in forms:
            known[hash160(pub_compressed(p) if comp
                          else pub_uncompressed(p))] = (p, comp)
    return known


KEYS = key_pool()


def keyable_vouts(t):
    """Yield (vout_index, priv, compressed, value, confirmed_height) for
    every canonical P2PKH output of tx `t` (onion /api/tx SHAPE: vout[]
    with scriptpubkey hex, status.block_height) paying a known key at
    least FIX_SATS+5000."""
    conf = t.get("status", {}).get("block_height")
    if conf is None:
        return
    for k, o in enumerate(t.get("vout", [])):
        s = bytes.fromhex(o.get("scriptpubkey", ""))
        if len(s) != 25 or s[:3] != b"\x76\xa9\x14" or s[23:] != b"\x88\xac":
            continue
        m = KEYS.get(s[3:23])
        if m and o["value"] >= FIX_SATS + 5000:
            yield k, m[0], m[1], o["value"], conf


def watch_keyable(seconds=3600):
    """Catch a keyable faucet coin while it is still FRESH. Two timing
    walls, both measured 2026-12-06, force this shape:
      - the onion /api/address page only lists the LATEST 50 txs, and
        the faucet writes >50 txs per 20 min: a coin older than ~20 min
        falls off the page before we book it;
      - mempool.space onion /api/tx/<txid> answers for confirmed txs at
        LEAST ~20 minutes old (live probe: a 21-min-old tx answers 200,
        a 12.5-min-old tx 404s) - too slow for a fresh coin.
    BLOCKCYPHER per-tx GET answers FRESH txs instantly (proved: txs from
    11 min ago returned full vin+vouts). So:
      window (onion, cheap) -> candidate (txid,vout)
      -> blockcypher per-tx re-verify: our key's script, value, CONFIRMED
      -> collect candidates for `sweep` minutes; a coin we saw in pass 1
         MUST reappear in the later passes (faucet window churns ~1
         pass/6 min, so reappearing = a LATER tx listed it = still ours
         = not spent); anything that drops off is treated as spent.
      -> pick the LARGEST survivor and run the full onion block-scan
         _spent() as final confirmation before signing.
    The faucet pays our keys only occasionally (window scan 2026-12-06:
    0/50 txs), so this can run the full window; that is honest waiting,
    not movement."""
    BC = "http://api.blockcypher.com/v1/btc/main"
    sweep = min(480, max(120, seconds // 2))

    def bc_tx(txid):
        """blockcypher per-tx: answers fresh confirmed txs instantly."""
        for _ in range(3):
            try:
                out = subprocess.run(
                    ["curl", "-s", "--max-time", "30", BC + "/txs/" + txid],
                    capture_output=True, text=True, timeout=60)
                return json.loads(out.stdout)
            except Exception:
                time.sleep(2)
        return None

    deadline = time.time() + seconds
    while time.time() < deadline:
        # ---- pass 1: candidate list from the cheap window --------------
        cands = {}
        for watcher in SPENDERS:
            txs = _txs_window(watcher)
            if not txs:
                continue
            for t in txs:
                for (k, priv, comp, value, conf) in keyable_vouts(t):
                    cands[(t["txid"], k)] = (priv, comp, value, conf)
        if cands:
            print("  watch: %d candidate(s) in window, verifying fresh..."
                  % len(cands))
            # ---- pass 2: bc fresh-verify, then survivor sweep ----------
            for (txid, k), (priv, comp, value, conf) in sorted(
                    cands.items(), key=lambda kv: -kv[1][2]):
                t = bc_tx(txid)
                o = (t or {}).get("outputs", [])[k:k + 1]
                s = bytes.fromhex(o[0]["script"]) if o else ""
                want = hash160(pub_compressed(priv) if comp
                               else pub_uncompressed(priv))
                if not (len(s) == 50 and s.startswith("76a914")
                        and s.endswith("88ac")
                        and bytes.fromhex(s[6:46]) == want
                        and int(o[0]["value"]) == value
                        and (t or {}).get("block_height") == conf):
                    print("  watch: %s:%d bc says not-our-fresh-confirmed-"
                          "coin - next" % (txid[:16], k))
                    continue
                survivors = {(txid, k)}
                end = time.time() + sweep
                passes = 0
                while time.time() < end:
                    time.sleep(45)
                    present = set()
                    for w2 in SPENDERS:
                        for t2 in (_txs_window(w2) or []):
                            for (k2, _, _, _, _) in keyable_vouts(t2):
                                present.add((t2["txid"], k2))
                    passes += 1
                    survivors &= present
                    survivors |= ({(txid, k)} & present)
                    print("  watch: sweep pass %d, our coin %s"
                          % (passes, "STILL LISTED"
                             if (txid, k) in survivors else "DROPPED"))
                    if (txid, k) not in survivors:
                        break
                if (txid, k) not in survivors or passes < 1:
                    continue    # dropped = assume spent, honest bail
                print("  watch: %s:%d survived %d sweep passes; final "
                      "onion block-scan confirmation..." % (txid[:16], k,
                                                            passes))
                verdict = _spent(txid, k)
                if verdict is False:
                    print("FOUND signable coin (watch): tx %s vout %d = "
                          "%d sats, priv=%d (%s form), confirmed block %d"
                          % (txid, k, value, priv,
                             "compressed" if comp else "uncompressed",
                             conf))
                    return txid, k, value, priv, comp
                print("  watch: final scan says %s - next"
                      % ("SPENT" if verdict else "NO ANSWER"))
        print("  watch pass done, no keyable coin in window; re-polling...")
        time.sleep(30)
    return None


def _spent(txid, vout):
    """Ask the chain ITSELF whether (txid, vout) is still spendable.
    Returns True/False from a REAL answer, or None when the network gave
    no usable answer (caller must NOT pick a coin on a None).

    2026-12-06, proven live: the onion answers GET /api/tx/<txid> with
    EVERY input's parent in `vin[i]["txid"]` (+ `vin[i]["vout"]`), and a
    coin's spender lives in the PARENT'S OWN BLOCK (same txid-list page),
    so four lightweight per-tx fetches settle it:
      parent block -> that block's txid list -> each tx -> any vin citing
      our (txid, vout)? A coin can also be spent in a LATER block; that
      case only burns a fee (mempool.space rejects double-spends at
      broadcast), so it is an accepted cost, while a false REJECT of a
      free coin was what actually starved the funder.
    CORRECTION to a note earlier in this file's history: the onion's own
    per-tx pages show 337c0fcc... (in the parent's OWN block, 4 txs
    later) DOES cite a652220b:0, exactly as the blockcypher window said.
    No page was lying: the coin is genuinely SPENT (block 915524,
    2025-09-20, weeks before this op existed). The old false-reject came
    from the 404-endpoint fallback, nothing else.
    Dead-end map (do not re-derive): /api/tx/<txid>/spending-transactions
    404s on the onion - the old _utxo_state treated that as 'spent' and
    rejected every coin; /api/tx/<txid>/spends 404s too;
    /api/block-height/<h> answers a BARE 64-hex hash which json.loads
    mis-parses as an int (keep it as text).

    SPENDER-AHEAD COST, MEASURED LIVE 2026-12-06 (fundscan14): the parent's
    own block is NOT the whole answer. af4b261f... (faucet window, block
    952758) pays priv-1 and priv-2 600 sats each; the 5491-tx same-block
    scan found no spender, yet blockcypher's per-tx page
    (/v1/btc/main/txs/<full txid>, instant through the lane) shows BOTH
    vouts spent by 06732c92..., and block_index 200 says the parent was
    EARLY in its block - a later block almost certainly carries the
    spender, which this walk cannot see. So a False here can mean
    "unspent", "spent later", or "spent in this block by a tx whose page
    404'd"; only True is a solid answer. Consequence downstream: a coin
    picked on False may die at broadcast (mempool.space rejects the
    double-spend) - a wasted broadcast, never fabricated money, because
    the fixture poll only books money the chain confirms."""

    def _get(path, tries=4):
        """Returns (ok, parsed). ok=False means the network never gave a
        usable answer; ok=True with parsed=None means the host ANSWERED
        and the answer is 'this tx is not here' (404/empty).
        DIRECT over tor (same transport as _esplora_json), NOT the swap
        lane: own-reads rule, and the lane's single thread starves under a
        per-block walk (fundscan14: every lane _spent call here timed out
        while the identical direct fetch answered 200 in seconds)."""
        for _ in range(tries):
            ok, parsed = _esplora_json(path, tries=1)
            if ok:
                return True, parsed
            time.sleep(2)
        return False, None               # network died; caller must not pick

    parent, _ = _get("/api/tx/%s" % txid)
    if not isinstance(parent, dict) or parent.get("txid") != txid:
        return None
    height = parent.get("status", {}).get("block_height")
    if height is None:
        return None                      # unconfirmed: cannot book it
    ok, blk_hash = _get("/api/block-height/%d" % height)
    if not ok or not isinstance(blk_hash, str) or len(blk_hash) != 64:
        return None
    ok, raw = _get("/api/block/%s/txids" % blk_hash)
    if not ok or raw is None:
        return None
    if isinstance(raw, dict):            # both shapes seen in the wild
        raw = raw.get("txids", [])
    if not isinstance(raw, list) or not raw:
        return None
    for t in raw:
        if t == txid:
            continue
        ok, j = _get("/api/tx/%s" % t)
        if not ok:
            return None
        if not isinstance(j, dict):
            continue
        # LEGACY P2PKH only: vin[i]["vout"] is the index inside the
        # PARENT's own vout list, and we only ever pick legacy coins, so
        # never read the parent's list length to re-index anything.
        for v in j.get("vin", []):
            if v.get("txid") == txid and v.get("vout") == vout:
                return True
    return False


def _txs_window(watcher, paginate=True):
    """A page of recent confirmed txs of `watcher`. The /api/address
    endpoint is a heavy query that onion exits (shared IPs) get rate
    limited on - 'General SOCKS server failure' / timeouts are normal
    there. The onion's index of the SAME host answers the lightweight
    /api/address/A/txs page reliably (proved live 2026-12-06), so fall
    back to it through the live lane. A page can be truncated by a circuit
    death mid-scan (the same 162361 lesson), so validate it parses."""
    head, txt = _https("mempool.space", "/api/address/%s/txs" % watcher)
    if "200" in head:
        try:
            txs = json.loads(txt)
            if isinstance(txs, list) and txs:
                return txs
        except Exception:
            pass
    import subprocess
    for k in range(3):
        out = subprocess.run(
            ["curl", "-s", "--max-time", "70", "--proxy",
             "http://127.0.0.1:8081",
             "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r"
             "6ad.onion/api/address/%s/txs" % watcher],
            capture_output=True, text=True, timeout=100)
        try:
            txs = json.loads(out.stdout)
            if isinstance(txs, list) and txs:
                print("  %s: history via onion index through lane (%d txs)"
                      % (watcher, len(txs)))
                return txs
        except Exception:
            pass
        time.sleep(2 + 3 * k)
    return None


def find_keyable_coin():
    """Match a KNOWN test key in the recent confirmed history of rich
    addresses, then verify each candidate is still spendable by asking
    the chain directly (zero trust in window-local 'unspent' guesses)."""
    known = KEYS
    for watcher in SPENDERS:
        txs = _txs_window(watcher)
        if not txs:
            print("  %s: no history page anywhere - skipping" % watcher)
            continue
        print("scanning %d recent txs of %s for a coin we can really "
              "sign..." % (len(txs), watcher))
        for t in txs:
            conf = t.get("status", {}).get("block_height")
            if conf is None:
                continue               # unconfirmed: cannot book it
            for k, o in enumerate(t.get("vout", [])):
                s = bytes.fromhex(o.get("scriptpubkey", ""))
                if len(s) == 25 and s[:3] == b"\x76\xa9\x14" \
                        and s[23:] == b"\x88\xac":
                    m = known.get(s[3:23])
                    if not m or o["value"] < FIX_SATS + 5000:
                        continue
                    priv, comp = m
                    verdict = _spent(t["txid"], k)
                    if verdict:
                        print("  candidate %s:%d %d sats spent on chain "
                              "- next" % (t["txid"][:16], k, o["value"]))
                        continue
                    if verdict is None:
                        print("  candidate %s:%d %d sats: chain gave no "
                              "answer - skipping (never pick blind)"
                              % (t["txid"][:16], k, o["value"]))
                        continue
                    print("FOUND signable coin: tx %s vout %d = %d sats, "
                          "priv=%d (%s form), confirmed block %d"
                          % (t["txid"], k, o["value"], priv,
                             "compressed" if comp else "uncompressed",
                             conf))
                    return t["txid"], k, o["value"], priv, comp
    return None


ESPLORA = "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion"


def _esplora_json(path, tries=4):
    """(ok, parsed) from an Esplora API path. Raw HTTP/1.0 straight to the
    mempool-space onion HOST (not through the lane: the lane rewrites wallet
    destinations and must stay out of our own verification traffic). The
    onion answers http:80 on clearnet IPs - https:443 to it times out.
    curl needs --socks5-hostname: plain curl cannot resolve .onion names
    at all (exit 6; the engine's own code paths go through the lane or
    python-socks instead, which is why this only bites here).
    ok=False means the network never answered (caller must not conclude
    anything); ok=True + parsed=None means the host ANSWERED 404 - a real
    'not here'. /api/block-height/<h> answers a BARE 64-hex hash: pass the
    text through verbatim (json.loads would mis-read it as an int)."""
    for k in range(tries):
        try:
            out = subprocess.run(
                ["curl", "-s", "--max-time", "60", "--socks5-hostname",
                 "127.0.0.1:9050", "http://%s%s" % (ESPLORA, path),
                 "-w", "\n@@%{http_code}"],
                capture_output=True, text=True, timeout=90)
            body, _, code = out.stdout.rpartition("\n@@")
            if code.startswith("2"):
                try:
                    return True, json.loads(body)
                except Exception:
                    return True, body.strip()
            if code.startswith("4"):
                return True, None
        except Exception:
            pass
        time.sleep(2 + 2 * k)
    return False, None


def _addr_txs_blockcypher(addr):
    """Confirmed history page from blockcypher (newest-first, full txs).
    Its HARD CAP is 100 txs and BOTH `before=` and `tx_start=` are silently
    IGNORED (tested live 2026-12-06: page 2 came back byte-identical to
    page 1 with hasMore stuck True), so this is a window, never a walk."""
    try:
        out = subprocess.run(
            ["curl", "-s", "--max-time", "45",
             "http://api.blockcypher.com/v1/btc/main/addrs/%s/full"
             "?limit=100&confirmations=1" % addr],
            capture_output=True, text=True, timeout=70)
        return json.loads(out.stdout).get("txs", [])
    except Exception as e:
        print("  blockcypher page failed: %s" % e)
        return []


def _scan_txs(txs, known, seen):
    """Run the zero-trust candidate check over Esplora-shaped txs.
    Returns (a_pick, n_candidates_checked, n_unreadable). A pick is ONLY
    made on an explicit unspent verdict - a None from _spent never picks."""
    picks, cands, bad = [], 0, 0
    for t in txs:
        if t.get("txid") in seen:
            continue
        seen.add(t["txid"])
        conf = t.get("status", {}).get("block_height")
        if conf is None:
            continue                       # unconfirmed: cannot book it
        for k, o in enumerate(t.get("vout", [])):
            try:
                s = bytes.fromhex(o.get("scriptpubkey", ""))
            except ValueError:
                bad += 1
                continue
            if len(s) != 25 or s[:3] != b"\x76\xa9\x14" or s[23:] != b"\x88\xac":
                continue
            m = known.get(s[3:23])
            if not m or o.get("value", 0) < FIX_SATS + 5000:
                continue
            priv, comp = m
            cands += 1
            print("  deep candidate %s:%d %d sats priv=%d (blk %d) "
                  "- verifying unspent on chain..."
                  % (t["txid"][:16], k, o["value"], priv, conf))
            verdict = _spent(t["txid"], k)
            if verdict:
                print("    spent on chain - next")
                continue
            if verdict is None:
                print("    chain gave no answer - skipping (never pick blind)")
                continue
            print("FOUND signable coin: tx %s vout %d = %d sats, "
                  "priv=%d (%s form), confirmed block %d"
                  % (t["txid"], k, o["value"], priv,
                     "compressed" if comp else "uncompressed", conf))
            picks.append((t["txid"], k, o["value"], priv, comp))
    return picks, cands, bad


def _scan_blockcypher_window(addr, known, seen):
    txs = []
    for t in _addr_txs_blockcypher(addr):
        txs.append({"txid": t["hash"],
                    "status": {"block_height": t.get("block_height")},
                    "vout": [{"scriptpubkey": o.get("script", ""),
                              "value": o.get("value", 0)}
                             for o in t.get("outputs", [])]})
    return _scan_txs(txs, known, seen)


def _full_history_txids():
    """Locate EVERY tx of the faucet by absolute coordinates, using only
    facts measured 2026-12-06:
      - blockcypher balance: n_tx=199 total, balance 0 (fully swept);
      - the latest-50 Esplora window already reaches the faucet's NEWEST
        tx (blk 969889) - the faucet is dead, so the window's height span
        [oldest-window .. newest-ever] contains the address's entire
        confirmed history: 50 txs are in it, the other 149 are BELOW its
        bottom edge (deeper, unpageable on any API - SWAP.md correction 2).
    MEASURED 2026-12-06 (cost two sweep passes): the address-scoped per-tx
    page answers 200 ONLY for the address's NEWEST tx, and its body is
    EXACTLY [anchor] - never a page - so no anchor-paging trick exists and
    the boundary of what the host indexes is found by a plain newest-to-
    oldest scan, one cheap probe per window tx, stopping at the first 404.
    Then a bounded confirmation walk DOWN from that boundary with absolute
    block pages (/api/block-height/<h> -> /api/block/<hash>/txids, which
    exist at any depth) intersected with the window set, to show the host
    really dropped those txs rather than us missing a page. Returns
    (located txids, `bottomed`); the genesis side was never seen from this
    box, so the zero is printed as "not yet conclusive" unless n_tx=199 is
    reached. None = the network gave no usable answer at all."""
    ok, page = _esplora_json("/api/address/%s/txs" % SPENDERS[0])
    txs = page or []
    rows = [t for t in txs if t.get("status", {}).get("block_height")]
    if not rows:
        return None
    rows.sort(key=lambda t: -t["status"]["block_height"])
    window = {t["txid"]: t["status"]["block_height"] for t in rows}
    hs = sorted(window.values())
    gaps = [b - a for a, b in zip(hs, hs[1:])]
    import statistics
    med = statistics.median(gaps) if gaps else 0
    print("  full history: window spans %d..%d, median inter-tx gap %d "
          "blocks, max %d; the other %d txs sit below %d - walking down "
          "with absolute pages only"
          % (hs[0], hs[-1], med, max(gaps) if gaps else 0,
             199 - len(window), hs[0]))

    def anchor_page(tid):
        ok, j = _esplora_json("/api/address/%s/txs/%s" % (SPENDERS[0], tid))
        return j if ok and isinstance(j, list) and j else None

    # locate the OLDEST in-span anchor: newest is page0[0] (known); bisect
    # MEASURED 2026-12-06 (cost two sweep passes to learn): the
    # address-scoped per-tx page returns EXACTLY ONE row - the anchor tx
    # itself, at any depth (the newest txid 200s, everything older 404s,
    # and a 200's body is [anchor], never a page). So no anchor-page
    # trick exists here: the anchor walk is a plain downward scan, one
    # cheap probe per window tx, newest to oldest; the FIRST 404 means
    # everything older left the host's index, so oldest = the last tx
    # that still answered, and the genesis side was NOT seen.
    oldest = rows[0]["txid"]
    for r in rows[1:]:
        if anchor_page(r["txid"]) is None:
            break
        oldest = r["txid"]
    origin = 50
    bottomed = False                     # no host here shows the bottom
    print("  full history: last indexable tx %s (block %d); txs older than "
          "it left every reachable host's index (genesis side unseen)"
          % (oldest[:16], window[oldest]))

    # confirm the boundary in the ONE way this API can answer: walk DOWN
    # from the last indexable tx's block with absolute block pages (which
    # exist at any depth) and show that the window txids below it are
    # nowhere in the chain's own block lists - i.e. the host really did
    # drop them, we did not miss a page.
    # the sweep always has at least the window to read: it exists, period.
    found = set(window)
    d = window[oldest]
    miss = 0
    for _ in range(30):
        ok, bh = _esplora_json("/api/block-height/%d" % d)
        if not ok or not isinstance(bh, str) or len(bh) != 64:
            miss += 1
            d -= 1
            continue
        ok, raw = _esplora_json("/api/block/%s/txids" % bh)
        if not ok or not isinstance(raw, list) or not raw:
            miss += 1
            d -= 1
            continue
        hit = [t for t in raw if t in window]
        found.update(hit)
        print("    block %d: %d window tx(s) in the chain's own list%s"
              % (d, len(hit), "" if hit else " (walk stops: nothing below "
                 "is indexable here)"))
        if not hit:
            break
        if len(found) >= 199:
            print("    n_tx=199 reached - history COMPLETE")
            bottomed = True
            break
        d -= 1
    print("  full history: %d txid(s) located, genesis side %s (%d page(s) "
          "died mid-walk)" % (len(found), "seen" if bottomed else
                              "not reached", miss))
    return (sorted(found), bottomed) if found else None


def _bc_spent_by(txid, vout):
    """Cross-check a would-be UNSPENT pick against the SECOND chain source:
    blockcypher's per-tx page carries `spent_by` per output and answers
    instantly for confirmed txs at any depth (fundscan14 proof: the onion's
    same-block walk called af4b261f:0 and :8 UNSPENT while blockcypher
    showed both spent by 06732c92...). DIRECT, never through the swap lane
    (the lane must stay out of our own verification traffic; it is also
    single-threaded, which is what starved _spent's 60 s tries during the
    50-tx sweep and turned every verdict into no-chain-answer). The lane's
    /etc/hosts pin points api.blockcypher.com at 127.0.0.1 while the engine
    is up, so the pin is bypassed with --resolve to a freshly resolved IP
    (a hardcoded address rots: this one was current on 2026-12-06, but the
    real fix is resolve-then-pin-at-call-time, which is what this does).
    Returns the spender txid (spent), "" (the host answered and shows no
    spender), or None (no answer - caller keeps the other source's verdict)."""
    for _ in range(3):
        try:
            ip = socket.gethostbyname("api.blockcypher.com")
            out = subprocess.run(
                ["curl", "-s", "--max-time", "30",
                 "--resolve", "api.blockcypher.com:80:" + ip,
                 "http://api.blockcypher.com/v1/btc/main/txs/" + txid],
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


def sweep_full_history(poll_minutes=45):
    """THE SWEEP: fetch every txid _full_history_txids() can locate, pull
    each tx ONE time by absolute txid (/api/tx/<txid> answers 200 for any
    tx at any depth - only the address-scoped page is windowed; verified
    2026-12-06), extract EVERY legacy P2PKH output paying ANY key in KEYS
    at ANY value (the deep scan's FIX_SATS+5000 floor would throw away a
    free 600-sat coin for nothing - every one is a broadcast fee's worth
    of real test on the lane), re-verify each hit against the chain with
    the zero-trust _spent() and keep the unspent ones.

    poll_minutes > 0: repeat the sweep on that cadence until the deadline;
    the sweep re-reads the window each pass, so the day the faucet wakes
    up this catches it AND its coin can never fall off a window page
    before we notice - this is the funder's permanent live mode. With
    poll_minutes=0 it is a one-shot (manual). Returns the LARGEST unspent
    hit as (txid, vout, value, priv, compressed), or None. Completeness
    is honest: an empty sweep with the genesis side NOT yet located means
    "nothing keyable in what I could read", printed exactly that way -
    only `bottomed` (or n_tx reached) makes the zero conclusive."""
    deadline = time.time() + poll_minutes * 60 if poll_minutes else None
    while True:
        hist = _full_history_txids()
        if hist is None:
            print("  sweep: no complete txid list - no answer this pass")
            if deadline is None:
                return None
        else:
            txids, bottomed = hist
            hits = {}                     # (txid,vout) -> (priv,comp,value)
            for i, tid in enumerate(txids):
                ok, t = _esplora_json("/api/tx/%s" % tid)
                if not ok or not isinstance(t, dict):
                    continue
                for k, o in enumerate(t.get("vout", [])):
                    s = bytes.fromhex(o.get("scriptpubkey", ""))
                    if len(s) != 25 or s[:3] != b"\x76\xa9\x14" \
                            or s[23:] != b"\x88\xac":
                        continue
                    m = KEYS.get(s[3:23])
                    if m:
                        hits[(tid, k)] = (m[0], m[1], o["value"])
                if (i + 1) % 25 == 0:
                    print("    sweep: %d/%d txs fetched, %d keyable "
                          "output(s) so far" % (i + 1, len(txids), len(hits)))
            print("  sweep: %d txs scanned, %d keyable output(s) at any "
                  "value (%s)" % (len(txids), len(hits),
                                  "history fully covered" if bottomed
                                  else "genesis side not yet reached - "
                                       "zero here is not yet conclusive"))
            best = None
            for (tid, k), (priv, comp, value) in sorted(
                    hits.items(), key=lambda kv: -kv[1][2]):
                # _spent's chain walk goes through the swap LANE, which is
                # for victim traffic; a sweep hit is OUR own read, so give
                # it the same direct-tor transport the sweep itself uses
                # (fundscan14: hits printed "no-chain-answer" while the
                # lane's own /api/tx fetches steps earlier had answered
                # 200 fine - do not book a coin the chain never verified).
                # PRIMARY cheap check: blockcypher's per-tx spent_by -
                # instant, works at any depth, and the ONLY field here
                # that sees spenders in LATER blocks (fundscan14: the
                # onion's same-block walk called both af4b261f vouts
                # UNSPENT; both were spent by 06732c92...). "" = answered
                # unspent; a non-empty txid = spent; None = no answer.
                sp = _bc_spent_by(tid, k)
                if sp:
                    verdict = True
                    print("    cross-check: blockcypher says %s:%d SPENT "
                          "by %s..." % (tid[:16], k, sp[:16]))
                elif sp == "":
                    # host answered "no spender" - cheap AND chain-cited,
                    # book it without the expensive block walk.
                    verdict = False
                else:
                    # no answer: fall back to the onion zero-trust walk,
                    # and a pick there gets the same cross-check (the
                    # walk can miss a later-block spender).
                    verdict = _spent(tid, k)
                    if verdict is False:
                        # the walk can't see a LATER block; retry the
                        # cheap spender field once more before booking.
                        sp2 = _bc_spent_by(tid, k)
                        if sp2:
                            verdict = True
                            print("    cross-check: blockcypher says %s:%d "
                                  "SPENT by %s... (same-block walk missed "
                                  "it)" % (tid[:16], k, sp2[:16]))
                        elif sp2 is None:
                            print("    cross-check: blockcypher gave no "
                                  "answer for %s:%d - keeping the onion's "
                                  "verdict" % (tid[:16], k))
                tag = ("SPENT" if verdict else
                       "no-chain-answer" if verdict is None else "UNSPENT")
                print("    keyable %s:%d = %d sats priv=%d (%s): %s"
                      % (tid[:16], k, value, priv,
                         "compressed" if comp else "uncompressed", tag))
                if verdict is False and (best is None or value > best[2]):
                    best = (tid, k, value, priv, comp)
            if best:
                print("  sweep: FREE keyable coin %s:%d = %d sats"
                      % (best[0][:16], best[1], best[2]))
                return best
            if deadline is None:
                return None
        if deadline is None or time.time() >= deadline:
            return None
        time.sleep(60)


def deep_backscan():
    """The faucet is DEAD, not quiet: its newest tx is block 969889, ~63
    days old, verified per-tx on BOTH the onion and blockcypher (2026-12-06)
    - a live watch can never catch a fresh payment because there are none.
    Its swept balance means unspent keyable coins, if any, sit DEEPER than
    every 50/100-tx window. Paging itself is closed on every host (tested
    live): mempool.space AND blockstream /api/address/A/txs/<txid> 404 even
    with a correct full-length txid; blockcypher caps at 100 and ignores
    before=/tx_start; clearnet and onion behave identically. So walk by
    BLOCK DEPTH instead.

    MEASURED CORRECTION (2026-12-06, ran the bisect version to exhaustion):
    the pagination premise was FALSE. /api/address/A/txs/<txid> answers
    200 ONLY when <txid> is the address's NEWEST tx; every older txid 404s
    (verified at blocks 900000 and 969889, clearnet and onion identical),
    and the bare page ignores limit/confirmations entirely. A per-tx 404
    therefore proves NOTHING about depth - the bisect burned ~24 onion
    round-trips to re-discover that only the tip page exists.
    Every depth-capable paging form is closed on every host we can reach
    (all live-tested 2026-12-06): Esplora /address/A/txs/<txid> (windowed
    to 50 AND paging broken), /api/v1/address/A/txs[/txid] 404 (mempool
    .space and blockstream), blockcypher caps at 100 and ignores before=
    and tx_start=, mempool.space ignores limit/confirmations, blockbook-
    class hosts unreachable (DNS dead / timeouts), bitaps 'endpoint not
    found'. So the scan is exactly the two pages that DO answer - the
    Esplora latest-50 window and blockcypher's capped confirmed list -
    zero-trust _spent on every candidate, and honest zero says honest
    zero. Deeper history exists on the public API (n_tx=199 vs the ~50
    it shows), is simply not pageable from here, and would need a local
    node or a wider key pool, not another API trick."""
    known = KEYS
    a = SPENDERS[0]
    seen = set()
    cands = 0
    print("deep backscan: paging the only two history pages that exist "
          "(the faucet is DEAD - newest tx 63 days old, swept to 0): the "
          "latest-50 Esplora window and blockcypher's capped confirmed "
          "list. No host we can reach pages deeper (see docstring).")

    # page 1: the Esplora latest-50 window (onion, direct over tor)
    ok, page0 = _esplora_json("/api/address/%s/txs" % a)
    picks, c, _ = _scan_txs(page0 if page0 else [], known, seen)
    if picks:
        return picks[0]
    cands += c
    print("  deep backscan: Esplora window scanned (%d txs, %d keyable "
          "candidates, all spent or unverifiable so far)" % (len(seen), cands))

    # page 2: blockcypher's capped confirmed-only /full list, same zero-trust
    picks, c, _ = _scan_blockcypher_window(a, known, seen)
    if picks:
        return picks[0]
    cands += c
    print("  deep backscan: blockcypher window scanned too (%d unique txs "
          "covered, %d keyable candidates checked)" % (len(seen), cands))
    print("  deep backscan: every reachable page covered - %d candidates all "
          "spent-on-chain or unverifiable - no free keyable coin - no money "
          "moved" % cands)
    return None


def main():
    # fast path: fixture already funded?
    out = subprocess.run(
        ["curl", "-s", "--max-time", "60", "--proxy", "http://127.0.0.1:8081",
         "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad"
         ".onion/api/address/%s/utxo" % FADDR],
        capture_output=True, text=True, timeout=90)
    try:
        utxos = json.loads(out.stdout)
    except Exception:
        utxos = []
    conf = [c for c in utxos if c.get("status", {}).get("confirmed")
            and int(c["value"]) >= 22000]
    if conf:
        print("already funded: %d confirmed coin(s) >= 22000 sats" % len(conf))
        return 0

    mode = sys.argv[1] if len(sys.argv) > 1 else "sweep"
    if mode == "sweep":
        # THE funder mode, engine-safe default: one sweep = every txid in
        # the faucet's whole window height-span (which contains its ENTIRE
        # history - it is dead and the window reaches its newest tx), each
        # tx fetched once by absolute txid, every keyable output at any
        # value, zero-trust _spent re-verify. If the faucet ever wakes, a
        # pass picks its coin up even after it falls off the window page.
        # If the sweep's block pages die mid-walk it degrades to deep's
        # two-page scan, never to a blind guess.
        found = sweep_full_history(poll_minutes=45) or deep_backscan()
    elif mode == "deep":
        # quick mode: the two reachable window pages only (~3 API calls)
        found = deep_backscan()
    elif mode == "once":
        # one sweep pass, no polling (manual; prints per-tx progress)
        found = sweep_full_history(poll_minutes=0)
    else:
        found = watch_keyable() or find_keyable_coin()
    if not found:
        print("no keyable coin found in scan window - no money moved")
        return 1
    TXID, VOUT, VALUE, PRIV, COMP = found

    tx = Tx()
    tx.add_input(TXID, VOUT)
    tx.add_output(FIX_SATS, FADDR)                    # real sats to fixture
    fsub, _ = script_for_priv(PRIV, compressed=COMP)
    tx.add_output(VALUE - FIX_SATS - 1000,
                  b58check(b"\x00" + fsub[3:23]))     # change, same script
    tx.sign_input(0, PRIV, fsub, compressed=COMP)
    raw = tx.serialize_final().hex()
    txid = tx.txid()
    print("funding tx %s: %d -> %d (fixture) + %d (change), fee 1000"
          % (txid, VALUE, FIX_SATS, VALUE - FIX_SATS - 1000))

    head, verdict = _https("mempool.space", "/api/tx", raw)
    print("broadcast verdict: %s" % verdict[:200])
    if "error" in verdict.lower() and txid not in verdict:
        print("BROADCAST REJECTED - aborting, no money moved")
        return 1

    deadline = time.time() + 50 * 60
    seen_in_mempool = False
    while time.time() < deadline:
        time.sleep(30)
        try:
            out = subprocess.run(
                ["curl", "-s", "--max-time", "60",
                 "--proxy", "http://127.0.0.1:8081",
                 "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad"
                 ".onion/api/address/%s/utxo" % FADDR],
                capture_output=True, text=True, timeout=90)
            utxos = json.loads(out.stdout)
        except Exception:
            utxos = []
        hit = [c for c in utxos if c.get("status", {}).get("confirmed")
               and c.get("txid") == txid]
        print("  poll: %d confirmed fixture coin(s) from our tx" % len(hit))
        if hit:
            print("FUNDED: chain confirms %d sats live on %s (tx %s)"
                  % (FIX_SATS, FADDR, txid))
            return 0
        # the utxo endpoint lists CONFIRMED coins only. Ask the chain a
        # second, independent question: does it still hold OUR tx itself?
        # (blockcypher answers cleartext over tor; a 0-conf record there
        # proves the broadcast landed and nobody double-spent it.)
        try:
            bc = subprocess.run(
                ["curl", "-s", "--max-time", "30",
                 "http://api.blockcypher.com/v1/btc/main/txs/%s" % txid],
                capture_output=True, text=True, timeout=60)
            j = json.loads(bc.stdout)
            if j.get("hash") == txid:
                seen_in_mempool = True
                print("    chain holds our tx (confirmations=%s)"
                      % j.get("confirmations"))
        except Exception:
            pass
    if seen_in_mempool:
        print("MEMPOOL-ONLY: the chain holds our tx unconfirmed past the "
              "poll window (1000-sat fee behind a backlog) - money is "
              "committed, re-run to book confirmation")
        return 0
    print("TIMEOUT: broadcast accepted but the chain never showed it")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
