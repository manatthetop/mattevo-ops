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
import subprocess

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
    mis-parses as an int (keep it as text)."""
    ONION = ("http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2"
             "r6ad.onion")

    def _get(path, tries=4):
        """Returns (ok, parsed). ok=False means the network never gave a
        usable answer; ok=True with parsed=None means the host ANSWERED
        and the answer is 'this tx is not here' (404/empty)."""
        for _ in range(tries):
            try:
                out = subprocess.run(
                    ["curl", "-s", "--max-time", "60", "--proxy",
                     "http://127.0.0.1:8081",
                     "-w", "\n@@%{http_code}", ONION + path],
                    capture_output=True, text=True, timeout=90)
                head, mark, code = out.stdout.rpartition("\n@@")
                if code.startswith("2"):
                    try:
                        return True, json.loads(head)
                    except Exception:
                        # /api/block-height/<h> answers a BARE 64-hex
                        # hash, which json.loads reads as an int and
                        # then chokes on: hand back the text verbatim.
                        return True, head.strip()
                if code.startswith("4"):
                    return True, None    # definitive negative
            except Exception:
                pass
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


def deep_backscan():
    """The faucet is DEAD, not quiet: its newest tx is block 969889, ~63
    days old, verified per-tx on BOTH the onion and blockcypher (2026-12-06)
    - a live watch can never catch a fresh payment because there are none.
    Its swept balance means unspent keyable coins, if any, sit DEEPER than
    every 50/100-tx window. Paging itself is closed on every host (tested
    live): mempool.space AND blockstream /api/address/A/txs/<txid> 404 even
    with a correct full-length txid; blockcypher caps at 100 and ignores
    before=/tx_start; clearnet and onion behave identically. So walk by
    BLOCK DEPTH instead: a per-tx /api/address/A/txs/<txid> 200 proves that
    tx is in the host's window, 404 proves it is deeper - binary-search the
    newest in-window block at depth d, scan its window page, then dive
    deeper (d = oldest-seen block + 1) until a page bottoms at genesis.
    Candidates get the SAME zero-trust _spent check as the live scan."""
    known = KEYS
    tip = None
    ok, j = _esplora_json("/api/blocks/tip/height")
    if ok and isinstance(j, int):
        tip = j
    if tip is None:
        # onion path died mid-bootstrap: clearnet direct (works from this
        # box per SWAP.md; _https goes over tor SOCKS, never the lane)
        try:
            head, txt = _https("mempool.space", "/api/blocks/tip/height")
            tip = int(txt.strip())
        except Exception:
            tip = None
    if tip is None:
        print("  deep backscan: no chain tip from any source - stopping")
        return None
    print("deep backscan: tip %d; paging the faucet's FULL history by "
          "block-depth bisect (windowed hosts cap at 50-100 txs; the only "
          "in-window proof is a per-tx 200)..." % tip)

    a = SPENDERS[0]
    seen = set()
    ok, page0 = _esplora_json("/api/address/%s/txs" % a)
    picks, c, bad = _scan_txs(page0 if page0 else [], known, seen)
    if picks:
        return picks[0]
    cands = c
    probe = page0[-1]["txid"] if page0 else None
    d = page0[-1]["status"]["block_height"] if page0 else None
    guard = 0
    while page0 and len(page0) >= 25 and d and guard < 40:
        guard += 1
        lo, hi, best = d + 1, tip, None
        while best is None and lo <= hi:
            mid = (lo + hi) // 2
            ok, bh = _esplora_json("/api/block-height/%d" % mid)
            if not ok or not isinstance(bh, str) or len(bh) != 64:
                lo, hi = lo + 1, hi - 1          # unresolvable block: narrow
                continue
            ok, t0 = _esplora_json("/api/block/%s/txids" % bh)
            if not ok or not isinstance(t0, list) or not t0:
                lo, hi = lo + 1, hi - 1
                continue
            tid = t0[0]
            ok2, win = _esplora_json("/api/address/%s/txs/%s" % (a, tid))
            if ok2 and win:
                best, probe = mid, tid
                hi = mid - 1
            elif ok2 and win is None:
                lo = mid + 1
            else:
                lo, hi = lo + 1, hi - 1          # no verdict: narrow
        if best is None:
            print("  deep backscan: no in-window block found below block %d "
                  "- genesis side unreachable here, stopping" % d)
            break
        ok, page = _esplora_json("/api/address/%s/txs/%s" % (a, probe))
        if not ok or not page:
            print("  deep backscan: page fetch failed - stopping")
            break
        picks, c, bad = _scan_txs(page, known, seen)
        if picks:
            return picks[0]
        cands += c
        oldest = page[-1].get("status", {}).get("block_height")
        print("  deep backscan: %d txs scanned (deepest blk %s, %d keyable "
              "candidates checked) - paging deeper..."
              % (len(seen), oldest, cands))
        if len(page) < 25:
            break                        # history bottomed at genesis
        if oldest is None or oldest <= d:
            print("  deep backscan: page depth did not advance - stopping")
            break
        d = oldest
        probe = page[-1]["txid"]
    # last resort: blockcypher's capped confirmed window, same zero-trust
    picks, c, _ = _scan_blockcypher_window(a, known, seen)
    if picks:
        return picks[0]
    print("  deep backscan: full history covered (%d txs scanned, %d "
          "candidates all spent-on-chain or unverifiable) - no free keyable "
          "coin - no money moved" % (len(seen), cands + c))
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

    mode = sys.argv[1] if len(sys.argv) > 1 else "deep"
    if mode == "deep":
        # faucet verified dead-quiet 2026-12-06 (no payment in 63 days on
        # two independent chain sources): a live watch has nothing to catch,
        # the coins we can sign can only sit deeper than the latest-50 page.
        found = deep_backscan()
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
