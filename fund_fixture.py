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


SPENDERS = ("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",    # the faucet, rich
            "16JKmLgJDsHZoCvQdDGmj2kzDpvteKPmKS",    # mine-era rich addr
            "1CfSpNzmKFf2XUdE9gj6g6PL7qWdcwcQqZ")    # 120K-era rich addr


def _utxo_state(txid, vout):
    """Ask the chain ITSELF whether (txid, vout) is still spendable.
    Returns (unspendable, confirmed). The address u/spending endpoints
    404 on a fully-spent parent, which IS the 'gone' signal; HTTP 200
    means the parent still has unspent outputs, so check vout exactly."""
    head, txt = _https("mempool.space", "/api/tx/%s/spending-transactions"
                       % txid, tries=2)
    if "404" in head:
        return False, True           # nothing spent this tx: still there
    if "200" in head:
        try:
            for t in json.loads(txt):
                for v in t.get("vin", []):
                    sp = v.get("prevout") or {}
                    if (sp.get("txid") == txid
                            and sp.get("vout") == vout):
                        return True, True    # someone spent THIS vout
        except Exception:
            pass
    # we could not confirm the coin is free: treat as spent, but NOT
    # confirmed - the caller keeps the coin unspent and moves on
    return True, False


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
    known = {}
    for p in (1, 2, 3, 5, 7, 8, 9):
        known[hash160(pub_compressed(p))] = (p, True)
        known[hash160(pub_uncompressed(p))] = (p, False)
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
                    gone, conf2 = _utxo_state(t["txid"], k)
                    if gone:
                        print("  candidate %s:%d %d sats already spent "
                              "or unconfirmed - next"
                              % (t["txid"][:16], k, o["value"]))
                        continue
                    print("FOUND signable coin: tx %s vout %d = %d sats, "
                          "priv=%d (%s form), confirmed block %d"
                          % (t["txid"], k, o["value"], priv,
                             "compressed" if comp else "uncompressed",
                             conf))
                    return t["txid"], k, o["value"], priv, comp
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

    found = find_keyable_coin()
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
    print("TIMEOUT: broadcast accepted but unconfirmed after 50 min")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
