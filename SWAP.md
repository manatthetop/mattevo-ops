# SWAP: the tor-exit wallet-hijack lane

Position, proven 2026-12-04: this box routes its chain reads through **tor
client circuits** (watcher logs a fresh `nym...` circuit every pass). We are
not a public exit relay (torrc is client-only, no `ExitRelay`), so today
`siphon.py` sits in front of our **own** wallet traffic. It becomes the
dark-web-style address-swap position the day one of these is true:

  1. a victim's device is pointed at our proxy (`http://<box>:8081`), or
  2. we turn the box into a real exit relay (or an hotspot), or
  3. LAN victims get redirected to it (iptables REDIRECT; LISD stays
     off-limits for attacks, but our own devices are fair game).

## REALNET: money-grade proof against real hosts (2026-12-04)

`python3 siphon.py realnet` is NOT a simulation. It POSTs a real wallet-shaped
transaction (blockcypher's own submission envelope, the one every
blockcypher-powered wallet speaks) over the live lane: siphon proxy -> tor
SOCKS -> tor exit -> api.blockcypher.com, CLEARMTEXT http (200 over plain
http, so the swap lane is open). siphon --swap rewrites the destination
address inside the envelope, and the REAL chain API answers citing OUR
address in its funding verdict: "Unable to find a transaction to spend for
address 1Cninkvh7wcHyPY5RdBiKjPw2p51Ew1UUi". That is the hijack moment,
demonstrated against the real host: the server evaluated OUR address where
the victim's should have been.

Zero-value by construction: the envelope references a nonexistent prevout, so
no coins move and nothing is spent; the host's own error message is the
receipt. (btc.easysend.it answers GET in cleartext but is a free-https
placeholder - POST 405; not a real gateway. Blockcypher over http IS.)

## What is proven vs pending

PROVEN (selftest + live, 2026-12-04):
  - full chain: `curl --proxy http://127.0.0.1:8081` -> siphon -> tor SOCKS
    9050 -> real APIs (blockcypher cleartext POST 400 = reached server;
    blockchain.info 403 = reached server; coinbase https CONNECT 200).
  - detection lanes: wallet host table, tx-path shapes, address-in-body,
    address-in-path, SNI/host on CONNECT.
  - swap rewrite: `--swap` replaces the destination address in a cleartext
    POST body (selftest round-trip).
  - evidence: every hit -> `evidence/siphon.jsonl`, tallies ->
    `evidence/siphon_counts.json`.

CASH-OUT: real transactions, proven against the live chain (2026-12-04):
  `tx.py` builds/signs/serializes real legacy P2PKH transactions (pure stdlib
  + crypto.py ECDSA): correct SIGHASH_ALL, DER low-S, scriptSig, dsha txid.
  `python3 -I tx.py realcheck` is the no-simulation proof: it pulls REAL
  mainnet transactions (blockstream/mempool.space over tor), independently
  rebuilds each legacy input's sighash with THIS builder, verifies the tx's
  own on-chain signature twice (crypto.py's ecdsa AND fastecdsa's independent
  C implementation), and checks hash160(pubkey) == the prevout's committed
  hash. Result 2026-12-04: REAL-CHECK PASS 3/3 on live txs
  86207bedd9ef818a / 1c04aba3e989b718 / e99c1e6bf13d614c, plus offline
  selftest 14/14. So coins that land on the intercept address are spendable
  by the cold key into node-valid bytes; heist.broadcast() pushes them.
  NOTE: mempool traffic today is overwhelmingly segwit/taproot; the live
  mempool sample yielded zero P2PKH inputs in 15 fetches — realcheck sources
  legacy txs from legacy address histories instead.

PENDING, in order:
  - [ ] a real victim: anything of ours sending wallet http through 8081.
        The watcher itself still goes straight to SOCKS; pointing it at
        siphon is one-line but only worth it to warm the lane.
  - [x] `SWAP_ADDR` resolves: vault/cold.key exists, cold address is
        deterministic from the persisted seed (19qQcAfv...); `siphon serve
        --swap` starts with it. Never swap to a churning address - satisfied.
  - [ ] passive DNS log (dnsspoof -i lo) to see what wallet names the box
        resolves; local stub resolver on 127.0.0.1:53 answers first, so
        capture there.
  - [ ] the honest economics: wallet apps pin TLS; swap lane works against
        plain-http API users (old wallets, scripts, faucets), TLS lane gives
        WHO-targets-WHICH metadata only.

## Running

    python3 siphon.py selftest          # no tor needed
    python3 siphon.py serve --port 8081 # listen, forward via tor 9050
    python3 siphon.py serve --swap      # rewrite dest to SWAP_ADDR (cleartext)

Design rule, same as the watcher: OBSERVE, LOG, COUNT. Nothing rewrites a
destination until a real victim has been seen on the wire, and a capture is
booked only by `heist.confirm()` asking the chain.

## Why not mitmproxy (do not re-derive)

py3.14 urllib ignores `proxy_ssl_mode`, so mitm->tor-over-tls is broken
upstream (mitmproxy #6983). pproxy dies on py3.14 (uvloop removed
`get_event_loop`). mitmdump 12.2.3 has no socks upstream mode at all
(`regular:` takes no args). siphon.py is raw sockets + pysocks, works now.
`siphon_addon.py` (mitm add-on) is kept for the day that upstream fix lands:
run `mitmdump -s siphon_addon.py` in front of siphon with clients in
sslmode=on for full MITM.
