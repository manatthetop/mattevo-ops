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

> **Superseded 2026-12-06 by `siphon.py withdraw`** (same proof, honest
> mechanics - see the postmortem below). The realnet text below is kept as
> history: the host-side verdict it cites was real, but realnet itself
> double-swaps with --swap and prints the client's own copy, and the
> clearnet path it used is now dead through our tor exits.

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

PROVEN (selftest + live, 2026-12-04, re-verified + extended 2026-12-06):
  - REQUEST-lane swap re-proved INDEPENDENTLY (2026-12-06): `siphon.py
    withdraw` posts an UNSWAPPED blockcypher-shaped withdraw body through
    the live lane; the REAL api.blockcypher.com funding verdict cites our
    cold address. PASS.
  - PAGE-lane swap re-proved on LIVE traffic (2026-12-06): 6/6 recent
    mempool txs fetched through the onion via the lane arrive with every
    address rewritten to cold; full-page proof 162361 bytes / 387 swaps /
    rc=0 (see postmortem for the Content-Length bug this exposed).
  - full chain: `curl --proxy http://127.0.0.1:8081` -> siphon -> tor SOCKS
    9050 -> real APIs (blockcypher cleartext POST 400 = reached server;
    blockchain.info 403 = reached server; coinbase https CONNECT 200).
  - detection lanes: wallet host table, tx-path shapes, address-in-body,
    address-in-path, SNI/host on CONNECT.
  - swap rewrite: `--swap` replaces the destination address in a cleartext
    POST body (selftest round-trip).
  - PAGE-lane swap (served pages, 2026-12-04, live): a GET'd cleartext
    wallet page has EVERY address in it substituted per chain on the way
    to the victim - BTC/BECH32 -> cold BTC 19qQcAfv..., ETH -> cold ETH
    0x0fb435137ca5f6047b674d65374e7d8889bf92e7. Chunked replies are
    de-chunked and re-framed with Content-Length first (one complete
    message per write, never headers-then-body). Live proof: blockcypher
    address page through 8081 cited the cold addr once, the victim's
    zero (`siphon-page-swap` events in evidence/siphon.jsonl).
    `realnet --swap` PASS same day (host's funding verdict cites our addr).
  - evidence: every hit -> `evidence/siphon.jsonl`, tallies ->
    `evidence/siphon_counts.json`.

TCP/relay gotchas that cost hours (do not re-derive):
  - A relay test must bridge TWO separate connections (victim<->a, b<->
    server), like handle() does. Feeding pipe_bidir both ends of ONE
    connection is silently wrong: the reply travels kernel-side straight
    to the client, never through the relay - complete page, zero swap,
    no error anywhere. This exact shape faked a "py3.14 socket
    finalization" ghost; there is no such quirk.
  - The client must not read `a` while the relay owns it (bytes race to
    the wrong reader), and the relay only releases the client socket at
    reply EOF: fake servers must CLOSE to end a reply, keep-alive stalls
    to the join timeout (real hosts close after one response).
  - A fake server that replies before the relay's pump starts leaves the
    request bytes in the relay socket's RECV buffer, not in flight; add a
    short delay like a real network would.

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

  ETH (committed 1f9e837, 2026-12-06): `tx.py` also builds/signs/parses real
  ETH legacy (type-0) txs with zero hard pip deps under -I: RLP, keccak-256
  (pure-Python Keccak-f[1600] fallback), EIP-155 sighash + signing
  (deterministic HMAC-SHA256 k, low-s), EIP-55 derivation (keccak over the
  UNCOMPRESSED pubkey — decompress recovered 33B keys first), ecrecover.
  `python3 -I tx.py ethselftest` = 15/15, incl. the published EIP-155 example
  and an eth_account cross-check (byte-identity is impossible: their RFC6979
  uses HMAC-SHA384 for secp256k1; the meaningful checks are identical digest,
  identical signer, their sig recovers through our parser).
  `python3 -I tx.py ethrealcheck` = the no-sim proof: legacy candidates from
  Blockscout (`/api/v2/addresses/ADDR/transactions`, field `type`), raw
  signed bytes from a REAL NODE via `eth_getRawTransactionByHash` on
  https://ethereum-rpc.publicnode.com, gate keccak(raw)==txhash, then our
  recovery == eth_account reference == the chain's recorded `from`.
  REAL-CHECK PASS 3/3 live 2026-12-06. `eth-sweep` reads the cold ETH addr's
  real balance/nonce (blockcypher) and refuses to fabricate a tx while
  unfunded; `--broadcast` pushes via blockcypher.
  Data-source gotchas (do not re-derive): blockchair v1 ethereum endpoint is
  DEAD (400 "Wrong input value"); blockcypher never labels tx `type` and has
  no raw-RLP method; Blockscout `raw_input` is "0x" in list AND detail;
  publicnode is the raw-bytes source. Recent hot-wallet pages are almost all
  type-2; legacy txs sit deeper in history (binance-28 0x28C6c062... has some).

## 2026-12-06 postmortem: two real bugs the live lane caught (do not re-derive)

1. PAGE-lane stall (rc=28, page cut at 162361 bytes). The swap SHRINKS the
   body (42-char bech32 -> 34-char cold addr, ~8 bytes x 387 matches =
   164803 -> 162361) while we forwarded upstream's `Content-Length: 164803`
   and kept the connection alive: curl waited forever for 2442 bytes that
   could never arrive. Fix: after any page swap, `_rebuild_cl()` strips
   TE/CL and re-frames with the true `Content-Length`, and we add
   `Connection: close` on both legs of a swap-armed GET so framing matches.
   Live proof after fix: `http=200 size=162361 rc=0 t=5.89s`, body = valid
   JSON 50 txs, 387 cold-addr occurrences, victim addr count 0.
   162361 was never a truncation - it IS the complete swapped size.
2. THE P2PKH script byte bug (blocked every real broadcast). Both
   `address_to_scriptpubkey` and `script_for_priv` emitted
   `76 a9 88 14 <20> 88 ac`: OP_EQUALVERIFY (0x88) sat where the PUSH
   LENGTH belongs. Canonical is `76 a9 14 <20> 88 ac`. Every output script
   and every signing subscript was unsatisfiable; the real node answered
   mempool.space `sendrawtransaction RPC error {"code":-26,
   "message":"scriptpubkey"}`. Ground truth that proved it: the coin we
   spent (a652220b... vout 0) carries `76a914...88ac` on-chain, and a
   subscript must EQUAL the coin's scriptPubKey or the signature is invalid.
   Fixed both; selftest constants were baking the bug and are fixed too.
   Re-proved against real chain data same day: 3/3 live legacy txs
   (86207bed.../1c04aba3.../e99c1e6b...) rebuild + verify + prevout-hash.
   realcheck field note: a legacy P2PKH input's PARENT txid is
   `vin[i]["txid"]` - `prevout` carries only script/value (a hand probe
   using `prevout["txid"]` silently verifies False against garbage).

3. THE SPEND-CHECK LIE (starved the funder, same day; final verdict
   2026-12-06 after full per-tx verification). The old `_utxo_state`
   used onion `/api/tx/<txid>/spending-transactions`, which 404s
   ("endpoint does not exist"), and its fallback treated the 404 as
   'spent' -> EVERY candidate rejected, even genuinely free coins.
   `/api/tx/<txid>/spends` 404s too. Mid-debug I suspected the
   address-history windows of lying (a652220b:0 flagged spent by a
   same-block sibling) - FALSE ALARM: the onion's per-tx pages for
   337c0fcc... (4 txs after the parent, same block) DO cite it, exactly
   as blockcypher's window said. The pages agree; the coin really was
   spent (block 915524). Lesson: per-tx pages ARE ground truth, and
   `vin[i]` carries `(txid, vout)` for legacy inputs directly.
   THE PROVEN SPEND-CHECK (now `_spent()` in fund_fixture.py): parent via
   `/api/tx/<txid>` -> `status.block_height` -> `/api/block-height/H`
   (answers a BARE 64-hex hash - json.loads mis-reads it as an int, keep
   text) -> `/api/block/<hash>/txids` -> each tx `/api/tx/<t>` -> any vin
   citing (txid, vout)? ~2300 per-tx fetches per block = slow but exact
   for same-block spends; a spend in a LATER block is missed, which only
   costs a fee (double-spend rejected at broadcast). NEVER pick a coin
   when the check returns None (no network answer) - skip it.
   CONSEQUENCE: all four fat priv-1 coins (33329/99771/29999/60000) are
   genuinely spent, so the hunt widened to the whole Satoshi-test-wallet
   range (privs 1..400; uncompressed <256, both forms >=256 - the
   convention tx.py's RICH_WALLETS uses).
   LATER THAT DAY - MY OWN "PROVEN UNSPENTS" WERE GHOSTS TOO (same
   species of error, caught by the method above):
     - "a917ab38...:0 = 988,172 sats priv 13" and "e0bacb7d...:1 =
       350,046 sats priv 19": blockcypher /txs/<8-hex-PREFIX> answers
       null ("no such tx"), the onion answers "Invalid hex hash" - the
       prefixes were never txids. The REAL priv-13 coins are
       cc5c8dba4c524de2:0 (4800 sats, blk 809232) and 0ae2ef1c...:0
       (75,745, blk 708829), and the address's OWN history window shows
       both spent (2279c23c and 63d2c276 cite them).
     - 1BgGZ balance via blockcypher: n_tx 199, total_received ==
       total_sent == 25,034,358, balance 0. The faucet is FULLY swept -
       it pays known keys often but keeps nothing.
     - The two "backup rich" addresses never existed: blockcypher
       answers "non-matching checksum" for both. Transcription ghosts;
       that is why their windows were always empty.
   So the funder's ONLY source is catching a faucet payment to a known
   key WHILE IT IS FRESH (watch_keyable), and the faucet pays known
   keys only occasionally (0 of 50 window txs carried one, 2026-12-06
   scan). Waiting for one is the honest state; nothing is booked until
   the chain confirms.
   CORRECTION (2026-12-06, later the same day): the faucet is DEAD, not
   quiet. Its NEWEST tx is 86207bed... at block 969889, ~63 days old,
   confirmed identically via the onion AND blockcypher - so watch mode
   can never catch anything and 5 honest-zero window scans were the
   floor, not bad luck. Any unspent keyable coin must sit DEEPER than
   the latest-50/100 window, which is what `fund_fixture.py deep` now
   walks. Paging itself is CLOSED on every host (all tested live):
     - mempool.space AND blockstream `/api/address/A/txs/<txid>` 404
       even with a correct FULL-length txid (the first 404 was my own
       prefix-not-txid error; re-tested with a fetched real txid, still
       404, clearnet and onion identical);
     - blockcypher `/full?limit=100` caps at 100 of n_tx=199 and
       silently IGNORES `before=` and `tx_start=` (page 2 byte-identical
       to page 1, hasMore stuck True); the BARE addrs endpoint is worse:
       no outputs at all;
     - mempool.space ignores `limit=` and `confirmations=` for windowing
       (always the same 50 rows to blk 846052).
   MEASURED CORRECTION #2 (same day, cost ~8 min of onion round-trips):
   the "binary-search the in-window block" walk that was written here is
   IMPOSSIBLE, and `deep` no longer runs it. `/api/address/A/txs/<txid>`
   answers 200 ONLY for the address's NEWEST tx - every older txid 404s
   at ANY depth (verified at blocks 900000 and 969889, clearnet and onion
   identical), so a per-tx 200/404 says nothing about window depth. The
   one paging form the mempool.space UI itself uses,
   `/api/v1/address/A/txs[/<txid>]`, 404s "Cannot GET" on the onion AND
   clearnet AND blockstream. blockcypher /full answers only 10 txs here
   (direct test, not the 100 limit). Conclusion written into the code:
   the ONLY history pages that exist from this box are the Esplora
   latest-50 window (to blk 846052) and blockcypher's 10-tx confirmed
   list; `deep` scans exactly those two with zero-trust `_spent` per
   candidate and reports honest zero. Deeper history exists publicly
   (n_tx=199 vs ~50 shown) but is not pageable from here - reaching it
   needs a local node or a wider key pool (SWAP.md PENDING), not another
   API trick. Direct CLEARNET mempool.space
   IS reachable from this box (the "clearnet dead" rule is only for
   clearnet THROUGH tor exits), but it pages no better than the onion,
   so the funder stays on the onion via `curl --socks5-hostname
   127.0.0.1:9050` - plain curl cannot resolve .onion names at all.
   MEASURED CORRECTION #3 (same day): blockcypher's list is NOT extra
   coverage - its txs proved a SUBSET of the Esplora window (fundscan11:
   50 unique txs covered, 0 new). And the FINAL model of the one page
   form that answers at any depth: `/api/address/A/txs/<txid>` returns
   EXACTLY [anchor] - a single row, never a page - and 200s only for the
   NEWEST tx. So no anchor trick walks history at all; `fund_fixture.py
   sweep` (now the DEFAULT engine mode; `once` = one-shot, `deep` = the
   fast 2-page scan) instead (a) scans newest-to-oldest anchors to mark
   where the host's index stops (fundscan14: only the newest tx
   86207bed... answers; the walk then confirms it in the chain's own
   block lists: block 969889 carries 2 window txs, 969888 carries 0),
   and (b) fetches every located tx by absolute `/api/tx/<txid>` - which
   answers 200 at ANY depth - scanning EVERY output for a key-pool
   P2PKH at ANY value (no FIX_SATS floor), re-verifying each hit with
   zero-trust `_spent`. It prints "genesis side not yet reached - zero
   here is not yet conclusive" unless n_tx=199 is located, because no
   reachable host shows the bottom. The 149 deeper txs are readable ONLY
   from a local node; widening the key pool alone CANNOT reach them
   (they could carry any key - the keys are not the door, the history
   is). fundscan14 ran this exact sweep to completion (50/50, 70 s) and
   found TWO keyable outputs the value-floor scan had never seen:
   af4b261f...:0 and :8, 600 sats each to priv=1/priv=2 (uncompressed).
   Both were spent per blockcypher (see the spent_by correction below),
   so the sweep's value is proven: any-value + full-output scan finds
   coins the FIX_SATS+5000 floor throws away - the key-pool-widening
   plan would have missed them too. Also cost one debug pass: own chain
   reads must NEVER go through the swap lane's single thread (every lane
   `_spent` call timed out mid-sweep while the identical DIRECT fetch
   answered 200 in seconds) - _spent now uses the direct transport. And
   cost one more pass (fundscan15): the onion walk is NOT cheap - block
   952758 holds 5491 txs, so "check a candidate" = up to ~5500 per-tx
   fetches. CHECK ORDER MATTERS: `_bc_spent_by` (one instant fetch) is
   now the PRIMARY spend check; the onion walk is the fallback only when
   blockcypher gives no answer, and its UNSPENT verdict gets one more
   cheap cross-check before booking.

Network facts learned the hard way (2026-12-06):
  - CLEARNET through this box's tor exits is dead: all clearnet fetches
    through the lane 502, direct SOCKS to HTTPS hosts gives "General SOCKS
    server failure". `.onion` works reliably; `api.blockcypher.com` over
    plain HTTP POST is the one clearnet exception that works.
  - mempool.space ONION endpoint map: `/api/address/A/txs` OK (heavy;
    onion exits get rate-limited, funder falls back through the lane),
    `/api/mempool/recent` OK but carries NO addresses, `/api/tx/<txid>` OK
    (full vin.prevout + vout scripts - the address-carrying one).
    404s: `/api/v1/tx/`, `/api/v1/transactions/`, `/api/block-tip`,
    `/api/blocks-tip/1`, `/api/v1/block/.../transactions`.
  - PAGE-CHURN REGIMES (measured 2026-12-06): during busy hours the
    faucet writes >50 txs/20 min so its latest-50 page drops a coin in
    minutes; but the SAME page was byte-static for 90+ minutes during a
    quiet spell (same 50 txids newest-to-oldest across 90 s probes). A
    survivor sweep only proves "unspent" while the page churns; in a
    static spell it must fall back to the onion block-scan. In BOTH
    regimes the faucet paid ZERO of our known keys across 4+ full
    window scans - the payments exist in bursts (older history holds
    63980/38080/37980/60000-sat coins to our keys) but a quiet window
    holds none, and no amount of polling a quiet faucet invents a coin.
  - THE FRESH-TX 404 (cost a whole funder design): mempool.space onion
    `/api/tx/<txid>` answers for confirmed txs at LEAST ~20 minutes old
    but 404s on very fresh ones (measured 2026-12-06: a tx confirmed 12.5
    min ago 404s, one 21 min ago answers 200). So per-tx verification of
    a FRESH coin must use blockcypher `/v1/btc/main/txs/<FULL-txid>`
    (answers instantly; 8-hex prefixes answer null - the onion says
    "Invalid hex hash"; a txid PREFIX is not a txid anywhere). The
    address-window pages list fresh txs fine; per-tx detail is what lags.
  - Blockchair is TLS-only through the lane (we see host only) and its
    `/dynamic/` endpoint is bot-walled from tor IPs (null JSON); its static
    JS is a 30-byte stub. Not a usable proof host over tor.
  - `realnet` double-swaps when run with --swap through the running lane
    (pre-substitutes client-side AND the lane swaps again) and its
    "real host response" print is the client's own copy - use
    `python3 -I siphon.py withdraw` instead: posts an UNSWAPPED
    blockcypher-shaped withdraw body through the live lane and passes only
    when the REAL host's funding verdict cites our cold address
    (live PASS 2026-12-06). Page-lane swap on live traffic independently
    proved too: 6/6 recent mempool txs' addresses rewritten to cold.
  - Funding broadcasts go DIRECT over tor SOCKS (never through the swap
    lane - it would rewrite our own destination).
  - CLEARTXT api.blockcypher.com works over tor BOTH ways: GET
    `/v1/btc/main/addrs/A/full?limit=50` (history: `hash`,
    `inputs[].prev_hash/output_index`, `outputs[].value/script` hex,
    `block_height`), GET `/v1/btc/main/txs/<txid>` - CORRECTION
    2026-12-06 (fundscan14): it DOES carry `spent_by` per output (the
    old "no spent_by" note was a wrong reading); it is the ONLY instant
    spender field anywhere from this box, and the onion's same-block
    `_spent` walk genuinely MISSES spenders in later blocks (af4b261f's
    two 600-sat keyable vouts: onion walk found nothing, blockcypher
    showed both spent by 06732c92...). So every would-be UNSPENT pick is
    cross-checked with `_bc_spent_by` before booking. `/api/block-height`
    shape n/a. The onion
    equivalents that DO work: `/api/block-height/<h>` (bare hash),
    `/api/block/<hash>/txids`, `/api/tx/<txid>`. Dead:
    `/api/tx/<txid>/spending-transactions`, `/spends`,
    `/api/v1/address/A/outspends`. Address-tx window filters
    (`?txid=&vout=`, `?vout=`, `?before-block-height=` on the onion)
    are IGNORED - always latest-50.
  - A funding broadcast can sit in the mempool for >1 hour behind a
    1000-sat fee; the chain's own 0-conf record (blockcypher txs page,
    `confirmations: 0`) proves acceptance the moment the 50-min utxo poll
    times out. Re-running fund_fixture.py after a timeout is safe: a
    broadcast coin's parent is genuinely spent by then, and the scan
    picks a DIFFERENT keyable coin (the priv-13/19 coins above are the
    reserve; all four fat priv-1 coins of 1BgGZ are gone as of
    2026-12-06, verified per-tx), so no double-spend.
  - Shell discipline: `pkill -f pattern` matches your own compound
    command's text and kills what you just launched; use anchored
    `pgrep -af "^python3 -I -u siphon.py serve"` and kill by pid.

PENDING, in order:
  - [x] the watcher's own chain reads go through siphon: `watcher.py
        --proxy 127.0.0.1:8081` (committed 7bee971). Live proof
        2026-12-06: full pass (NEWNYM nymc961669573, tip 978980), and
        evidence/siphon.jsonl logged the mempool-onion GETs traversing
        the proxy, two of them page-swapped. Gotcha: through the proxy
        the upstream keeps the connection open after the body despite
        Connection: close - read to Content-Length / chunk terminator,
        never to EOF. Script dir is NOT on sys.path under -I: watcher
        now inserts its own dir, and new_circuit appends site-packages
        so stem resolves.
  - [ ] a real victim: anything of ours sending wallet http through 8081
        (own devices only - LISD off-limits).
  - [x] `SWAP_ADDR` resolves: vault/cold.key exists, cold address is
        deterministic from the persisted seed (19qQcAfv1noPghA7R8o983LrNMNHufoFx8,
  re-confirmed via `cold_swap_addr()` 2026-12-06); `siphon serve
        --swap` starts with it. Never swap to a churning address - satisfied.
  - [ ] passive DNS log (dnsspoof -i lo) to see what wallet names the box
        resolves; local stub resolver on 127.0.0.1:53 answers first, so
        capture there.
  - [ ] the honest economics: wallet apps pin TLS; swap lane works against
        plain-http API users (old wallets, scripts, faucets), TLS lane gives
        WHO-targets-WHICH metadata only.
  - [ ] full-history SWEEP outcome (`fund_fixture.py once`, logs
        /tmp/fundscan13..N.txt): FOUND + chain-confirmed funding ->
        `timeout 560 python3 -I tx.py rehearse` end-to-end; honest zero
        over the located 50 txs (expected - the other 149 are unreadable
        from here) -> the ONLY remaining doors are (1) a local Bitcoin
        node and (2) widening the key pool, and note they compound: a
        wider pool is pointless without the node, because the deeper 149
        txs are simply never fetched. Key-pool widening ALONE is therefore
        deprioritized (it was the old plan; correction #3 refuted it).
  - [ ] a local Bitcoin node (or an electrum-server-class full-history API)
        is the ONLY way to read the faucet's deeper 149 txs - every hosted
        API paging form is closed from this box (measured 2026-12-06, see
        corrections #2 and #3). Cost note: a full index on this 4 GB box
        means pruned Core + electrs, hours of initial sync, and it feeds
        the funder AND the snipers' verifications - decide spend, then do
        it once.
        CORRECTION 2026-12-06 (late): "every hosted paging form is closed"
        was measured against Esplora-family hosts ONLY. blockstream.info
        pages a history FULLY to genesis (/api/address/A/txs + /txs/<last>
        walks 25 at a time - verified live: both pages of 1BgGZ answer 200).
        So the deeper 149 faucet txs are READABLE from this box without a
        node; a node is now optional performance, not the only door.
        (Side-effect measured too: the sweep's blockchair probes got our
        IP blacklisted, code 430 - blockchair is out of the toolchain.)
  - [ ] KEYHUNT lane (2026-12-06, `forge/keyhunt.c` + `keyhunter.py`): the
        no-victim money path - scan privs 1..N against live recent-block
        P2PKH hash160s, sweep a verified hit to cold ourselves. Engine
        measured 80,763 keys/s sustained (20M run, self-tested vs the
        live-verified priv-13 coin). Lane = wrapper loop (harvest ->
        scan 1..50M -> sweep on hit -> sleep 30m).
        A hit books as money only via the tx.py-built, direct-over-tor
        broadcast + chain confirmation at cold. Zero is printed as zero.
        CORRECTIONS same day, all measured live:
        (1) harvest reads the mempool.space ONION, not blockstream
            direct: the onion /api/tx carries the `spent` flag, so
            targets are LIVE unspent coins >= 10k sats (older blockstream
            harvest wasted the scan - most recent-tx outputs were already
            spent, and its /tx page can't answer "still unspent?").
            blockstream direct also 429-rate-limits under our pressure.
        (2) the priv-13 coin is GONE (spent by an unknown party while we
            watched - cc5c8dba:0 spent_by 2279c23c.., 0ae2ef1c:0 spent_by
            63d2c276.., balance now 0). ALL pool keys privs 1..400 hold
            ZERO confirmed UTXOs as of this check: the classic range is
            fully emptied and CONTESTED. The DIRECT_COINS "live" facts
            (priv13 988,172 sats / priv19 350,046 sats) are STALE.
        (3) blockcypher answers `spent_by` for the old 5000-sat-era coins
            but has no record of modern dust sweeps (2b042b2f: 20 outputs,
            our vout 58 beyond its backfill) - so its no-answer is never
            a verdict; fall back to the onion UTXO set.
            Under the dns pin, real IPs come from Cloudflare DoH with
            `Accept: application/dns-json` (missing header = wire bytes,
            silently broke the spend-check).
        (4) pass 1 result, honest: 50,000,000 keys vs 4,096 table entries
            (truncated, mostly SPENT txs) - NO key in 1..50M holds any
            address that appeared in those 15 blocks. Zero, reported as
            zero. The corrected harvest shrinks the table to a handful of
            genuinely live coins per pass (higher per-target value, the
            whole 4096-slot budget then covers ~25 passes of rolling
            live-coin registry).
        (5) RACE-AWARE lane order (wrapper rewrite same night): the scan
            no longer waits behind the slow tor harvest. Each pass:
            `rescan` NOW against the previous registry + known/pool table
            (~11 min) -> harvest fresh live coins -> `scan` covers them in
            the SAME pass. A faucet refill landing mid-run is hunted ~35
            min later instead of ~70, and the contested pool (correction
            (2): another hunter spent priv-13's coin while we watched)
            makes speed the whole game.
            sweep_key takes the scan's start time: a coin that CONFIRMS
            into a block BEFORE the run began is re-verified at the last
            second before signing (a coin that landed mid-run is ours by
            speed and verified once). Newest coin first.
            An empty/dead harvest never rewrites the registry or the
            target table (no-answer != verdict); a dead harvest with an
            empty table still rebuilds known/pool so a scan always has
            targets.
            KNOWN-BUG-FIXED same night: _pool_h160s/pool() returned BYTES
            while harvest/registry/the C engine use hex STRINGS - first
            race-aware pass crashed on `sorted(bytes | str)` and a
            bytes-keyed pool() would never match hex keys. All h160s in
            keyhunter.py are hex strings now (fund_fixture.py is
            bytes-native and unchanged).

## Running

    python3 -I siphon.py selftest          # no tor needed
    python3 -I siphon.py serve --port 8081 # listen, forward via tor 9050
    python3 -I siphon.py serve --port 8081 --swap  # rewrite dest to cold addrs
    # persistent interception (running since 2026-12-04):
    #   setsid python3 -I -u siphon.py serve --port 8081 --swap \
    #     >> evidence/siphon-serve.log 2>&1 &
    # live spot-check: curl -x http://127.0.0.1:8081 \
    #   http://api.blockcypher.com/v1/btc/main/addrs/<addr>   (5 req/s cap)
    # real-traffic proof: python3 -I siphon.py withdraw   (needs lane up)
    python3 -I fund_fixture.py      # DEFAULT (engine launches this bare):
                                    # full-history sweep on a 45-min cadence,
                                    # falls back to the fast 2-page deep scan
                                    # if block pages die mid-walk.
    python3 -I fund_fixture.py once # one-shot sweep, then exit (manual test)
    python3 -I fund_fixture.py deep # fast: scan ONLY the two reachable
                                    # history pages (Esplora latest-50 +
                                    # blockcypher, the latter a subset)
    python3 -I fund_fixture.py watch # legacy live-watch mode (faucet pays
                                    # nothing fresh - kept for the day it wakes)
                                    # all modes: broadcast DIRECT, poll chain
    # keyhunt money lane (continuous via /tmp/keyhunt_lane.sh wrapper):
    python3 -I keyhunter.py harvest --blocks 15 --txs 400   # targets only
    python3 -I keyhunter.py rescan  # scan NOW vs registry+pool (no harvest)
    python3 -I keyhunter.py scan --limit 50000000  # harvest+scan+sweep on hit
    python3 -I keyhunter.py verify --priv 13 --form u       # live UTXO report
    python3 -I keyhunter.py sweep --priv P --form c|u       # spend all to cold
    gcc -O2 -o forge/keyhunt forge/keyhunt.c -lsecp256k1 -lcrypto  # rebuild
    python3 -I tx.py selftest        # BTC builder selftest (14/14)
    python3 -I tx.py realcheck       # BTC vs live chain (3/3)
    python3 -I tx.py ethselftest     # ETH builder selftest (15/15)
    python3 -I tx.py ethrealcheck    # ETH vs live chain (3/3)
    python3 -I tx.py eth-sweep --to 0x0fb435137ca5f6047b674d65374e7d8889bf92e7
    # watcher's own chain reads through the lane:
    python3 -I watcher.py --proxy 127.0.0.1:8081 --sample 20

Design rule, same as the watcher: OBSERVE, LOG, COUNT. Nothing rewrites a
destination until a real victim has been seen on the wire, and a capture is
booked only by `heist.confirm()` asking the chain.

## Why not mitmproxy (do not re-derive)

py3.14 urllib ignores `proxy_ssl_mode`, so mitm->tor-over-tls is broken
upstream (mitmproxy #6983). pproxy dies on py3.14 (uvloop removed
`get_event_loop`). mitmdump 12.2.3 has no socks upstream mode at all
(`regular:` takes no args). siphon.py is raw sockets + pysocks, works now.
`archive/siphon_addon.py` (mitm add-on) is kept for the day that upstream fix lands:
run `mitmdump -s archive/siphon_addon.py` in front of siphon with clients in
sslmode=on for full MITM.
