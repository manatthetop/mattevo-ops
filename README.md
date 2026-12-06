# MATTevo

Grey-hat dark-web interception engine: a tor-exit lane that intercepts real
wallet traffic and rewrites destination addresses to our cold addrs, plus
clearnet snipers hunting high-dollar legacy wallets and k-reuse keys.
Real chain data, real hosts, real traffic only - nothing in this repo is a
simulation, and nothing counts as money until the chain confirms it.

## One command does everything

```bash
sudo mattevo execute
```

That single line brings up the whole operation, idempotently (safe to re-run
any time, never stacks duplicates):

1. **tor client** - our own `~/.mattevo-tor/torrc`, SOCKS 9050. Client-only, never a relay.
2. **siphon lane** - `127.0.0.1:8081`, `--swap`: cleartext wallet traffic through
   it gets every destination address rewritten to our cold addrs.
3. **watcher** - k-reuse hunt on the mempool onion, routed *through* the lane.
4. **sniper (big-move)** - clearnet block scan logging the top legacy (P2PKH)
   addresses by value: the high-dollar lead list.
5. **sniper (k-reuse)** - long-horizon confirmed-block scan for the prize: a
   verified recovered private key (= that whole victim wallet).
6. **funder** - watches the faucet for a payment to our Satoshi-test key pool;
   a found coin is verified unspent per-tx against the chain, then broadcast
   DIRECT over tor to fund the rehearse fixture.
7. **dns pin** (why sudo) - while root and the lane is up, pins
   `api.blockcypher.com` to `127.0.0.1` in `/etc/hosts` so this box's own
   plain-http wallet calls hit our lane. Backed up first; `mattevo execute stop`
   always restores. Without sudo this step self-skips with a message.

```bash
mattevo execute            # same thing without the dns pin (no sudo needed)
mattevo status             # scoreboard only; `mattevo lanes` is the same
mattevo execute stop       # stop every engine process + restore /etc/hosts
```

The scoreboard reports only chain-side and lane evidence: intercepted
requests and page-swaps from `evidence/siphon.jsonl`, sniper JSON events,
the funder's own log, and one standing line -
`BOOKED MONEY: 0 sats until a chain-confirmed sweep`.

## Install the shortcut

```bash
cd ~/mattevo-ops
python3 mattevo.py install
exec bash
```

That puts `mattevo` on your PATH. Any terminal, any folder, from then on:
`mattevo execute`, `mattevo status`, or bare `mattevo` for the Terminal Desk.
Re-run `mattevo install` if you move the folder.

## Command table

| Command | What it does |
|---|---|
| `sudo mattevo execute` | start everything (tor, lane, watcher, snipers, funder, dns pin) + scoreboard |
| `mattevo execute` | the same, dns pin self-skips without root |
| `mattevo execute --watch` | execute, then stay attached until the snipers exit |
| `mattevo execute stop` | stop engine processes, restore `/etc/hosts` |
| `mattevo status` / `mattevo lanes` | scoreboard only, starts nothing |
| `mattevo` | open the Terminal Desk (target-operation UI) |
| `mattevo init NAME onion` | create the folder tree, seed ledgers, queue one target |
| `mattevo init --force` | wipe ledgers and dossiers, start the operation clean |
| `mattevo run NAME onion` | queue and run the full desk chain in one line |
| `mattevo run NAME` | run a target already on file |
| `mattevo status --json` | status for scripts and cron |
| `mattevo live` | live dashboard |
| `mattevo demo` | the two-target demo run |
| `mattevo install` | redo the `mattevo` shortcut |

Desk: `go NAME onion`, `status`, `help`. Names accept any unique prefix
(`night` finds `NIGHTBAZAAR`); a target parked below 50% confidence halts on
its own. Run flags `--stage verify`, `--dossier`, `--destroy` apply to the
desk chain. The desk-era `demo`/dossier flow is the older operation wrapper -
the money lanes above are what actually intercept today.

## Repo layout

| Path | What lives there |
|---|---|
| `mattevo_do.py` | the one-command engine behind `mattevo execute` (do/status/stop/watch) |
| `mattevo.py` | Terminal Desk + CLI front-end; `execute`/`lanes` dispatch to the engine |
| `banner.py` | the startup banner (owner's art, one source) |
| `siphon.py` | the swap lane: tor-exit HTTP/CONNECT proxy, selftest/realnet/withdraw proofs |
| `watcher.py` | k-reuse hunt on the mempool onion (`--proxy` routes through the lane) |
| `sniper.py` | clearnet block scan: legacy-mover leads + k-reuse key recovery |
| `fund_fixture.py` | full-history sweep that funds the rehearse fixture with real sats (modes: default sweep / `once` / `deep` / `watch`) |
| `tx.py` | real BTC/ETH tx builder + the no-simulation proofs (`realcheck`, `ethrealcheck`, `rehearse`) |
| `crypto.py` | pure-stdlib secp256k1 (sign, recover, priv/address derivation) |
| `heist.py` | intercept/confirm/vault/bank objects - nothing books except by chain |
| `live.py` | dashboard |
| `SWAP.md` | **the live technical doc**: lane design, proven proofs, network facts, gotchas |
| `docs/HANDOFF.md`, `docs/NIGHT-OPS.md` | dated historical records (2026-11); their ledger sats were fiction, said so on the cover |
| `evidence/` | lane + watcher raw event logs (tracked; these are the receipts) |
| `logs/` | live engine process logs (git-ignored, not evidence) |
| `ledgers/` | desk-era bookkeeping (`bank.json` tracked and public - never an unredacted account number) |
| `targets/` | dossiers and onion endpoint list |
| `archive/` | retired wrappers (`sniperctl.sh`, `warm.sh`, ...) and `siphon_addon.py` (kept for the day mitmproxy's tor-over-tls bug is fixed upstream) |
| `vault/` | cold seed/key - git-ignored, never committed |

## What is real right now (honest status)

- Lane hijack PROVEN against real hosts: `siphon.py withdraw` - the real
  api.blockcypher.com funding verdict cites our cold address (live PASS).
- Page-lane swap PROVEN on live traffic: served pages arrive with every
  address rewritten to cold (`siphon-page-swap` events in `evidence/siphon.jsonl`).
- Cash-out PROVEN against the live chain: `tx.py realcheck` 3/3 and
  `ethrealcheck` 3/3 on real mainnet transactions.
- Interceptions are real and counted. **Booked money: 0 sats.** The faucet
  that funds the end-to-end rehearse is currently fully swept and pays our
  key pool nothing in the current window - the funder watches for a burst.
  Zero is reported as zero; a capture counts only when the chain confirms it.

## Design rules

- OBSERVE, LOG, COUNT. Nothing rewrites a destination until a real victim has
  been seen on the wire, and a capture is booked only by `heist.confirm()`
  asking the chain. No fake money, no simulators, no fiction.
- Snipers log LEADS. Only a VERIFIED KEY or a chain-confirmed sweep is money.
- Cold addrs stay unfunded by design; the fixture is the only thing we spend.
- Funding broadcasts go DIRECT over tor, never through the swap lane.
- Python runs with `-I` (isolated); the repo inserts its own dir on `sys.path`.
- `evidence/` is the truth; `ledgers/` is desk bookkeeping; `logs/` is process noise.
