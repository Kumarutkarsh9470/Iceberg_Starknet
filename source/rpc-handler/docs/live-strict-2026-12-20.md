# Strict RPC Handler on live Sepolia, over Tor (2026-12-20)

The first live run of the merged core's strict build (roadmap 3.1) with the strict privacy mode (5.1). Windows 11,
one machine, Tor Expert Bundle 16.0.3. Raw probe output, configs and probe scripts are in
[`live-2026-12-20/`](live-2026-12-20/). The handler logs are not committed (they list peer addresses).

| | |
|---|---|
| Binary | `bin/verified-rpc-handler.exe` of the small Windows installer bundle, built at `a4a3b9b` (strict build, registry version 3) |
| Profile | `config.iceberg.sepolia.strict.toml` unchanged (`live-2026-12-20/config.strict.toml`) |
| Probes | `live_probe.py` (13 checks), `diff_run.py` (differential reads); reference node: publicnode, queried over Tor |
| Signing | throwaway keys generated per run, never funded; nothing funded was signed, nothing was included |

## Run A: `--privacy-mode strict` (18:26–18:40, 14 min)

| Measure | Result |
|---|---|
| Tor bootstrap | about 10 s |
| First served head | 34 s; serving 97.6% of the run |
| Egress | mode `tor`; direct requests 0, direct provider requests 0; nothing broadcast |
| Strict fallback | never fell back to a direct read or broadcast (as designed) |
| Wallet reads over Tor SNAP | **0 answered.** The Tor session pool never had more than 1 ready session (455 dials, 2 sessions ever opened, 134 "too many peers" backoffs, 33 timeouts); a read lease needs more than `BROADCAST_RESERVE` = 2 settled sessions, so 489 leases were refused |
| `eth_getBalance`, nonce, code, `eth_call` | `unavailable_locally` (retryable) |
| Readiness / review | `missing_coverage` / `peer_data_unavailable`; one `prepareOperation` refused with `no_fresh_verified_state: pin: lag` (the estimate class allows 1 block of lag; Beacon heads arrive late over Tor) |
| Guards | unsupported target → `unsupported_scope`; unreviewed, wrong-signer and changed bytes → "No matching strict transfer review" |
| Checks | 8 of 13 passed; the 5 failures are the unavailable reads and the review |

**Strict privacy fails closed on Sepolia, but in this run it could not serve wallet reads or reviews**: too few
Sepolia peers accept RLPx sessions over Tor for the reserve the broadcaster keeps.

## Run B: baseline, `privacy_mode = advanced` (14.5 min)

The same profile with `tor_fallback_direct = false` and `tor_snap_reads = false` (`config.snapdirect.toml`): every
HTTP request (Beacon, peer lists) stays on Tor; only SNAP reads go to directly connected peers.

| Measure | Result |
|---|---|
| First served head | 11 s; serving 96.3% (`beacon_stale` 8 s, `no_header_or_bal` 23 s) |
| Egress | mode `tor`; direct HTTP requests 0; nothing broadcast |
| Checks | **13 of 13 passed**: balance, nonce and code of 3 addresses equal the reference at the same block; local-REVM `eth_call` (WETH `totalSupply`) equals the reference; readiness `ready`; review issued as `eth_transfer_v1` with a signing hash; unsupported scope refused; unreviewed, wrong-signer and changed bytes refused |
| Differential reads | 5 rounds × 6 addresses × 3 methods = 90 reads, 90 identical, 0 handler errors |
| Review for an unfunded, nonexistent sender | `unsupported_scope` |

## What this means

- The strict build serves verified Sepolia state without any execution provider, and its review and relay guards
  hold against live data (run B).
- The strict privacy mode keeps its promise (no direct traffic) but is not usable for wallet reads on Sepolia with
  the current Tor session pool: the reserve for broadcast takes the only sessions there are. Options, none
  implemented: let reads use the reserve while no broadcast is pending, dial more Tor sessions, or accept
  direct SNAP reads (run B's setting) as the practical "private" mode.
- The estimate lag class (1 block) is tight over Tor, where Beacon heads arrive later.

## Not covered

- A funded payment: signing, relay of reviewed bytes, inclusion and receipt.
- A PolicyWallet operation: no wallet with the Phase 3 runtime was deployed yet. The binary used here (registry
  version 3) would refuse such a wallet as `unsupported_scope`; `3e3a976` approves it.
- One run per mode; no 24-hour run.
