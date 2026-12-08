# Keryx Stratum Bridge

![Bridge dashboard](docs/dashboard.png)

Connects your Keryx rigs to your own node over Stratum. The bridge mines to one payout address, serves the private inference requests sent to its escrow key through your rigs, and answers their audits.

- One node connection for all your rigs; each rig logs in with its own token.
- Inference: each request goes to one rig as soon as it is seen; answers and audit openings are checked with the official consensus code before they are signed and published.
- Escrow: the escrow outputs of the bridge's blocks are tracked and claimed to the payout address once their lock expires (batches of up to 87 outputs, 0.3 KRX fee per batch).
- Terminal dashboard with hashrate, network hashrate, workers, strikes, escrow and request timing.

Supports the H18 network (eight tiers, decision requests). Works with the official miner (v0.6.3 or later).

## Build

Requirements: Go 1.26.11+, a C compiler, Rust 1.96.1+. On Windows, MinGW GCC on `PATH`.

```sh
./make_release.sh        # Linux
./build.ps1              # Windows
```

This writes `bin/keryxbridge`, `bin/keryx-bridge-verifier` and `bin/SHA256SUMS`.

## Set up

Everything below happens in `cmd/keryxbridge/`. Paths in `config.yaml` are relative to that file.

**1. Escrow key and delegation.** The bridge signs with an escrow key delegated by your payout address. Use the escrow key and certificate your miner already uses for that address, or create a dedicated one:

```sh
mkdir -p secrets state && chmod 700 secrets
openssl rand -hex 32 > secrets/escrow.key && chmod 600 secrets/escrow.key
(cd ../../verifier && cargo run --release --example escrow_pubkey -- ../cmd/keryxbridge/secrets/escrow.key)
```

Then sign the delegation in `keryx-cli`, with the wallet that holds the payout address:

```
delegate-escrow <escrow_pubkey> <payout_address>
```

**2. Worker tokens.** One token per rig:

```sh
openssl rand -hex 32 > secrets/rig01.token && chmod 600 secrets/rig01.token
echo "{\"rig01\":\"$(tr -d '\n' < secrets/rig01.token | sha256sum | cut -d' ' -f1)\"}" > secrets/worker-tokens.json
```

**3. Configuration.** In `config.yaml`:

| Key | Value |
|---|---|
| `network` | `mainnet` or `testnet` |
| `keryxd_address` | your node's gRPC, on loopback (`127.0.0.1:22110` on mainnet) |
| `payout_address` | the address that receives the blocks |
| `escrow_key_file` | the escrow key file |
| `escrow_cert` | the certificate from `delegate-escrow` |
| `worker_auth_file` | `secrets/worker-tokens.json` |
| `stratum_port` | where rigs connect; outside loopback, set `tls_cert_file` and `tls_key_file` |
| `mine_when_not_synced` | `true` only on a test network whose node reports itself unsynced |
| `disable_tui` | `true` for plain logs instead of the dashboard |
| `escrow_backfill_daa` | optional: also look for escrow outputs in chain blocks down to this DAA (e.g. blocks mined before this version) |

The bridge checks the address, the key and the certificate at startup and refuses to start if they do not match.

## Run

```sh
../../bin/keryxbridge -config config.yaml
```

On each rig:

```sh
./keryx-miner --mining-address <payout_address>.rig01 --pool-password <rig01 token> -s stratum+tcp://<bridge_host>:5555
```

Add your tier flag as usual (`--light`, `--high`, …). Use `stratum+ssl://` when the bridge listens with TLS; see [docs/stratum-tls.md](docs/stratum-tls.md).

Do not mine the same payout address in solo while the bridge runs: both would use the same escrow key and share the same strike history.

## Monitor

- **Dashboard**: shown when the bridge runs in a terminal. `-tui=false` prints the plain worker table instead.
- **`bridge.log`** (with `log_to_file: true`): full JSON log, including when each request was seen, sent and answered, and each audit step.
- **Health endpoints** on `health_check_port` (loopback):
  - `GET /readyz`: 200 when the node, verifier and service are ready
  - `GET /bridge/strikes`: strikes, pending burns and suspension of the payout identity
  - `GET /bridge/service`: requests, audits and unpublished transactions
  - `GET /bridge/pubkey`: escrow public key and service identity
- **Prometheus** on `prom_port`.

## License

See [LICENSE](LICENSE).
