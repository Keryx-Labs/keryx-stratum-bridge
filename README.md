# Keryx Stratum Bridge

![Bridge dashboard](docs/dashboard.png)

Connects your Keryx rigs to your own node over Stratum. The bridge mines to one payout address, serves the private inference requests sent to its escrow key through your rigs, and answers their audits.

- One node connection for all your rigs; each rig logs in with its own token.
- Inference: each request goes to one rig as soon as it is seen; answers and audit openings are checked with the official consensus code before they are signed and published.
- Escrow: the escrow outputs of the bridge's blocks are tracked and claimed to the payout address once their lock expires (batches of up to 87 outputs, network fee of 0.003 to 0.1 KRX per batch).
- Terminal dashboard with hashrate, network hashrate, workers, strikes, holder reward, escrow and request timing.

Supports First Contact (nine tiers, strikes per tier, prompts sent in parts), active on mainnet since DAA 189,350,000. Supports Ignition (requests naming their miners, keys released after a draw, models and rewards published on chain), active on mainnet from DAA 201,450,000. Needs a node v1.7.2 or later and the official miner v0.6.7 or later. Update the bridge and its verifier together.

## Download

Get the latest package from the [Releases page](https://github.com/Keryx-Labs/keryx-stratum-bridge/releases):

| Package | For |
|---|---|
| `keryx-stratum-bridge-<version>-linux-amd64.tar.gz` | Linux x86_64 (glibc 2.35+) |
| `keryx-stratum-bridge-<version>-win64-amd64.zip` | Windows 10/11 x86_64 |

Each package holds `keryxbridge`, `keryx-bridge-verifier`, a sample `config.yaml`, this README, the licenses and `SHA256SUMS`.

To update, stop the bridge, replace **both** programs, keep your own `config.yaml`, `secrets/` and `state/`, and start it again.

## Set up

Everything below happens in the folder of the package. Paths in `config.yaml` are relative to that file.

**1. Escrow key and delegation.** The bridge signs with an escrow key delegated by your payout address. Use the escrow key and certificate your miner already uses for that address, or create a dedicated one:

```sh
mkdir -p secrets state && chmod 700 secrets
openssl rand -hex 32 > secrets/escrow.key && chmod 600 secrets/escrow.key
./keryx-bridge-verifier escrow-pubkey secrets/escrow.key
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
| `disable_escrow_lookup` | optional: `true` to not ask the public explorer API for the escrow outputs, see below |
| `escrow_backfill_daa` | optional: also look for escrow outputs in chain blocks down to this DAA; slow, and not needed with the lookup |
| `max_connections_per_ip` | optional: connections allowed from one remote address (default 32; loopback is not limited) |
| `trace_listen`, `trace_url` | optional: keep the trace of each answer so another rig can answer its audit, see below |

The bridge checks the address, the key and the certificate at startup and refuses to start if they do not match.

## Run

```sh
./keryxbridge -config config.yaml
```

On each rig:

```sh
./keryx-miner --mining-address <payout_address>.rig01 --pool-password <rig01 token> -s stratum+tcp://<bridge_host>:5555
```

Add your tier flag as usual (`--light`, `--high`, …). Use `stratum+ssl://` when the bridge listens with TLS; see [docs/stratum-tls.md](docs/stratum-tls.md).

Do not mine the same payout address in solo while the bridge runs: both would use the same escrow key and share the same strike history.

### Escrow outputs mined while the bridge was off

At startup the bridge asks the public explorer API which blocks hold unspent outputs of its escrow key, then reads those blocks from your node before it claims anything. If the API cannot be reached, or with `disable_escrow_lookup: true`, it walks the chain back to where it last stopped instead, which can take hours. No setting is needed in either case.

### Backup rig for audits

By default only the rig that produced an answer can answer its audit. With these two options, rigs also send the trace of each answer to the bridge, which hands it to another rig running the same model when the first one is away or fails:

```yaml
trace_listen: 0.0.0.0:5556
trace_url: https://bridge.example.net:5556
```

`trace_url` is the address your rigs reach `trace_listen` at. Outside loopback it must use HTTPS, with the certificate of `tls_cert_file` issued by a public CA. Traces are stored next to the service state file (about 20 to 50 KB per token, prompt included, 64 GiB at most) and deleted with their request; they contain the text of the answers, so keep that folder private. The backup rig needs the miner v0.6.6 or later: v0.6.5 can send traces but not load them.

## Monitor

- **Dashboard**: shown when the bridge runs in a terminal. `-tui=false` prints the plain worker table instead. The holder reward of the payout address is read from the public explorer API every 15 minutes, and shown as a dial, with the share of each tier in the income, when the terminal is large enough.
- **`bridge.log`** (with `log_to_file: true`): full JSON log, including when each request was seen, sent and answered, and each audit step.
- **Health endpoints** on `health_check_port` (loopback):
  - `GET /readyz`: 200 when the node, verifier and service are ready
  - `GET /bridge/strikes`: strikes, pending burns and suspension of the payout identity; from First Contact, `tiers` details each tier
  - `GET /bridge/service`: requests, audits and unpublished transactions
  - `GET /bridge/pubkey`: escrow public key and service identity
- **Prometheus** on `prom_port`.

## Source code

This repository distributes the precompiled releases. The source of the versions up to v1.1.0 stays available in its history and under the matching tags; later versions are published as binaries only.

Questions and suggestions are welcome on [Discord](https://discord.gg/U9eDmBUKTF). For a vulnerability, follow [SECURITY.md](SECURITY.md).

## License

From v1.2.0, the packages are free to use for mining, under the [Keryx Stratum Bridge Binary License](LICENSE): no redistribution, modification or reverse engineering. The source already published here keeps its MIT license.

Keryx Stratum Bridge is derived from [kaspa-stratum-bridge](https://github.com/onemorebsmith/kaspa-stratum-bridge); the original license is in [LICENSE-MIT](LICENSE-MIT), credits and third-party licenses are in [NOTICE](NOTICE) and [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
