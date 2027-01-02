# Direct TLS connections from the official miner

Rigs can reach the bridge directly over TLS 1.3, with `stratum+ssl://` or its alias `stratum+tls://`.

## Configure the bridge

Keep the existing dedicated payout/delegation, worker-token file and verifier settings. To serve TLS, set these fields in the bridge configuration:

```yaml
stratum_port: 0.0.0.0:5555
tls_cert_file: secrets/bridge-fullchain.pem
tls_key_file: secrets/bridge-tls.key
```

File paths are relative to the configuration file. The certificate must cover the hostname used by the miner in its DNS SAN, or the literal IP in its IP SAN. Supply the leaf certificate followed by its intermediate certificates in `tls_cert_file`. Protect the private key with the service account's file permissions. Node RPC, health and Prometheus listeners remain on loopback. The TLS listener also works on loopback for local validation.

## Connect the miner

For a certificate issued by a public CA trusted by the miner's bundled roots:

```powershell
./keryx-miner.exe -s stratum+ssl://bridge.example.net:5555 `
  -a "<configured-payout-address>.rig01" `
  --pool-password "$env:KERYX_WORKER_TOKEN"
```

For a private CA, add `--pool-ca-file ./bridge-ca.pem`. This file contains the trusted CA certificate(s), not the bridge's private key. The miner still checks the server name, chain and certificate validity. `stratum+tls://` selects the same encrypted transport. `stratum+tcp://` selects plaintext and should only target a trusted loopback tunnel/forwarder when remote encryption is needed; a TLS bridge listener does not fall back to plaintext.

TLS authenticates and encrypts the connection to the bridge. The existing worker token and payout checks still authenticate the miner. The local helper SHA256 pin is independent of TLS and does not attest which program an untrusted remote miner runs.
