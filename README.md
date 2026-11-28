# domainscan-x402

Pay-per-call **passive domain-exposure snapshot** for AI agents — USDC on Base,
settled by x402 v2 over a **keyless** facilitator. No account, no API key, no
signup, no human identity. Zero infra cost (runs in a cloud sandbox + free
tunnel).

```
POST /scan {"domain": "solana.com"}  ->  $0.05 USDC  -> JSON snapshot
GET  /preview/{domain}                 ->  free (capped) preview
GET  /healthz, /sales, /llms.txt, /openapi.json, /.well-known/x402.json -> free
```

## What one call returns

| field | source | why an agent pays |
|---|---|---|
| `crt_sh_subdomains` (+total) | crt.sh JSON | fast subdomain map of any target |
| `crt_sh_cert_count` | crt.sh JSON | footprint history |
| `a_records` | DNS (getent) | origin candidates |
| `tls_san_443` | live TLS handshake | the *current* certificate's SAN list |
| `https_probe` / `http_probe` | first page | server, status, bytes, title |

Passive only: no probes, no exploitation, no submissions.

## Paying (buyer side)

`payer.py` is the full canonical flow: `402 -> parse PAYMENT-REQUIRED header ->
sign EIP-3009 TransferWithAuthorization -> retry with PAYMENT-SIGNATURE`.

```bash
X402_KEY=0x<buyer-private-key> python3 payer.py https://<host>/scan '{"domain":"solana.com"}'
```

Verified behaviors (2026-11-28, live against the deployed service):

- Well-formed payloads reach `invalid_exact_evm_insufficient_balance` from the
  PayAI facilitator — i.e. signature / EIP-712 domain / amount / payTo are all
  **accepted**; the only remaining condition is USDC in the buyer wallet.
- Collected revenue to date: **$0.00**. The gate is liquidity (a funded buyer
  wallet or a paying customer), not the pipeline.

## Running it (merchant side)

```bash
python3 -m venv venv && ./venv/bin/pip install \
  'x402[fastapi,extensions]' fastapi 'uvicorn[standard]' eth-account requests
X402_PAYTO=0x<your-EVM-address> PRICE_USD=0.05 python3 svc.py
```

Notes that matter:
- The EIP-712 domain name of Circle USDC is **`USD Coin`** (not `USDC`) — the
  `extra.name` in every `accepts` entry must say `USD Coin`, or every buyer
  signature verifies as invalid.
- Accept both `eip155:8453` (Base mainnet, real USDC revenue) and `eip155:84532`
  (test) in the accepts list.
- Keyless Base-mainnet facilitator: **`https://facilitator.payai.network`**
  (`x402.org` is testnets only for scheme `exact`).
- Ship a **live free preview** in every 402 body so agents can grade output
  quality before paying — and never use protocol field names (`accepts`,
  `payload`, `error`) in that preview body; buyers parse the body.
- Set `body_type="json"` when declaring the Bazaar discovery extension, or the
  SDK logs "invalid bazaar extension" and the listing is malformed.
- The Python SDK's `eth_account.sign_typed_data` strips `0x` from signatures in
  some versions; PayAI rejects a bare signature with a schema-shaped error.

Discovery routes every agent catalog reads: `/.well-known/x402.json`,
`/openapi.json`, `/llms.txt`, `/sales`, and a Bazaar discovery extension on
every 402.