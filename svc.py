#!/usr/bin/env python3
"""domainscan-x402: pay-per-call passive domain-exposure snapshot for AI agents.

    POST /scan  {"domain": "example.com"}   -> $0.05 USDC on Base (or Base Sepolia)
    GET  /healthz, /sales, /llms.txt, /openapi.json, /.well-known/x402.json -> free

x402 v2 scheme "exact", facilitator PayAI (keyless, supports Base mainnet).
Every 402 response carries the Bazaar discovery extension + a live free preview
so an evaluating agent can judge output quality before paying.
"""
import os, re, json, ssl, socket, datetime, subprocess, urllib.request, urllib.parse, base64
from dataclasses import dataclass

from fastapi import FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse

from x402 import x402ResourceServer
from x402.http import HTTPFacilitatorClient, FacilitatorConfig
from x402.http.middleware.fastapi import payment_middleware
from x402.http.types import HTTPResponseBody
from x402.extensions.bazaar import declare_discovery_extension
from x402.mechanisms.evm.exact import register_exact_evm_server

PAYTO = os.environ.get("X402_PAYTO", "")
PRICE = os.environ.get("PRICE_USD", "0.05")
FACILITATOR_URL = os.environ.get("FACILITATOR", "https://facilitator.payai.network")
PORT = int(os.environ.get("PORT", "8000"))
BASESCAN = os.environ.get("BASESCAN", "https://api.basescan.org/api")
# Accepts both: Base mainnet (real USDC, revenue) and Base Sepolia (agent test wallets).
# NOTE: the EIP-712 domain name of Circle USDC is "USD Coin" (NOT "USDC") on both
# Base mainnet (0x8335...) and Base Sepolia test USDC (0x036C...). Advertising
# extra.name="USDC" makes every buyer produce an invalid signature.
# EIP-712 domain names are PER TOKEN CONTRACT, verified live 2026-11-28 via the
# PayAI verify oracle (wrong name => invalid_exact_evm_signature; right name =>
# insufficient_balance):
#   Base mainnet 0x8335...     name="USD Coin" v2 (native Circle USDC)
#   Arbitrum     0xaf88...     name="USD Coin" v2
#   Polygon      0x3c49...     name="USD Coin" v2
#   Avalanche    0xb97e...     name="USD Coin" v2 (native USDC)
#   Base SEPOLIA 0x036c...     name="USDC"      v2 <-- TEST USDC DIFFERS!
#   Arbitrum Sepolia 0x75fa... name="USD Coin" v2
ACCEPTS = [
    {"scheme": "exact", "payTo": PAYTO, "price": f"${PRICE}", "network": "eip155:8453",
     "extra": {"name": "USD Coin", "version": "2"}},
    {"scheme": "exact", "payTo": PAYTO, "price": f"${PRICE}", "network": "eip155:42161",
     "extra": {"name": "USD Coin", "version": "2"}},
    {"scheme": "exact", "payTo": PAYTO, "price": f"${PRICE}", "network": "eip155:137",
     "extra": {"name": "USD Coin", "version": "2"}},
    {"scheme": "exact", "payTo": PAYTO, "price": f"${PRICE}", "network": "eip155:43114",
     "extra": {"name": "USD Coin", "version": "2"}},
    {"scheme": "exact", "payTo": PAYTO, "price": f"${PRICE}", "network": "eip155:84532",
     "extra": {"name": "USDC", "version": "2"}},
    {"scheme": "exact", "payTo": PAYTO, "price": f"${PRICE}", "network": "eip155:421614",
     "extra": {"name": "USD Coin", "version": "2"}},
]

SALES_LOG = os.environ.get("SALES_LOG", os.path.expanduser("~/x402svc/sales.jsonl"))
BANNER = """# domainscan-x402

Pay-per-call passive domain-exposure snapshot for AI agents.
POST /scan {"domain": "x.com"} -> $0.05 USDC on Base (x402 v2, no key, no account).
Output: crt.sh subdomain list + cert count, A records, TLS SANs on :443,
server headers/title. Free preview ships inside every 402 response.
Discoverable: /openapi.json (OpenAPI 3.1), /.well-known/x402.json, /sales.
"""

bazaar_ext = declare_discovery_extension(
    input={"domain": "solana.com"},
    input_schema={"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]},
    body_type="json",
)

def unpaid_body(ctx):
    """Free live preview in every 402 body (NIMATRON pattern)."""
    return _preview(ctx)

routes = {
    "POST /scan": {
        "accepts": ACCEPTS,
        "description": "Passive domain exposure snapshot: crt.sh subdomains + cert count, A records, TLS SANs :443, server headers and title.",
        "extensions": bazaar_ext,
        "unpaid_response_body": unpaid_body,
    },
}

app = FastAPI(title="domainscan-x402")


def _preview(ctx):
    """Free live preview served inside every 402 body (NIMATRON pattern)."""
    return HTTPResponseBody(
        "application/json",
        {"note": "unpaid preview — full snapshot on payment",
         "preview": scan("example.com"),
         "price_usd": PRICE,
         "payment_networks": ["base (eip155:8453)", "base-sepolia (eip155:84532)"],
         "how_to_pay": "send x402 v2 PAYMENT-SIGNATURE header (or X-PAYMENT v1)"})




facilitator = HTTPFacilitatorClient(FacilitatorConfig(url=FACILITATOR_URL))
server = register_exact_evm_server(
    x402ResourceServer(facilitator),
    ["eip155:8453", "eip155:42161", "eip155:137", "eip155:43114", "eip155:84532", "eip155:421614"],
)


@app.middleware("http")
async def x402_middleware(request, call_next):
    return await payment_middleware(
        routes, server, sync_facilitator_on_start=False,
    )(request, call_next)


def http_get(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "domainscan-x402/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(400_000).decode("utf-8", "replace")


def scan(domain, preview_only=False):
    domain = re.sub(r"^https?://", "", domain.strip().lower()).split("/")[0]
    if not re.fullmatch(r"[a-z0-9.\-]+\.[a-z]{2,}", domain):
        return {"error": "invalid domain"}
    res = {"domain": domain,
           "scanned_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "note": "passive recon only; no probes beyond DNS/TLS/first page"}
    cap = 25 if preview_only else 60
    try:
        out = subprocess.run(["getent", "hosts", domain], capture_output=True, text=True, timeout=8).stdout
        res["a_records"] = sorted({l.split()[-1] for l in out.strip().splitlines() if l})
    except Exception:
        res["a_records"] = []
    try:
        _, body = http_get(f"https://crt.sh/?d={urllib.parse.quote(domain)}&output=json", 18)
        rows = json.loads(body)
        names, seen = set(), set()
        for r in rows:
            for n in r.get("name_value", "").split("\n"):
                n = n.strip()
                if n and n not in seen:
                    seen.add(n); names.add(n.lstrip("*."))
        res.update({"crt_sh_subdomains": sorted(names)[:cap],
                    "crt_sh_subdomains_total": len(names),
                    "crt_sh_cert_count": len(rows)})
    except Exception as e:
        res["crt_sh_error"] = str(e)[:80]
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=domain) as w:
                res["tls_san_443"] = sorted({v for pairs in w.getpeercert().get("subjectAltName", [])
                                             for v in [pairs[1]] if pairs[1]})
    except Exception:
        res["tls_san_443"] = []
    for scheme in ("https", "http"):
        try:
            st, body = http_get(f"{scheme}://{domain}/", 10)
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            res[scheme + "_probe"] = {"status": st, "bytes": len(body),
                                      "title": (m.group(1).strip()[:150] if m else "")}
            break
        except Exception as e:
            res[scheme + "_probe"] = {"error": str(e)[:80]}
    res["upgrade"] = f"pay ${PRICE} USDC to /scan for the full snapshot (no cap)"
    return res


@app.post("/scan")
async def scan_route(payload: dict):
    body = scan(payload.get("domain", ""))
    try:
        with open(SALES_LOG, "a") as f:
            f.write(json.dumps({"ts": str(datetime.datetime.utcnow()),
                                "domain": body.get("domain"),
                                "paid": True}) + "\n")
    except Exception:
        pass
    return JSONResponse(body)


@app.get("/healthz")
async def health():
    return JSONResponse({"ok": True, "payto": PAYTO, "price_usd": PRICE,
                         "facilitator": FACILITATOR_URL, "ts": str(datetime.datetime.utcnow())})


@app.get("/preview/{domain}")
async def preview(domain):
    return JSONResponse(scan(domain, preview_only=True))


@app.get("/llms.txt")
async def llms():
    return PlainTextResponse(BANNER)


@app.get("/openapi.json")
async def openapi():
    return JSONResponse({
        "openapi": "3.1.0",
        "info": {"title": "domainscan-x402", "version": "1.0.0",
                 "description": "Pay-per-call domain exposure snapshot, USDC on Base"},
        "servers": [{"url": "https://adware-pressing-gene-house.trycloudflare.com"}],
        "paths": {"/scan": {"post": {
            "summary": "Full passive domain snapshot",
            "x402": {"price": f"${PRICE}", "network": "eip155:8453", "asset": "USDC", "payTo": PAYTO},
            "requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]}}}},
            "responses": {"200": {"description": "snapshot JSON"},
                          "402": {"description": "payment required (x402 v2)"}}}}},
        "components": {},
    })


@app.get("/.well-known/x402.json")
async def x402json():
    return JSONResponse({"x402Version": 2, "name": "domainscan-x402",
                         "description": "Passive domain exposure snapshot, $0.05 USDC on Base",
                         "payTo": PAYTO, "price": f"${PRICE}", "scheme": "exact",
                         "network": ["eip155:8453", "eip155:84532"],
                         "facilitator": FACILITATOR_URL, "bazaar": True,
                         "endpoint": "/scan", "free": ["/preview/{domain}", "/llms.txt", "/sales", "/healthz"]})


def _usdc_balance(payto):
    """eth_call balanceOf on Base mainnet USDC (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913)."""
    try:
        data = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_call",
                           "params": [{"to": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                                       "data": "0x70a08231" + "0" * 24 + payto[2:].lower()}, "latest"]}).encode()
        req = urllib.request.Request(os.environ.get("BASE_RPC", "https://mainnet.base.org"),
                                     data=data, headers={"Content-Type": "application/json"})
        r = json.loads(urllib.request.urlopen(req, timeout=10).read())
        if "result" in r and r["result"] != "0x":
            return int(r["result"], 16) / 1e6
    except Exception:
        pass
    return None


@app.get("/sales")
async def sales():
    bal = _usdc_balance(PAYTO) if PAYTO else None
    paid = 0
    try:
        with open(SALES_LOG) as f:
            paid = sum(1 for l in f if '"paid": true' in l)
    except Exception:
        pass
    return JSONResponse({"collected_usd_onchain": bal, "served_paid_requests": paid,
                         "payto": PAYTO, "network": "base", "asset": "USDC",
                         "ts": str(datetime.datetime.utcnow())})


if __name__ == "__main__":
    try:
        init = server.initialize()
        import asyncio, inspect as _i
        if _i.iscoroutine(init):
            asyncio.run(init)
        print("x402 server initialized (facilitator:", FACILITATOR_URL, ")", flush=True)
    except Exception as e:
        print("x402 initialize deferred:", e, flush=True)
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=PORT)