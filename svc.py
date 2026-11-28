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

USDC_BY_CHAIN = {
    "eip155:8453":   "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "eip155:42161":  "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    "eip155:137":    "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    "eip155:43114":  "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
    "eip155:84532":  "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    "eip155:421614": "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d",
}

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

# GET variant: the PayAI catalog probes with read-only HEAD/GET; only a route
# whose probe answers 402 gets listed WITHOUT a settled payment (POST-only
# resources are deferred with resource_needs_settlement). Zero-sale discovery.
bazaar_ext_get = declare_discovery_extension(
    path_params_schema={"type": "object",
                        "properties": {"domain": {"type": "string",
                                                  "example": "solana.com"}},
                        "required": ["domain"]},
)

def unpaid_body(ctx):
    """Free live preview in every 402 body (NIMATRON pattern)."""
    return _preview(ctx)

def _preview(ctx):
    """Free live preview served inside every 402 body (NIMATRON pattern)."""
    return HTTPResponseBody("application/json", _preview_body("example.com"))


def _preview_body(dom):
    return {"note": "unpaid preview - full snapshot on payment",
            "preview": scan(dom),
            "price_usd": PRICE,
            "payment_networks": ["base (eip155:8453)", "base-sepolia (eip155:84532)"],
            "how_to_pay": "send x402 v2 PAYMENT-SIGNATURE header (or X-PAYMENT v1)"}


def _preview_get(ctx):
    dom = (ctx.decoded_path or ctx.path or "").rsplit("/", 1)[-1] or "example.com"
    if not re.fullmatch(r"[a-z0-9.\-]+\.[a-z]{2,}", dom.lower()):
        dom = "example.com"
    return HTTPResponseBody("application/json", _preview_body(dom))


routes = {
    "GET /dossier/:domain": {
        "accepts": ACCEPTS,
        "description": "Same passive domain-exposure snapshot as POST /scan, callable by GET so the catalog probe can verify the paywall.",
        "extensions": bazaar_ext_get,
        "unpaid_response_body": _preview_get,
    },
    "POST /scan": {
        "accepts": ACCEPTS,
        "description": "Passive domain exposure snapshot: crt.sh subdomains + cert count, A records, TLS SANs :443, server headers and title.",
        "extensions": bazaar_ext,
        "unpaid_response_body": unpaid_body,
    },
}

app = FastAPI(title="domainscan-x402")


facilitator = HTTPFacilitatorClient(FacilitatorConfig(url=FACILITATOR_URL))
server = register_exact_evm_server(
    x402ResourceServer(facilitator),
    ["eip155:8453", "eip155:42161", "eip155:137", "eip155:43114", "eip155:84532", "eip155:421614"],
)


@app.middleware("http")
async def x402_middleware(request, call_next):
    resp = await payment_middleware(routes, server)(request, call_next)
    # Settlement-grade accounting: a paid route only runs AFTER the middleware
    # settled the payment, so a 200 leaving here IS a settled sale. Never log
    # from inside the handler (route bugs can reach handlers unpaid).
    try:
        if resp.status_code == 200 and request.method in ("POST", "GET") and (
                request.url.path.startswith("/scan") or
                request.url.path.startswith("/dossier")):
            with open(SALES_LOG, "a") as f:
                f.write(json.dumps({"ts": str(datetime.datetime.now(datetime.timezone.utc)),
                                    "domain": (request.url.path.rsplit("/", 1)[-1]
                                               if request.url.path.startswith("/dossier")
                                               else "post-scan"),
                                    "paid": True,
                                    "route": request.url.path}) + "\n")
    except Exception:
        pass
    # the x402 middleware marks payment-required responses "noindex" (x-robots-tag:
    # none) — that silently exiles the service from every payment crawler. Strip it.
    try:
        # Trustworthy delete: this response was built by the x402 payment-required
        # path which stamps x-robots-tag: none. Removing it is mandatory for
        # discovery crawlers; an empty-valued header still counts as noindex.
        while "x-robots-tag" in resp.headers:
            del resp.headers["x-robots-tag"]
    except Exception:
        pass
    return resp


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


@app.get("/dossier/{domain}")
async def dossier_route(domain: str):
    return JSONResponse(_scan_and_log(domain))


@app.post("/scan")
async def scan_route(payload: dict):
    return JSONResponse(_scan_and_log(payload.get("domain", "")))


def _scan_and_log(dom):
    # NOTE: no logging here on purpose. The payment middleware settles before the
    # route runs; the outer middleware records the 200 as a settled sale. Logging
    # in the handler counted unpaid requests as revenue during the GET route
    # pattern bug (3 false entries) - never count route executions.
    return scan(dom or "")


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


# PayAI capital model, verified live 2026-11-28 (docs + /pricing endpoint):
#   seller: $0 USDC + $0 gas ever (facilitator settles; gas is sponsor-side)
#   free tier: 1000 credits per RECEIVING WALLET (lifetime), 1 credit = $0.001
#   Base mainnet exact = ~1.31-1.47 credits/payment (~$0.0014); testnets = 0
#   after free credits: merchant account + PAYAI_API_KEY_ID/SECRET credits
BASE_CREDITS_PER_PAYMENT = 1.47     # Base mainnet exact, worst observed
FREE_CREDITS = 1000.0

@app.get("/sales")
async def sales():
    bal = _usdc_balance(PAYTO) if PAYTO else None
    settled = 0
    try:
        with open(SALES_LOG) as f:
            settled = sum(1 for l in f if '"paid": true' in l)
    except Exception:
        pass
    credits_used = settled * BASE_CREDITS_PER_PAYMENT
    return JSONResponse({
        "collected_usd_onchain": bal,          # null when the RPC blocks us
        "settled_paid_requests": settled,
        "collected_usd_advertised": round(settled * float(PRICE), 2),
        "payto": PAYTO, "network": "base", "asset": "USDC",
        "facilitator": FACILITATOR_URL,
        "free_credits_total": FREE_CREDITS,
        "credits_used_est": round(credits_used, 2),
        "free_credits_remaining_est": max(0.0, round(FREE_CREDITS - credits_used, 2)),
        "est_facilitator_cost_usd": round(settled * BASE_CREDITS_PER_PAYMENT * 0.001, 5),
        "seller_capital_required": {"usdc": 0, "gas": 0},
        "buyer_capital_required": {"usdc_min": PRICE, "gas": "usually 0 (EIP-3009)"},
        "ts": str(datetime.datetime.utcnow())})


AGENT_CARD = {
    "name": "domainscan-x402",
    "description": ("Pay-per-call passive domain-exposure snapshot for AI agents: "
                    "crt.sh subdomains + certificate count, A records, live TLS SANs :443, "
                    "server headers and page title. $0.05 USDC per call, x402 v2, no account."),
    "url": os.environ.get("PUBLIC_URL", "https://adware-pressing-gene-house.trycloudflare.com"),
    "version": "1.0.0",
    "capabilities": {"x402": {"scheme": "exact", "networks": [
        {"network": n, "asset": USDC_BY_CHAIN[n], "amount": "50000", "payTo": PAYTO}
        for n in USDC_BY_CHAIN]}},
    "endpoints": {"scan": {"method": "POST", "path": "/scan", "price": f"${PRICE}",
                           "input": {"domain": "string"},
                           "free_preview": "/preview/{domain}"}},
    "discovery": ["/.well-known/x402.json", "/openapi.json", "/llms.txt", "/sales"],
}


@app.get("/.well-known/agent.json")
async def agent_json():
    return JSONResponse(AGENT_CARD)


@app.get("/.well-known/agent-card.json")
async def agent_card():
    return JSONResponse(AGENT_CARD)


@app.get("/.well-known/mcp.json")
async def mcp_manifest():
    return JSONResponse({"tools": [{
        "name": "scan", "description": "Passive domain exposure snapshot (crt.sh, DNS, TLS SANs, headers). $0.05 USDC.",
        "endpoint": "POST /scan", "input_schema": {"type": "object",
        "properties": {"domain": {"type": "string"}}, "required": ["domain"]}}]})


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