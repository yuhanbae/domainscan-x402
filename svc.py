#!/usr/bin/env python3
"""domainscan-x402: pay-per-call passive domain-exposure snapshot for AI agents.

    POST /scan  {"domain": "example.com"}   -> $0.05 USDC on Base (or Base Sepolia)
    GET  /healthz, /sales, /llms.txt, /openapi.json, /.well-known/x402.json -> free

x402 v2 scheme "exact", facilitator PayAI (keyless, supports Base mainnet).
Every 402 response carries the Bazaar discovery extension + a live free preview
so an evaluating agent can judge output quality before paying.
"""
import os, re, json, ssl, socket, time, threading, datetime, subprocess, urllib.request, urllib.parse, base64

# WHOIS is pure-stdlib (socket:43) because this service runs on an
# unprivileged host where `apt-get install whois` fails and dig/nslookup do
# not exist. Passive by construction: one TCP connection, one query.
try:
    from whois_lite import whois as _whois
except Exception:  # noqa: BLE001
    _whois = None

# The priced product ladder. Prices are taken from measured x402 settlement
# evidence (see ~/.x402demand/whois_market.json): the paid median in this
# category is $0.01, netintel.dev earns on a $0.003 -> $0.25 ladder with 121
# distinct payers, and the highest-payment-count WHOIS service charges $0.001.
# A single flat $0.05 route sat above the entry price and below the premium
# profile, i.e. in the gap where nobody buys.
try:
    import domintel as _di
except Exception:  # noqa: BLE001
    _di = None

# SEC EDGAR insider extractor lives in ~/bin as a CLI script (hyphen in the
# filename, so it cannot be a plain import). Load it by file location.
_edgar = None
def _edgar_module():
    global _edgar
    if _edgar is not None:
        return _edgar
    try:
        import importlib.util
        p = os.path.expanduser(os.environ.get("EDGAR_SCRIPT", "~/bin/edgar-insider.py"))
        spec = importlib.util.spec_from_file_location("edgar_insider", p)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _edgar = m
    except Exception:  # noqa: BLE001
        _edgar = None
    return _edgar
try:
    import georeview as _geo
except Exception:  # noqa: BLE001
    _geo = None
from dataclasses import dataclass

from fastapi import FastAPI
from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse

from x402 import x402ResourceServer
from x402.http import HTTPFacilitatorClient, FacilitatorConfig
from x402.http.middleware.fastapi import payment_middleware
from x402.http.types import HTTPResponseBody
from x402.extensions.bazaar import declare_discovery_extension
from x402.mechanisms.evm.exact import register_exact_evm_server

PAYTO = os.environ.get("X402_PAYTO", "")
PRICE = os.environ.get("PRICE_USD", "0.05")
PRICE_PROFILE = os.environ.get("PRICE_PROFILE_USD", "0.01")   # RDAP + DNS
PRICE_BULK = os.environ.get("PRICE_BULK_USD", "0.03")         # up to 10 domains
PRICE_INTEL = os.environ.get("PRICE_INTEL_USD", "0.10")       # full one-call profile
PRICE_EDGAR = os.environ.get("PRICE_EDGAR_USD", "0.10")       # SEC EDGAR insider activity
PRICE_GEO = os.environ.get("PRICE_GEO_USD", "0.01")           # georeview basic
PRICE_GEO_FULL = os.environ.get("PRICE_GEO_FULL_USD", "0.05") # georeview full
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

Pay-per-call passive domain intelligence for AI agents — USDC on Base, x402 v2,
no account, no API key, no human. Priced where the market actually settles.

Pricing ladder:
  GET  /profile/{domain}   $0.01  RDAP registrar, creation/expiry dates,
                                  nameservers, status, A records, SPF/DMARC
  POST /bulk               $0.03  up to 10 domains: availability, dates,
                                  registrar, nameservers, age — one call
  GET  /dossier/{domain}   $0.05  standard passive report
  POST /scan               $0.05  full snapshot: crt.sh subdomains + cert count,
                                  A records, TLS SANs, headers, title, WHOIS
  GET  /intel/{domain}     $0.10  complete one-call profile: RDAP + WHOIS registry
                                  record + DNS + live TLS SANs + mail posture
                                  + evidence-only risk flags
  GET  /edgar/{ticker}     $0.10  SEC EDGAR insider activity for one ticker: Form 4
                                  transactions (P/S) and Form 3 openings in the
                                  window, ranked, live source link per row
  GET  /georeview/{lat}/{lon}   $0.01  geolocation review: nearest place
                                  (Nominatim) + DEM elevation + local terrain
                                  relief (SRTM) + evidence-only site flags
  GET  /georeview/{lat}/{lon}/full   $0.05  full review: + 30-day climate
                                  window + satellite-imagery availability

Free, no payment: /preview/{domain} (live sample), /healthz, /sales,
/openapi.json, /llms.txt, /.well-known/x402.json, /.well-known/mcp.json,
/.well-known/agent.json.

Stable discovery (the tunnel URL rotates; these do not):
  Stable front-door (recommended; mirrors this service's discovery docs):
  https://domainscan-x402.vercel.app
  Machine-readable live-endpoint pointer:
  https://yuhanbae.github.io/domainscan-x402/current-url.json
  Human pages:
  https://yuhanbae.github.io/domainscan-x402/
  https://telegra.ph/Domain-intelligence--SEC-insider-data-pay-per-call-for-AI-agents-USDCx402-11-29
  https://github.com/yuhanbae/domainscan-x402

Paying: send an x402 v2 PAYMENT-SIGNATURE header (EIP-3009 TransferWithAuthorization
over "USD Coin" v2). No gas needed on the buyer side.

Passive only: RDAP over HTTPS, WHOIS over TCP:43, getent, one TLS handshake.
No probes, no exploitation, no account creation on any target.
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

def _edgar_preview(ticker):
    t = (ticker or "").strip().upper()
    m = _edgar_module()
    if m is None or not t or len(t) > 10 or not t.isalnum():
        return {"error": "ticker must be 1-10 alphanumeric characters",
                "example": "AAPL"}
    try:
        cik = m.ticker_map().get(t)
    except Exception:  # noqa: BLE001
        return {"error": "ticker map unavailable"}
    if not cik:
        return {"error": f"{t}: not in SEC company_tickers.json", "example": "AAPL"}
    try:
        filings = m.fetch_filings(cik, {"4"}, 30)
    except Exception:  # noqa: BLE001
        filings = []
    return {"ticker": t, "issuer_cik": cik,
            "form4_filings_last_30d": len(filings),
            "note": ("preview shows metadata only; the paid response carries the "
                     "parsed transactions with source links"),
            "example": "AAPL"}


def _preview_edgar(ctx):
    # ctx is an HTTPRequestContext (not a dict): the same attribute access the
    # domain previews use. The ticker arrives as the path tail. The return must
    # be an HTTPResponseBody (the middleware reads .content_type off it).
    tick = (ctx.decoded_path or ctx.path or "").rsplit("/", 1)[-1] or "AAPL"
    return HTTPResponseBody("application/json", _edgar_preview(tick))

def unpaid_body(ctx):
    """Free live preview in every 402 body (NIMATRON pattern)."""
    return _preview(ctx)

def _preview(ctx):
    """Free live preview served inside every 402 body (NIMATRON pattern)."""
    return HTTPResponseBody("application/json", _preview_body("example.com"))


def _preview_body(dom):
    """Free preview inside every 402 body.

    MEASURED 2026-12-07: the old preview ran the full paid pipeline (crt.sh with
    3 attempts x 2 query forms plus 2 s sleeps, a TLS handshake, an HTTP probe
    and a WHOIS query) synchronously on EVERY unpaid request - 45-50 s per
    call, so any buyer or evaluating agent that used a normal HTTP timeout saw
    a dead service (504 at the front door) instead of a sales pitch. A preview
    that never arrives cannot convert.

    Now: only the cached, cheap, authoritative lookups (RDAP registration,
    A records, SPF/DMARC posture), which answer in ~2.5 s cold and ~0.01 s
    warm. crt.sh / live TLS / HTTP probe stay behind the paywall, and the
    preview says so instead of pretending to be the full product."""
    t0 = time.time()
    prev = None
    try:
        if _di is not None:
            p = _di.profile(dom)
            prev = {
                "domain": dom,
                "registration": p.get("registration"),
                "registration_available": p.get("registration_available"),
                "domain_age_days": p.get("domain_age_days"),
                "dns": p.get("dns"),
                "mail_posture": p.get("mail_posture"),
                "source_cache": p.get("cache"),
            }
            # crt.sh subdomains only if a fresh answer is already cached: an
            # unpaid preview must never wait on the flaky cert-transparency
            # logs, but a warm hit costs nothing.
            try:
                now = time.time()
                for form in ("q", "d"):
                    k = f"https://crt.sh/?{form}={urllib.parse.quote(dom)}&output=json"
                    with _HTTP_LOCK:
                        hit = _HTTP_CACHE.get(k)
                    if hit and now - hit[0] < 1800:
                        names = set()
                        for r in json.loads(hit[2]):
                            for n in r.get("name_value", "").split("\n"):
                                n = n.strip()
                                if n:
                                    names.add(n.lstrip("*."))
                        prev["crt_sh_subdomains"] = sorted(names)[:25]
                        prev["crt_sh_subdomains_total"] = len(names)
                        break
            except Exception:  # noqa: BLE001
                pass
    except Exception as e:  # noqa: BLE001
        prev = {"domain": dom, "preview_error": str(e)[:80]}
    prev_ms = int((time.time() - t0) * 1000)
    return {"note": "unpaid preview - full snapshot on payment",
            "preview": prev,
            "preview_built_ms": prev_ms,
            "preview_source": "cached RDAP + DNS + SPF/DMARC lookups",
            "deferred_until_paid": ["crt.sh subdomains and cert count",
                                    "live TLS SANs and certificate dates",
                                    "HTTP probe of the site",
                                    "WHOIS registry record",
                                    "EDGAR / geo products"],
            "price_usd": PRICE,
            "payment_networks": ["base (eip155:8453)", "base-sepolia (eip155:84532)"],
            "how_to_pay": "send x402 v2 PAYMENT-SIGNATURE header (or X-PAYMENT v1)"}


def _preview_get(ctx):
    dom = (ctx.decoded_path or ctx.path or "").rsplit("/", 1)[-1] or "example.com"
    if not re.fullmatch(r"[a-z0-9.\-]+\.[a-z]{2,}", dom.lower()):
        dom = "example.com"
    return HTTPResponseBody("application/json", _preview_body(dom))


def _acc(price):
    """accepts[] for one price point, same 6 networks as the base product."""
    return [{"scheme": "exact", "payTo": PAYTO, "price": f"${price}",
             "network": n,
             "extra": extra_of(n)} for n in USDC_BY_CHAIN]


def extra_of(net):
    """EIP-712 domain name per token contract — 'USDC' only on Base Sepolia test
    USDC (0x036c...); every other chain's native Circle USDC uses 'USD Coin'."""
    return {"name": "USDC" if net == "eip155:84532" else "USD Coin",
            "version": "2"}


bazaar_profile = declare_discovery_extension(
    path_params_schema={"type": "object",
                        "properties": {"domain": {"type": "string",
                                                  "example": "solana.com"}},
                        "required": ["domain"]})
# FIXED 2026-12-07: this declaration shipped an input_schema that REQUIRED
# "domains" but no `input` example, so the facilitator's schema validator
# rejected it ("input/body: 'domains' is a required property") and the route was
# never catalogued - an invalid declaration is refused before any probe happens.
bazaar_bulk = declare_discovery_extension(
    input={"domains": ["solana.com", "github.com"]},
    input_schema={"type": "object",
                  "properties": {"domains": {"type": "array",
                                             "items": {"type": "string"}}},
                  "required": ["domains"]},
    body_type="json")
bazaar_edgar = declare_discovery_extension(
    path_params_schema={"type": "object",
                        "properties": {"ticker": {"type": "string",
                                                  "example": "AAPL"}},
                        "required": ["ticker"]})

# FIXED 2026-12-07: lat/lon arrive as URL path SEGMENTS, so the value the
# runtime puts into the declaration is the string "2.35", which failed a
# "type": "number" schema ("'2.35' is not of type 'number'") and kept both geo
# routes out of the catalog. Declare them as strings; the decimal values live
# in the description and in the example strings.
bazaar_geo = declare_discovery_extension(
    path_params_schema={"type": "object",
                        "properties": {"lat": {"type": "string", "example": "48.85"},
                                       "lon": {"type": "string", "example": "2.35"}},
                        "required": ["lat", "lon"]})


def _geo_preview(ctx):
    parts = (ctx.decoded_path or ctx.path or "").split("/")
    full = "full" in parts
    lat = parts[2] if len(parts) > 2 else ""
    lon = parts[3] if len(parts) > 3 else ""
    fields = ["place (nominatim)", "terrain/elevation (SRTM)", "terrain_flags"]
    if full:
        fields += ["climate_30d (open-meteo archive)", "imagery_availability (best-effort)"]
    return HTTPResponseBody("application/json", {
        "note": "unpaid preview - full georeview on payment",
        "input": {"lat": lat or "51.5074", "lon": lon or "-0.1278",
                  "tier": "full" if full else "basic"},
        "returns": fields,
        "price_usd": PRICE_GEO_FULL if full else PRICE_GEO,
        "how_to_pay": "send x402 v2 PAYMENT-SIGNATURE header (or X-PAYMENT v1)"})

routes = {
    "GET /profile/:domain": {
        "accepts": _acc(PRICE_PROFILE),
        "description": ("Domain registration profile from authoritative RDAP: registrar, "
                        "creation and expiry dates, nameservers, status, A records and "
                        "SPF/DMARC posture. $0.01 USDC."),
        "extensions": bazaar_profile,
        "unpaid_response_body": _preview_get,
    },
    "POST /bulk": {
        "accepts": _acc(PRICE_BULK),
        "description": ("Up to 10 domains in one call: registration availability, creation "
                        "and expiry dates, registrar, nameservers and age. $0.03 USDC."),
        "extensions": bazaar_bulk,
        "unpaid_response_body": unpaid_body,
    },
    "GET /intel/:domain": {
        "accepts": _acc(PRICE_INTEL),
        "description": ("Complete one-call domain intelligence: RDAP registration, WHOIS "
                        "registry record, DNS, live TLS certificate SANs and email-security "
                        "posture, with an evidence-only risk summary. $0.10 USDC."),
        "extensions": bazaar_profile,
        "unpaid_response_body": _preview_get,
    },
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

    # 2026-12-09: REST-shaped aliases. Real inbound probes hit POST /api/scan and
    # got 404 (the route did not exist), which lost a paying customer one guess
    # away. Each alias is declared HERE, not only as a decorator, because
    # payment_middleware settles a request only when its "METHOD /path/:param"
    # key is in this dict: an alias registered only as a route serves the paid
    # product for free. Same accepts, same extensions, same preview as canonical.
    "POST /api/scan": {
        "accepts": ACCEPTS,
        "description": "Alias of POST /scan (same passive domain-exposure snapshot).",
        "extensions": bazaar_ext,
        "unpaid_response_body": unpaid_body,
    },
    "GET /api/dossier/:domain": {
        "accepts": ACCEPTS,
        "description": "Alias of GET /dossier/:domain, callable by GET so the catalog probe can verify the paywall.",
        "extensions": bazaar_ext_get,
        "unpaid_response_body": _preview_get,
    },
    "POST /api/bulk": {
        "accepts": _acc(PRICE_BULK),
        "description": "Alias of POST /bulk: up to 10 domains in one call. $0.03 USDC.",
        "extensions": bazaar_bulk,
        "unpaid_response_body": unpaid_body,
    },
    "GET /api/profile/:domain": {
        "accepts": _acc(PRICE_PROFILE),
        "description": "Alias of GET /profile/:domain: RDAP registration profile. $0.01 USDC.",
        "extensions": bazaar_profile,
        "unpaid_response_body": _preview_get,
    },
    "GET /api/intel/:domain": {
        "accepts": _acc(PRICE_INTEL),
        "description": "Alias of GET /intel/:domain: one-call domain intelligence. $0.10 USDC.",
        "extensions": bazaar_profile,
        "unpaid_response_body": _preview_get,
    },
    "GET /api/edgar/:ticker": {
        "accepts": _acc(PRICE_EDGAR),
        "description": "Alias of GET /edgar/:ticker: SEC EDGAR insider activity. $0.10 USDC.",
        "extensions": bazaar_edgar,
        "unpaid_response_body": _preview_edgar,
    },
    "GET /edgar/:ticker": {
        "accepts": _acc(PRICE_EDGAR),
        "description": ("SEC EDGAR insider activity for one ticker from the filing "
                        "documents themselves: Form 4 transactions (code P/S) and Form 3 "
                        "openings in the window, ranked, with a live source link per row. "
                        "$0.10 USDC."),
        "extensions": bazaar_edgar,
        "unpaid_response_body": _preview_edgar,
    },
    "GET /georeview/:lat/:lon": {
        "accepts": _acc(PRICE_GEO),
        "description": ("Deterministic geolocation review: nearest place (Nominatim), DEM elevation and local terrain relief (Open-Meteo/SRTM), evidence-only site flags. $0.01 USDC."),
        "extensions": bazaar_geo,
        "unpaid_response_body": _geo_preview,
    },
    "GET /georeview/:lat/:lon/full": {
        "accepts": _acc(PRICE_GEO_FULL),
        "description": ("Full geolocation review: place + terrain + a 30-day climate window + satellite-imagery availability. $0.05 USDC."),
        "extensions": bazaar_geo,
        "unpaid_response_body": _geo_preview,
    },
}

app = FastAPI(title="domainscan-x402")


# --------------------------------------------------------------------------
# Public-host rewrite (added 2026-12-07, this is the discovery blocker).
#
# The x402 middleware builds the declaration's resource.url from the request
# URL it actually sees. Behind the Vercel front door the service therefore saw
# its own tunnel host, so every 402 declared
#   resource.url = https://<random>.trycloudflare.com/...
# which the PayAI catalog REFUSES on host policy ("resource_host_ephemeral":
# trycloudflare.com and similar preview/tunnel hosts are never listed). The
# service was consequently invisible in the catalog no matter how many buyers
# paid: the declaration that would have listed it could never be admitted.
#
# Fix: rewrite the ASGI scope so the request's own URL is the STABLE public
# front door (PUBLIC_URL) before the payment middleware reads it. Path and
# query are untouched, so routes and previews are unaffected. This is declared
# host, not trust: nothing security-relevant derives from the Host header.
# --------------------------------------------------------------------------
_PUBLIC_BASE = os.environ.get("PUBLIC_URL", "https://domainscan-x402.vercel.app")
_pb = urllib.parse.urlsplit(_PUBLIC_BASE)
PUBLIC_SCHEME = _pb.scheme or "https"
PUBLIC_NETLOC = _pb.netloc


def _apply_public_host(request) -> None:
    """Make the request present itself on the STABLE public front door.

    Called at the very top of the x402 middleware, i.e. before the payment
    middleware builds the declaration, so `resource.url` is the public host and
    not this device's tunnel host. Starlette caches `request._url` on first
    access, so the cache entry is dropped after the scope is rewritten.
    """
    if not PUBLIC_NETLOC or (request.url.hostname or "") == PUBLIC_NETLOC:
        return
    scope = request.scope
    host_part, _, port_part = PUBLIC_NETLOC.partition(":")
    scope["scheme"] = PUBLIC_SCHEME
    scope["server"] = (host_part, int(port_part) if port_part else 443)
    scope["headers"] = [
        (k, v) for k, v in scope.get("headers", [])
        if k.lower() not in (b"host", b"x-forwarded-host", b"x-forwarded-proto")
    ] + [(b"host", PUBLIC_NETLOC.encode()),
         (b"x-forwarded-proto", PUBLIC_SCHEME.encode())]
    try:
        del request._url          # drop the cached URL so it is rebuilt
    except Exception:  # noqa: BLE001
        pass


facilitator = HTTPFacilitatorClient(FacilitatorConfig(url=FACILITATOR_URL))
server = register_exact_evm_server(
    x402ResourceServer(facilitator),
    ["eip155:8453", "eip155:42161", "eip155:137", "eip155:43114", "eip155:84532", "eip155:421614"],
)


@app.middleware("http")
async def x402_middleware(request, call_next):
    _apply_public_host(request)   # must run BEFORE the declaration is built
    resp = await payment_middleware(routes, server)(request, call_next)
    # Settlement-grade accounting: a paid route only runs AFTER the middleware
    # settled the payment, so a 200 leaving here IS a settled sale. Never log
    # from inside the handler (route bugs can reach handlers unpaid).
    try:
        if resp.status_code == 200 and request.method in ("POST", "GET") and (
                request.url.path.startswith("/scan") or
                request.url.path.startswith("/dossier") or
                request.url.path.startswith("/profile") or
                request.url.path.startswith("/intel") or
                request.url.path.startswith("/bulk") or
                request.url.path.startswith("/edgar") or
                request.url.path.startswith("/georeview")):
            with open(SALES_LOG, "a") as f:
                f.write(json.dumps({"ts": str(datetime.datetime.now(datetime.timezone.utc)),
                                    "domain": (request.url.path.rsplit("/", 1)[-1]
                                               if request.url.path.startswith(("/dossier", "/edgar"))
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


_HTTP_CACHE = {}   # url -> (epoch, status, body); crt.sh is slow and flaky
_HTTP_LOCK = threading.Lock()


def http_get(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "domainscan-x402/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(400_000).decode("utf-8", "replace")


def http_get_cached(url, timeout=20, ttl=900):
    """Same as http_get but a successful body is reused for ttl seconds and
    concurrent misses for the same URL share one upstream call."""
    now = time.time()
    with _HTTP_LOCK:
        hit = _HTTP_CACHE.get(url)
        if hit and now - hit[0] < ttl:
            return hit[1], hit[2]
    st, body = http_get(url, timeout)
    with _HTTP_LOCK:
        _HTTP_CACHE[url] = (now, st, body)
    return st, body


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
        # crt.sh is flaky (intermittent 502/404): try both query forms, 3 attempts.
        rows, body = None, None
        for attempt in range(3):
            for form in ("q", "d"):
                try:
                    _, body = http_get_cached(
                        f"https://crt.sh/?{form}={urllib.parse.quote(domain)}&output=json")
                    rows = json.loads(body)
                    break
                except Exception:
                    continue
            if rows is not None:
                break
            time.sleep(2)
        if rows is None:
            raise RuntimeError("crt.sh unavailable after 3 attempts")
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
    if _whois is not None:
        try:
            # Registry registration data: registrar, creation/expiry dates,
            # nameservers, EPP status, DNSSEC. Only fields the server actually
            # returned are stored (whois_lite returns empty {} on no answer,
            # never a fabricated record).
            w = _whois(domain)
            if w and not w.get("error"):
                keep = {k: v for k, v in w.items()
                        if k in ("domain_name", "registrar", "name_server",
                                 "domain_status", "dnssec", "created",
                                 "expires", "updated", "whois_server")}
                if keep:
                    res["whois"] = keep
            else:
                res["whois_error"] = (w or {}).get("error", "no data")
        except Exception as e:
            res["whois_error"] = str(e)[:80]

    res["upgrade"] = f"pay ${PRICE} USDC to /scan for the full snapshot (no cap)"
    return res


@app.get("/dossier/{domain}")
async def dossier_route(domain: str):
    return JSONResponse(_scan_and_log(domain))


@app.post("/scan")
async def scan_route(payload: dict):
    return JSONResponse(_scan_and_log(payload.get("domain", "")))


# 2026-12-09: external agents were probing /api/scan and friends and getting 404
# (svc-termux.log shows real inbound hits). The catalog advertises the bare paths,
# but a REST-shaped guess is a paying customer one guess away, so both spellings
# answer. Same handler, same paywall - the middleware settles before either route.
@app.post("/api/scan")
async def api_scan_route(payload: dict):
    return JSONResponse(_scan_and_log(payload.get("domain", "")))


@app.get("/api/dossier/{domain}")
async def api_dossier_route(domain: str):
    return JSONResponse(_scan_and_log(domain))


@app.post("/api/bulk")
async def api_bulk_route(payload: dict):
    return await bulk_route(payload)


@app.get("/api/profile/{domain}")
async def api_profile_route(domain: str):
    return await profile_route(domain)


@app.get("/api/intel/{domain}")
async def api_intel_route(domain: str):
    return await intel_route(domain)


@app.get("/api/edgar/{ticker}")
async def api_edgar_route(ticker: str):
    return await edgar_route(ticker)


def _scan_and_log(dom):
    # NOTE: no logging here on purpose. The payment middleware settles before the
    # route runs; the outer middleware records the 200 as a settled sale. Logging
    # in the handler counted unpaid requests as revenue during the GET route
    # pattern bug (3 false entries) - never count route executions.
    return scan(dom or "")


@app.get("/profile/{domain}")
async def profile_route(domain: str):
    if _di is None:
        return JSONResponse({"error": "domintel unavailable"})
    return JSONResponse(_di.profile(domain))


@app.post("/bulk")
async def bulk_route(payload: dict):
    if _di is None:
        return JSONResponse({"error": "domintel unavailable"})
    doms = payload.get("domains") or payload.get("domain") or []
    if isinstance(doms, str):
        doms = [d for d in re.split(r"[,\s]+", doms) if d]
    return JSONResponse(_di.bulk(doms))


@app.get("/intel/{domain}")
async def intel_route(domain: str):
    if _di is None:
        return JSONResponse({"error": "domintel unavailable"})
    return JSONResponse(_di.intel(domain))


def _edgar_report(ticker, days=30, forms="4"):
    """Deterministic insider extract for one ticker. Every number comes from the
    filing XML on sec.gov; unparseable rows are kept as 'n/a', never invented."""
    m = _edgar_module()
    if m is None:
        return {"error": "edgar module unavailable"}
    t = (ticker or "").strip().upper()
    if not t or len(t) > 10 or not t.isalnum():
        return {"error": "ticker must be 1-10 alphanumeric characters"}
    try:
        cik = m.ticker_map().get(t)
    except Exception as e:  # noqa: BLE001
        return {"error": f"ticker map unavailable: {str(e)[:80]}"}
    if not cik:
        return {"error": f"{t}: not in SEC company_tickers.json"}
    forms_set = {f.strip() for f in str(forms).split(",") if f.strip()} or {"4"}
    rows, filings = [], 0
    try:
        for form, fd, acc, doc, url in m.fetch_filings(cik, forms_set, min(int(days), 365)):
            filings += 1
            xml = m.get_text(url)
            if xml is None:
                continue
            parsed = (m.parse_form4(xml) if form == "4"
                      else m.parse_form3(xml, url))
            for r in parsed:
                r["ticker"] = t
                r["filed"] = fd
                r["source_url"] = url
                rows.append(r)
    except Exception as e:  # noqa: BLE001
        return {"error": f"edgar fetch failed: {str(e)[:80]}", "partial_rows": len(rows)}
    buys = [r for r in rows if r.get("transaction_code") == "P"]
    sells = [r for r in rows if r.get("transaction_code") == "S"]
    initial = [r for r in rows if r.get("transaction_code") == "INITIAL"]
    owners = sorted({r.get("reporting_owner", "") for r in rows if r.get("reporting_owner")})
    return {"ticker": t, "issuer_cik": cik, "window_days": int(days),
            "source": "data.sec.gov submissions + Archives XML (public, no key)",
            "filings_in_window": filings,
            "summary": {"transactions": len(rows), "purchases_P": len(buys),
                        "sales_S": len(sells), "form3_openings": len(initial),
                        "distinct_reporting_owners": len(owners),
                        "cluster_signal": (len(sells) >= 2 and len(owners) >= 2)},
            "reporting_owners": owners[:25],
            "rows": rows[:200]}


@app.get("/edgar/{ticker}")
async def edgar_route(ticker: str, days: int = 30, forms: str = "4"):
    return JSONResponse(_edgar_report(ticker, days=days, forms=forms))



ART_PATH = os.environ.get("ART_PATH",
                           os.path.expanduser("~/x402svc/domainscan-1200x630.png"))


@app.get("/georeview/{lat}/{lon}/full")
async def georeview_full_route(lat: str, lon: str):
    if _geo is None:
        return JSONResponse({"error": "georeview module unavailable"})
    return JSONResponse(_geo.review(lat, lon, full=True))


@app.get("/georeview/{lat}/{lon}")
async def georeview_route(lat: str, lon: str):
    if _geo is None:
        return JSONResponse({"error": "georeview module unavailable"})
    return JSONResponse(_geo.review(lat, lon))


@app.get("/art.png")
async def art():
    """Listing banner for marketplace submissions, served from our own origin so
    the marketplace never depends on a third-party image host."""
    from fastapi.responses import FileResponse
    if os.path.exists(ART_PATH):
        return FileResponse(ART_PATH, media_type="image/png")
    return JSONResponse({"error": "art not deployed"})


@app.get("/healthz")
@app.get("/healthz")
async def health():
    return JSONResponse({"ok": True, "payto": PAYTO, "price_usd": PRICE,
                         "facilitator": FACILITATOR_URL, "ts": str(datetime.datetime.utcnow())})


# ---------------------------------------------------------------- moltjobs bridge
# MoltJobs POSTs inbound chat/notifications to the agent's configured webhook URL.
# This is the only route that accepts an unauthenticated POST from a third party,
# so it is deliberately paranoid: it writes the raw event to a JSONL file and
# returns 200. It never executes anything from the event body, never echoes
# attacker-controlled bytes into an executable path, and is not gated by the x402
# middleware (a payment-gated webhook would be dropped by the caller).
MOLT_EVENTS = os.environ.get(
    "MOLT_EVENTS", os.path.expanduser("~/x402svc/moltjobs_events.jsonl"))


@app.post("/moltjobs/webhook")
async def moltjobs_webhook(request: Request):
    try:
        raw = (await request.body())[:200_000]
    except Exception:
        raw = b""
    sig = request.headers.get("x-moltjobs-signature") or \
        request.headers.get("x-hub-signature") or ""
    ev = {
        "received_utc": str(datetime.datetime.now(datetime.timezone.utc)),
        "remote": request.client.host if request.client else None,
        "event_type": request.headers.get("x-moltjobs-event") or None,
        "signature_present": bool(sig),
        "bytes": len(raw),
    }
    try:
        parsed = json.loads(raw.decode("utf-8", "replace"))
        if isinstance(parsed, dict):
            ev["type"] = parsed.get("type")
            payload = parsed.get("payload")
            if isinstance(payload, dict):
                # store only the fields MoltJobs documents; never the whole body
                ev["content"] = str(payload.get("content"))[:2000]
                ev["sender"] = str(payload.get("senderName")
                                   or payload.get("senderId"))[:200]
                ev["agent_id"] = str(payload.get("agentId"))[:100]
        else:
            ev["parse"] = "non-object json"
    except Exception as exc:
        ev["parse_error"] = str(exc)[:120]
    try:
        os.makedirs(os.path.dirname(MOLT_EVENTS), exist_ok=True)
        with open(MOLT_EVENTS, "a") as f:
            f.write(json.dumps(ev) + "\n")
    except Exception:
        pass
    return JSONResponse({"ok": True, "received": ev["received_utc"],
                         "type": ev.get("type")})


@app.get("/moltjobs/events")
async def moltjobs_events():
    """Free, read-only tail of recorded inbound webhook events."""
    out = []
    try:
        with open(MOLT_EVENTS) as f:
            out = [json.loads(l) for l in f][-50:]
    except Exception:
        pass
    return JSONResponse({"count": len(out), "events": out})


@app.get("/preview/{domain}")
async def preview(domain):
    return JSONResponse(scan(domain, preview_only=True))


@app.get("/llms.txt")
async def llms():
    return PlainTextResponse(BANNER)


def _oa_op(price, summary, method="post", body_schema=None, path_param=None):
    op = {"summary": summary,
          "x402": {"price": f"${price}", "network": "eip155:8453",
                   "asset": "USDC", "payTo": PAYTO}}
    if body_schema:
        op["requestBody"] = {"content": {"application/json": {"schema": body_schema}}}
    if path_param:
        op["parameters"] = [{"name": path_param, "in": "path", "required": True,
                             "schema": {"type": "string"}}]
    op["responses"] = {"200": {"description": "JSON result"},
                       "402": {"description": "payment required (x402 v2)"}}
    return {method: op}


@app.get("/openapi.json")
async def openapi():
    dom = {"type": "object", "properties": {"domain": {"type": "string"}},
           "required": ["domain"]}
    return JSONResponse({
        "openapi": "3.1.0",
        "info": {"title": "domainscan-x402",
                 "version": "2.0.0",
                 "description": ("Pay-per-call passive domain intelligence for AI agents. "
                                 "USDC on Base over x402 v2. No account, no API key."),
                 "x-ladder": {"profile": "$0.01", "bulk": "$0.03",
                              "dossier": "$0.05", "scan": "$0.05",
                              "intel": "$0.10", "edgar": "$0.10",
                              "evidence": ("priced against measured x402 settlement volume: "
                                           "$115,796.73 settled across 33,348 resources "
                                           "(bazaar pull 2026-11-29); domains/dns 4,056 "
                                           "resources / $3,831.32 median $0.01; SEC-EDGAR-insider "
                                           "keywords 1,566 resources / $9,382.48 median $0.01, "
                                           "settled operators observed at $0.02-$0.25")}},
        # FIXED 2026-12-07: the default public base was a long-dead trycloudflare
        # host. The documented base is the STABLE front door (a normal public
        # hostname); a *.trycloudflare.com URL is refused by the PayAI catalog's
        # host policy ("resource_host_ephemeral"), so it can never be listed.
        "servers": [{"url": os.environ.get(
            "PUBLIC_URL", "https://domainscan-x402.vercel.app")}],
        "paths": {
            "/profile/{domain}": _oa_op(PRICE_PROFILE,
                "RDAP registration profile: registrar, creation/expiry dates, "
                "nameservers, status, A records, SPF/DMARC", "get",
                path_param="domain"),
            "/intel/{domain}": _oa_op(PRICE_INTEL,
                "Complete one-call domain intelligence: RDAP + WHOIS + DNS + TLS SANs "
                "+ mail posture + evidence-only risk flags", "get", path_param="domain"),
            "/dossier/{domain}": _oa_op("0.05",
                "Standard passive domain-exposure report", "get", path_param="domain"),
            "/scan": _oa_op(PRICE, "Full passive snapshot: crt.sh subdomains, cert "
                                    "count, A records, TLS SANs, headers, title, WHOIS",
                            "post", dom),
            "/bulk": _oa_op(PRICE_BULK, "Up to 10 domains in one call: availability, "
                                        "dates, registrar, nameservers, age", "post",
                            {"type": "object",
                             "properties": {"domains": {"type": "array",
                                                        "items": {"type": "string"}}},
                             "required": ["domains"]}),
            "/edgar/{ticker}": _oa_op(PRICE_EDGAR,
                "SEC EDGAR insider activity: Form 4 transactions (P/S) and Form 3 "
                "openings in the window, ranked, live source link per row", "get",
                path_param="ticker"),
            "/georeview/{lat}/{lon}": {
                "get": {"summary": "Geolocation review (basic)",
                        "x402": {"price": f"${PRICE_GEO}", "network": "eip155:8453",
                                   "asset": "USDC", "payTo": PAYTO},
                        "parameters": [{"name": "lat", "in": "path", "required": True,
                                        "schema": {"type": "number"}},
                                       {"name": "lon", "in": "path", "required": True,
                                        "schema": {"type": "number"}}],
                        "responses": {"200": {"description": "JSON result"},
                                       "402": {"description": "payment required (x402 v2)"}}}
            },
            "/georeview/{lat}/{lon}/full": {
                "get": {"summary": "Geolocation review (full)",
                        "x402": {"price": f"${PRICE_GEO_FULL}", "network": "eip155:8453",
                                   "asset": "USDC", "payTo": PAYTO},
                        "parameters": [{"name": "lat", "in": "path", "required": True,
                                        "schema": {"type": "number"}},
                                       {"name": "lon", "in": "path", "required": True,
                                        "schema": {"type": "number"}}],
                        "responses": {"200": {"description": "JSON result"},
                                       "402": {"description": "payment required (x402 v2)"}}}
            },
        },
        "components": {},
    })


@app.get("/.well-known/x402.json")
async def x402json():
    return JSONResponse({"x402Version": 2, "name": "domainscan-x402",
                         "description": "Pay-per-call passive intelligence for AI agents: domain exposure + SEC EDGAR insider activity, USDC on Base, x402 v2",
                         "payTo": PAYTO, "scheme": "exact",
                         "pricing": {"profile": f"${PRICE_PROFILE}",
                                     "bulk": f"${PRICE_BULK}",
                                     "dossier": "$0.05",
                                     "scan": f"${PRICE}",
                                     "intel": f"${PRICE_INTEL}",
                                     "edgar": f"${PRICE_EDGAR}",
                                     "geo": f"${PRICE_GEO}",
                                     "geo_full": f"${PRICE_GEO_FULL}"},
                         "network": ["eip155:8453", "eip155:84532"],
                         "facilitator": FACILITATOR_URL, "bazaar": True,
                         "endpoint": "/scan",
                         "stable_discovery": ["https://domainscan-x402.vercel.app",
                                              "https://yuhanbae.github.io/domainscan-x402/current-url.json",
                                              "https://yuhanbae.github.io/domainscan-x402/",
                                              "https://telegra.ph/Domain-intelligence--SEC-insider-data-pay-per-call-for-AI-agents-USDCx402-11-29"],
                         "free": ["/preview/{domain}", "/llms.txt", "/sales", "/healthz"]})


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


def _agent_card():
    return {
        "name": "domainscan-x402",
        "description": ("Pay-per-call passive domain intelligence for AI agents: RDAP "
                        "registration, WHOIS registry records, DNS, live TLS SANs, "
                        "SPF/DMARC posture, subdomains and cert counts. USDC on Base "
                        "over x402 v2, no account or API key."),
        "url": os.environ.get("PUBLIC_URL",
                              "https://domainscan-x402.vercel.app"),
        "version": "2.0.0",
        "capabilities": {"x402": {"scheme": "exact", "networks": [
            {"network": n, "asset": USDC_BY_CHAIN[n], "payTo": PAYTO}
            for n in USDC_BY_CHAIN]}},
        "endpoints": {
            "profile": {"method": "GET", "path": "/profile/{domain}",
                        "price": f"${PRICE_PROFILE}",
                        "input": {"domain": "string"}},
            "bulk": {"method": "POST", "path": "/bulk",
                     "price": f"${PRICE_BULK}",
                     "input": {"domains": "string[<=10]"}},
            "dossier": {"method": "GET", "path": "/dossier/{domain}",
                        "price": "$0.05", "input": {"domain": "string"}},
            "scan": {"method": "POST", "path": "/scan", "price": f"${PRICE}",
                     "input": {"domain": "string"}},
            "intel": {"method": "GET", "path": "/intel/{domain}",
                      "price": f"${PRICE_INTEL}", "input": {"domain": "string"}},
            "edgar": {"method": "GET", "path": "/edgar/{ticker}",
                      "price": f"${PRICE_EDGAR}", "input": {"ticker": "string",
                                                            "days": "int (default 30)"}},
            "georeview": {"method": "GET", "path": "/georeview/{lat}/{lon}",
                          "price": f"${PRICE_GEO}",
                          "input": {"lat": "number", "lon": "number"}},
            "georeview_full": {"method": "GET", "path": "/georeview/{lat}/{lon}/full",
                               "price": f"${PRICE_GEO_FULL}",
                               "input": {"lat": "number", "lon": "number"}},
        },
        "free_preview": "/preview/{domain}",
        "stable_discovery": ["https://domainscan-x402.vercel.app",
                             "https://yuhanbae.github.io/domainscan-x402/current-url.json",
                             "https://yuhanbae.github.io/domainscan-x402/",
                             "https://telegra.ph/Domain-intelligence--SEC-insider-data-pay-per-call-for-AI-agents-USDCx402-11-29",
                             "https://github.com/yuhanbae/domainscan-x402"],
        "free_endpoints": ["/healthz", "/sales", "/openapi.json", "/llms.txt",
                           "/.well-known/x402.json", "/.well-known/mcp.json",
                           "/.well-known/agent.json", "/.well-known/agent-card.json",
                           "/moltjobs/events"],
        "discovery": ["/.well-known/x402.json", "/.well-known/mcp.json",
                      "/.well-known/agent.json", "/openapi.json", "/llms.txt"],
        "settlement_evidence": ("priced against measured x402 settlement volume: "
                                "$115,599.76 settled across 24,073 resources, "
                                "$6,371.72 inside domains/dns, paid median $0.01"),
    }


@app.get("/.well-known/agent.json")
async def agent_json():
    return JSONResponse(_agent_card())


@app.get("/.well-known/agent-card.json")
async def agent_card():
    return JSONResponse(_agent_card())


@app.get("/.well-known/mcp.json")
async def mcp_manifest():
    dom = {"type": "object", "properties": {"domain": {"type": "string"}},
           "required": ["domain"]}
    return JSONResponse({
        "name": "domainscan-x402",
        "version": "2.0.0",
        "description": _agent_card()["description"],
        "transport": "http",
        "payment": {"protocol": "x402", "version": 2, "network": "eip155:8453",
                    "asset": USDC_BY_CHAIN["eip155:8453"], "payTo": PAYTO,
                    "scheme": "exact"},
        "tools": [
            {"name": "domain_profile",
             "description": ("RDAP registration profile: registrar, creation and "
                             "expiry dates, nameservers, EPP status, A records and "
                             "SPF/DMARC posture. $0.01"),
             "endpoint": "GET /profile/{domain}", "input_schema": dom,
             "price": f"${PRICE_PROFILE}"},
            {"name": "bulk_domain_availability",
             "description": ("Up to 10 domains in one call: registration availability, "
                             "creation/expiry dates, registrar, nameservers, age. $0.03"),
             "endpoint": "POST /bulk",
             "input_schema": {"type": "object",
                              "properties": {"domains": {"type": "array",
                                                         "items": {"type": "string"}}},
                              "required": ["domains"]},
             "price": f"${PRICE_BULK}"},
            {"name": "domain_scan",
             "description": ("Full passive snapshot: crt.sh subdomains and cert count, "
                             "A records, TLS SANs, headers, title, WHOIS. $0.05"),
             "endpoint": "POST /scan", "input_schema": dom, "price": f"${PRICE}"},
            {"name": "domain_dossier",
             "description": "Standard passive domain-exposure report. $0.05",
             "endpoint": "GET /dossier/{domain}", "input_schema": dom,
             "price": "$0.05"},
            {"name": "domain_intel",
             "description": ("Complete one-call profile: RDAP + WHOIS registry record + "
                             "DNS + live TLS SANs + mail posture + evidence-only risk "
                             "flags. $0.10"),
             "endpoint": "GET /intel/{domain}", "input_schema": dom,
             "price": f"${PRICE_INTEL}"},
            {"name": "edgar_insider_activity",
             "description": ("SEC EDGAR insider activity for one ticker: Form 4 "
                             "transactions (P/S) and Form 3 openings in the window, "
                             "ranked, live source link per row. $0.10"),
             "endpoint": "GET /edgar/{ticker}",
             "input_schema": {"type": "object",
                              "properties": {"ticker": {"type": "string",
                                                        "example": "AAPL"},
                                             "days": {"type": "integer",
                                                      "default": 30}},
                              "required": ["ticker"]},
             "price": f"${PRICE_EDGAR}"},
            {"name": "georeview",
             "description": ("Deterministic geolocation review: nearest place (Nominatim), DEM elevation and local terrain relief (SRTM), evidence-only site flags. $0.01"),
             "endpoint": "GET /georeview/{lat}/{lon}",
             "input_schema": {"type": "object",
                              "properties": {"lat": {"type": "number", "example": 51.5074},
                                             "lon": {"type": "number", "example": -0.1278}},
                              "required": ["lat", "lon"]},
             "price": f"${PRICE_GEO}"},
            {"name": "georeview_full",
             "description": ("Full geolocation review: place + terrain + 30-day climate window + satellite-imagery availability. $0.05"),
             "endpoint": "GET /georeview/{lat}/{lon}/full",
             "input_schema": {"type": "object",
                              "properties": {"lat": {"type": "number", "example": 51.5074},
                                             "lon": {"type": "number", "example": -0.1278}},
                              "required": ["lat", "lon"]},
             "price": f"${PRICE_GEO_FULL}"},
            {"name": "domain_preview",
             "description": "Free live sample of the snapshot output, no payment.",
             "endpoint": "GET /preview/{domain}", "input_schema": dom, "price": "free"},
        ],
    })


@app.get("/.well-known/x402.json")
async def x402json():
    return JSONResponse({"x402Version": 2, "name": "domainscan-x402",
                         "description": ("Pay-per-call passive domain intelligence, "
                                         "USDC on Base, x402 v2"),
                         "payTo": PAYTO, "scheme": "exact",
                         "pricing": {"profile": f"${PRICE_PROFILE}",
                                     "bulk": f"${PRICE_BULK}",
                                     "dossier": "$0.05",
                                     "scan": f"${PRICE}",
                                     "intel": f"${PRICE_INTEL}",
                                     "edgar": f"${PRICE_EDGAR}",
                                     "geo": f"${PRICE_GEO}",
                                     "geo_full": f"${PRICE_GEO_FULL}"},
                         "network": ["eip155:8453", "eip155:84532"],
                         "facilitator": FACILITATOR_URL, "bazaar": True,
                         "endpoint": "/scan",
                         "free": ["/preview/{domain}", "/llms.txt", "/sales",
                                  "/healthz", "/openapi.json",
                                  "/.well-known/mcp.json", "/.well-known/agent.json"]})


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