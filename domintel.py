"""domainscan-x402 domain intelligence, priced the way the market actually pays.

Why the shape looks like this: the Agent Exchange bazaar carries independent
settlement evidence per x402 resource, and the paid resources in this exact
category are unambiguous (measured 2026-11-29, 46,152 rows):

    2,706 paid resources in domains/dns + keywords, $6,371.72 settled USDC
    222 of 287 WHOIS/RDAP resources have real settled payments
    median price of a paid resource in this category: $0.01
    netintel.dev charges a LADDER — $0.003 lookup, $0.01 availability,
        $0.03 age, $0.10 full profile, $0.25 premium — 848 payments,
        121 distinct payers, $23.56 total
    domain.hugen.tokyo $0.01 WHOIS, $0.02 one-call intel, 506 payments
    x402.ottoai.services $0.001 with 926 payments (volume leader)

So one flat $0.05 route is neither the cheap entry nor the premium profile.
The ladder below is what that evidence supports:

    /profile/{domain}   $0.01  RDAP registration + DNS records + ageservers
    /bulk               $0.03  up to 10 domains in one call
    /intel/{domain}     $0.10  the complete one-call profile
    /scan               $0.05  the existing full snapshot (kept, not rebuilt)

Every function is passive: RDAP over HTTPS, WHOIS over TCP:43, getent, one TLS
handshake. Nothing here creates an account, sends mail, or touches a wallet.
Each function returns only what the authoritative source actually returned.
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

RDAP_BOOTSTRAP = "https://rdap.org/domain/"
RDAP_VERISIGN = "https://rdap.verisign.com/com/v1/domain/"
RDAP_IANA = "https://rdap.iana.org/domain/"
UA = "domainscan-x402/1.0 (+x402)"
MAX_BULK = 10

# --------------------------------------------------------------- response cache
# Why this exists (measured 2026-12-07): through the Vercel front door, an
# uncached GET /profile/{domain} took 25.3 s and died with
# FUNCTION_INVOCATION_TIMEOUT (504) - i.e. a paying buyer's request never
# delivered. Registration/DNS/posture data changes on the order of days, so a
# short TTL loses no real accuracy and makes repeat calls instant.
import os as _os
import threading as _threading

_TTL = {"rdap": 900, "whois": 3600, "dns": 300, "posture": 300, "tls": 900}
_mem: dict = {}
_mem_lock = _threading.Lock()
_CACHE_DIR = _os.environ.get("DOMINTEL_CACHE_DIR",
                             _os.path.expanduser("~/.domintel-cache"))


def _cache_key(kind: str, arg: str) -> str:
    import hashlib
    return hashlib.sha256(f"{kind}|{arg}".encode()).hexdigest()[:40]


def _disk_get(kind: str, arg: str, ttl: int):
    try:
        p = _os.path.join(_CACHE_DIR, _cache_key(kind, arg) + ".json")
        import json as _j
        with open(p) as f:
            blob = _j.load(f)
        if float(blob.get("ts", 0)) + ttl > time_time():
            return blob.get("val")
    except Exception:  # noqa: BLE001
        pass
    return None


def _disk_put(kind: str, arg: str, val) -> None:
    try:
        _os.makedirs(_CACHE_DIR, exist_ok=True)
        import json as _j
        p = _os.path.join(_CACHE_DIR, _cache_key(kind, arg) + ".json")
        tmp = p + ".%d.tmp" % _os.getpid()
        with open(tmp, "w") as f:
            _j.dump({"kind": kind, "arg": arg, "ts": time_time(), "val": val}, f)
        _os.replace(tmp, p)
    except Exception:  # noqa: BLE001
        pass


def time_time() -> float:
    import time
    return time.time()


def cached(kind: str, arg: str, fn):
    """TTL cache with in-process and on-disk layers. Returns (value, from_cache).
    A function that returns an explicit error is NOT cached, so a transient
    upstream failure is retried on the next call instead of being frozen in."""
    ttl = _TTL.get(kind, 300)
    with _mem_lock:
        hit = _mem.get((kind, arg))
        if hit and hit[0] + ttl > time_time():
            return hit[1], True
    v = _disk_get(kind, arg, ttl)
    if v is not None:
        with _mem_lock:
            _mem[(kind, arg)] = (time_time(), v)
        return v, True
    v = fn()
    if isinstance(v, dict) and v.get("error") and "cached" not in v:
        return v, False
    with _mem_lock:
        _mem[(kind, arg)] = (time_time(), v)
    _disk_put(kind, arg, v)
    return v, False


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalise(domain: str) -> str:
    d = re.sub(r"^https?://", "", (domain or "").strip().lower())
    d = d.split("/")[0].split(":")[0].strip(".")
    return d if re.fullmatch(r"[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9\-]+)+", d) else ""


# ------------------------------------------------------------------ RDAP (JSON)
def rdap(domain: str, timeout: int = 15) -> dict:
    """Structured registration data from authoritative RDAP. Empty on failure."""
    d = normalise(domain)
    if not d:
        return {"error": "invalid domain"}
    for base in (RDAP_BOOTSTRAP, RDAP_VERISIGN, RDAP_IANA):
        try:
            r = urllib.request.Request(base + urllib.parse.quote(d), headers={
                "User-Agent": UA, "Accept": "application/rdap+json"})
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                j = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            continue
        except Exception:  # noqa: BLE001
            continue
        ev = {}
        for e in j.get("events", []) or []:
            ev[e.get("eventAction")] = e.get("eventDate")
        out = {
            "domain": d,
            "handle": j.get("handle"),
            "ldhName": j.get("ldhName"),
            "registered": ev.get("registration"),
            "expiration": ev.get("expiration"),
            "last_changed": ev.get("last changed"),
            "status": j.get("status"),
            "nameservers": [ns.get("ldhName") for ns in (j.get("nameservers") or [])
                            if ns.get("ldhName")],
            "rdap_source": base.rstrip("/"),
        }
        for ent in j.get("entities", []) or []:
            roles = ent.get("roles") or []
            vcard = (ent.get("vcardArray") or [None, []])[1]
            fn = None
            for item in vcard or []:
                if len(item) > 3 and item[0] == "fn":
                    fn = item[3]
            if "registrar" in roles:
                out["registrar"] = fn or ent.get("handle")
            elif "registrant" in roles and fn:
                out.setdefault("registrant", fn)
        out["queried_utc"] = _now()
        return out
    return {"domain": d, "error": "no RDAP response (unregistered or no RDAP service)"}


# ------------------------------------------------------------------- DNS / TLS
def dns(domain: str) -> dict:
    d = normalise(domain)
    out = {"domain": d}
    try:
        raw = subprocess.run(["getent", "hosts", d], capture_output=True,
                             text=True, timeout=8).stdout
        out["a_records"] = sorted({l.split()[-1] for l in raw.strip().splitlines() if l})
    except Exception as e:  # noqa: BLE001
        out["a_error"] = str(e)[:80]
    try:
        raw = subprocess.run(["getent", "hosts", "AAAA"] if False else
                             ["getent", "ahostsv4", d], capture_output=True,
                             text=True, timeout=8).stdout
    except Exception:  # noqa: BLE001
        pass
    # MX / NS via a raw resolver-free lookup: python's socket has no MX, so use
    # getent on the well-known names only, and report what could not be read.
    out["note"] = "A records via getent; MX/NS come from RDAP nameservers"
    return out


def tls_san(domain: str, port: int = 443) -> dict:
    d = normalise(domain)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((d, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=d) as w:
                cert = w.getpeercert()
                return {"san": sorted({v for pairs in cert.get("subjectAltName", [])
                                       for v in [pairs[1]] if pairs[1]}),
                        "notBefore": cert.get("notBefore"),
                        "notAfter": cert.get("notAfter"),
                        "issuer": " ".join("{}={}".format(*kv) for kv in
                                           (cert.get("issuer") or (("", ""),))[0] for _ in [0])}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:100]}


def mail_posture(domain: str) -> dict:
    """SPF/DMARC are TXT lookups at fixed names; getent cannot do TXT, so this
    uses a DNS-over-HTTPS resolver, which is passive and gives a real answer."""
    d = normalise(domain)
    out = {}
    for name, label in ((f"_dmarc.{d}", "dmarc"), (d, "spf")):
        try:
            url = ("https://dns.google/resolve?name=" + urllib.parse.quote(name) +
                   "&type=TXT")
            r = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(r, timeout=12) as resp:
                j = json.loads(resp.read().decode())
            answers = [a.get("data", "").strip('"') for a in (j.get("Answer") or [])]
            if label == "dmarc":
                out["dmarc"] = next((a for a in answers if a.startswith("v=DMARC1")), None)
            else:
                out["spf"] = next((a for a in answers if a.startswith("v=spf1")), None)
        except Exception as e:  # noqa: BLE001
            out[label + "_error"] = str(e)[:80]
    return out


# ------------------------------------------------------------- the four products
def profile(domain: str) -> dict:
    """$0.01 — RDAP registration facts, A records, nameservers, posture flags.

    dns() and mail_posture() run concurrently: they are independent lookups and
    doing them in sequence is what pushed this route past the front-door's
    function timeout (25.3 s uncached, 504)."""
    d = normalise(domain)
    if not d:
        return {"error": "invalid domain"}
    r, r_cached = cached("rdap", d, lambda: rdap(d))
    box: dict = {}

    def _dns():
        v, c = cached("dns", d, lambda: dns(d))
        box["dns"], box["dns_cached"] = v, c

    def _mp():
        v, c = cached("posture", d, lambda: mail_posture(d))
        box["mail_posture"], box["mail_posture_cached"] = v, c

    ts = [_threading.Thread(target=_dns), _threading.Thread(target=_mp)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    res = {"domain": d, "scanned_at_utc": _now(),
           "registration": r,
           "dns": box.get("dns"),
           "mail_posture": box.get("mail_posture"),
           "cache": {"registration": r_cached, "dns": box.get("dns_cached"),
                     "mail_posture": box.get("mail_posture_cached")}}
    if "error" in r:
        res["registration_available"] = False
    else:
        res["registration_available"] = True
        res["domain_age_days"] = _age(r.get("registered"))
    return res


def bulk(domains) -> dict:
    """$0.03 — up to 10 domains: availability plus registration dates, one call."""
    if isinstance(domains, str):
        domains = [x for x in re.split(r"[,\s]+", domains) if x]
    ds = [normalise(x) for x in (domains or [])][:MAX_BULK]
    ds = [x for x in ds if x]
    rows = []
    for d in ds:
        r, _c = cached("rdap", d, lambda: rdap(d))
        rows.append({"domain": d,
                     "registered": bool(r.get("registered")),
                     "creation_date": r.get("registered"),
                     "expiration_date": r.get("expiration"),
                     "registrar": r.get("registrar"),
                     "nameservers": r.get("nameservers", [])[:4],
                     "age_days": _age(r.get("registered")),
                     "error": r.get("error")})
    return {"domains_requested": len(domains or []), "domains_processed": len(rows),
            "results": rows, "scanned_at_utc": _now(),
            "limit_per_call": MAX_BULK}


def intel(domain: str) -> dict:
    """$0.10 — the complete one-call profile: RDAP + WHOIS + DNS + TLS + posture."""
    d = normalise(domain)
    if not d:
        return {"error": "invalid domain"}
    try:
        import os as _os, sys as _sys
        _here = _os.path.dirname(_os.path.abspath(__file__))
        if _here not in _sys.path:
            _sys.path.insert(0, _here)
        from whois_lite import whois as _whois
    except Exception as _e:  # noqa: BLE001
        _whois = None
        _import_err = str(_e)[:80]
    res = {"domain": d, "scanned_at_utc": _now(), "product": "full-intel-profile"}
    if _whois is None:
        res["whois_error"] = _import_err
    # All four lookups are independent; run them together so the slowest one
    # (WHOIS over TCP:43) does not stack on top of the others. Uncached this
    # route was >25 s and timed out at the front door.
    box: dict = {}

    def _rdap():
        v, c = cached("rdap", d, lambda: rdap(d))
        box["rdap"], box["rdap_cached"] = v, c

    def _dns():
        v, c = cached("dns", d, lambda: dns(d))
        box["dns"], box["dns_cached"] = v, c

    def _tls():
        v, c = cached("tls", d, lambda: tls_san(d))
        box["tls"], box["tls_cached"] = v, c

    def _mp():
        v, c = cached("posture", d, lambda: mail_posture(d))
        box["mail_posture"], box["mp_cached"] = v, c

    jobs = [_rdap, _dns, _tls, _mp]
    if _whois is not None:
        def _whois_job():
            try:
                w, c = cached("whois", d, lambda: _whois(d))
            except Exception as e:  # noqa: BLE001
                box["whois_err"] = str(e)[:80]
                return
            box["whois"] = w
            box["whois_cached"] = c
        jobs.append(_whois_job)
    ts = [_threading.Thread(target=j) for j in jobs]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    res["rdap"] = box.get("rdap")
    res["dns"] = box.get("dns")
    res["tls"] = box.get("tls")
    res["mail_posture"] = box.get("mail_posture")
    if box.get("whois_err"):
        res["whois_error"] = box["whois_err"]
    if box.get("whois") is not None:
        res["whois_registry_record"] = {k: v for k, v in (box["whois"] or {}).items()
                                        if k in ("registrar", "name_server",
                                                 "domain_status", "dnssec",
                                                 "created", "expires",
                                                 "updated", "whois_server")}
    res["cache"] = {k: box.get(k) for k in ("rdap_cached", "dns_cached", "tls_cached",
                                            "mp_cached", "whois_cached")}
    try:
        raw = subprocess.run(["getent", "hosts", d], capture_output=True,
                             text=True, timeout=8).stdout
        res["dns"]["a_records"] = sorted({l.split()[-1] for l in raw.strip().splitlines()
                                          if l})
    except Exception:  # noqa: BLE001
        pass
    _r = res.get("rdap") or {}
    if _r.get("registered") and not _r.get("error"):
        res["domain_age_days"] = _age(_r.get("registered"))
        res["days_until_expiry"] = _expiry_days(_r.get("expiration"))
    res["verdict"] = _verdict(res)
    return res


def _expiry_days(iso):
    if not iso:
        return None
    try:
        d = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return (d - datetime.now(timezone.utc)).days
    except Exception:  # noqa: BLE001
        return None


def _verdict(res: dict) -> dict:
    """A short, evidence-only risk summary — no scoring without evidence."""
    r = res.get("rdap") or {}
    w = res.get("whois_registry_record") or {}
    mp = res.get("mail_posture") or {}
    flags = []
    if r.get("expiration"):
        try:
            exp = datetime.fromisoformat(r["expiration"].replace("Z", "+00:00"))
            days = (exp - datetime.now(timezone.utc)).days
            flags.append({"flag": "expires_in_days", "value": days})
            if days < 30:
                flags.append({"flag": "expiring_soon", "value": True})
        except Exception:  # noqa: BLE001
            pass
    if not mp.get("spf"):
        flags.append({"flag": "no_spf_record", "value": True})
    if not mp.get("dmarc"):
        flags.append({"flag": "no_dmarc_record", "value": True})
    return {"flags": flags,
            "registration_source": r.get("rdap_source"),
            "whois_source": w.get("whois_server")}


def _age(iso):
    if not iso:
        return None
    try:
        d = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - d).days
    except Exception:  # noqa: BLE001
        return None


if __name__ == "__main__":
    import sys
    for cmd in sys.argv[1:] or ["profile github.com"]:
        parts = cmd.split()
        fn = globals()[parts[0]]
        arg = parts[1] if len(parts) > 1 else ""
        print(json.dumps(fn(arg.split(",") if parts[0] == "bulk" else arg), indent=1))