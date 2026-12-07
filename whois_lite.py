"""Pure-Python WHOIS (RFC 3912) client — stdlib socket only.

Why this exists: the instabox runs an unprivileged user, so `apt-get install
whois` fails with "are you root?" and `dig`/`nslookup` are unavailable. The
box already has dnspython for DNS, but WHOIS is a separate protocol: TCP to the
registry's WHOIS server on port 43, line-oriented, no TLS. Parsing the
reply is the actual work — responses are `key: value` with wrapped
continuation lines, `%` comments, and referral blocks that must be followed
for thin registries (.com/.net point at the registrar).

Passive by construction: one TCP connection, one query, no UDP. It is what the
domainscan-x402 paid products need to answer "who registered this, when, and
when does it expire".
"""
from __future__ import annotations

import re
import socket
import time

# IANA-run referral servers, used when a query must be re-directed.
REFERRAL = {"com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
            "org": "whois.pir.org", "io": "whois.nic.io",
            "co": "whois.nic.co", "dev": "whois.nic.google",
            "app": "whois.nic.google", "xyz": "whois.nic.xyz",
            "ai": "whois.nic.ai", "info": "whois.nic.info"}
# Fallback for unknown TLDs: ask IANA which server owns it.
IANA = "whois.iana.org"
TIMEOUT = 15


def _ask(server: str, query: str, timeout: int = TIMEOUT) -> str:
    try:
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall((query + "\r\n").encode("ascii", "ignore"))
            chunks = []
            while True:
                try:
                    b = s.recv(65536)
                except socket.timeout:
                    break
                if not b:
                    break
                chunks.append(b)
            return b"".join(chunks).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return ""  # caller treats "" as "no data", never as a fact


def _parse(raw: str) -> dict:
    """RFC 3912 reply -> dict.

    The continuation rule here is the subtle part. Many registries indent EVERY
    line (verisign-grs.com prefixes all 3 spaces), so the obvious
    "leading whitespace means continuation" test silently concatenates the whole
    reply into one field. Instead: strip the line first, then only treat it as a
    new field when it opens with a key-shaped label followed by a colon. Anything
    else with no such label is a wrapped continuation of the previous value.
    """
    field_re = re.compile(r"^([A-Za-z][A-Za-z0-9 _/.\-]{0,58}?):\s*(.*)$")
    out: dict = {}
    last_key = None
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith(("%", "#", ">", "*")):
            continue
        m = field_re.match(s)
        if m:
            key = m.group(1).strip().lower().replace(" ", "_").replace("-", "_")
            val = m.group(2).strip()
            if not key:
                continue
            out[key] = (out[key] + " ; " + val) if key in out else val
            last_key = key
        elif last_key:                                  # wrapped continuation
            out[last_key] += " " + s
    for k in list(out):
        if not out[k]:
            del out[k]
    return out


def _dates(d: dict) -> dict:
    """Normalise the handful of date spellings registries actually use."""
    res = {}
    for field in ("creation_date", "created_date", "registration_date",
                  "created", "registration_time", "domain_registration_date"):
        if d.get(field):
            res["created"] = d[field]
            break
    for field in ("expiry_date", "expiration_date", "expires", "expiration_time",
                  "registry_expiry_date", "paid_till"):
        if d.get(field):
            res["expires"] = d[field]
            break
    for field in ("updated_date", "last_modified", "last_update", "changed"):
        if d.get(field):
            res["updated"] = d[field]
            break
    return res


def whois(domain: str, follow: bool = True, timeout: int = TIMEOUT) -> dict:
    """Query WHOIS for a domain. Returns only what the server actually said."""
    domain = re.sub(r"^https?://", "", (domain or "").strip().lower())
    domain = domain.split("/")[0].split(":")[0].strip(".")
    if not re.fullmatch(r"[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9\-]+)+", domain):
        return {"domain": domain, "error": "invalid domain"}
    tld = domain.rsplit(".", 1)[-1]
    res = {"domain": domain, "queried_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    server = REFERRAL.get(tld)
    served_from = "hardcoded map"
    if not server:
        raw_iana = _ask(IANA, domain, timeout)
        iana = _parse(raw_iana)
        server = iana.get("refer") or iana.get("whois")
        served_from = "iana referral" if server else None
        if not server:
            res["error"] = "no WHOIS server found for tld ." + tld
            res["iana_raw"] = raw_iana.strip()[:200] or None
            return res

    raw = _ask(server, domain, timeout)
    if not raw:
        # retry against IANA's referral before giving up
        iana = _parse(_ask(IANA, domain, timeout))
        alt = iana.get("refer") or iana.get("whois")
        if alt and alt != server:
            server, served_from = alt, "iana referral (retry)"
            raw = _ask(server, domain, timeout)

    if not raw:
        res["error"] = "no response from " + server
        return res

    d = _parse(raw)
    res["whois_server"] = server
    res["server_source"] = served_from

    # thin registry: the .com/.net reply only says who to ask next
    refer = d.get("refer") or d.get("whois_server") or d.get("registrar_whois_server")
    if follow and refer and refer.rstrip(".") not in (server, IANA) and \
            d.get("domain_name") and not any(
                k in d for k in ("registrant_organization", "registrant_name",
                                 "registrar", "sponsoring_registrar")):
        deep_raw = _ask(refer.rstrip("."), domain, timeout)
        if deep_raw:
            deep = _parse(deep_raw)
            if deep:
                deep["referral_followed_to"] = refer.rstrip(".")
                res["whois_server"] = refer.rstrip(".")
                res["server_source"] = "registrar referral"
                d = deep
                raw = deep_raw

    keys = ("domain_name", "registrar", "sponsoring_registrar", "registrant_organization",
            "registrant_name", "registrant_country", "registrant_state_province",
            "admin_organization", "name_server", "nserver", "status", "domain_status",
            "dnssec", "registrant_email")
    for k in keys:
        if d.get(k):
            res[k] = d[k]
    res.update(_dates(d))
    res["raw_bytes"] = len(raw)
    if "error" not in res and "domain_name" not in res and not res.get("registrar"):
        res["note"] = "server answered but no standard fields parsed"
    return res


if __name__ == "__main__":
    import json
    import sys
    for dom in (sys.argv[1:] or ["example.com"]):
        print(json.dumps(whois(dom), indent=1))
