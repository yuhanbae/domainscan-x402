"""georeview.py — deterministic, keyless "geolocation review" for a coordinate.

Pure-stdlib (urllib). Every number in the response comes from a live public
API; if a source is unreachable the section is marked n/a with a reason —
never invented. Same discipline as the EDGAR extractor.

Sources (all keyless):
  * Open-Meteo  /v1/elevation    -> SRTM DEM elevation + local terrain relief
  * Open-Meteo  /v1/archive      -> 30-day historical climate window
  * Nominatim   /reverse        -> nearest place / address / country / timezone
  * Copernicus  demo STAC       -> Sentinel-2 imagery availability (bonus;
                                    degrades to n/a when the source is down)

Two tiers:
  basic (default): place + elevation + local terrain relief
  full:           + 30-day climate window + satellite-imagery availability
"""
import json
import time
import urllib.request
import datetime

UA = "georeview-x402/1.0"
_OM_ELEV = "https://api.open-meteo.com/v1/elevation"
_OM_ARCH = "https://archive-api.open-meteo.com/v1/archive"
_NOMINATIM = "https://nominatim.openstreetmap.org/reverse"
_STAC = ["https://demo.stac-api.io/collections/sentinel-2/items"]

# 300s in-memory cache so repeated 402 previews / probes don't hammer Nominatim
_CACHE = {}
_CACHE_TTL = 300
_lock = None


def _http_json(url, timeout=20, ua=UA):
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _na(reason):
    return {"status": "n/a", "reason": reason}


def _cache_get(key):
    hit = _CACHE.get(key)
    if hit and (time.time() - hit[0]) < _CACHE_TTL:
        return hit[1]
    return None


def _cache_set(key, val):
    _CACHE[key] = (time.time(), val)


def _coords_valid(lat, lon):
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        return False, None, None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return False, None, None
    return True, lat, lon


def _place(lat, lon):
    key = ("place", round(lat, 4), round(lon, 4))
    hit = _cache_get(key)
    if hit is not None:
        return hit
    try:
        j = _http_json(f"{_NOMINATIM}?lat={lat}&lon={lon}&format=json&zoom=10",
                        timeout=20, ua="Mozilla/5.0 " + UA)
        a = j.get("address", {})
        rec = {"status": "ok", "source": "nominatim (OpenStreetMap)",
               "name": j.get("name"),
               "city": a.get("city") or a.get("town") or a.get("village"),
               "region": a.get("state") or a.get("region"),
               "country": a.get("country"),
               "postcode": a.get("postcode"),
               "timezone": j.get("timezone"),
               "osm_type": j.get("type")}
    except Exception as e:  # noqa: BLE001
        rec = _na(f"nominatim unavailable: {str(e)[:60]}")
    _cache_set(key, rec)
    return rec


def _terrain(lat, lon):
    """Elevation at the centre + a 5-point cross for local relief/flatness."""
    key = ("terrain", round(lat, 4), round(lon, 4))
    hit = _cache_get(key)
    if hit is not None:
        return hit
    off = 0.006   # ~660 m at the equator; 5-point diagonal transect
    lats = (f"{lat - off:.5f},{lat - off/3:.5f},{lat:.5f},"
            f"{lat + off/3:.5f},{lat + off:.5f}")
    lons = (f"{lon - off:.5f},{lon - off/3:.5f},{lon:.5f},"
            f"{lon + off/3:.5f},{lon + off:.5f}")
    try:
        j = _http_json(f"{_OM_ELEV}?latitude={lats}&longitude={lons}", timeout=20)
        elev = [e for e in j.get("elevation", []) if e is not None]
        if not elev:
            raise ValueError("empty elevation")
        centre = j.get("elevation", [None])[2]
        relief = max(elev) - min(elev)
        if relief < 10:
            flat = "flat"
        elif relief < 50:
            flat = "gently rolling"
        elif relief < 200:
            flat = "hilly"
        else:
            flat = "steep / high relief"
        rec = {"status": "ok", "source": "open-meteo (SRTM DEM)",
               "elevation_m": centre,
               "local_relief_m": round(relief, 1),
               "grid_span_m": round(off * 111_000),
               "flatness": flat}
    except Exception as e:  # noqa: BLE001
        rec = _na(f"elevation source unavailable: {str(e)[:60]}")
    _cache_set(key, rec)
    return rec


def _climate(lat, lon, days=30):
    """A historical climate window (deterministic — Open-Meteo archive)."""
    key = ("climate", round(lat, 4), round(lon, 4), days)
    hit = _cache_get(key)
    if hit is not None:
        return hit
    end = datetime.date.today() - datetime.timedelta(days=14)
    start = end - datetime.timedelta(days=days)
    q = (f"{_OM_ARCH}?latitude={lat}&longitude={lon}"
         f"&start_date={start.isoformat()}&end_date={end.isoformat()}"
         "&daily=temperature_2m_mean,temperature_2m_max,temperature_2m_min,precipitation_sum"
         "&temperature_unit=celsius&timezone=auto")
    try:
        j = _http_json(q, timeout=25)
        d = j.get("daily", {})
        mean = [x for x in d.get("temperature_2m_mean", []) if x is not None]
        warm = max(d.get("temperature_2m_max") or [None], key=lambda x: x if x is not None else -999)
        cold = min(d.get("temperature_2m_min") or [None], key=lambda x: x if x is not None else 999)
        rain = [x for x in d.get("precipitation_sum", []) if x is not None]
        rec = {"status": "ok", "source": "open-meteo archive (historical)",
               "window": f"{start} -> {end}",
               "mean_temp_c": round(sum(mean) / len(mean), 1) if mean else None,
               "warmest_c": warm if warm is not None else None,
               "coldest_c": cold if cold is not None else None,
               "precip_days": sum(1 for x in rain if x > 0),
               "precip_window_days": len(d.get("temperature_2m_mean", []))}
    except Exception as e:  # noqa: BLE001
        rec = _na(f"climate archive unavailable: {str(e)[:60]}")
    _cache_set(key, rec)
    return rec


def _imagery(lat, lon, days=120):
    """Sentinel-2 availability in a small bbox (bonus; n/a when source down)."""
    key = ("imagery", round(lat, 3), round(lon, 3))
    hit = _cache_get(key)
    if hit is not None:
        return hit
    span = 0.03
    end = datetime.date.today()
    start = end - datetime.timedelta(days=days)
    bbox = f"{lon - span:.4f},{lat - span:.4f},{lon + span:.4f},{lat + span:.4f}"
    dt = f"{start.isoformat()}T00:00:00Z/{end.isoformat()}T00:00:00Z"
    last_err = "unreachable"
    for host in _STAC:
        url = (f"{host}?bbox={bbox}&limit=1&"
               f"query=datetime={dt}")
        try:
            j = _http_json(url, timeout=20)
            n = j.get("numberMatched") or j.get("numberMatch") or len(j.get("features", []))
            rec = {"status": "ok", "source": host.split("/")[2],
                   "sentinel2_items_last_120d": int(n),
                   "bbox": bbox,
                   "window_days": days}
            _cache_set(key, rec)
            return rec
        except Exception as e:  # noqa: BLE001
            last_err = str(e)[:60]
    rec = _na(f"imagery source unreachable ({last_err}); not invented")
    _cache_set(key, rec)
    return rec


def review(lat, lon, full=False):
    ok, lat, lon = _coords_valid(lat, lon)
    if not ok:
        return {"error": "invalid coordinate: lat must be -90..90, lon -180..180",
                "example": "GET /georeview/51.5074/-0.1278"}

    place = _place(lat, lon)
    terrain = _terrain(lat, lon)

    out = {
        "coordinate": {"lat": round(lat, 5), "lon": round(lon, 5)},
        "tier": "full" if full else "basic",
        "place": place,
        "terrain": terrain,
        "sources": {
            "place": "https://nominatim.openstreetmap.org",
            "terrain": "https://api.open-meteo.com/v1/elevation (SRTM)",
            "climate": "https://archive-api.open-meteo.com/v1/archive",
            "imagery": "copernicus demo STAC (best-effort)"},
    }

    # terrain-based site flags (evidence-only, computed from the real numbers)
    flags = []
    if terrain.get("status") == "ok":
        e = terrain.get("elevation_m")
        r = terrain.get("local_relief_m")
        if isinstance(e, (int, float)):
            if e > 3000:
                flags.append("alpine / highland (>3000 m)")
            elif e > 1500:
                flags.append("highland (>1500 m)")
            elif e < 5:
                flags.append("near sea level / lowland")
        if isinstance(r, (int, float)):
            flags.append(f"terrain: {terrain.get('flatness')} (relief {r} m / {terrain.get('grid_span_m')} m)")
    out["site_flags"] = flags

    if full:
        out["climate"] = _climate(lat, lon, 30)
        clim = out["climate"]
        if clim.get("status") == "ok":
            mt = clim.get("mean_temp_c")
            if isinstance(mt, (int, float)):
                if mt < 0:
                    flags.append("freezing climate (30d mean < 0 C)")
                elif mt > 28:
                    flags.append("hot climate (30d mean > 28 C)")
            if (clim.get("precip_days") or 0) > 15:
                flags.append("wet 30-day window (>15 precip days)")
        out["imagery"] = _imagery(lat, lon, 120)

    present = [k for k in ("place", "terrain", "climate", "imagery")
               if out.get(k, {}).get("status") == "ok"]
    na = [k for k in ("place", "terrain", "climate", "imagery")
          if out.get(k, {}).get("status") == "n/a"]
    out["summary"] = {"sections_present": present, "sections_na": na,
                      "note": "evidence-only: each value is from a live public API; n/a means that source was unreachable, not a data gap we filled in"}
    return out
