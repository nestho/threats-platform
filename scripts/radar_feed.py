#!/usr/bin/env python3
"""
DDoS and web-attack composition observed by Cloudflare's network.

Every other source on this site is a *report*: a leak site claiming a victim, an
advisory describing a vulnerability, a feed listing a phishing URL. Radar is the
only upstream that publishes **measurements** -- traffic Cloudflare actually
absorbed -- and it is the only one that ships a confidence field describing how
much of itself it trusts.

Two limits are carried through into the published data, because both are easy to
forget and expensive to get wrong:

  * **There is no country dimension.** The API groups layer 3 and layer 7 attacks
    by protocol, vector, duration, bitrate, vertical and industry -- `location`
    filters a single place, it does not break results down by place. So this feed
    describes the *composition* of attacks, not their geography, and the map is
    not built from it. An earlier roadmap entry promised attack-source geography
    here; that was written from the Radar website, which does show an attack
    sources map, rather than from the API surface. Verified against the live
    error message: expected one of
    "protocol"|"ip_version"|"vector"|"duration"|"bitrate"|"vertical"|"industry".

  * **Layer 3 location is the data centre, not the attacker.** Cloudflare
    attributes network-layer attacks to the facility that absorbed them because
    source addresses are spoofable at that layer, and its own documentation warns
    that the source location "can be very different to the location of the human
    orchestrator". `location` is therefore never sent by this collector: a
    per-country figure built on that field would look like a statement about
    countries and be a statement about buildings.

Source: https://api.cloudflare.com/client/v4/radar/  (Account -> Radar: Read token)
"""
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from feed_io import DATA_DIR, envelope, stable_id, write_json

API_BASE = "https://api.cloudflare.com/client/v4/radar"
OUTPUT_PATH = DATA_DIR / "radar.json"
SUPPORT_URL = "https://radar.cloudflare.com/attack-landscape"
WINDOW_DAYS = 7

# (record kind, endpoint, dimension). Kept as data so adding a dimension is one
# line here and the validator's shape check covers it automatically.
SUMMARY_SOURCES = [
    ("l7_target_vertical", "attacks/layer7/summary/vertical", "target vertical"),
    ("l3_protocol", "attacks/layer3/summary/protocol", "network protocol"),
    ("l3_vector", "attacks/layer3/summary/vector", "attack vector"),
]


def fetch_json(path, token, *, attempts=4):
    url = f"{API_BASE}/{path}"
    last_error = None
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "threats-top-collector",
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt == attempts:
                break
            print(f"  fetch failed ({exc}); retry {attempt}/{attempts - 1}")
    raise RuntimeError(f"GET failed after {attempts} attempts: {url}") from last_error


def parse_iso(value):
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def summarise(payload, kind, window_hours, observed_from, observed_to):
    """Turn one Radar `{name: share}` block into published records."""
    result = payload.get("result") if isinstance(payload, dict) else None
    if not isinstance(result, dict):
        raise RuntimeError(f"{kind}: unexpected payload shape")

    items = []
    for block in result.values():
        if not isinstance(block, dict):
            continue
        for name, raw_share in block.items():
            if name == "meta":
                continue
            try:
                share = round(float(raw_share), 3)
            except (TypeError, ValueError):
                continue
            if not isinstance(name, str) or not name.strip():
                continue
            items.append({
                "id": stable_id("radar", kind, name),
                "kind": kind,
                "name": name.strip(),
                "share": share,
                "window_hours": window_hours,
                "observed_from": observed_from,
                "observed_to": observed_to,
                "link": SUPPORT_URL,
            })
    if not items:
        # Reaching here means the response parsed but carried nothing usable,
        # which is a shape change rather than a quiet window. Failing at the
        # boundary means the caller cannot publish an empty dimension by
        # forgetting to check.
        raise RuntimeError(f"{kind}: no usable records in the response")
    items.sort(key=lambda item: item["share"], reverse=True)
    return items, result.get("meta") if isinstance(result.get("meta"), dict) else None


def main() -> int:
    token = os.environ.get("CF_RADAR_TOKEN", "").strip()
    if not token:
        print("::error::CF_RADAR_TOKEN is not set; Radar requires an "
              "Account -> Radar: Read token", file=sys.stderr)
        return 1

    window_hours = WINDOW_DAYS * 24
    query = f"dateRange={WINDOW_DAYS}d&format=json"
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    # Cloudflare adjusts the range it actually served and reports it in `meta`.
    # These are the fallback bounds, replaced per response below, so the envelope
    # never publishes a window the upstream did not use.
    observed_to = datetime.now(timezone.utc).replace(microsecond=0)
    observed_from = observed_to - timedelta(hours=window_hours)

    items = []
    confidence = None
    for kind, path, _label in SUMMARY_SOURCES:
        payload = fetch_json(f"{path}?{query}", token)
        block, meta = summarise(payload, kind, window_hours,
                                observed_from.strftime(fmt), observed_to.strftime(fmt))
        items.extend(block)
        if meta:
            # Prefer the narrowest window Cloudflare itself used.
            range_used = meta.get("dateRange")
            if isinstance(range_used, list) and range_used:
                start = parse_iso((range_used[0] or {}).get("startTime"))
                end = parse_iso((range_used[-1] or {}).get("endTime"))
                if start and end:
                    observed_from, observed_to = start, end
            level = (meta.get("confidenceInfo") or {}).get("level")
            if isinstance(level, (int, float)) and not isinstance(level, bool):
                confidence = level if confidence is None else min(confidence, level)

    document = envelope(
        "Cloudflare Radar",
        [f"{API_BASE}/{path}" for _kind, path, _label in SUMMARY_SOURCES],
        note=("Attack composition measured across Cloudflare's network, not reported by a "
              "third party. Percentages are Cloudflare's normalisation of mitigated attacks "
              "in the window. This feed carries no geography: the Radar API groups by "
              "protocol, vector and vertical, and its network-layer location attribution names "
              "the data centre that absorbed the traffic, not its source."),
        total=len(items),
        window_hours=window_hours,
        observed_from=observed_from.strftime(fmt),
        observed_to=observed_to.strftime(fmt),
        confidence_level=confidence,
        items=items,
    )
    write_json(OUTPUT_PATH, document)

    print(f"Wrote {len(items)} Radar attack-composition records "
          f"({len(SUMMARY_SOURCES)} dimensions, {window_hours}h window).")
    if confidence is not None and confidence < 5:
        print(f"::warning::Cloudflare confidence level is {confidence}; "
              "it reports insufficient data for part of this window", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
