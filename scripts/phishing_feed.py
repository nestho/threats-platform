#!/usr/bin/env python3
"""
Active phishing URLs from the OpenPhish public feed (free, no key).

OpenPhish publishes a plain-text snapshot of URLs that are live right now; it
carries no timestamps, so the feed records `collected_at` rather than inventing
a first-seen date. Every URL is defanged before publication: the site is a
threat feed, not a link shortener for credential harvesters.

Source: https://openphish.com/feed.txt (302 -> GitHub raw)
"""
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

from feed_io import DATA_DIR, defang, envelope, is_http_url, now_iso, refang, stable_id, write_json

FEED_URL = "https://openphish.com/feed.txt"
OUTPUT_PATH = DATA_DIR / "phishing.json"
MAX_ITEMS = 300
HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def fetch_text(url, *, attempts=4):
    last_error = None
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "threats-top-collector", "Accept": "text/plain"},
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError) as exc:
            last_error = exc
            if attempt == attempts:
                break
            print(f"  fetch failed ({exc}); retrying")
    raise RuntimeError(f"GET failed after {attempts} attempts: {url}") from last_error


def build_items(text, collected_at):
    """
    Defanged phishing URLs, plus an account of what was discarded.

    Every `continue` below used to be silent. The upstream feed is the only
    source of truth about how many indicators exist, so a reader shown 300 URLs
    could not tell whether OpenPhish listed 300 or 4,000 -- and a change in the
    rejection rate, which is exactly what an upstream format change looks like,
    was invisible. `dropped` counts only: the rejected strings are live
    indicators, and publishing them would defeat the defanging rule this feed
    exists to enforce.
    """
    items = []
    seen = set()
    dropped = {"not_http": 0, "duplicate": 0, "invalid_hostname": 0, "over_cap": 0}
    for line in text.splitlines():
        url = line.strip()
        if not url:
            continue
        if not is_http_url(url):
            dropped["not_http"] += 1
            continue
        if url in seen:
            dropped["duplicate"] += 1
            continue
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        if not HOSTNAME.fullmatch(host):
            dropped["invalid_hostname"] += 1
            continue
        seen.add(url)
        if len(items) >= MAX_ITEMS:
            dropped["over_cap"] += 1
            continue
        items.append({
            "id": stable_id("ph", url),
            "url_defanged": defang(url),
            "host": host,
            "collected_at": collected_at,
        })
    return items, dropped


def main():
    collected_at = now_iso()
    text = fetch_text(FEED_URL)
    items, dropped = build_items(text, collected_at)

    document = envelope(
        "OpenPhish",
        FEED_URL,
        note="Snapshot of URLs OpenPhish listed as active phishing at collection time. URLs are defanged.",
        total=len(items),
        dropped=dropped,
        normalisation_failures=[],
        items=items,
    )
    write_json(OUTPUT_PATH, document)

    print(f"Wrote {len(items)} defanged phishing URLs.")
    if not items:
        print("::error::OpenPhish returned no usable URLs; refusing to publish an empty feed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
