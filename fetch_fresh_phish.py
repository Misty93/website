import json
import ipaddress
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

OUTPUT_DIR = Path("docs/fresh-phish")
OUTPUT_FILE = OUTPUT_DIR / "phishing.json"

BASE_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master"
OFFICIAL_DOWNLOADS = "https://phish.co.za/latest"


FEEDS = {
    "domains": {
        "recent": ["phishing-domains-NEW-last-hour", "phishing-domains-NEW-today"],
        "active": ["phishing-domains-ACTIVE-today", "phishing-domains-ACTIVE",
                   f"{OFFICIAL_DOWNLOADS}/phishing-domains-ACTIVE.txt"],
    },
    "urls": {
        "recent": ["phishing-links-NEW-last-hour", "phishing-links-NEW-today"],
        "active": ["phishing-links-ACTIVE-today", "phishing-links-ACTIVE",
                   f"{OFFICIAL_DOWNLOADS}/phishing-links-ACTIVE.txt"],
    },
    "ips": {
        "recent": ["phishing-ips-NEW-last-hour", "phishing-ips-NEW-today"],
        "active": ["phishing-IPs-ACTIVE-today", "phishing-IPs-ACTIVE",
                   f"{OFFICIAL_DOWNLOADS}/phishing-IPs-ACTIVE.txt"],
    },
}

LIMIT_PER_TYPE = 500


def fetch_lines(url):
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "SheHuntsThreats-FreshPhish/1.0"})
        with urllib.request.urlopen(request, timeout=60) as response:
            text = response.read().decode("utf-8", errors="ignore")
    except Exception as error:
        print(f"[ERROR] Failed to fetch {url}: {error}")
        return []

    lines = []

    for line in text.splitlines():
        line = line.strip()

        if not line:
            continue

        if line.startswith("#"):
            continue

        lines.append(line)

    return lines


def feed_chunks(name):
    """Resolve the current chunk list from the upstream text manifest."""
    if name.startswith("https://"):
        yield fetch_lines(name)
        return

    folder = f"{BASE_URL}/{name}"
    manifest = fetch_lines(f"{folder}/{name}.manifest.txt")
    pattern = re.compile(re.escape(name) + r"\d+\.txt")
    # Manifests may list the same chunk more than once.
    files = list(dict.fromkeys(entry for entry in manifest if pattern.fullmatch(entry)))
    if not files:
        # Keep a known valid fallback if the manifest itself is temporarily unavailable.
        files = [f"{name}1.txt"]

    for filename in files:
        yield fetch_lines(f"{folder}/{filename}")


def read_feed(name):
    return [value for part in feed_chunks(name) for value in part]


def clean_indicator(value):
    value = value.strip()
    value = re.sub(r"\s+", "", value)
    return value


def unique_keep_order(values):
    seen = set()
    result = []

    for value in values:
        value = clean_indicator(value)

        if not value:
            continue

        if value in seen:
            continue

        seen.add(value)
        result.append(value)

    return result


def valid_indicator(feed_type, value):
    try:
        if feed_type == "ips":
            ipaddress.ip_address(value)
            return True
        if feed_type == "urls":
            parsed = urlsplit(value)
            return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname) and not re.search(r'[<>"\s]', value)
        domain = value.rstrip(".").encode("idna").decode("ascii")
        return len(domain) <= 253 and "." in domain and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in domain.split(".")
        )
    except (ValueError, UnicodeError):
        return False


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    data = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": {
            "name": "Phishing.Database",
            "url": "https://github.com/Phishing-Database/Phishing.Database",
            "license": "MIT",
            "license_url": "https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE",
            "authors": [
                "Mitchell Krog",
                "Nissar Chababy",
                "Phishing.Database Contributors"
            ]
        },
        "domains": [],
        "urls": [],
        "ips": [],
        "stats": {}
    }

    previous = {}
    if OUTPUT_FILE.exists():
        try:
            previous = json.loads(OUTPUT_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print("[WARN] Previous snapshot could not be read")

    for feed_type, sources in FEEDS.items():
        def valid(values):
            return [value for value in unique_keep_order(values) if valid_indicator(feed_type, value)]

        old_values = previous.get(feed_type, [])
        # Retain previously published indicators rather than revalidating and
        # discarding them when the upstream source is temporarily unavailable.
        old = list(dict.fromkeys(
            value for value in old_values if isinstance(value, str) and value.strip()
        )) if isinstance(old_values, list) else []
        hourly = valid(read_feed(sources["recent"][0]))
        daily = valid(read_feed(sources["recent"][1]))
        old_set = set(old)
        new_today = [value for value in daily if value not in old_set]

        # Prefer the hourly batch, then newly observed daily entries.
        # If both are empty, preserve the last known indicators in their original order.
        collected = list(dict.fromkeys(hourly + new_today + old + daily))

        for source in sources["active"]:
            if len(collected) >= LIMIT_PER_TYPE:
                break
            for part in feed_chunks(source):
                collected = list(dict.fromkeys(collected + valid(part)))
                if len(collected) >= LIMIT_PER_TYPE:
                    break

        data[feed_type] = collected[:LIMIT_PER_TYPE]
        data["stats"][feed_type] = {
            "displayed": len(data[feed_type]),
            "collected_before_limit": len(collected),
            "limit": LIMIT_PER_TYPE,
            "hourly_count": len(hourly),
            "daily_count": len(daily),
            "retained_previous": bool(old and not hourly and not new_today),
        }
        print(f"[INFO] {feed_type}: displayed {len(data[feed_type])}")

    # Never replace a working snapshot with an empty one.
    if not any(data[kind] for kind in FEEDS):
        raise RuntimeError("No valid indicators returned by upstream feeds or previous snapshot")

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)

    print(f"[OK] Generated {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
