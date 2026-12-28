import calendar
import json
import os
import time
from datetime import datetime, timezone
from html import escape
from http.client import IncompleteRead
from pathlib import Path
from ssl import SSLCertVerificationError
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urljoin, urlunsplit
from urllib.request import Request, urlopen
import feedparser

FEEDS = {"All": "https://ncsc.hr/rss"}
HEADER = "<!DOCTYPE html>\n<html lang=\"hr\">\n<head>\n  <meta charset=\"UTF-8\">\n  <meta\n    name=\"viewport\"\n    content=\"width=device-width, initial-scale=1.0\"\n  >\n  <title>NCSC-HR Security Feed</title>\n\n  <style>\n    body {\n      background-color: #121212;\n      color: #ffffff;\n      font-family: sans-serif;\n      padding: 2rem;\n      margin: 0;\n    }\n\n    h1 {\n      color: #ff4500;\n      font-size: 2rem;\n      margin-bottom: 1rem;\n    }\n\n    a {\n      color: #ff4500;\n      text-decoration: none;\n    }\n\n    a:hover {\n      text-decoration: underline;\n    }\n\n    .news-item {\n      margin-bottom: 1.5rem;\n      padding-bottom: 1rem;\n      border-bottom: 1px solid #333333;\n    }\n\n    .source {\n      font-size: 0.9em;\n      color: #aaaaaa;\n    }\n  </style>\n</head>\n\n<body>\n  <h1>NCSC-HR Security Feed</h1>\n\n  <p>\n    <a href=\"/\">← Back to homepage</a>\n  </p>\n\n  <p>Stay informed with cybersecurity news and security advisories relevant to Croatia, sourced directly from the National Cyber Security Centre (NCSC-HR).</p>\n  <p><a href=\"https://ncsc.hr/rss/sigurnosna-upozorenja\">Security Alerts RSS</a> · <a href=\"https://ncsc.hr/rss/novosti\">News RSS</a></p>\n"
FOOTER = "\n  <p class=\"source\">Content sourced from NCSC-HR. She Hunts Threats is independent and not affiliated with NCSC-HR.</p>\n  <p><a href=\"/\">← Back to homepage</a></p>\n</body>\n</html>\n"

def notify_discord(articles):
    webhook = os.environ.get("DISCORD_NCSC_WEBHOOK", "")
    if not webhook:
        print("Discord webhook not configured; skipping notifications")
        return
    state = Path("ncsc_discord_seen.json")
    ordered = sorted(articles.items(), key=lambda item: item[1][0])
    seen = set(json.loads(state.read_text(encoding="utf-8"))) if state.exists() else set()
    if os.environ.get("NCSC_BACKFILL") == "true":
        marker = "__initial_backfill_completed__"
        if marker not in seen:
            if "__initial_backfill_started__" not in seen:
                seen = {"__initial_backfill_started__"}
                state.write_text(json.dumps(sorted(seen), indent=2), encoding="utf-8")
    else:
        marker = None
    for link, (_, title, published, category) in ordered:
        if link in seen:
            continue
        payload = {"embeds": [{"title": title[:256], "url": link,
                    "description": f"NCSC-HR · {category} · {published}"[:4096],
                    "color": 16729344}], "allowed_mentions": {"parse": []}}
        request = Request(webhook, data=json.dumps(payload).encode("utf-8"),
                          headers={"Content-Type": "application/json", "User-Agent": "SheHuntsThreats/1.0"})
        try:
            with urlopen(request, timeout=20) as response:
                if not 200 <= response.status < 300:
                    raise RuntimeError("Unexpected Discord response")
        except Exception as exc:
            print(f"Discord delivery stopped: {type(exc).__name__}; will retry next run")
            break
        seen.add(link)
        state.write_text(json.dumps(sorted(seen), indent=2), encoding="utf-8")
        time.sleep(1)
    else:
        if marker:
            seen.add(marker)
            state.write_text(json.dumps(sorted(seen), indent=2), encoding="utf-8")

def fetch_rss(url):
    request = Request(url, headers={"User-Agent": "SheHuntsThreats/1.0"})
    attempts = 3
    for attempt in range(1, attempts + 1):
        try:
            with urlopen(request, timeout=60) as response:
                return response.read(5000001)
        except HTTPError as exc:
            if exc.code not in (408, 429, 500, 502, 503, 504):
                exc.close()
                raise
            exc.close()
            error = exc
        except URLError as exc:
            # Certificate validation failures are not transient network errors.
            if isinstance(exc.reason, SSLCertVerificationError):
                raise
            error = exc
        except (TimeoutError, ConnectionError, IncompleteRead) as exc:
            error = exc
        print(f"NCSC RSS download attempt {attempt}/{attempts} failed: {error}", flush=True)
        if attempt == attempts:
            raise RuntimeError("NCSC RSS download failed; existing news and Discord state remain unchanged") from error
        time.sleep(5 * attempt)


def main():
    articles = {}
    for category, url in FEEDS.items():
        data = fetch_rss(url)
        if len(data) > 5000000:
            raise ValueError("Feed exceeds size limit")
        feed = feedparser.parse(data)
        if not feed.entries:
            raise ValueError(f"Invalid or empty feed: {category}")
        print(f"Fetched {len(feed.entries)} entries; parser warning: {feed.get('bozo_exception', '')}")
        for entry in feed.entries:
            tags = {str(tag.get("term", "")).strip().casefold() for tag in entry.get("tags", [])}
            category = "Security Alerts" if "sigurnosna upozorenja" in tags else "News"
            raw_link = str(entry.get("link") or entry.get("id") or "").strip()
            title = entry.get("title", "").strip()
            if not raw_link or not title:
                print(f"Skipping entry without link or title: {category}")
                continue
            link = urljoin("https://ncsc.hr/", raw_link)
            parsed = urlsplit(link)
            if parsed.scheme not in ("http", "https") or parsed.hostname not in ("ncsc.hr", "www.ncsc.hr") or parsed.username or parsed.password:
                print(f"Skipping unexpected article URL: {parsed.scheme} {parsed.hostname}")
                continue
            link = urlunsplit(("https", parsed.netloc, parsed.path, parsed.query, ""))
            date = entry.get("published_parsed") or entry.get("updated_parsed")
            timestamp = calendar.timegm(date) if date else 0
            published = entry.get("published") or entry.get("updated") or "Datum nije dostupan"
            articles.setdefault(link, (timestamp, title, published, category))
    if not articles:
        raise ValueError("No valid NCSC-HR articles")
    print(f"Accepted {len(articles)} articles")
    rows = []
    for link, (_, title, published, category) in sorted(articles.items(), key=lambda item: item[1][0], reverse=True):
        rows.append(f'<div class="news-item" data-category="{escape(category)}"><a href="{escape(link, quote=True)}" target="_blank" rel="noopener noreferrer"><strong>{escape(title)}</strong></a><br><span class="source">NCSC-HR · {escape(category)} · {escape(published)}</span></div>')
    controls = """<p><button type="button" data-filter="All">All Updates</button> <button type="button" data-filter="Security Alerts">Security Alerts</button> <button type="button" data-filter="News">News</button></p>
<script>document.querySelectorAll('[data-filter]').forEach(button => button.addEventListener('click', () => {document.querySelectorAll('[data-category]').forEach(item => {item.hidden = button.dataset.filter !== 'All' && item.dataset.category !== button.dataset.filter;});}));</script>"""
    path = Path("docs/ncsc-hr-security-feed/index.html")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(HEADER + controls + "\n".join(rows) + FOOTER, encoding="utf-8")
    temporary.replace(path)
    latest = sorted(articles.items(), key=lambda item: item[1][0], reverse=True)[:3]
    json_path = path.parent / "news.json"
    json_tmp = json_path.with_suffix(".tmp")
    json_tmp.write_text(json.dumps({"items": [{"url": link, "title": title, "published": published, "category": category} for link, (_, title, published, category) in latest]}, ensure_ascii=False, indent=2), encoding="utf-8")
    json_tmp.replace(json_path)
    notify_discord(articles)

if __name__ == "__main__":
    main()
