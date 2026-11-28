#!/usr/bin/env python3
"""Cyber news dashboard: sources (feeds.yml) -> SQLite -> enrichment -> static HTML.

Usage:
  python cyber_dashboard.py                    build the dashboard from feeds.yml
  python cyber_dashboard.py add URL [-n NAME]  discover a feed for URL and append it to feeds.yml
  python cyber_dashboard.py --sample           render an offline preview with fake data
"""
import argparse, calendar, hashlib, html, json, os, re, sqlite3, sys, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

import intel
import profiles

BASE = Path(__file__).resolve().parent
CONFIG = BASE / "feeds.yml"
LOCAL_CONFIG = BASE / "feeds.local.yml"  # written by the UI (Config tab), not tracked by git
DB = str(BASE / "news.db")
OUT = BASE / "public" / "index.html"
KEEP_DAYS = 30
DEFAULT_LIMIT = 40
DEFAULT_REFRESH_MIN = 60   # server mode: minutes between automatic updates
MIN_REFRESH_MIN = 10       # lower bound, to stay polite to the sites
MAX_REFRESH_MIN = 1440
UA = "cyber-news-dashboard/1.0 (+personal project)"
FEED_MIME = {"application/rss+xml", "application/atom+xml"}
COMMON_PATHS = ["/feed", "/feed/", "/rss", "/rss.xml", "/atom.xml", "/index.xml", "/feeds/posts/default"]
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

TAGS = {
    "ransomware": r"ransomware|lockbit|akira|qilin|extortion",
    "APT": r"\bAPT\d*\b|state-sponsored|nation-state|lazarus|sandworm|turla|espionage",
    "vuln": r"CVE-\d{4}-\d{4,}|vulnerabilit|zero-day|0-day|\bRCE\b|patch|podatno",
    "breach": r"data breach|leak|stolen data|wyciek|exposed",
    "malware": r"malware|trojan|backdoor|botnet|infostealer|stealer|loader",
    "phishing": r"phishing|smishing|\bBEC\b|credential theft",
    "AI": r"\bAI\b|\bLLM\b|prompt injection|machine learning|artificial intelligence",
}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


# ---------- helpers ----------

def http_get(url, headers=None):
    import requests
    r = requests.get(url, headers=dict(headers or {}, **{"User-Agent": UA}), timeout=20)
    r.raise_for_status()
    return r


def clean(text, limit=280):
    text = html.unescape(re.sub(r"<[^>]+>", " ", text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text[: limit - 1] + "…" if len(text) > limit else text


def parse_date(value):
    try:
        dt = datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None
    return int((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())


def validate_url(url):
    """Reject non-http(s) URLs and hosts that resolve to private/loopback/blocked addresses."""
    import ipaddress, socket
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("URL must start with http:// or https://")
    if os.environ.get("ALLOW_PRIVATE_URLS") == "1":
        return
    try:
        infos = socket.getaddrinfo(u.hostname, None)
    except socket.gaierror:
        raise ValueError(f"Cannot resolve host: {u.hostname}")
    for info in infos:
        if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
            raise ValueError("Private, local or blocked (0.0.0.0) addresses are not allowed "
                             "(set ALLOW_PRIVATE_URLS=1 to override)")


# ---------- collectors: each returns [{title, url, summary, published|None}] ----------

def collect_rss(url, limit):
    import feedparser
    feed = feedparser.parse(http_get(url).content)  # http_get raises on HTTP errors / timeouts
    if feed.bozo and not feed.entries:
        raise ValueError(f"not a valid feed: {feed.bozo_exception}")
    out = []
    for e in feed.entries[:limit]:
        if not e.get("link"):
            continue
        ts = e.get("published_parsed") or e.get("updated_parsed")
        out.append(dict(title=e.get("title", ""), url=e["link"], summary=e.get("summary", ""),
                        published=calendar.timegm(ts) if ts else None))
    return out


def discover_feed(url):
    """Find a feed for a site: <link rel=alternate> first, then common paths."""
    from bs4 import BeautifulSoup
    import feedparser
    try:
        soup = BeautifulSoup(http_get(url).text, "html.parser")
        for link in soup.find_all("link", rel="alternate"):
            if link.get("type") in FEED_MIME and link.get("href"):
                return urljoin(url, link["href"])
    except Exception:
        pass
    base = url.rstrip("/")
    for path in COMMON_PATHS:
        try:
            if feedparser.parse(http_get(base + path).content).entries:
                return base + path
        except Exception:
            continue
    return None


def collect_sitemap(src, limit):
    import xml.etree.ElementTree as ET
    from bs4 import BeautifulSoup
    ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    needle = src.get("url_contains", "")
    pages = []
    for u in ET.fromstring(http_get(src["url"]).content).iter(ns + "url"):
        loc = u.findtext(ns + "loc")
        if loc and needle in loc:
            pages.append((u.findtext(ns + "lastmod") or "", loc))
    out = []
    for lastmod, loc in sorted(pages, reverse=True)[: min(limit, 15)]:  # one request per page
        try:
            soup = BeautifulSoup(http_get(loc).text, "html.parser")
        except Exception:
            continue

        def meta(prop):
            tag = soup.find("meta", attrs={"property": prop})
            return tag.get("content", "") if tag else ""

        title = meta("og:title") or (soup.title.string if soup.title and soup.title.string else loc)
        out.append(dict(title=title, url=loc, summary=meta("og:description"), published=parse_date(lastmod)))
    return out


def collect_scrape(src, limit):
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(http_get(src["url"]).text, "html.parser")
    out = []
    for node in soup.select(src["item"])[:limit]:
        title = node.select_one(src.get("title", "a"))
        link = node.select_one(src.get("link", "a"))
        if title and link and link.get("href"):
            out.append(dict(title=title.get_text(" ", strip=True), url=urljoin(src["url"], link["href"]),
                            summary="", published=None))
    return out


def collect(src):
    entries = _collect(src)
    if not entries:
        raise ValueError("no items found" + (" - check the CSS selectors" if src.get("type") == "scrape" else ""))
    return entries


def _collect(src):
    kind, limit = src.get("type", "rss"), int(src.get("limit", DEFAULT_LIMIT))
    if kind == "rss":
        return collect_rss(src["url"], limit)
    if kind == "auto":
        feed = discover_feed(src["url"])
        if not feed:
            raise ValueError("no feed found - try type: sitemap or scrape")
        return collect_rss(feed, limit)
    if kind == "sitemap":
        return collect_sitemap(src, limit)
    if kind == "scrape":
        return collect_scrape(src, limit)
    raise ValueError(f"unknown type '{kind}'")


# ---------- storage + enrichment ----------

def init_db(path=DB):
    con = sqlite3.connect(path, timeout=30)
    con.execute("""CREATE TABLE IF NOT EXISTS items(
        id TEXT PRIMARY KEY, title TEXT, url TEXT, source TEXT,
        published INTEGER, summary TEXT, cves TEXT, tags TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS source_status(
        name TEXT PRIMARY KEY, last_attempt INTEGER, last_success INTEGER, ok INTEGER,
        error TEXT, fetched INTEGER, new_items INTEGER)""")
    con.execute("""CREATE TABLE IF NOT EXISTS fetch_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, source TEXT, level TEXT, message TEXT)""")
    con.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT)")
    profiles.ensure_schema(con)  # users, dashboards, per-user flags (+ migration of older databases)
    intel.ensure_schema(con)     # CVE score cache, story clusters
    return con


def get_setting(con, key, default=None):
    row = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_setting(con, key, value):
    con.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (key, str(value)))


def get_refresh_minutes(con):
    """Minutes between automatic updates in server mode (0 = manual only)."""
    try:
        return int(get_setting(con, "refresh_minutes", DEFAULT_REFRESH_MIN))
    except (TypeError, ValueError):
        return DEFAULT_REFRESH_MIN


def store(con, source, entries):
    """Deduplicate by URL, extract CVEs, tag by keywords. Items without a date get first-seen time."""
    new = 0
    for e in entries:
        title, summary = clean(e["title"], 200), clean(e["summary"])
        blob = f"{title} {summary}"
        cves = sorted({c.upper() for c in CVE_RE.findall(blob)})
        tags = [t for t, rx in TAGS.items() if re.search(rx, blob, re.I)]
        item_id = hashlib.sha256(e["url"].split("?")[0].encode()).hexdigest()[:16]
        cur = con.execute("INSERT OR IGNORE INTO items(id, title, url, source, published, summary, cves, tags) "
                          "VALUES (?,?,?,?,?,?,?,?)",
                          (item_id, title, e["url"], source, e["published"] or int(time.time()),
                           summary, ",".join(cves), ",".join(tags)))
        new += cur.rowcount
    con.commit()
    return new


_KEV = (0, set())


def load_kev(max_age=6 * 3600):
    """CISA KEV CVE ids, cached in memory so repeated updates (server mode) do not refetch."""
    global _KEV
    if _KEV[1] and time.time() - _KEV[0] < max_age:
        return _KEV[1]
    try:
        ids = {v["cveID"] for v in http_get(KEV_URL).json()["vulnerabilities"]}
        _KEV = (time.time(), ids)
        return ids
    except Exception as e:
        print(f"[!] CISA KEV unavailable: {e}")
        return _KEV[1]  # a stale cache beats nothing


def cached_kev():
    """KEV ids already in memory (never touches the network)."""
    return _KEV[1]


# ---------- config + commands ----------

def _read_yaml(path):
    import yaml
    return (yaml.safe_load(path.read_text(encoding="utf-8")) or []) if path.exists() else []


def read_local():
    return _read_yaml(LOCAL_CONFIG)


def write_local(entries):
    """feeds.local.yml is machine-managed by the UI; it extends/overrides feeds.yml by source name."""
    import yaml
    header = "# Managed by the dashboard UI (Config tab). Extends/overrides feeds.yml. Not tracked by git.\n"
    tmp = LOCAL_CONFIG.with_suffix(".tmp")
    tmp.write_text(header + yaml.safe_dump(entries, sort_keys=False, allow_unicode=True), encoding="utf-8")
    tmp.replace(LOCAL_CONFIG)


def load_config():
    """Merge feeds.yml (origin 'base') with feeds.local.yml (origin 'local'); local overrides by name."""
    merged = {}
    for path, origin in ((CONFIG, "base"), (LOCAL_CONFIG, "local")):
        for s in _read_yaml(path):
            if not (isinstance(s, dict) and s.get("name")):
                print(f"[!] skipping invalid entry in {path.name}: {s}")
            elif s["name"] in merged:
                merged[s["name"]].update(s)
            else:
                merged[s["name"]] = dict(s, origin=origin)
    sources = []
    for s in merged.values():
        if s.get("url"):
            sources.append(s)
        else:
            print(f"[!] source '{s['name']}' has no url, skipping")
    return sources


def log(con, source, level, message):
    con.execute("INSERT INTO fetch_log(ts, source, level, message) VALUES (?,?,?,?)",
                (int(time.time()), source, level, message[:500]))


def set_status(con, name, ok, error="", fetched=0, new=0):
    now = int(time.time())
    row = con.execute("SELECT last_success FROM source_status WHERE name=?", (name,)).fetchone()
    last_success = now if ok else (row[0] if row else None)
    con.execute("INSERT OR REPLACE INTO source_status VALUES (?,?,?,?,?,?,?)",
                (name, now, last_success, int(ok), error[:300], fetched, new))
    log(con, name, "ok" if ok else "error", f"{fetched} entries, {new} new" if ok else error)
    con.commit()


def run_update(only=None):
    """Fetch all enabled sources (or just `only`), record status + log, rebuild the page."""
    con = init_db()
    if not only:  # a full run restarts the schedule; set first so a crash cannot cause a retry loop
        set_setting(con, "last_run", int(time.time()))
        con.commit()
    sources = load_config()
    ok = failed = 0
    for src in sources:
        name = src["name"]
        if (only and name != only) or not src.get("enabled", True):
            continue
        try:
            entries = collect(src)
            set_status(con, name, True, fetched=len(entries), new=store(con, name, entries))
            ok += 1
        except Exception as e:
            set_status(con, name, False, error=f"{type(e).__name__}: {e}")
            failed += 1
            print(f"[!] {name}: {e}")
    now = int(time.time())
    log(con, "update", "info", f"finished: {ok} ok, {failed} failed" + (f" (only {only})" if only else ""))
    # items flagged Important are kept past the retention window
    con.execute("DELETE FROM items WHERE published < ? AND url NOT IN (SELECT url FROM user_important)",
                (now - KEEP_DAYS * 86400,))
    con.execute("DELETE FROM user_read WHERE url NOT IN (SELECT url FROM items)")
    con.execute("DELETE FROM user_important WHERE url NOT IN (SELECT url FROM items)")
    con.execute("DELETE FROM fetch_log WHERE ts < ?", (now - 14 * 86400,))
    names = [s["name"] for s in sources]
    con.execute(f"DELETE FROM source_status WHERE name NOT IN ({','.join('?' * len(names))})", names)
    kev = load_kev()
    if not kev:
        log(con, "CISA KEV", "error", "catalog unavailable - KEV flags are missing")
    enrich(con)
    merged = intel.update_clusters(con)
    log(con, "stories", "info", f"{merged} items grouped with the same story from another source")
    con.commit()
    render(con, kev)
    con.close()
    return ok, failed


def enrich(con):
    """EPSS + CVSS for the CVEs of the last 30 days, newest first. CVE_ENRICH=0 turns it off."""
    if os.environ.get("CVE_ENRICH", "1") == "0":
        return
    cves = []
    for (csv,) in con.execute("SELECT cves FROM items WHERE cves != '' ORDER BY published DESC"):
        cves.extend(csv.split(","))
    if not cves:
        return
    try:
        summary, errors = intel.enrich_cves(con, http_get, cves)
    except Exception as e:
        summary, errors = None, [f"{type(e).__name__}: {e}"]
    if summary:
        log(con, "CVE scores", "info", summary)
    for err in errors:
        log(con, "CVE scores", "error", err)


def config_snapshot(con):
    """Sources + their last status + recent log, for the Config tab."""
    status = {r[0]: dict(ok=bool(r[3]), last_attempt=r[1], last_success=r[2], error=r[4], fetched=r[5], new=r[6])
              for r in con.execute("SELECT name,last_attempt,last_success,ok,error,fetched,new_items FROM source_status")}
    sources = [dict(name=s["name"], type=s.get("type", "rss"), url=s["url"], enabled=s.get("enabled", True),
                    origin=s["origin"], status=status.get(s["name"])) for s in load_config()]
    rows = con.execute("SELECT ts,source,level,message FROM fetch_log ORDER BY id DESC LIMIT 150").fetchall()
    mins = get_refresh_minutes(con)
    last_run = int(get_setting(con, "last_run", 0) or 0)
    return dict(sources=sources, updating=False, refresh_minutes=mins,
                next_run=(last_run + mins * 60) if mins else None,
                last_update=max((v["last_attempt"] for v in status.values()), default=None),
                log=[dict(ts=a, source=b, level=c, message=d) for a, b, c, d in rows])


def add_source(url, name=None):
    if not urlparse(url).scheme:
        url = "https://" + url
    feed = discover_feed(url)
    if not feed:
        print("No feed found. Add it manually to feeds.yml as type: sitemap or type: scrape.")
        return 1
    name = name or urlparse(url).netloc.removeprefix("www.")
    with CONFIG.open("a", encoding="utf-8") as f:
        f.write(f"\n- name: {json.dumps(name, ensure_ascii=False)}\n  type: rss\n  url: {feed}\n")
    print(f"Added '{name}' -> {feed}")
    return 0


# ---------- sample mode (offline preview) ----------

def sample():
    now = int(time.time())
    base = "https://example.com/"
    rows = [
        ("Demo · RSS", 12, "Zero-day in Ivanti Connect Secure VPN exploited in the wild (CVE-2026-00001)",
         "Attackers chain an authentication bypass with a command injection. A patch is available."),
        ("Demo · Sitemap", 50, "Ivanti VPN zero-day CVE-2026-00001 under active exploitation, UNC5221 suspected",
         "Researchers tie the intrusions to a China-nexus cluster that targeted the same product before."),
        ("Demo · Scrape", 95, "CISA orders agencies to patch exploited Ivanti flaw (CVE-2026-00001) within three days",
         "The vulnerability was added to the Known Exploited Vulnerabilities catalog."),
        ("Demo · RSS", 35, "Lazarus hackers target crypto developers with fake job interviews",
         "The North Korean group delivers malicious npm packages disguised as coding tests."),
        ("Demo · Sitemap", 80, "Lazarus Group uses fake job offers to infect crypto developers",
         "Victims are asked to run a coding challenge that installs a backdoor."),
        ("Demo · RSS", 140, "Scattered Spider hits retailer with ransomware after help desk vishing",
         "Attackers impersonated employees to reset MFA, then deployed DragonForce ransomware."),
        ("Demo · Scrape", 200, "Phishing campaign abuses trusted file-sharing links to steal Microsoft 365 credentials",
         "AiTM kits capture session tokens, so the links pass basic filters."),
        ("Demo · RSS", 260, "Infostealer malware spreads via fake browser update pages",
         "The loader fetches Lumma Stealer, which targets saved passwords and session cookies."),
        ("Demo · RSS", 400, "Patch Tuesday: actively exploited bugs fixed, including CVE-2026-00007",
         "Microsoft urges administrators to prioritise the Windows elevation-of-privilege issue."),
        ("Demo · Sitemap", 600, "Data breach exposes records of 2 million customers at retail chain",
         "Leaked data includes names, emails and order history; no payment data reported."),
        ("Demo · RSS", 900, "Wyciek danych z platformy e-commerce - zalecana zmiana haseł",
         "Zespół reagowania publikuje komunikat i zalecenia dla użytkowników."),
        ("Demo · Scrape", 1500, "New Mirai botnet variant targets unpatched TP-Link routers",
         "Infected devices are used for DDoS and proxying malicious traffic."),
        ("Demo · RSS", 2600, "Prompt injection flaw lets attackers hijack AI coding assistants (CVE-2026-00012)",
         "A crafted repository file on GitHub can make the assistant execute attacker-controlled commands."),
        ("Demo · Sitemap", 9000, "Lazarus linked to $40 million cryptocurrency exchange heist",
         "Investigators traced the stolen funds through mixers."),
    ]
    con = init_db(":memory:")
    for i, (src, mins, title, summary) in enumerate(rows):
        store(con, src, [dict(title=title, url=f"{base}demo-{i}", summary=summary, published=now - mins * 60)])
    con.executemany("INSERT OR REPLACE INTO cve_info(cve, epss, percentile, epss_ts, cvss, cvss_ts) VALUES (?,?,?,?,?,?)",
                    [("CVE-2026-00001", 0.94, 0.99, now, 9.8, now), ("CVE-2026-00007", 0.35, 0.97, now, 7.8, now),
                     ("CVE-2026-00012", 0.02, 0.6, now, 6.5, now)])
    intel.update_clusters(con, days=None)
    con.commit()
    def st(ok, fetched=0, new=0, error="", ok_ago=720, last_ok=True):
        return dict(ok=ok, last_attempt=now - 720, last_success=(now - ok_ago) if last_ok else None,
                    error=error, fetched=fetched, new=new)

    cfg = dict(updating=False, last_update=now - 720, refresh_minutes=15, next_run=now + 480, sources=[
        dict(name="Demo · RSS", type="rss", url="https://example.com/feed", enabled=True, origin="base",
             status=st(True, 40, 6)),
        dict(name="Demo · Sitemap", type="sitemap", url="https://example.com/sitemap.xml", enabled=True,
             origin="local", status=st(True, 12, 2)),
        dict(name="Demo · Scrape", type="scrape", url="https://example.com/news", enabled=True, origin="local",
             status=st(False, error="ValueError: no items found - check the CSS selectors", ok_ago=172800)),
        dict(name="Demo · Dead feed", type="rss", url="https://example.com/old-feed", enabled=True, origin="base",
             status=st(False, last_ok=False, error="HTTPError: 404 Client Error: Not Found for url: https://example.com/old-feed")),
        dict(name="Demo · Paused", type="rss", url="https://example.com/paused", enabled=False, origin="base",
             status=None),
    ], log=[
        dict(ts=now - 720, source="update", level="info", message="finished: 2 ok, 2 failed"),
        dict(ts=now - 722, source="Demo · Dead feed", level="error",
             message="HTTPError: 404 Client Error: Not Found for url: https://example.com/old-feed"),
        dict(ts=now - 724, source="Demo · Scrape", level="error",
             message="ValueError: no items found - check the CSS selectors"),
        dict(ts=now - 726, source="Demo · Sitemap", level="ok", message="12 entries, 2 new"),
        dict(ts=now - 730, source="Demo · RSS", level="ok", message="40 entries, 6 new"),
        dict(ts=now - 4320, source="update", level="info", message="finished: 3 ok, 1 failed"),
    ])
    def dash(i, name, sources=None, watch=False):
        return dict(id=i, name=name, all=sources is None, sources=sources or [], watch=watch, unread=0)

    demo_state = dict(users=[dict(id=1, name="Alice"), dict(id=2, name="Bob")], dashboards={
        "1": [dash(1, "Everything"), dash(2, "Watched", watch=True), dash(3, "Vendor blogs", ["Demo · RSS", "Demo · Sitemap"]),
              dash(4, "Local feeds", ["Demo · Scrape"])],
        "2": [dash(5, "Everything"), dash(6, "Only RSS", ["Demo · RSS"])]},
        watch={"1": ["Lazarus", "Scattered Spider", "Ivanti"], "2": ["phishing", "Mirai"]}, built=now)
    render(con, {"CVE-2026-00001", "CVE-2026-00007"}, banner="Sample data: fictional headlines, sources and users, layout preview only",
           cfg=cfg, demo=True, demo_state=demo_state)


# ---------- rendering ----------

def _js(obj):
    return json.dumps(obj, ensure_ascii=False).replace("</", "<\\/")


_ENTITY_CACHE = {}


def _entities(item_id, text):
    """Entity extraction is cached per item and invalidated when entities.yml changes."""
    ents = intel.load_entities()
    hit = _ENTITY_CACHE.get(item_id)
    if hit and hit[0] is ents:
        return hit[1]
    if len(_ENTITY_CACHE) > 20000:
        _ENTITY_CACHE.clear()
    found = intel.extract_entities(text, ents)
    _ENTITY_CACHE[item_id] = (ents, found)
    return found


def load_items(con, kev, sources=None, user_id=None, watch=None):
    """Newest 400 items (only from `sources` if given) plus the Important items of `user_id`
    (of any user when None). Important items outlive the retention window.
    With `watch` (a list of terms) only matching items are returned, searched across the whole history."""
    if sources is not None and not sources:
        return [], []
    src_sql, src_params = "", []
    if sources is not None:
        src_sql = f" AND source IN ({','.join('?' * len(sources))})"
        src_params = list(sources)
    cols = "id,title,url,source,published,summary,cves,tags,cluster"
    rx = None
    if watch is not None:
        rx = intel.watch_regex(watch)
        if not rx:
            return [], []
        rows = con.execute(f"SELECT {cols} FROM items WHERE 1=1{src_sql} ORDER BY published DESC", src_params)
    else:
        imp_sql = "SELECT url FROM user_important" + (" WHERE user_id = ?" if user_id is not None else "")
        rows = con.execute(
            f"SELECT {cols} FROM items WHERE url IN "
            f"(SELECT url FROM items WHERE 1=1{src_sql} ORDER BY published DESC LIMIT 400) "
            f"OR (url IN ({imp_sql}){src_sql}) ORDER BY published DESC",
            src_params + ([user_id] if user_id is not None else []) + src_params)
    cve_info = intel.cve_scores(con)
    story = dict(con.execute("SELECT cluster, COUNT(DISTINCT source) FROM items WHERE cluster IS NOT NULL GROUP BY cluster"))
    items, all_tags = [], set()
    for item_id, title, url, source, ts, summary, cves, tags, cl in rows:
        cve_list = [c for c in cves.split(",") if c]
        tag_list = [t for t in tags.split(",") if t]
        in_kev = [c for c in cve_list if c in kev]
        if in_kev:
            tag_list.append("KEV")
        item = dict(id=item_id, title=title, url=url, source=source, ts=ts, summary=summary,
                    cves=cve_list, kev=in_kev, tags=tag_list, cl=cl or item_id,
                    ents=_entities(item_id, f"{title} {summary}"))
        if rx and not intel.watch_hits(item, rx):
            continue
        item["score"], item["why"] = intel.score(item, cve_info, story.get(cl, 1))
        cvss = [cve_info[c] for c in cve_list if c in cve_info]
        item["epss"] = max((e for e, _ in cvss if e is not None), default=None)
        item["cvss"] = max((v for _, v in cvss if v is not None), default=None)
        all_tags.update(tag_list)
        items.append(item)
        if rx and len(items) >= profiles.LIST_LIMIT:
            break
    return items, sorted(all_tags)


def items_payload(con, kev, sources=None, user_id=None, watch=None):
    """What the page needs to redraw itself without a reload (served at /api/items)."""
    items, tags = load_items(con, kev, sources, user_id, watch)
    updated = con.execute("SELECT MAX(last_attempt) FROM source_status").fetchone()[0]
    return dict(items=items, tags=tags, updated=updated or int(time.time()))


def dashboard_unread(con, uid, dashes):
    """{dashboard id: unread stories}. A story (one card) is unread while any of its articles is unread."""
    out, terms = {}, None
    for d in dashes:
        sources = None if d["all"] else d["sources"]
        if sources is not None and not sources:
            out[d["id"]] = 0
        elif d.get("watch"):
            terms = profiles.get_watch(con, uid) if terms is None else terms
            items, _ = load_items(con, set(), sources, uid, terms)
            read = {u for (u,) in con.execute("SELECT url FROM user_read WHERE user_id = ?", (uid,))}
            stories = {}
            for i in items:
                stories[i["cl"]] = stories.get(i["cl"], False) or i["url"] not in read
            out[d["id"]] = sum(stories.values())
        else:
            where = "" if sources is None else f"WHERE source IN ({','.join('?' * len(sources))})"
            out[d["id"]] = con.execute(
                "SELECT COUNT(*) FROM (SELECT COALESCE(cluster, id) AS g, "
                "MIN(url IN (SELECT url FROM user_read WHERE user_id = ?)) AS r "
                f"FROM (SELECT id, cluster, url FROM items {where} ORDER BY published DESC LIMIT {profiles.LIST_LIMIT}) "
                "GROUP BY g) WHERE r = 0",
                [uid] + (list(sources) if sources is not None else [])).fetchone()[0]
    return out


def render(con, kev, banner="", cfg=None, demo=False, demo_state=None):
    payload = items_payload(con, kev)
    cfg = cfg or config_snapshot(con)
    values = {
        "DATA": _js(payload["items"]), "TAGS": _js(payload["tags"]), "CFG": _js(cfg),
        "DEMO": "true" if demo else "false", "DEMOSTATE": _js(demo_state),
        "GENERATED": str(cfg.get("last_update") or payload["updated"]),
        "BANNER": f'<div class="banner">{html.escape(banner)}</div>' if banner else "",
    }
    # one pass over the template: text inside the values (e.g. a headline containing "__CFG__") is never re-scanned
    page = re.sub(r"__(DATA|TAGS|CFG|DEMOSTATE|DEMO|GENERATED|BANNER)__", lambda m: values[m.group(1)], TEMPLATE)
    OUT.parent.mkdir(exist_ok=True)
    tmp = OUT.with_suffix(".tmp")  # atomic: the server never serves a half-written page
    tmp.write_text(page, encoding="utf-8")
    tmp.replace(OUT)
    print(f"[+] wrote {OUT} ({len(payload['items'])} items)")


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber News Dashboard</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1a1d21;--mute:#667;--bd:#dde1e6;--acc:#2563eb;--kev:#dc2626;--star:#d97706;
--watch:#0d9488;--watchbg:#effaf8;--actor:#9333ea;--malw:#db2777;--tech:#0e7490}
@media(prefers-color-scheme:dark){:root{--bg:#0f1216;--card:#171b21;--fg:#e6e9ee;--mute:#8b95a3;--bd:#2a313b;--acc:#60a5fa;--kev:#f87171;--star:#fbbf24;
--watch:#2dd4bf;--watchbg:#13221f;--actor:#c084fc;--malw:#f472b6;--tech:#22d3ee}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:900px;margin:0 auto;padding:20px 16px}
h1{font-size:1.4rem;margin:0}.sub{color:var(--mute);font-size:.85rem}
.top{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.auto{display:inline-flex;align-items:center;gap:6px;font-size:.82rem;color:var(--mute);cursor:pointer;user-select:none}
.banner{background:var(--card);border:1px dashed var(--acc);color:var(--acc);border-radius:8px;padding:6px 12px;margin-bottom:12px;font-size:.85rem}
input{width:100%;padding:10px 12px;border:1px solid var(--bd);border-radius:8px;background:var(--card);color:var(--fg);font:inherit}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0 16px}
.chip{border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:999px;padding:3px 12px;cursor:pointer;font:inherit;font-size:.82rem}
.chip.on{background:var(--acc);border-color:var(--acc);color:#fff}
.chip.imp{border-color:var(--star);color:var(--star)}
.chip.imp.on{background:var(--star);border-color:var(--star);color:#1a1d21}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px 14px;margin-bottom:10px}
.card.imp{border-left:4px solid var(--star)}
.card-top{display:flex;justify-content:space-between;align-items:flex-start;gap:8px}
.card a{color:var(--fg);font-weight:600;text-decoration:none}.card a:hover{color:var(--acc)}
.star{flex:none;border:0;background:none;cursor:pointer;font-size:1.2rem;line-height:1.2;color:var(--mute);padding:0 2px}
.star:hover,.star.on{color:var(--star)}
.meta{color:var(--mute);font-size:.78rem;margin-top:2px}.sum{margin:6px 0;color:var(--mute);font-size:.88rem}
.tag{display:inline-block;font-size:.72rem;border:1px solid var(--bd);border-radius:4px;padding:0 6px;margin-right:4px}
.tag.kev{border-color:var(--kev);color:var(--kev);font-weight:700}
.tabs{display:flex;flex-wrap:wrap;gap:4px;border-bottom:1px solid var(--bd);margin-bottom:12px}
.tab{background:none;border:0;border-bottom:2px solid transparent;color:var(--mute);padding:8px 14px;cursor:pointer;font:inherit;white-space:nowrap}
.tab.on{color:var(--fg);border-bottom-color:var(--acc);font-weight:600}
.card.read{opacity:.55}
.foot{display:flex;justify-content:space-between;align-items:center;gap:8px}
.rd{flex:none;border:1px solid var(--bd);background:none;color:var(--mute);border-radius:6px;padding:2px 10px;cursor:pointer;font:inherit;font-size:.78rem}
.rd:hover{color:var(--acc);border-color:var(--acc)}
#bulk{margin-left:auto;align-self:center}
[hidden]{display:none!important}
input[type=checkbox]{width:auto}
select{padding:10px 12px;border:1px solid var(--bd);border-radius:8px;background:var(--card);color:var(--fg);font:inherit}
.box{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px 14px;margin-bottom:14px}
.row{display:flex;gap:8px;margin-top:8px;flex-wrap:wrap;align-items:center}.row>input{flex:1;min-width:140px}
.cfgbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;color:var(--mute);font-size:.85rem}
.note{border:1px dashed var(--acc);color:var(--acc);border-radius:8px;padding:6px 12px;margin-bottom:12px;font-size:.85rem}
h3{font-size:1rem;margin:18px 0 8px}h3 label{font-weight:400;font-size:.8rem;color:var(--mute);margin-left:8px}
.src{background:var(--card);border:1px solid var(--bd);border-left:4px solid var(--bd);border-radius:8px;padding:8px 12px;margin-bottom:8px;word-break:break-word}
.src.ok{border-left-color:#16a34a}.src.bad{border-left-color:var(--kev)}.src.off{opacity:.6}
.srch{display:flex;flex-wrap:wrap;align-items:center;gap:6px}.acts{margin-left:auto;display:flex;gap:4px}
.err{color:var(--kev);font-size:.82rem;margin-top:4px;font-family:ui-monospace,monospace}
.logrow{font-size:.8rem;padding:3px 0;border-bottom:1px solid var(--bd);word-break:break-word}.lt{color:var(--mute);margin-right:6px}
.logrow.error{color:var(--kev)}
.empty{color:var(--mute);text-align:center;padding:30px 0}
.tools{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.usersel{padding:4px 8px;font-size:.82rem}
.dashbar{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 12px}
.dash{border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:8px;padding:5px 12px;cursor:pointer;font:inherit;font-size:.85rem}
.dash.on{background:var(--acc);border-color:var(--acc);color:#fff}
.dash .cnt{opacity:.75;margin-left:6px;font-size:.78rem}
.rd.pri{color:var(--acc);border-color:var(--acc)}
.chk{font-size:.85rem;color:var(--mute);display:flex;align-items:center;gap:6px;margin:8px 0 4px}
.urow{display:flex;align-items:center;gap:6px;padding:6px 0;border-bottom:1px solid var(--bd)}.urow .nm{flex:1}
.dcard{border:1px solid var(--bd);border-radius:8px;padding:10px 12px;margin-top:10px}.dcard.dirty{border-color:var(--acc)}
.dd{border:1px solid var(--bd);border-radius:8px;margin:6px 0 10px;background:var(--card)}
.dd>summary{cursor:pointer;padding:7px 12px;font-size:.88rem;list-style:none;display:flex;justify-content:space-between;gap:8px}
.dd>summary::-webkit-details-marker{display:none}.dd>summary::after{content:"▾";opacity:.7}.dd[open]>summary::after{content:"▴"}
.dd[open]>summary{border-bottom:1px solid var(--bd)}.dd.dis>summary{opacity:.6}
.ddb{padding:8px 12px}.ddb .row{margin-bottom:6px}.ddb input[type=search]{flex:1;min-width:0}
.srcs{max-height:240px;overflow:auto;display:flex;flex-direction:column;gap:3px;margin:6px 0 0}
.srcs label[hidden]{display:none}
.srcs label{font-size:.85rem;display:flex;align-items:center;gap:6px;cursor:pointer}.srcs label.off{opacity:.6}
.qrow{display:flex;gap:8px}.qrow input{flex:1;min-width:0}.qrow select{flex:none;padding:8px 10px}
.chip.wt{border-color:var(--watch);color:var(--watch)}.chip.wt.on{background:var(--watch);border-color:var(--watch);color:#fff}
.chip.top{border-color:var(--kev);color:var(--kev)}.chip.top.on{background:var(--kev);border-color:var(--kev);color:#fff}
.chip.ef{border-style:dashed}
.card.watch{background:var(--watchbg);border-color:var(--watch)}
.card.watch:not(.imp){border-left:4px solid var(--watch)}
mark{background:color-mix(in srgb,var(--watch) 35%,transparent);color:inherit;border-radius:3px;padding:0 2px}
.ctr{display:flex;align-items:center;gap:6px;flex:none}
.score{font-size:.72rem;font-weight:700;border:1px solid var(--bd);color:var(--mute);border-radius:6px;padding:0 7px;cursor:help;line-height:1.6}
.score.md{border-color:var(--star);color:var(--star)}.score.hi{background:var(--kev);border-color:var(--kev);color:#fff}
.also{font-size:.8rem;color:var(--mute);margin:2px 0 4px}.card .also a{font-weight:500;color:var(--acc)}
.ents{display:flex;flex-wrap:wrap;gap:4px;margin:4px 0 6px}
.ent{border:1px solid var(--bd);background:none;border-radius:4px;font:inherit;font-size:.72rem;padding:0 6px;cursor:pointer;color:var(--mute)}
.ent.actor{border-color:var(--actor);color:var(--actor)}.ent.malware{border-color:var(--malw);color:var(--malw)}
.ent.technique{border-color:var(--tech);color:var(--tech)}.ent.on{outline:2px solid currentColor}
.tag.wt{border-color:var(--watch);color:var(--watch);font-weight:600}
.trend{display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin:-8px 0 14px;font-size:.78rem;color:var(--mute)}
.entp{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:10px 14px;margin-bottom:12px}
.entp .hd{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.entp .hd .rd{margin-left:auto}
.tl{display:flex;align-items:flex-end;gap:2px;height:44px;margin-top:8px;border-bottom:1px solid var(--bd)}
.tl i{flex:1;background:var(--acc);border-radius:2px 2px 0 0;min-height:0}
.tlx{display:flex;justify-content:space-between;font-size:.7rem;color:var(--mute)}
textarea{width:100%;padding:8px 12px;border:1px solid var(--bd);border-radius:8px;background:var(--card);color:var(--fg);font:inherit;resize:vertical}
</style></head><body><main>
<h1>Cyber News Dashboard</h1>
<div class="top"><div class="sub">Updated <span id="updated"></span> · <span id="count"></span></div>
<div class="tools"><select id="userSel" class="usersel" title="Switch user" aria-label="Switch user" hidden></select>
<label class="auto" title="Server mode: loads new items as soon as an update finishes. Static mode: reloads the page every 10 minutes."><input type="checkbox" id="auto"> Auto-refresh</label></div></div>
__BANNER__
<div class="dashbar" id="dashbar" hidden></div>
<nav class="tabs" id="tabs"></nav>
<div class="qrow" id="qrow"><input id="q" type="search" placeholder="Search title, CVE, source, actor…">
<select id="sort" aria-label="Sort"><option value="new">Newest first</option><option value="score">Highest score</option></select></div>
<div class="chips" id="chips"></div>
<div class="trend" id="trend"></div>
<div class="entp" id="entPanel" hidden></div>
<div id="list"></div>
<section id="cfg" hidden>
<div class="cfgbar"><span id="cfgInfo"></span><button class="rd" id="upd" hidden>Update now</button></div>
<div class="note" id="cfgMsg" hidden></div>
<div class="box" id="schedBox" hidden><b>Refresh schedule</b>
<div class="row"><label for="fEvery">Fetch all sources every</label><select id="fEvery"></select><span class="meta" id="nextRun"></span></div>
<div class="meta">Applies to all sources. A change takes effect immediately; if the new interval has already passed since the last run, an update starts within seconds.</div>
</div>
<div class="box" id="accBox" hidden><b>Users</b> <span class="meta">Profiles without passwords: each has their own dashboards and read / Important flags. Anyone who can open this page can switch to any of them.</span>
<div id="userList"></div>
<div class="row"><input id="fUser" placeholder="New user name" maxlength="40" aria-label="New user name"><button class="rd" id="fUserAdd">Add user</button></div></div>
<div class="box" id="watchBox" hidden><b>Watchlist of <span id="watchOwner"></span></b>
<div class="meta">Comma separated keywords, names, CVE ids or tags, e.g. <i>Lazarus, Scattered Spider, php2shell, KEV</i>. Matching news are highlighted in every dashboard; nothing is sent anywhere. Whole words, case-insensitive.</div>
<div class="row"><textarea id="fWatch" rows="3" aria-label="Watchlist" placeholder="Lazarus, Scattered Spider, php2shell"></textarea></div>
<div class="row"><button class="rd pri" id="fWatchSave">Save watchlist</button><button class="rd" id="fWatchDash" hidden>+ Create a "Watched" dashboard</button><span class="meta" id="watchInfo"></span></div></div>
<div class="box" id="dashBox" hidden><b>Dashboards of <span id="dashOwner"></span></b>
<div class="meta">A dashboard shows only the sources you tick. The list of sources is shared by all users.</div>
<div id="dashEditor"></div>
<div class="row"><button class="rd" id="fDashNew">+ New dashboard</button></div></div>
<div class="box" id="addBox" hidden><b>Add source</b>
<div class="row"><input id="fUrl" placeholder="Site or feed URL"><input id="fName" placeholder="Name (optional)"></div>
<div class="row"><select id="fType"><option value="detect">Auto-detect feed</option><option value="rss">RSS/Atom feed URL</option><option value="sitemap">Sitemap</option><option value="scrape">HTML scrape</option></select><button class="rd" id="fAdd">Add</button></div>
<div class="row" id="xSitemap" hidden><input id="fContains" placeholder="URL must contain (optional), e.g. /blog/"></div>
<div class="row" id="xScrape" hidden><input id="fItem" placeholder="Item selector, e.g. article.post"><input id="fTitle" placeholder="Title selector (default: a)"><input id="fLink" placeholder="Link selector (default: a)"></div>
</div>
<h3>Sources</h3><div id="cfgTable"></div>
<h3>Log <label><input type="checkbox" id="errOnly"> errors only</label></h3><div id="cfgLog"></div>
</section>
</main>
<script>
let DATA=__DATA__, TAGS=__TAGS__;
const DEMO=__DEMO__, DEMOSTATE=__DEMOSTATE__, EMBEDDED=DATA;
const KEY="cnd:read", IKEY="cnd:imp", AKEY="cnd:auto", UKEY="cnd:user", DKEY="cnd:dash:", SKEY="cnd:sort";
const VIEWS={all:"All",unread:"Not read",read:"Read",config:"Config"};
const EVERY=[[0,"Off (manual only)"],[10,"10 minutes"],[15,"15 minutes"],[30,"30 minutes"],[60,"1 hour"],[120,"2 hours"],[240,"4 hours"],[720,"12 hours"]];
const AUTO_MS=30000, STATIC_RELOAD_MS=600000;
let active=new Set(), q="", view="all", onlyImp=false, read=new Set(), important=new Set(), shown=[];
let CFG=__CFG__, editable=DEMO, msg="", errOnly=false, poll=null, wasUpdating=false, synced=false;
let dataTs=__GENERATED__, known=new Set(), auto=false, autoT=null, loadedFor="";
let USERS=[], me=null, DASHES=[], dash=null, drafts={};
let WATCH=[], wrx=null, onlyWatch=false, topDay=false, ents=new Set(), G=[], GBY=new Map(), ENTLBL={}, watchDirty=false;
let sortBy=lsRaw0("cnd:sort")==="score"?"score":"new";
const loadedAt=Date.now();
function lsRaw0(k){try{return localStorage.getItem(k)}catch(e){return null}}
const $=id=>document.getElementById(id);
const lsRaw=k=>{try{return localStorage.getItem(k)}catch(e){return null}};
const lsGet=k=>{try{return JSON.parse(lsRaw(k)||"[]")}catch(e){return []}};
const lsSet=(k,v)=>{try{localStorage.setItem(k,v)}catch(e){}};
const save=()=>lsSet(KEY,JSON.stringify([...read]));
const saveImp=()=>lsSet(IKEY,JSON.stringify([...important]));
read=new Set(lsGet(KEY));important=new Set(lsGet(IKEY));
try{auto=localStorage.getItem(AKEY)==="1"}catch(e){}
// ---- watchlist matching: the same rule as intel.watch_regex (whole words, case-insensitive)
const reEsc=s=>s.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
function mkWatch(terms){if(!terms.length)return null;
  return new RegExp("(?<![\\p{L}\\p{N}\\p{M}_$])("+terms.slice().sort((a,b)=>b.length-a.length).map(reEsc).join("|")+")(?![\\p{L}\\p{N}\\p{M}_$])","giu")}
const entNames=i=>Object.values(i.ents||{}).flat().map(n=>Array.isArray(n)?n[0]+" "+n[1]:n);
function hitsOf(i,rx){rx=rx===undefined?wrx:rx;if(!rx)return [];
  const t=[i.title,i.summary,i.tags.join(" "),i.cves.join(" "),entNames(i).join(" | ")].join(" | ");
  const canon=new Map(WATCH.map(w=>[w.toLowerCase(),w]));
  return [...new Set([...t.matchAll(rx)].map(m=>canon.get(m[1].toLowerCase())||m[1]))]}
function entKeys(i){const out=[];for(const [cat,v] of Object.entries(i.ents||{}))for(const n of v){
  const k=cat+":"+(Array.isArray(n)?n[0]:n);ENTLBL[k]=Array.isArray(n)?(n[1]?n[0]+" · "+n[1]:n[0]):n;out.push(k)}return out}
// one card per story: articles of the same story (same cluster) from different sources are grouped
function group(items){const m=new Map();
  for(const i of items){const k=i.cl||i.url;if(!m.has(k))m.set(k,[]);m.get(k).push(i)}
  // the card shows the highest scored article of the story (the earliest one on a tie)
  return [...m.values()].map(ms=>{const p=ms.reduce((a,b)=>((b.score||0)>(a.score||0)||((b.score||0)===(a.score||0)&&b.ts<a.ts))?b:a),best=p;
    return {m:ms,p,ts:Math.max(...ms.map(i=>i.ts)),score:best.score||0,why:best.why||[],
      hits:[...new Set(ms.flatMap(i=>i._hits))],ek:[...new Set(ms.flatMap(i=>i._ek))]}})}
function prep(){wrx=mkWatch(WATCH);for(const i of DATA){i._hits=hitsOf(i);i._ek=entKeys(i);i._names=entNames(i).join(" ")}
  G=group(DATA);GBY=new Map(G.map(g=>[g.p.url,g]))}
const isRead=g=>g.m.every(i=>read.has(i.url)), isImp=g=>g.m.some(i=>important.has(i.url));
function setData(items,tags){DATA=items;TAGS=tags;known=new Set(DATA.map(i=>i.url));prep()}
const tagsOf=items=>[...new Set(items.flatMap(i=>i.tags))].sort();
const curDash=()=>DASHES.find(d=>d.id===dash);
// demo preview: users, dashboards and watchlists live in the page, filtering happens here
const demoItems=d=>{const rx=mkWatch(WATCH);return EMBEDDED.filter(i=>(!d||d.all||d.sources.includes(i.source))&&(!d||!d.watch||hitsOf(i,rx).length))};
function applyDemo(){const items=demoItems(curDash());setData(items,tagsOf(items))}
const demoUnread=d=>group(demoItems(d).map(i=>Object.assign(i,{_hits:i._hits||[],_ek:i._ek||[]}))).filter(g=>!isRead(g)).length;
// demo: the page may be opened long after it was built, so keep its times relative to "now"
if(DEMO&&DEMOSTATE&&DEMOSTATE.built){const d=Math.max(0,Math.round(Date.now()/1000-DEMOSTATE.built));
  if(d){for(const i of EMBEDDED)i.ts+=d;dataTs+=d;
    for(const k of ["last_update","next_run"])if(CFG[k])CFG[k]+=d;
    for(const l of CFG.log)l.ts+=d;
    for(const s of CFG.sources)if(s.status)for(const k of ["last_attempt","last_success"])if(s.status[k])s.status[k]+=d}}
setData(DATA,TAGS);
if(DEMO&&DEMOSTATE){USERS=DEMOSTATE.users;me=USERS[0].id;DASHES=DEMOSTATE.dashboards[String(me)];dash=DASHES[0].id;WATCH=DEMOSTATE.watch[String(me)]||[];applyDemo()}
read=new Set([...read].filter(u=>known.has(u)));
important=new Set([...important].filter(u=>known.has(u)));
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ago=ts=>{const h=(Date.now()/1000-ts)/3600;return h<1?Math.max(1,Math.round(h*60))+" min ago":h<48?Math.round(h)+" h ago":Math.round(h/24)+" d ago"};
const fmtDay=ts=>new Date(ts*1000).toLocaleString([],{weekday:"short",day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"});
const fmtFull=ts=>new Date(ts*1000).toLocaleString([],{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"});
const inMin=ts=>Math.max(1,Math.round((ts-Date.now()/1000)/60))+" min";
const EMPTY={all:"No items match.",unread:"All caught up.",read:"Nothing marked as read yet."};
// ---- server sync (only when served by server.py)
const hdrs=()=>me?{"X-User":String(me)}:{};
async function getJSON(path){const r=await fetch(path,{cache:"no-store",headers:hdrs()});if(!r.ok)throw new Error("HTTP "+r.status);return r.json()}
async function api(path,body){
  if(DEMO)throw new Error("demo preview, no server attached - nothing was changed");
  const r=await fetch(path,{method:"POST",headers:Object.assign({"Content-Type":"application/json"},hdrs()),body:JSON.stringify(body||{})});
  let d={};try{d=await r.json()}catch(e){}
  if(!r.ok)throw new Error(d.error||"HTTP "+r.status);
  return d}
function syncDrafts(){
  const ids=new Set(DASHES.map(d=>String(d.id)));
  for(const k of Object.keys(drafts))if(k!=="new"&&!ids.has(k))delete drafts[k];
  for(const d of DASHES){const k=String(d.id);if(!drafts[k]||!drafts[k].dirty)drafts[k]={name:d.name,all:d.all,watch:!!d.watch,sources:[...d.sources],dirty:false,open:drafts[k]&&drafts[k].open,filter:drafts[k]&&drafts[k].filter}}}
async function loadRemote(){
  let u;
  try{u=await getJSON("api/users")}catch(e){return}
  if(!Array.isArray(u.users)||!u.users.length)return;
  USERS=u.users;
  if(!USERS.some(x=>x.id===me)){const s=Number(lsRaw(UKEY));me=USERS.some(x=>x.id===s)?s:USERS[0].id;lsSet(UKEY,String(me))}
  try{
    const [a,b,c,w]=await Promise.all([getJSON("api/read"),getJSON("api/important"),getJSON("api/dashboards"),getJSON("api/watch")]);
    if(!Array.isArray(a.read)||!Array.isArray(b.important)||!Array.isArray(c.dashboards)||!Array.isArray(w.terms))return;
    read=new Set(a.read);important=new Set(b.important);DASHES=c.dashboards;synced=true;save();saveImp();
    if(w.terms.join("\n")!==WATCH.join("\n")){WATCH=w.terms;prep()}
  }catch(e){return}
  syncDrafts();
  if(!DASHES.some(d=>d.id===dash)){const w=Number(lsRaw(DKEY+me));dash=DASHES.some(d=>d.id===w)?w:(DASHES[0]?DASHES[0].id:null)}
  await loadConfig();
  if(loadedFor!==me+":"+dash)await loadItems()}
async function refreshDashes(){
  try{const c=await getJSON("api/dashboards");if(Array.isArray(c.dashboards)){DASHES=c.dashboards;syncDrafts();render()}}catch(e){}}
function push(urls,flag){if(synced)api("api/read",{urls,read:flag}).then(refreshDashes).catch(()=>{})}
function pushImp(urls,flag){if(synced)api("api/important",{urls,important:flag}).catch(()=>{})}
async function loadItems(){
  try{const d=await getJSON("api/items"+(dash?"?dashboard="+dash:""));if(!Array.isArray(d.items))return;
    setData(d.items,d.tags||[]);dataTs=d.updated||dataTs;loadedFor=me+":"+dash;render()}catch(e){}}
async function loadConfig(){
  try{CFG=await getJSON("api/config");editable=true;
    if(CFG.updating){wasUpdating=true;if(!poll)poll=setInterval(loadConfig,1500)}
    else{if(poll){clearInterval(poll);poll=null}
      if(wasUpdating){wasUpdating=false;msg="Update finished.";await loadItems()}}
    render()}catch(e){}}
async function selectDash(id){
  if(id===dash)return;
  dash=id;lsSet(DKEY+me,String(id));active.clear();ents.clear();
  if(DEMO){applyDemo();render();return}
  await loadItems()}
async function switchUser(id){
  me=id;lsSet(UKEY,String(id));dash=null;active.clear();ents.clear();onlyImp=false;onlyWatch=false;drafts={};watchDirty=false;
  if(DEMO){DASHES=DEMOSTATE.dashboards[String(me)];dash=DASHES[0].id;WATCH=DEMOSTATE.watch[String(me)]||[];syncDrafts();applyDemo();render();return}
  await loadRemote()}
// ---- auto-refresh
async function tick(){
  if(document.hidden||DEMO)return;
  if(synced){
    await loadRemote();
    if(!CFG.updating&&CFG.last_update&&CFG.last_update>dataTs)await loadItems();
  }else if(Date.now()-loadedAt>STATIC_RELOAD_MS)location.reload()}
function setAuto(on){
  auto=on;lsSet(AKEY,on?"1":"0");clearInterval(autoT);autoT=null;
  if(on){tick();autoT=setInterval(tick,AUTO_MS)}}
function fromHash(){const h=location.hash.slice(1);view=VIEWS[h]?h:"all"}
// ---- Config tab
function renderSched(){
  $("schedBox").hidden=!editable;if(!editable)return;
  const cur=Number(CFG.refresh_minutes)||0,sel=$("fEvery");
  const opts=EVERY.slice();if(!opts.some(o=>o[0]===cur))opts.push([cur,cur+" minutes"]);
  if(document.activeElement!==sel){sel.innerHTML=opts.map(o=>`<option value="${o[0]}">${o[1]}</option>`).join("");sel.value=String(cur)}
  $("nextRun").textContent=!cur?"Scheduled updates are off.":CFG.updating?"Updating now...":!CFG.next_run?"":CFG.next_run*1000<=Date.now()?"Next update: due now":"Next update in "+inMin(CFG.next_run)}
function dcard(id,d,names){
  const off=new Set(CFG.sources.filter(s=>!s.enabled).map(s=>s.name));
  const all=names.concat(d.sources.filter(s=>!names.includes(s)));
  const sources=all.map(s=>{const gone=!names.includes(s);
    return `<label class="${gone||off.has(s)?"off":""}"><input type="checkbox" data-f="src" data-s="${esc(s)}" ${d.all||d.sources.includes(s)?"checked":""} ${d.all?"disabled":""}> ${esc(s)}${gone?" (not configured)":off.has(s)?" (disabled)":""}</label>`}).join("");
  return `<div class="dcard ${d.dirty?"dirty":""}" data-id="${esc(id)}">
    <div class="row"><input data-f="name" value="${esc(d.name)}" maxlength="40" placeholder="Dashboard name" aria-label="Dashboard name"></div>
    <label class="chk"><input type="checkbox" data-f="all" ${d.all?"checked":""}> All sources (including ones added later)</label>
    <label class="chk"><input type="checkbox" data-f="watch" ${d.watch?"checked":""}> 👁 Only news matching my watchlist</label>
    <details class="dd ${d.all?"dis":""}" ${d.open?"open":""}><summary>${d.all?"All sources":d.sources.length+" of "+all.length+" sources selected"}</summary>
      <div class="ddb"><div class="row"><input type="search" data-f="filter" value="${esc(d.filter||"")}" placeholder="Filter sources..." aria-label="Filter sources" ${d.all?"disabled":""}>
      <button class="rd" data-da="pickall" ${d.all?"disabled":""}>Select shown</button><button class="rd" data-da="pickclear" ${d.all?"disabled":""}>Clear shown</button></div>
      <div class="srcs">${sources}</div></div></details>
    <div class="row"><button class="rd pri" data-da="save">${id==="new"?"Create":"Save"}</button>
    ${id==="new"?`<button class="rd" data-da="cancel">Cancel</button>`:`<button class="rd" data-da="delete">Delete</button>`}</div></div>`}
function renderAccounts(force){
  const on=editable&&(synced||DEMO)&&USERS.length>0;
  $("accBox").hidden=!on;$("dashBox").hidden=!on;$("watchBox").hidden=!on;if(!on)return;
  const mineW=USERS.find(u=>u.id===me);$("watchOwner").textContent=mineW?mineW.name:"";
  const ta=$("fWatch");if(document.activeElement!==ta&&!watchDirty)ta.value=WATCH.join(", ");
  $("watchInfo").textContent=WATCH.length?WATCH.length+" term"+(WATCH.length>1?"s":"")+" · "+G.filter(g=>g.hits.length).length+" matching stories in this dashboard":"Empty";
  $("fWatchDash").hidden=!WATCH.length||DASHES.some(d=>d.watch);
  // never rebuild while somebody is typing in a text field of these boxes (checkboxes and buttons are fine)
  const ae=document.activeElement;
  if(!force&&ae&&ae.matches("#accBox input:not([type=checkbox]),#dashBox input:not([type=checkbox])"))return;
  $("userList").innerHTML=USERS.map(u=>`<div class="urow"><span class="nm">${esc(u.name)}${u.id===me?` <span class="tag">you</span>`:""}</span>
    <button class="rd" data-ua="rename" data-id="${u.id}">Rename</button>${USERS.length>1?`<button class="rd" data-ua="delete" data-id="${u.id}">Delete</button>`:""}</div>`).join("");
  const mine=USERS.find(u=>u.id===me);$("dashOwner").textContent=mine?mine.name:"";
  const names=CFG.sources.map(s=>s.name);
  $("dashEditor").innerHTML=Object.keys(drafts).map(id=>dcard(id,drafts[id],names)).join("");
  $("dashEditor").querySelectorAll(".dcard").forEach(applyFilter)}
function renderConfig(){
  $("cfgInfo").textContent="Last update: "+(CFG.last_update?ago(CFG.last_update):"never")+(CFG.updating?" · updating...":"");
  $("upd").hidden=!editable;$("upd").disabled=!!CFG.updating;$("addBox").hidden=!editable;
  const note=editable?msg:"Read-only view: status as of the last build. Users, dashboards, the watchlist, adding sources and the refresh schedule need the self-hosted server (see README).";
  $("cfgMsg").hidden=!note;$("cfgMsg").textContent=note;
  renderSched();renderAccounts();
  $("cfgTable").innerHTML=CFG.sources.length?CFG.sources.map(s=>{
    const x=s.status,c=!s.enabled?"off":!x?"":x.ok?"ok":"bad",l=!s.enabled?"disabled":!x?"never fetched":x.ok?"OK":"FAILED",nm=esc(s.name);
    return `<div class="src ${c}"><div class="srch"><b>${nm}</b><span class="tag">${esc(s.type)}</span><span class="tag ${c==="bad"?"kev":""}">${l}</span>
      ${editable?`<span class="acts"><button class="rd" data-a="refresh" data-n="${nm}">Refresh</button>
      <button class="rd" data-a="toggle" data-n="${nm}" data-e="${s.enabled?0:1}">${s.enabled?"Disable":"Enable"}</button>
      ${s.origin==="local"?`<button class="rd" data-a="remove" data-n="${nm}">Remove</button>`:""}</span>`:""}</div>
      <div class="meta">${esc(s.url)}</div>
      <div class="meta">${x?`Last attempt ${ago(x.last_attempt)} · last success ${x.last_success?ago(x.last_success):"never"} · ${x.fetched} entries, ${x.new} new`:"No fetch yet"}</div>
      ${x&&!x.ok?`<div class="err">${esc(x.error)}</div>`:""}</div>`}).join(""):`<div class="empty">No sources configured.</div>`;
  const L=CFG.log.filter(l=>!errOnly||l.level==="error");
  $("cfgLog").innerHTML=L.length?L.map(l=>`<div class="logrow ${l.level}"><span class="lt">${new Date(l.ts*1000).toLocaleString()}</span>
    <span class="tag ${l.level==="error"?"kev":""}">${l.level==="error"?"FAILED":l.level==="ok"?"OK":"INFO"}</span> <b>${esc(l.source)}</b> ${esc(l.message)}</div>`).join(""):`<div class="empty">No log entries.</div>`;
}
// ---- main render
const TOP_N=10;
function entChip(k,on){const cat=k.split(":")[0];return `<button class="ent ${cat} ${on?"on":""}" data-e="${esc(k)}" title="${cat==="technique"?"MITRE ATT&CK technique":cat==="actor"?"Threat actor":cat==="malware"?"Malware / tool":"Vendor / product"} - click to filter">${esc(ENTLBL[k]||k.split(":").slice(1).join(":"))}</button>`}
function hl(t){if(!wrx||!t)return esc(t||"");let out="",last=0;
  t.replace(wrx,(m,g1,off)=>{out+=esc(t.slice(last,off))+"<mark>"+esc(m)+"</mark>";last=off+m.length;return m});
  return out+esc(t.slice(last))}
function storyCard(g){
  const p=g.p,r=isRead(g),s=isImp(g),w=g.hits.length>0,others=g.m.filter(i=>i!==p).sort((a,b)=>a.ts-b.ts);
  const lvl=g.score>=60?"hi":g.score>=30?"md":"lo";
  const tags=[...new Set(g.m.flatMap(i=>i.tags))],cves=[...new Set(g.m.flatMap(i=>i.cves))],kev=new Set(g.m.flatMap(i=>i.kev));
  const ek=g.ek.slice().sort((a,b)=>["actor","malware","technique","vendor"].indexOf(a.split(":")[0])-["actor","malware","technique","vendor"].indexOf(b.split(":")[0]));
  return `<div class="card ${r?"read":""} ${s?"imp":""} ${w?"watch":""}">
    <div class="card-top"><a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${hl(p.title)}</a>
    <span class="ctr">${g.score?`<span class="score ${lvl}" title="Importance ${g.score}/100: ${esc(g.why.join(", "))}">${g.score}</span>`:""}
    <button class="star ${s?"on":""}" data-s="${esc(p.url)}" aria-pressed="${s}" title="${s?"Remove Important flag":"Flag as Important"}">${s?"★":"☆"}</button></span></div>
    <div class="meta">${esc(p.source)} · ${fmtDay(p.ts)} · ${ago(p.ts)}${others.length?` · <b>${g.m.length} sources</b>`:""}</div>
    ${p.summary?`<div class="sum">${hl(p.summary)}</div>`:""}
    ${others.length?`<div class="also">Also covered by: ${others.map(o=>`<a href="${esc(o.url)}" target="_blank" rel="noopener noreferrer" title="${esc(o.title)}">${esc(o.source)}</a>`).join(" · ")}</div>`:""}
    ${ek.length?`<div class="ents">${ek.map(k=>entChip(k,ents.has(k))).join("")}</div>`:""}
    <div class="foot"><div>${g.hits.map(h=>`<span class="tag wt" title="Matches your watchlist">👁 ${esc(h)}</span>`).join("")}${tags.map(t=>`<span class="tag ${t==="KEV"?"kev":""}">${esc(t)}</span>`).join("")}
    ${cves.slice(0,5).map(c=>`<span class="tag ${kev.has(c)?"kev":""}">${esc(c)}</span>`).join("")}</div>
    <button class="rd" data-g="${esc(p.url)}">${r?"Mark as unread":"Mark as read"}</button></div></div>`}
function renderTrend(){
  const since=Date.now()/1000-7*86400,c=new Map();
  for(const g of G)if(g.ts>=since)for(const k of g.ek)if(!k.startsWith("vendor:"))c.set(k,(c.get(k)||0)+1);
  const top=[...c.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])).slice(0,10);
  $("trend").innerHTML=top.length?`<span>Trending (7 days):</span>`+top.map(([k,n])=>entChip(k,ents.has(k)).replace("</button>",` ${n}</button>`)).join(""):"";
  $("trend").hidden=!top.length}
function renderEntPanel(){
  const el=$("entPanel");if(ents.size!==1){el.hidden=true;return}
  const k=[...ents][0],gs=G.filter(g=>g.ek.includes(k)),days=30,now=Date.now()/1000,bins=new Array(days).fill(0);
  for(const g of gs){const d=Math.floor((now-g.ts)/86400);if(d>=0&&d<days)bins[days-1-d]++}
  const mx=Math.max(1,...bins),first=gs.length?Math.min(...gs.map(g=>g.p.ts)):null,last=gs.length?Math.max(...gs.map(g=>g.ts)):null;
  el.hidden=false;
  el.innerHTML=`<div class="hd">${entChip(k,true)}<b>${gs.length} stor${gs.length===1?"y":"ies"}</b>
    <span class="meta">${first?"first seen "+ago(first)+" · last "+ago(last):""}</span><button class="rd" data-e="${esc(k)}">Clear filter</button></div>
    <div class="tl" title="Stories per day, last ${days} days">${bins.map((b,n)=>`<i style="height:${b?Math.max(8,Math.round(b/mx*100)):0}%" title="${b} on ${new Date((now-(days-1-n)*86400)*1000).toLocaleDateString()}"></i>`).join("")}</div>
    <div class="tlx"><span>${days} days ago</span><span>today</span></div>`}
function render(){
  const cfg=view==="config";
  const nRead=G.filter(isRead).length,nImp=G.filter(isImp).length,nW=G.filter(g=>g.hits.length).length;
  const n={all:G.length,read:nRead,unread:G.length-nRead};
  const now=Date.now()/1000;
  let f=G.filter(g=>(view==="all"||(view==="read")===isRead(g))&&
    (!onlyImp||isImp(g))&&(!onlyWatch||g.hits.length)&&
    (!active.size||[...active].every(t=>g.m.some(i=>i.tags.includes(t))))&&
    (!ents.size||[...ents].every(k=>g.ek.includes(k)))&&
    (!q||g.m.some(i=>(i.title+" "+i.source+" "+i.summary+" "+i.cves.join(" ")+" "+i._names).toLowerCase().includes(q))));
  if(topDay)f=f.filter(g=>g.ts>=now-86400).sort((a,b)=>b.score-a.score||b.ts-a.ts).slice(0,TOP_N);
  else if(sortBy==="score")f=f.slice().sort((a,b)=>b.score-a.score||b.ts-a.ts);
  shown=cfg?[]:f;
  const bulkN=cfg?0:view==="read"?f.length:f.filter(g=>!isRead(g)).length;
  const failed=CFG.sources.filter(s=>s.enabled&&s.status&&!s.status.ok).length;
  $("updated").textContent=fmtFull(dataTs);
  const multi=(synced||DEMO)&&USERS.length>1,sel=$("userSel");
  sel.hidden=!multi;
  if(multi&&document.activeElement!==sel)sel.innerHTML=USERS.map(u=>`<option value="${u.id}" ${u.id===me?"selected":""}>👤 ${esc(u.name)}</option>`).join("");
  const bar=(synced||DEMO)&&DASHES.length>1&&!cfg;
  $("dashbar").hidden=!bar;
  if(bar)$("dashbar").innerHTML=DASHES.map(d=>`<button class="dash ${d.id===dash?"on":""}" data-d="${d.id}" aria-pressed="${d.id===dash}">${d.watch?"👁 ":""}${esc(d.name)}<span class="cnt">${d.id===dash?n.unread:DEMO?demoUnread(d):(d.unread||0)}</span></button>`).join("");
  $("tabs").innerHTML=Object.keys(VIEWS).map(v=>`<button class="tab ${v===view?"on":""}" data-v="${v}">${VIEWS[v]}${v==="config"?(failed?" ⚠ "+failed:""):" ("+n[v]+")"}</button>`).join("")+
    (bulkN?`<button class="rd" id="bulk">${view==="read"?"Mark all as unread":"Mark all as read"} (${bulkN})</button>`:"");
  for(const id of ["qrow","chips","list","trend"])$(id).hidden=cfg;
  $("cfg").hidden=!cfg;
  if(cfg){$("entPanel").hidden=true;$("count").textContent=CFG.sources.length+" sources";renderConfig();return}
  $("sort").value=sortBy;$("sort").disabled=topDay;
  $("chips").innerHTML=`<button class="chip imp ${onlyImp?"on":""}" data-imp="1" aria-pressed="${onlyImp}">★ Important (${nImp})</button>`+
    (WATCH.length?`<button class="chip wt ${onlyWatch?"on":""}" data-watch="1" aria-pressed="${onlyWatch}" title="News matching your watchlist">👁 Watched (${nW})</button>`:"")+
    `<button class="chip top ${topDay?"on":""}" data-top="1" aria-pressed="${topDay}" title="The ${TOP_N} highest scored stories of the last 24 hours">🔥 Top 24h</button>`+
    [...ents].map(k=>`<button class="chip on ef" data-e="${esc(k)}" title="Remove filter">✕ ${esc(ENTLBL[k]||k)}</button>`).join("")+
    TAGS.map(t=>`<button class="chip ${active.has(t)?"on":""}" data-t="${esc(t)}">${esc(t)}</button>`).join("");
  renderTrend();renderEntPanel();
  const d=curDash(),watchEmpty=d&&d.watch&&!WATCH.length;
  $("count").textContent=f.length+" stories";
  $("list").innerHTML=f.length?f.map(storyCard).join(""):
    `<div class="empty">${watchEmpty?"Your watchlist is empty. Add keywords in Config → Watchlist.":onlyImp?"No important items match. Click ☆ on a card to flag it.":onlyWatch?"Nothing matches your watchlist here.":topDay?"No stories in the last 24 hours.":EMPTY[view]}</div>`;
}
// ---- events
function toggleEnt(k){ents.has(k)?ents.delete(k):ents.add(k);render();if(ents.has(k))window.scrollTo({top:0,behavior:"smooth"})}
$("chips").onclick=e=>{const b=e.target.closest("button");if(!b)return;
  if(b.dataset.imp)onlyImp=!onlyImp;
  else if(b.dataset.watch)onlyWatch=!onlyWatch;
  else if(b.dataset.top)topDay=!topDay;
  else if(b.dataset.e){toggleEnt(b.dataset.e);return}
  else if(b.dataset.t){const t=b.dataset.t;active.has(t)?active.delete(t):active.add(t)}
  else return;
  render()};
for(const id of ["trend","entPanel"])$(id).onclick=e=>{const b=e.target.closest("[data-e]");if(b)toggleEnt(b.dataset.e)};
$("sort").onchange=e=>{sortBy=e.target.value==="score"?"score":"new";lsSet(SKEY,sortBy);render()};
$("tabs").onclick=e=>{
  if(e.target.id==="bulk"){const mark=view!=="read";
    const urls=shown.flatMap(g=>g.m.map(i=>i.url));
    urls.forEach(u=>mark?read.add(u):read.delete(u));save();push(urls,mark);render();return}
  const v=e.target.dataset.v;if(!v)return;
  view=v;try{history.replaceState(null,"","#"+v)}catch(_){}render();if(v==="config")loadConfig()};
$("list").onclick=e=>{
  const en=e.target.closest(".ent");if(en){toggleEnt(en.dataset.e);return}
  const st=e.target.closest(".star");
  if(st){const g=GBY.get(st.dataset.s);if(!g)return;const flag=!isImp(g);
    const urls=flag?[g.p.url]:g.m.map(i=>i.url).filter(u=>important.has(u));
    urls.forEach(u=>flag?important.add(u):important.delete(u));saveImp();pushImp(urls,flag);render();return}
  const b=e.target.closest(".rd");if(!b)return;
  const g=GBY.get(b.dataset.g);if(!g)return;
  const flag=!isRead(g),urls=g.m.map(i=>i.url);urls.forEach(u=>flag?read.add(u):read.delete(u));save();push(urls,flag);render()};
$("dashbar").onclick=e=>{const b=e.target.closest("[data-d]");if(b)selectDash(Number(b.dataset.d))};
$("userSel").onchange=e=>switchUser(Number(e.target.value));
$("q").oninput=e=>{q=e.target.value.toLowerCase();render()};
$("auto").onchange=e=>setAuto(e.target.checked);
$("fType").onchange=e=>{$("xSitemap").hidden=e.target.value!=="sitemap";$("xScrape").hidden=e.target.value!=="scrape"};
$("errOnly").onchange=e=>{errOnly=e.target.checked;renderConfig()};
$("fEvery").onchange=async e=>{
  try{const d=await api("api/settings",{refresh_minutes:Number(e.target.value)});
    msg=d.refresh_minutes?"Refresh interval saved: every "+d.refresh_minutes+" min.":"Scheduled updates turned off.";
    e.target.blur();await loadConfig()}
  catch(err){msg="Error: "+err.message;e.target.blur();render()}};
// users
$("accBox").onclick=async e=>{
  const b=e.target.closest("button");if(!b)return;
  try{
    if(b.id==="fUserAdd"){const name=$("fUser").value.trim();const d=await api("api/users",{name});$("fUser").value="";
      msg=`Added user "${name}". Pick them from the 👤 menu at the top.`;await loadRemote()}
    else if(b.dataset.ua==="rename"){const id=Number(b.dataset.id),cur=(USERS.find(u=>u.id===id)||{}).name||"";
      const name=prompt("New name",cur);if(name===null)return;await api("api/users/rename",{id,name});msg="User renamed.";await loadRemote()}
    else if(b.dataset.ua==="delete"){const id=Number(b.dataset.id),u=USERS.find(x=>x.id===id);
      if(!confirm(`Delete user "${u?u.name:id}" with all their dashboards and flags?`))return;
      await api("api/users/delete",{id});msg="User deleted.";if(id===me){me=null;dash=null;drafts={}}await loadRemote()}
    else return;
  }catch(err){msg="Error: "+err.message;render()}};
// watchlist
$("fWatch").oninput=()=>{watchDirty=true};
$("watchBox").onclick=async e=>{
  const b=e.target.closest("button");if(!b)return;
  try{
    if(b.id==="fWatchSave"){const r=await api("api/watch",{terms:$("fWatch").value});
      WATCH=r.terms;watchDirty=false;$("fWatch").value=WATCH.join(", ");prep();
      msg=WATCH.length?`Watchlist saved: ${WATCH.length} term${WATCH.length>1?"s":""}.`:"Watchlist cleared.";
      const d=curDash();if(d&&d.watch)await loadItems();await refreshDashes();render()}
    else if(b.id==="fWatchDash"){const r=await api("api/dashboards",{name:"Watched",all:true,watch:true,sources:[]});
      msg='Dashboard "Watched" created.';await refreshDashes();await selectDash(r.id);renderAccounts(true);render()}
  }catch(err){msg="Error: "+err.message;render()}};
// dashboards (drafts survive re-renders; nothing is sent until Save)
const card=el=>el.closest(".dcard");
function applyFilter(c){const d=drafts[c.dataset.id],q=(d.filter||"").toLowerCase();
  c.querySelectorAll(".srcs label").forEach(l=>{l.hidden=!!q&&!l.textContent.toLowerCase().includes(q)})}
function updCount(c){const d=drafts[c.dataset.id],n=c.querySelectorAll(".srcs input").length;
  c.querySelector(".dd summary").textContent=d.all?"All sources":d.sources.length+" of "+n+" sources selected"}
$("dashBox").addEventListener("input",e=>{
  const c=card(e.target);if(!c)return;const f=e.target.dataset.f,d=drafts[c.dataset.id];
  if(f==="filter"){d.filter=e.target.value;applyFilter(c);return}
  if(f!=="name")return;
  d.name=e.target.value;d.dirty=true;c.classList.add("dirty")});
$("dashBox").addEventListener("toggle",e=>{const c=card(e.target);if(c&&e.target.classList.contains("dd"))drafts[c.dataset.id].open=e.target.open},true);
$("dashBox").addEventListener("change",e=>{
  const c=card(e.target),f=e.target.dataset.f;if(!c||!f)return;
  const d=drafts[c.dataset.id];d.dirty=true;
  if(f==="all"){d.all=e.target.checked;renderAccounts(true)}
  else if(f==="watch"){d.watch=e.target.checked;c.classList.add("dirty")}
  else if(f==="src"){const s=e.target.dataset.s,i=d.sources.indexOf(s);
    if(e.target.checked&&i<0)d.sources.push(s);else if(!e.target.checked&&i>=0)d.sources.splice(i,1);c.classList.add("dirty");updCount(c)}});
$("dashBox").onclick=async e=>{
  const b=e.target.closest("button");if(!b)return;
  if(b.id==="fDashNew"){drafts["new"]={name:"",all:false,watch:false,sources:[],dirty:true};renderAccounts(true);return}
  const c=card(b);if(!c)return;
  const id=c.dataset.id,d=drafts[id],act=b.dataset.da;
  try{
    if(act==="cancel"){delete drafts["new"];renderAccounts(true);return}
    if(act==="pickall"||act==="pickclear"){
      c.querySelectorAll(".srcs label:not([hidden]) input").forEach(i=>{const s=i.dataset.s,k=d.sources.indexOf(s);i.checked=act==="pickall";
        if(act==="pickall"&&k<0)d.sources.push(s);else if(act==="pickclear"&&k>=0)d.sources.splice(k,1)});
      d.dirty=true;c.classList.add("dirty");updCount(c);return}
    if(act==="save"){
      const body={name:d.name,all:d.all,watch:!!d.watch,sources:d.all?[]:d.sources};
      if(id==="new"){const r=await api("api/dashboards",body);delete drafts["new"];msg=`Dashboard "${d.name.trim()}" created.`;
        await refreshDashes();await selectDash(r.id)}
      else{await api("api/dashboards/update",Object.assign({id:Number(id)},body));d.dirty=false;msg="Dashboard saved.";
        await refreshDashes();if(Number(id)===dash)await loadItems()}
      renderAccounts(true);render()}
    else if(act==="delete"){
      if(!confirm(`Delete dashboard "${d.name}"?`))return;
      await api("api/dashboards/delete",{id:Number(id)});msg="Dashboard deleted.";delete drafts[id];
      if(Number(id)===dash){dash=null}await refreshDashes();
      if(dash===null){dash=DASHES[0]?DASHES[0].id:null;lsSet(DKEY+me,String(dash));await loadItems()}
      renderAccounts(true);render()}
  }catch(err){msg="Error: "+err.message;render()}};
$("cfg").onclick=async e=>{
  const b=e.target.closest("button");if(!b)return;
  const a=b.dataset.a,n=b.dataset.n,v=id=>$(id).value.trim();
  try{
    if(b.id==="upd"){await api("api/update");wasUpdating=true}
    else if(b.id==="fAdd"){
      const p={url:v("fUrl"),name:v("fName"),type:v("fType")};
      if(p.type==="sitemap")p.url_contains=v("fContains");
      if(p.type==="scrape"){p.item=v("fItem");p.title=v("fTitle");p.link=v("fLink")}
      const d=await api("api/sources",p);wasUpdating=!!d.updating;
      ["fUrl","fName","fContains","fItem","fTitle","fLink"].forEach(id=>$(id).value="");
      msg=`Added "${d.name}" (${d.type}). Fetching...`;await loadConfig();return}
    else if(a==="refresh"){await api("api/update",{source:n});wasUpdating=true}
    else if(a==="toggle"){const on=b.dataset.e==="1";await api("api/sources/toggle",{name:n,enabled:on});wasUpdating=on}
    else if(a==="remove"){if(!confirm("Remove source "+n+"?"))return;await api("api/sources/remove",{name:n})}
    else return;
    msg="";await loadConfig();
  }catch(err){msg="Error: "+err.message;render()}
};
window.addEventListener("hashchange",()=>{fromHash();render()});
document.addEventListener("visibilitychange",()=>{if(!document.hidden){auto?tick():loadRemote()}});
$("auto").checked=auto;
syncDrafts();fromHash();$("sort").value=sortBy;render();loadRemote();
if(auto)autoT=setInterval(tick,AUTO_MS);
</script></body></html>
"""


def main():
    ap = argparse.ArgumentParser(description="Cyber news dashboard")
    ap.add_argument("--sample", action="store_true", help="render offline preview with fake data")
    sub = ap.add_subparsers(dest="cmd")
    add = sub.add_parser("add", help="discover a feed and append it to feeds.yml")
    add.add_argument("url")
    add.add_argument("-n", "--name")
    args = ap.parse_args()
    if args.cmd == "add":
        sys.exit(add_source(args.url, args.name))
    sample() if args.sample else run_update()


if __name__ == "__main__":
    main()
