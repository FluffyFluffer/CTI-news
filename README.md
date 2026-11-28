# Cyber News Dashboard

A self-hosted aggregator for cybersecurity news. It collects articles from RSS feeds, sitemaps and plain HTML pages, ranks them by importance, groups duplicate stories and highlights the threat actors, malware and topics you follow.

**[Live demo](https://fluffyfluffer.github.io/CTI-news/)** with sample data: switch users, dashboards and filters, click entities. Changes are not saved in the demo.

![example](example.png)

## Features

- **Any source:** RSS/Atom (with auto-discovery), sitemaps or CSS-selector scraping, all configured in `feeds.yml` or from the UI.
- **Importance score (0-100):** CISA KEV, EPSS, CVSS (NVD), zero-day wording, named threat actors and how many outlets cover the story. Sort by score or show the top 10 of the last 24 hours.
- **One card per story:** the same news from several outlets is grouped, with links to every source.
- **Entities:** threat actors (with aliases), malware, vendors and MITRE ATT&CK techniques, from an editable `entities.yml`. Click one to filter and see its 30-day timeline.
- **Watchlist:** your keywords (`Lazarus, Scattered Spider, php2shell`) are highlighted everywhere and can get their own dashboard. No notifications.
- **Users and dashboards:** profiles with their own source selections, read and Important (★) flags, synced across devices.
- **Config tab:** per-source status, error messages and fetch log; add sources and set the refresh interval from the browser.

## Quick start

Requires Python 3.9+.

```bash
git clone https://github.com/FluffyFluffer/CTI-news.git
cd CTI-news
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python cyber_dashboard.py      # fetch news and build public/index.html
python server.py               # http://localhost:8080
```

`python cyber_dashboard.py --sample` renders a preview with fake data, no network needed.

## Adding sources

Add them in the **Config** tab, or in `feeds.yml`:

```yaml
- name: Example Blog
  type: rss                    # rss | auto | sitemap | scrape
  url: https://example.com/feed

- name: Plain HTML news page
  type: scrape
  url: https://example.com/news
  item: "article.post"         # CSS selectors
  title: "h2 a"
  link: "h2 a"
```

`auto` finds the feed from a site URL; `sitemap` accepts `url_contains` to pick article pages. Every source accepts `limit` and `enabled: false`.

## How the score works

| Signal | Points |
|--------|--------|
| CVE in CISA KEV | +40 |
| EPSS (probability of exploitation) | up to +30 |
| CVSS ≥ 9.0 / ≥ 7.0 | +15 / +8 |
| "zero-day", "exploited in the wild" | +15 |
| threat actor named, ransomware | +5 each |
| each extra outlet covering the story (max 3) | +7 |

EPSS comes from FIRST.org and CVSS from NVD, cached in `news.db`. Without an NVD API key a run looks up 8 new CVEs; set `NVD_API_KEY` for 40, or `CVE_ENRICH=0` to skip lookups.

## Deployment

**Raspberry Pi / any Debian box (private, synced):**

```bash
sudo apt install -y python3-venv git
git clone https://github.com/FluffyFluffer/CTI-news.git && cd CTI-news
bash deploy/install.sh         # systemd service on port 8080, refreshes news by itself
```

To reach it from your phone, install [Tailscale](https://tailscale.com/) on both devices and open `http://<pi-name>:8080`.

**Live demo on GitHub Pages:** set **Settings → Pages → Source: GitHub Actions**. On every push to `main`, `.github/workflows/update.yml` publishes the sample-data preview (`--sample`); it fetches nothing from news sites.

## Security

The server has **no authentication**: keep it on your LAN or tailnet, never port-forward it or expose it with Tailscale Funnel. User profiles only separate views. Built in: SSRF guard for UI-added sources, Host header check against DNS rebinding (extra names via `ALLOWED_HOSTS`), JSON-only writes.

## Project layout

```
cyber_dashboard.py   collect, store, render (also the CLI)
intel.py             entities, CVE scores, importance score, story grouping, watchlist
profiles.py          users, dashboards, watchlists
server.py            web server, API, scheduler (stdlib only)
feeds.yml            sources        entities.yml   names to recognise
```

---

Headlines belong to their publishers; the dashboard stores short excerpts and links to the originals. This product uses data from the NVD API but is not endorsed or certified by the NVD.
