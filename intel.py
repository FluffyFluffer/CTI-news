"""Enrichment beyond keyword tags.

* Entities: threat actors, malware, vendors and MITRE ATT&CK techniques found in the text,
  using the editable dictionary in entities.yml.
* CVE scores: EPSS (FIRST.org) and CVSS base score (NVD), cached in the cve_info table.
* Importance score 0-100 per item, with a human-readable breakdown.
* Story clustering: the same story from several outlets becomes one group (items.cluster).
* Watchlists: whole-word, case-insensitive keyword matching.

Nothing here sends notifications or contacts anything except the EPSS and NVD APIs.
"""
import math
import os
import re
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

ENTITIES_FILE = Path(__file__).resolve().parent / "entities.yml"
CATEGORIES = (("actor", "apt"), ("malware", "malware"), ("vendor", "vendors"))
TECH_ID_RE = re.compile(r"(?<![\w.])T1\d{3}(?:\.\d{3})?(?![\w.])")

EPSS_URL = "https://api.first.org/data/v1/epss?cve="
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
EPSS_MAX_AGE = 24 * 3600          # EPSS is recalculated daily
CVSS_RETRY = 24 * 3600            # brand new CVEs often have no CVSS yet
NVD_DELAY = 6.5                   # NVD allows 5 requests / 30 s without an API key
NVD_DELAY_KEY = 0.7
NVD_PER_RUN = 8
NVD_PER_RUN_KEY = 40

ZERO_DAY_RE = re.compile(r"zero[- ]day|\b0[- ]day|actively exploited|exploited in the wild|in-the-wild|"
                         r"under (?:active )?exploitation|mass[- ]exploit", re.I)

CLUSTER_WINDOW = 3 * 86400        # stories more than 3 days apart are never merged
CLUSTER_THRESHOLD = 0.42          # cosine similarity of TF-IDF vectors (title counted twice)
CLUSTER_RECOMPUTE_DAYS = 10       # each update re-clusters the items of the last N days
STOP = set("""a an the and or of to in on for with by from at as is are was were be been being it its this that these
those new over after into via how why what who whom your you we our their they them has have had not but about more
than up out says said say report reports reported warns warn amid could would will can may might just also now still
first second one two three week weeks day days year years today latest update updates use used using against
million billion top data""".split())

WATCH_MAX_TERMS = 100
WATCH_MAX_LEN = 60


# ---------- entities ----------

_ENT = {"key": None, "data": None}


def _alternation(names):
    return "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))


def load_entities(path=None):
    """Compiled matchers from entities.yml, reloaded when the file changes. Bad entries are skipped."""
    path = Path(path or ENTITIES_FILE)
    try:
        key = (str(path), path.stat().st_mtime_ns)
    except OSError:
        key = (str(path), None)
    if _ENT["key"] == key and _ENT["data"] is not None:
        return _ENT["data"]
    raw = {}
    if key[1] is not None:
        try:
            import yaml
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            if not isinstance(raw, dict):
                raise ValueError("top level must be a mapping")
        except Exception as e:
            print(f"[!] {path.name}: {e} - entity extraction disabled")
            raw = {}
    data = {}
    for cat, section in CATEGORIES:
        lookup = {}
        block = raw.get(section) or {}
        for canon, aliases in (block.items() if isinstance(block, dict) else []):
            canon = str(canon).strip()
            names = [canon] + [str(a).strip() for a in (aliases or []) if str(a).strip()]
            for n in names:
                if len(n) >= 2:
                    lookup.setdefault(n.lower(), canon)
        rx = re.compile(r"(?<![\w$])(" + _alternation(lookup) + r")(?![\w$])", re.I) if lookup else None
        data[cat] = (rx, lookup)
    techs = {}
    block = raw.get("techniques") or {}
    for tid, spec in (block.items() if isinstance(block, dict) else []):
        tid = str(tid).strip().upper()
        spec = spec if isinstance(spec, dict) else {"name": spec}
        rxs = []
        for kw in spec.get("keywords") or []:
            try:
                re.compile(str(kw))
                rxs.append(str(kw))
            except re.error as e:
                print(f"[!] entities.yml: bad keyword for {tid}: {kw} ({e})")
        rx = re.compile(r"(?<!\w)(?:" + "|".join(rxs) + r")(?!\w)", re.I) if rxs else None
        techs[tid] = (str(spec.get("name") or tid), rx)
    data["technique"] = techs
    _ENT.update(key=key, data=data)
    return data


def extract_entities(text, ents=None):
    """{"actor": [...], "malware": [...], "vendor": [...], "technique": [[id, name], ...]} (only non-empty keys)."""
    ents = ents or load_entities()
    out = {}
    for cat, _ in CATEGORIES:
        rx, lookup = ents[cat]
        if rx:
            found = []
            for m in rx.finditer(text):
                canon = lookup[m.group(1).lower()]
                if canon not in found:
                    found.append(canon)
            if found:
                out[cat] = found
    techs = ents["technique"]
    found = {}
    for m in TECH_ID_RE.finditer(text):
        tid = m.group(0).upper()
        name = techs.get(tid, techs.get(tid.split(".")[0], ("", None)))[0]
        found.setdefault(tid, name)
    for tid, (name, rx) in techs.items():
        if rx and rx.search(text):
            found.setdefault(tid, name)
    if found:
        out["technique"] = [[t, n] for t, n in sorted(found.items())]
    return out


# ---------- CVE scores (EPSS + CVSS) ----------

def ensure_schema(con):
    con.execute("""CREATE TABLE IF NOT EXISTS cve_info(
        cve TEXT PRIMARY KEY, epss REAL, percentile REAL, epss_ts INTEGER, cvss REAL, cvss_ts INTEGER)""")
    cols = {r[1] for r in con.execute("PRAGMA table_info(items)")}
    if "cluster" not in cols:
        con.execute("ALTER TABLE items ADD COLUMN cluster TEXT")
        update_clusters(con, days=None)
    con.commit()


def cve_scores(con):
    return {c: (e, v) for c, e, v in con.execute("SELECT cve, epss, cvss FROM cve_info")}


def _cvss_from_nvd(doc):
    vulns = doc.get("vulnerabilities") or []
    if not vulns:
        return None
    metrics = vulns[0].get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        rows = sorted(rows, key=lambda r: r.get("type") != "Primary")  # NVD's own score first
        for r in rows:
            score = (r.get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def enrich_cves(con, http_get, cves, sleep=time.sleep):
    """Refresh EPSS for every CVE (batched, once a day) and fetch CVSS from NVD for a few CVEs per run.
    `cves` should be ordered newest first. Returns (summary, errors)."""
    now = int(time.time())
    cves = list(dict.fromkeys(c.upper() for c in cves))
    known = {c: (ets, cts, cv) for c, ets, cts, cv in con.execute("SELECT cve, epss_ts, cvss_ts, cvss FROM cve_info")}
    for c in cves:
        if c not in known:
            con.execute("INSERT OR IGNORE INTO cve_info(cve) VALUES (?)", (c,))
            known[c] = (None, None, None)
    errors, epss_n, cvss_n = [], 0, 0

    stale = [c for c in cves if not known[c][0] or now - known[c][0] > EPSS_MAX_AGE]
    for i in range(0, len(stale), 80):
        batch = stale[i:i + 80]
        try:
            rows = http_get(EPSS_URL + ",".join(batch)).json().get("data") or []
        except Exception as e:
            errors.append(f"EPSS: {type(e).__name__}: {e}")
            break
        got = {}
        for r in rows:
            try:
                got[str(r["cve"]).upper()] = (float(r["epss"]), float(r.get("percentile") or 0))
            except (KeyError, TypeError, ValueError):
                continue
        for c in batch:  # CVEs without an EPSS score yet are marked as checked too
            e, p = got.get(c, (None, None))
            con.execute("UPDATE cve_info SET epss = ?, percentile = ?, epss_ts = ? WHERE cve = ?", (e, p, now, c))
        epss_n += len(got)

    key = os.environ.get("NVD_API_KEY", "").strip()
    limit, delay = (NVD_PER_RUN_KEY, NVD_DELAY_KEY) if key else (NVD_PER_RUN, NVD_DELAY)
    todo = [c for c in cves if known[c][2] is None and (not known[c][1] or now - known[c][1] > CVSS_RETRY)]
    for n, c in enumerate(todo[:limit]):
        if n:
            sleep(delay)
        try:
            url = NVD_URL + c
            doc = (http_get(url, headers={"apiKey": key}) if key else http_get(url)).json()
        except Exception as e:
            errors.append(f"NVD {c}: {type(e).__name__}: {e}")
            break
        score = _cvss_from_nvd(doc)
        con.execute("UPDATE cve_info SET cvss = ?, cvss_ts = ? WHERE cve = ?", (score, now, c))
        cvss_n += score is not None
    pending = max(0, len(todo) - limit)
    in_use = {c for (csv,) in con.execute("SELECT cves FROM items WHERE cves != ''") for c in csv.split(",")}
    con.executemany("DELETE FROM cve_info WHERE cve = ?",
                    [(c,) for (c,) in con.execute("SELECT cve FROM cve_info").fetchall() if c not in in_use])
    con.commit()
    summary = f"EPSS for {epss_n} of {len(stale)} CVEs, CVSS for {cvss_n} CVEs" + (f", {pending} waiting for NVD" if pending else "")
    return summary, errors


# ---------- importance score ----------

def score(item, cve_info, sources_in_story=1):
    """0-100 and the reasons. item needs: title, summary, kev, cves, tags, ents."""
    pts, why = 0, []
    if item["kev"]:
        pts += 40
        why.append("CISA KEV +40")
    epss = [cve_info[c][0] for c in item["cves"] if c in cve_info and cve_info[c][0] is not None]
    if epss:
        e = max(epss)
        p = round(e * 30)
        pts += p
        why.append(f"EPSS {e:.2f} +{p}")
    cvss = [cve_info[c][1] for c in item["cves"] if c in cve_info and cve_info[c][1] is not None]
    if cvss:
        v = max(cvss)
        p = 15 if v >= 9 else 8 if v >= 7 else 0
        pts += p
        why.append(f"CVSS {v:.1f}" + (f" +{p}" if p else ""))
    if ZERO_DAY_RE.search(f"{item['title']} {item['summary']}"):
        pts += 15
        why.append("zero-day / exploited +15")
    if "ransomware" in item["tags"]:
        pts += 5
        why.append("ransomware +5")
    if item["ents"].get("actor"):
        pts += 5
        why.append("threat actor named +5")
    extra = min(max(sources_in_story - 1, 0), 3)
    if extra:
        pts += 7 * extra
        why.append(f"{sources_in_story} sources +{7 * extra}")
    return min(pts, 100), why


# ---------- story clustering ----------

def _stem(w):
    for suf, rep in (("ies", "y"), ("ing", ""), ("ed", ""), ("es", ""), ("s", "")):
        if w.endswith(suf) and len(w) - len(suf) >= 4 and not w.endswith("ss"):
            return w[: len(w) - len(suf)] + rep
    return w


def tokens(text):
    words = re.findall(r"[^\W_]+(?:[-.'][^\W_]+)*", (text or "").lower())
    return [_stem(w) for w in words if len(w) > 2 and w not in STOP and not w.isdigit()]


def cluster(rows, window=CLUSTER_WINDOW, threshold=CLUSTER_THRESHOLD):
    """rows: [(id, source, ts, title, summary, cves_csv)] -> {id: cluster id (id of the earliest member)}.
    Two items join when they come from different sources within `window` seconds and either share a CVE
    (items listing more than 3 CVEs, e.g. Patch Tuesday round-ups, do not count) or have similar text
    (TF-IDF cosine; a threat actor or malware named in both headlines lowers the threshold)."""
    n = len(rows)
    if not n:
        return {}
    order = sorted(range(n), key=lambda i: (rows[i][2], rows[i][0]))
    tfs, df = [], Counter()
    for _, _, _, title, summary, _ in rows:
        tf = Counter(tokens(title) * 2 + tokens(summary)[:60])
        tfs.append(tf)
        df.update(tf.keys())
    idf = {t: math.log((n + 1) / (c + 1)) + 1 for t, c in df.items()}
    vecs, norms = [], []
    for tf in tfs:
        v = {t: w * idf[t] for t, w in tf.items()}
        vecs.append(v)
        norms.append(math.sqrt(sum(x * x for x in v.values())) or 1.0)
    cves = [set(c for c in (r[5] or "").split(",") if c) for r in rows]
    cves = [c if len(c) <= 3 else set() for c in cves]
    ents = load_entities()
    named = []  # threat actors and malware named in the headline
    for r in rows:
        e = extract_entities(r[3], ents)
        named.append(set(e.get("actor", [])) | set(e.get("malware", [])))
    common = max(5, n // 10)  # very frequent words do not propose candidates

    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    index = defaultdict(deque)
    for i in order:
        ts = rows[i][2]
        cand = set()
        keys = ([t for t in vecs[i] if df[t] <= common] + [("cve", c) for c in cves[i]]
                + [("ent", e) for e in named[i]])
        for k in keys:
            q = index[k]
            while q and ts - rows[q[0]][2] > window:
                q.popleft()
            cand.update(q)
        for j in cand:
            if rows[j][1] == rows[i][1] or find(i) == find(j):
                continue
            same = bool(cves[i] & cves[j])
            if not same:
                dot = sum(w * vecs[j].get(t, 0.0) for t, w in vecs[i].items())
                sim = dot / (norms[i] * norms[j])
                # the same actor / malware in both headlines lowers the bar
                same = sim >= (threshold * 0.6 if named[i] & named[j] else threshold)
            if same:
                parent[find(j)] = find(i)
        for k in keys:
            index[k].append(i)

    first = {}
    for i in order:  # earliest member names the cluster
        first.setdefault(find(i), rows[i][0])
    return {rows[i][0]: first[find(i)] for i in range(n)}


def update_clusters(con, days=CLUSTER_RECOMPUTE_DAYS):
    """Recompute items.cluster for recent items (all items when days is None)."""
    since = 0 if days is None else int(time.time()) - days * 86400 - CLUSTER_WINDOW
    rows = con.execute("SELECT id, source, published, title, summary, cves FROM items WHERE published >= ?",
                       (since,)).fetchall()
    mapping = cluster(rows)
    con.executemany("UPDATE items SET cluster = ? WHERE id = ?", [(c, i) for i, c in mapping.items()])
    return sum(1 for i, c in mapping.items() if i != c)


# ---------- watchlist ----------

def clean_terms(raw):
    """'Lazarus, Scattered Spider' or a list -> de-duplicated list of terms (case-insensitive)."""
    if isinstance(raw, str):
        parts = re.split(r"[,\n;]", raw)
    elif isinstance(raw, list):
        parts = [p for p in raw if isinstance(p, str)]
    else:
        raise ValueError("terms must be a comma separated string or a list")
    out, seen = [], set()
    for p in parts:
        t = " ".join(p.split())
        if not t:
            continue
        if len(t) < 2:
            raise ValueError(f"'{t}' is too short (min 2 characters)")
        if len(t) > WATCH_MAX_LEN:
            raise ValueError(f"'{t[:20]}...' is too long (max {WATCH_MAX_LEN} characters)")
        if not t.isprintable():
            raise ValueError("Watchlist contains invalid characters")
        if t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    if len(out) > WATCH_MAX_TERMS:
        raise ValueError(f"At most {WATCH_MAX_TERMS} terms")
    return out


def watch_regex(terms):
    """Same rule as the page uses: whole words, case-insensitive."""
    if not terms:
        return None
    return re.compile(r"(?<![\w$])(" + _alternation(terms) + r")(?![\w$])", re.I)


def watch_text(item):
    """Everything a watch term may match: headline, summary, tags, CVE ids and entity names."""
    names = [n if isinstance(n, str) else f"{n[0]} {n[1]}" for v in item["ents"].values() for n in v]
    return " | ".join([item["title"], item["summary"], " ".join(item["tags"]), " ".join(item["cves"]), " | ".join(names)])


def watch_hits(item, rx):
    if not rx:
        return []
    seen = []
    for m in rx.finditer(watch_text(item)):
        t = m.group(1).lower()
        if t not in seen:
            seen.append(t)
    return seen
