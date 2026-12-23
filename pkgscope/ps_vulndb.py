"""CVE matching.

- Distribution packages (rpm/dpkg/apk, host and containers) against OSV.dev.
  OSV contains the advisories of Rocky (RLSA), Alma (ALSA), Red Hat (RHSA),
  Debian (DSA/DLA/DEBIAN-CVE), Ubuntu (USN/UBUNTU-CVE), SUSE/openSUSE
  (SUSE-SU/openSUSE-SU) and Alpine, and compares versions using the rules of
  the respective package manager. Backported fixes are therefore handled
  correctly.
- Upstream versions without a distribution package (container images such as
  python:3.12, self-compiled in /usr/local) against the NVD via CPE.
"""
import collections
import functools
import gzip
import hashlib
import http.client
import json
import logging
import math
import os
import queue
import re
import shutil
import sys
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import ps_config
from ps_log import log, activity, mem_text

SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_RANK = dict((s, i) for i, s in enumerate(SEVERITIES))
SEV_LABEL = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
             "LOW": "LOW", "UNKNOWN": "UNKNOWN"}

_TEXT_SEV = {
    "critical": "CRITICAL", "important": "HIGH", "high": "HIGH",
    "moderate": "MEDIUM", "medium": "MEDIUM", "low": "LOW",
    "negligible": "LOW", "unimportant": "LOW",
}

USER_AGENT = "pkgscope/1.0 (component CVE check)"


# ---------------------------------------------------------------------------
# Severity / CVSS
# ---------------------------------------------------------------------------

def norm_text_sev(s):
    if not s or not isinstance(s, str):
        return None
    s = s.strip().lower()
    if not s:
        return None
    return _TEXT_SEV.get(s) or _TEXT_SEV.get(s.split()[0])


def score_to_sev(score):
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def _roundup(x):
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector):
    """Compute the CVSS v3.x base score from the vector."""
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
              "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        expl = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        if scope_changed:
            return _roundup(min(1.08 * (impact + expl), 10))
        return _roundup(min(impact + expl, 10))
    except (KeyError, ValueError, AttributeError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Versions (upstream)
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=100000)
def _vt(v):
    """Version or CVE ID -> comparable tuple (cached: the same IDs and
    versions are compared again and again when sorting)."""
    return tuple((0, int(x)) if x.isdigit() else (1, x)
                 for x in re.findall(r"\d+|[a-zA-Z]+", v or ""))


def vcmp(a, b):
    ta, tb = _vt(a), _vt(b)
    return (ta > tb) - (ta < tb)


# ---------------------------------------------------------------------------
# Distribution -> OSV ecosystem
# ---------------------------------------------------------------------------

def _like_version_ok(used, v):
    """Is v a version of the distribution 'used' (reached via ID_LIKE)?"""
    major = v.split(".")[0]
    if used == "ubuntu":
        return bool(re.match(r"^\d\d\.(04|10)$", v))
    if used == "debian":
        return major.isdigit() and int(major) < 40
    if used in ("rhel", "centos", "fedora", "rocky", "almalinux"):
        return major.isdigit() and 6 <= int(major) < 40
    if used in ("suse", "sles", "opensuse", "opensuse-leap"):
        return major.isdigit() and int(major) < 40
    return True


def ecosystems_for(os_id, version_id, os_like, cfg):
    eco = cfg["ecosystems"]
    v = str(version_id or "")
    parts = v.split(".")
    major = parts[0]
    minor = parts[1] if len(parts) > 1 else "0"

    tmpl, used = None, ""
    for cand in [(os_id or "").lower()] + (os_like or "").lower().split():
        if not cand:
            continue
        if "%s:%s" % (cand, major) in eco:
            tmpl, used = eco["%s:%s" % (cand, major)], cand
            break
        if cand in eco:
            tmpl, used = eco[cand], cand
            break
    if not tmpl:
        return []
    if used != (os_id or "").lower() and not _like_version_ok(used, v):
        # a derivative found by ID_LIKE with a version of its own (Amazon
        # Linux 2023 -> "RHEL 2023", Mint 21.3 -> "Ubuntu 21.3", Kali 2024.4
        # -> "Debian 2024"): OSV answers such an ecosystem with no CVEs at
        # all, which looked like a clean host - "not checked" is the truth
        return []

    sp = " SP%s" % minor if minor not in ("", "0") else ""
    ubuntu = ""
    if used == "ubuntu" and len(parts) >= 2:
        lts = parts[1] == "04" and parts[0].isdigit() and int(parts[0]) % 2 == 0
        ubuntu = "Ubuntu:%s:LTS" % v if lts else "Ubuntu:%s" % v
    out = []
    for t in tmpl:
        if not v and "{" in t:
            continue        # no VERSION_ID: only ecosystems without a version (Wolfi)
        expanded = [t]
        if "{minor_range}" in t:
            n = int(minor) if minor.isdigit() else 0
            expanded = [t.replace("{minor_range}", "%s.%d" % (major, i)) for i in range(n + 1)]
        for x in expanded:
            try:
                e = x.format(major=major, minor=minor, version=v, sp=sp, ubuntu=ubuntu)
            except (KeyError, IndexError):
                continue
            if e and e not in out:
                out.append(e)
    return out


def cpe_for(component, cfg):
    m = cfg.get("cpe", {})
    c = component.lower()
    cands = [c, re.sub(r"[0-9.]+$", "", c), re.sub(r"^lib", "", c)]
    for k in cands:
        if k in m:
            parts = m[k].split(":")
            if len(parts) == 2:
                return parts[0], parts[1]
    return None


# ---------------------------------------------------------------------------
# HTTP + Cache
# ---------------------------------------------------------------------------

class HttpError(Exception):
    def __init__(self, code, msg):
        Exception.__init__(self, "HTTP %s: %s" % (code, msg))
        self.code = code


class Http(object):
    """JSON over HTTPS. Without a proxy each thread keeps its connection to
    a server open (keep-alive): a new TLS connection for every one of
    thousands of requests took half of the time. Answers are asked for
    gzip-compressed (OSV answers for kernel packages are 10 MB of JSON).
    With a proxy (setting or HTTPS_PROXY) urllib does the work, as before."""

    def __init__(self, cfg):
        self.timeout = cfg.get("http_timeout", 30)
        handlers = []
        if cfg.get("proxy"):
            handlers.append(urllib.request.ProxyHandler(
                {"http": cfg["proxy"], "https": cfg["proxy"]}))
        self.opener = urllib.request.build_opener(*handlers)
        self.proxied = bool(cfg.get("proxy") or urllib.request.getproxies().get("https"))
        self.local = threading.local()          # per thread: (scheme, host, port) -> connection

    def _conn(self, u):
        conns = self.local.__dict__.setdefault("conns", {})
        key = (u.scheme, u.hostname, u.port)
        c = conns.get(key)
        if c is None:
            cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
            c = conns[key] = cls(u.hostname, u.port, timeout=self.timeout)
        return c, key

    def _drop(self, key):
        c = self.local.__dict__.get("conns", {}).pop(key, None)
        if c is not None:
            try:
                c.close()
            except Exception:
                pass

    def _send(self, url, body, hdr):
        """-> (status, raw body, error text). Keep-alive connection; a
        connection the server closed meanwhile is opened again once."""
        if self.proxied:
            req = urllib.request.Request(url, data=body, headers=hdr)
            try:
                resp = self.opener.open(req, timeout=self.timeout)
                try:
                    return resp.status, _unzip(resp.read(), resp.headers.get("Content-Encoding")), ""
                finally:
                    resp.close()
            except urllib.error.HTTPError as e:
                try:
                    msg = e.read().decode("utf-8", "replace")[:200]
                except Exception:
                    msg = str(e)
                return e.code, b"", msg
        u = urllib.parse.urlsplit(url)
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        for fresh in (False, True):
            c, key = self._conn(u)
            try:
                c.request("POST" if body is not None else "GET", path, body=body, headers=hdr)
                resp = c.getresponse()
                raw = resp.read()
            except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError,
                    ConnectionResetError) as e:
                self._drop(key)
                if fresh:
                    raise ConnectionError(str(e) or type(e).__name__)
                continue                        # idle connection closed by the server: once more
            except Exception:
                self._drop(key)
                raise
            if resp.getheader("Connection", "").lower() == "close":
                self._drop(key)
            raw = _unzip(raw, resp.getheader("Content-Encoding"))
            if resp.status >= 400:
                return resp.status, b"", raw.decode("utf-8", "replace")[:200]
            return resp.status, raw, ""

    def request(self, url, data=None, headers=None, retries=3):
        hdr = {"User-Agent": USER_AGENT, "Accept": "application/json", "Accept-Encoding": "gzip"}
        hdr.update(headers or {})
        body = None
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            hdr["Content-Type"] = "application/json"
        delay = 2.0
        what = "%s %s" % ("POST" if body is not None else "GET", url.split("?")[0])
        for attempt in range(retries + 1):
            t0 = time.time()
            try:
                status, raw, msg = self._send(url, body, hdr)
            except (urllib.error.URLError, socket.timeout, OSError, http.client.HTTPException) as e:
                log.warning("%s: %s (attempt %d)", what, getattr(e, "reason", e), attempt + 1)
                if attempt < retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise HttpError(0, "Connection failed: %s" % getattr(e, "reason", e))
            if status >= 400:
                log.warning("%s: HTTP %s (attempt %d)", what, status, attempt + 1)
                if status in (429, 500, 502, 503, 504) and attempt < retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise HttpError(status, msg)
            dt = time.time() - t0
            # large or slow answers are worth a line (memory, network)
            lvl = logging.INFO if len(raw) > 2 * 1024 * 1024 or dt > 10 else logging.DEBUG
            log.log(lvl, "%s: %d bytes in %.1fs (%d queries), memory %s", what, len(raw), dt,
                    len(data.get("queries") or []) if isinstance(data, dict) else 1, mem_text())
            return json.loads(raw.decode("utf-8"))


def _unzip(raw, encoding):
    if (encoding or "").lower() == "gzip":
        return gzip.decompress(raw)
    return raw


_SEV_KEYS = ("severity", "urgency", "priority")


def compact_osv(v):
    """An OSV record reduced to the fields pkgscope uses (IDs, texts, severity,
    affected packages with their fixed versions). Drops above all the lists of
    every affected version, which make records 5 times larger on average
    (kernel records by megabytes). Idempotent."""
    if not isinstance(v, dict) or v.get("_compact"):
        return v
    out = {k: v[k] for k in ("id", "modified", "aliases", "upstream", "related", "withdrawn", "summary",
                             "published", "severity") if v.get(k)}
    out["_compact"] = 1
    if v.get("details"):
        out["details"] = v["details"][:6000]
    refs = [r.get("url") for r in (v.get("references") or []) if isinstance(r, dict) and r.get("url")][:20]
    if refs:
        out["references"] = [{"url": u} for u in refs]
    ds = v.get("database_specific")
    if isinstance(ds, dict) and ds.get("severity"):
        out["database_specific"] = {"severity": ds["severity"]}
    aff = []
    for a in v.get("affected") or []:
        pk = a.get("package") or {}
        x = {"package": {"ecosystem": pk.get("ecosystem", ""), "name": pk.get("name", "")}}
        rs = [{"events": [e for e in (r.get("events") or []) if "fixed" in e]} for r in a.get("ranges") or []]
        rs = [r for r in rs if r["events"]]
        if rs:
            x["ranges"] = rs
        for f in ("ecosystem_specific", "database_specific"):
            d = a.get(f)
            if isinstance(d, dict):
                d = dict((k, d[k]) for k in _SEV_KEYS if d.get(k))
                if d:
                    x[f] = d
        aff.append(x)
    if aff:
        out["affected"] = aff
    return out


class DiskCache(object):
    # Records stay in memory while the program runs. Without a limit a check
    # of many hosts with containers of several distributions needed
    # gigabytes until the process was killed: OSV records are compacted
    # (compact_osv, about 10 KB each in memory) and only the most recently
    # used ones are kept, the others are read from disk again. The query
    # results (lists of IDs) are small.
    MEM_LIMIT = {"osvv": 6000, "nvd": 500}
    # stored values pass through these (also old cache files when read)
    TRANSFORM = {"osvv": compact_osv}

    def __init__(self, base, ttl_hours):
        self.base = base
        self.ttl = float(ttl_hours) * 3600
        self.mem = {}           # ns -> OrderedDict key -> value (oldest first)
        self.lock = threading.Lock()

    def _remember(self, ns, key, v):
        """Keep the value in memory; a limited namespace drops its least
        recently used entry. Call with the lock held."""
        d = self.mem.setdefault(ns, collections.OrderedDict())
        d[key] = v
        d.move_to_end(key)
        limit = self.MEM_LIMIT.get(ns)
        if limit and len(d) > limit:
            d.popitem(last=False)

    def _path(self, ns, key):
        h = hashlib.sha1(key.encode("utf-8")).hexdigest()
        return os.path.join(self.base, ns, h[:2], h + ".json")

    def get(self, ns, key, any_age=False):
        """Cached value, None if missing or expired (any_age: also an expired
        one - the caller checks it, e.g. by the record's 'modified')."""
        with self.lock:
            d = self.mem.get(ns)
            if d is not None and key in d:
                d.move_to_end(key)
                return d[key]
        p = self._path(ns, key)
        try:
            if not any_age and time.time() - os.path.getmtime(p) > self.ttl:
                return None
            with open(p) as fh:
                v = json.load(fh)
        except (OSError, IOError, ValueError):
            return None
        if ns in self.TRANSFORM:
            v = self.TRANSFORM[ns](v)
        with self.lock:
            self._remember(ns, key, v)
        return v

    def put(self, ns, key, value):
        if ns in self.TRANSFORM:
            value = self.TRANSFORM[ns](value)
        with self.lock:
            self._remember(ns, key, value)
        p = self._path(ns, key)
        try:
            d = os.path.dirname(p)
            if not os.path.isdir(d):
                if not os.path.isdir(self.base):
                    os.makedirs(self.base, 0o700)       # owner only, like the results
                os.makedirs(d)
            tmp = "%s.%d.tmp" % (p, threading.current_thread().ident)
            with open(tmp, "w") as fh:
                json.dump(value, fh)
            os.rename(tmp, p)
        except (OSError, IOError):
            pass

    # OSV records are kept beyond the expiry and used again as long as OSV
    # reports the same 'modified' for them (OSV.vuln); unused for this long,
    # they are deleted
    KEEP_RECORDS_DAYS = 30

    def touch(self, ns, key):
        """Mark a cache file as used now (its expiry starts again)."""
        try:
            os.utime(self._path(ns, key), None)
        except OSError:
            pass

    def prune(self):
        """Delete expired cache files (they would be fetched again anyway)."""
        now = time.time()
        for ns in ("osvq", "osvv", "nvd"):
            limit = now - (self.KEEP_RECORDS_DAYS * 86400 if ns == "osvv" else self.ttl)
            for root, _dirs, files in os.walk(os.path.join(self.base, ns)):
                for f in files:
                    if not (f.endswith(".json") or f.endswith(".tmp")):
                        continue
                    p = os.path.join(root, f)
                    try:
                        if os.path.getmtime(p) < limit:
                            os.remove(p)
                    except OSError:
                        pass

    epoch = 0                   # counts clear(): worker processes drop their memory then

    def clear(self):
        with self.lock:
            self.mem = {}
            self.epoch += 1
        for ns in ("osvq", "osvv", "nvd"):
            shutil.rmtree(os.path.join(self.base, ns), ignore_errors=True)


# ---------------------------------------------------------------------------
# OSV
# ---------------------------------------------------------------------------

class EcosystemUnknown(Exception):
    pass


def _same_time(a, b):
    """OSV timestamps of the same moment: querybatch gives microseconds, the
    record nanoseconds (2026-12-05T16:47:32.988217Z / .988217180Z)."""
    if not a or not b:
        return False
    cut = lambda t: re.sub(r"(\.\d{6})\d+", r"\1", t)
    return cut(a) == cut(b)


class OSV(object):
    BATCH = 1000            # max. queries per /v1/querybatch request

    def __init__(self, cfg, http, cache):
        self.url = cfg["osv_url"].rstrip("/")
        self.http = http
        self.cache = cache
        self.bad_ecos = set()
        self.good_ecos = set()
        self.inflight = {}                      # vuln ID -> Event while one thread loads it
        self.inflight_lock = threading.Lock()

    def vuln(self, vid, modified=None):
        """Full record of one vuln (cache or GET /v1/vulns/<id>), None if gone.
        modified: what OSV reports now for it (querybatch) - a cached record
        with the same 'modified' is used also after the cache time: records
        rarely change, and loading thousands of them one by one again every
        day was most of the time of a CVE check."""
        v = self.cache.get("osvv", vid)
        if v is not None:
            return v
        if modified:
            v = self.cache.get("osvv", vid, any_age=True)
            if v is not None and _same_time(v.get("modified"), modified):
                self.cache.touch("osvv", vid)
                return v
        # several hosts are checked at the same time and share most records:
        # one thread loads a record, the others wait for it
        with self.inflight_lock:
            ev = self.inflight.get(vid)
            mine = ev is None
            if mine:
                ev = self.inflight[vid] = threading.Event()
        if not mine:
            ev.wait(120)
            v = self.cache.get("osvv", vid)
            if v is not None:
                return v
        try:
            return self._load(vid)
        finally:
            if mine:
                with self.inflight_lock:
                    self.inflight.pop(vid, None)
                ev.set()

    def _load(self, vid):
        try:
            v = self.http.request(self.url + "/vulns/" + urllib.parse.quote(vid, safe=""))
        except HttpError as e:
            if e.code == 404:
                return None
            raise
        v = compact_osv(v)
        self.cache.put("osvv", vid, v)
        return v

    # distribution records that carry the CVE ID in their own ID
    CVE_RECORD_PREFIXES = ("DEBIAN-", "UBUNTU-", "ALPINE-")

    def lookup_cve(self, cve):
        """Is a CVE known to OSV, and for which distribution packages?
        -> {"known", "summary", "published", "affected": [(eco, pkg, fixed)]}.
        Asks for the CVE record and the per-CVE records of Debian, Ubuntu and
        Alpine. Red Hat, Rocky, Alma and SUSE publish advisories (RHSA, RLSA
        ...) that cannot be looked up by CVE ID. Raises HttpError."""
        import ps_data
        cve = cve.upper()
        out = {"known": False, "summary": "", "published": "", "affected": []}
        for vid in (cve,) + tuple(p + cve for p in self.CVE_RECORD_PREFIXES):
            rec = self.vuln(vid)
            if not rec:
                continue
            out["known"] = True
            if not out["summary"]:
                out["summary"] = " ".join((rec.get("summary") or (rec.get("details") or "").strip()
                                           .split("\n")[0]).split())
            out["published"] = out["published"] or (rec.get("published") or "")[:10]
            for x in ps_data.osv_affected(rec):
                if x not in out["affected"]:
                    out["affected"].append(x)
        return out

    def prefetch(self, keys):
        """Fill the query cache for many (eco, name, version) keys with few
        requests (/v1/querybatch returns only vuln IDs; records are loaded
        later by query() via vuln()). Errors are ignored: query() then falls
        back to single requests."""
        todo, seen = [], set()
        for eco, name, ver in keys:
            if eco in self.bad_ecos:
                continue
            k = "%s|%s|%s" % (eco, name, ver)
            if k in seen or self.cache.get("osvq", k) is not None:
                continue
            seen.add(k)
            if eco not in self.good_ecos:
                # A batch with an unknown ecosystem fails as a whole, so each
                # ecosystem is validated once with a single query first.
                try:
                    self.query(eco, name, ver)
                    self.good_ecos.add(eco)
                except EcosystemUnknown:
                    pass
                except HttpError:
                    return
                continue
            todo.append((eco, name, ver, k))
        def batch(chunk):
            try:
                ids = self._ids([(e, n, v) for e, n, v, _ in chunk])
            except HttpError:
                return
            for (e, n, v, k), lst in zip(chunk, ids):
                if lst is not None:
                    # with 'modified': vuln() reuses an unchanged record
                    self.cache.put("osvq", k, lst)
        chunks = [todo[i:i + self.BATCH] for i in range(0, len(todo), self.BATCH)]
        # a batch takes OSV seconds: a host with 5000 packages sends 5 of them
        # at the same time instead of one after the other
        with ThreadPoolExecutor(max_workers=min(4, len(chunks) or 1)) as pool:
            list(pool.map(batch, chunks))

    def load_records(self, keys, pool):
        """Load the records of many queries (answered by prefetch) at once,
        spread over the pool. Per query they were loaded one after the other:
        a kernel package needs a few hundred, so one thread worked on it for
        a minute while the others were long done. Cached records cost nothing;
        a failed one is tried again (and reported) by query()."""
        need, seen = [], set()
        for eco, name, ver in keys:
            for i in self.cache.get("osvq", "%s|%s|%s" % (eco, name, ver)) or []:
                vid, mod = (i[0], i[1]) if isinstance(i, list) else (i, None)
                if vid not in seen:
                    seen.add(vid)
                    need.append((vid, mod))

        def one(x):
            try:
                self.vuln(*x)
            except HttpError:
                pass
        list(pool.map(one, need))

    MAX_PAGES = 100         # per query (a kernel package: a few pages)

    def _ids(self, keys):
        """[id, modified] of the vulns of many (eco, name, version) queries
        via /v1/querybatch, all pages; None for a query OSV did not answer.
        Only IDs: /v1/query answers with the full records, page by page -
        for a kernel package with thousands of vulns hundreds of megabytes,
        in several worker processes at the same time, until the system ran
        out of memory. The records are loaded one by one by vuln() (cache,
        compacted at once). Raises HttpError."""
        out = [None] * len(keys)
        todo = [(i, None) for i in range(len(keys))]
        for _page in range(self.MAX_PAGES):
            if not todo:
                break
            qs = []
            for i, token in todo:
                e, n, v = keys[i]
                q = {"package": {"name": n, "ecosystem": e}, "version": v}
                if token:
                    q["page_token"] = token
                qs.append(q)
            r = self.http.request(self.url + "/querybatch", {"queries": qs})
            nxt = []
            for (i, _), res in zip(todo, r.get("results") or []):
                if out[i] is None:
                    out[i] = []
                out[i].extend([x.get("id", ""), x.get("modified", "")] for x in (res.get("vulns") or []))
                if res.get("next_page_token"):
                    nxt.append((i, res["next_page_token"]))
            todo = nxt
        for i, _ in todo:               # more pages than MAX_PAGES: not cached, query fails
            out[i] = None
        return out

    def query(self, eco, name, version):
        """Returns all vulns (full records) that affect this version."""
        if eco in self.bad_ecos:
            raise EcosystemUnknown(eco)
        key = "%s|%s|%s" % (eco, name, version)
        ids = self.cache.get("osvq", key)
        if ids is None:
            try:
                ids = self._ids([(eco, name, version)])[0]
            except HttpError as e:
                if e.code == 400:
                    self.bad_ecos.add(eco)
                    raise EcosystemUnknown(eco)
                raise
            if ids is None:
                raise HttpError(0, "OSV gave no complete answer for %s %s %s" % (eco, name, version))
            self.cache.put("osvq", key, ids)
        # entries: [id, modified] (querybatch) or id (single query, older caches)
        return [v for v in (self.vuln(*i) if isinstance(i, list) else self.vuln(i) for i in ids) if v]


def _osv_affected(v, eco, names):
    for a in v.get("affected") or []:
        p = a.get("package") or {}
        if p.get("ecosystem") == eco and p.get("name") in names:
            yield a


def _osv_fixed(v, eco, names):
    fixed = []
    for a in _osv_affected(v, eco, names):
        for r in a.get("ranges") or []:
            for e in r.get("events") or []:
                if "fixed" in e:
                    fx = re.sub(r"^0:", "", e["fixed"])   # drop epoch 0
                    if fx not in fixed:
                        fixed.append(fx)
    return fixed


def _osv_severity(v, eco, names):
    text = None
    score = None
    vector = ""
    for s in v.get("severity") or []:
        t, sc = s.get("type", ""), s.get("score", "")
        if t == "CVSS_V3":
            val = cvss3_score(sc)
            if val is not None and (score is None or val > score):
                score, vector = val, sc
        elif t == "CVSS_V4" and not vector:
            vector = sc
        elif t == "Ubuntu":
            text = text or norm_text_sev(sc)
    ds = v.get("database_specific") or {}
    text = text or norm_text_sev(ds.get("severity"))
    for a in list(_osv_affected(v, eco, names)) or (v.get("affected") or []):
        for d in (a.get("ecosystem_specific") or {}, a.get("database_specific") or {}):
            if not isinstance(d, dict):
                continue
            for k in ("severity", "urgency", "priority"):
                text = text or norm_text_sev(d.get(k))
    return text, score, vector          # text: the distribution's rating (or None)


# Texts of a record (summary, details, references), shared by all its matches:
# every host and container with the package would otherwise hold its own copy
# (thousands of copies of up to 6 KB on hosts with many containers).
_TEXTS = {}
_TEXTS_LOCK = threading.Lock()


def _record_texts(v):
    vid = v.get("id", "")
    with _TEXTS_LOCK:
        t = _TEXTS.get(vid)
    if t is None:
        summary = " ".join((v.get("summary") or (v.get("details") or "").strip().split("\n")[0]).split())
        t = (summary[:300], (v.get("details") or "")[:6000],
             [r.get("url") for r in (v.get("references") or []) if r.get("url")][:20])
        with _TEXTS_LOCK:
            t = _TEXTS.setdefault(vid, t)
    return t


def osv_entries(v, eco, names):
    """One OSV record -> one entry per CVE."""
    if v.get("withdrawn"):
        return []
    ids = [v.get("id", "")] + list(v.get("aliases") or []) + list(v.get("upstream") or [])
    cves = sorted(set(i for i in ids if i.startswith("CVE-")))
    # Advisory IDs: RLSA/RHSA/ALSA/DSA/DLA/USN/SUSE-SU (Ubuntu lists USNs under "related")
    advisories = []
    for i in [v.get("id", "")] + list(v.get("aliases") or []) + list(v.get("related") or []):
        if i and not i.startswith("CVE-") and i not in advisories:
            advisories.append(i)
    text, score, vector = _osv_severity(v, eco, names)
    summary, details, refs = _record_texts(v)
    base = {
        "advisories": advisories, "severity": text or score_to_sev(score), "severity_distro": text,
        "score": score, "vector": vector,
        "fixed": _osv_fixed(v, eco, names), "summary": summary,
        "details": details, "published": v.get("published", ""),
        "refs": refs,
        "source": "OSV", "eco": eco,
    }
    out = []
    for c in (cves or [v.get("id", "")]):
        e = dict(base)
        e["cve"] = c
        out.append(e)
    return out


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------

class NVD(object):
    def __init__(self, cfg, http, cache):
        self.url = cfg["nvd_url"]
        self.key = cfg.get("nvd_api_key") or os.environ.get("NVD_API_KEY", "")
        self.http = http
        self.cache = cache
        self.lock = threading.Lock()
        self.last = 0.0
        # Without an API key: 5 requests / 30 s
        self.interval = 0.7 if self.key else 6.5

    def by_cpe(self, vendor, product, version):
        key = "%s:%s:%s" % (vendor, product, version)
        c = self.cache.get("nvd", key)
        if c is not None:
            return c
        out = []
        start = 0
        while True:
            with self.lock:
                wait = self.interval - (time.time() - self.last)
                if wait > 0:
                    time.sleep(wait)
                self.last = time.time()
            q = urllib.parse.urlencode({
                "virtualMatchString": "cpe:2.3:a:%s:%s:%s" % (vendor, product, version),
                "resultsPerPage": 2000, "startIndex": start})
            hdr = {"apiKey": self.key} if self.key else None
            r = self.http.request(self.url + "?" + q, headers=hdr)
            vulns = r.get("vulnerabilities") or []
            for item in vulns:
                e = self._parse(item.get("cve") or {}, vendor, product, version)
                if e:
                    out.append(e)
            start += len(vulns)
            if not vulns or start >= int(r.get("totalResults", 0)):
                break
        self.cache.put("nvd", key, out)
        return out

    @staticmethod
    def _in_range(ver, m):
        if m.get("versionStartIncluding") and vcmp(ver, m["versionStartIncluding"]) < 0:
            return False
        if m.get("versionStartExcluding") and vcmp(ver, m["versionStartExcluding"]) <= 0:
            return False
        if m.get("versionEndIncluding") and vcmp(ver, m["versionEndIncluding"]) > 0:
            return False
        if m.get("versionEndExcluding") and vcmp(ver, m["versionEndExcluding"]) >= 0:
            return False
        return True

    def _parse(self, c, vendor, product, version):
        cid = c.get("id")
        if not cid:
            return None
        desc = ""
        for d in c.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        score, sev, vector = None, "", ""
        metrics = c.get("metrics") or {}
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            lst = metrics.get(k) or []
            if lst:
                m = lst[0]
                for x in lst:
                    if x.get("type") == "Primary":
                        m = x
                        break
                d = m.get("cvssData") or {}
                score = d.get("baseScore")
                vector = d.get("vectorString", "")
                sev = (d.get("baseSeverity") or m.get("baseSeverity") or "").upper()
                break
        if sev not in SEV_RANK:
            sev = score_to_sev(score)
        # virtualMatchString also matches CPEs that are only listed as a platform
        # ("running on"). Only count it if vendor:product itself is marked as
        # vulnerable and the version lies within the affected range.
        fixed = []
        affected = False
        needle = ":%s:%s:" % (vendor, product)
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    crit = m.get("criteria", "")
                    if not m.get("vulnerable") or needle not in crit:
                        continue
                    fields = crit.split(":")
                    cver = fields[5] if len(fields) > 5 else "*"
                    if cver not in ("*", "-"):
                        hit = vcmp(cver, version) == 0
                    else:
                        hit = self._in_range(version, m)
                    if not hit:
                        continue
                    affected = True
                    if m.get("versionEndExcluding") and m["versionEndExcluding"] not in fixed:
                        fixed.append(m["versionEndExcluding"])
        if not affected:
            return None
        fixed.sort(key=_vt)
        return {
            "cve": cid, "advisories": [], "severity": sev, "score": score, "vector": vector,
            "fixed": fixed[:1], "summary": " ".join(desc.split(". ")[0].split())[:300], "details": desc[:6000],
            "published": c.get("published", ""),
            "refs": [r.get("url") for r in (c.get("references") or []) if r.get("url")][:20],
            "source": "NVD", "eco": "NVD cpe:%s:%s" % (vendor, product),
        }


# ---------------------------------------------------------------------------
# Matching per minion (background thread)
# ---------------------------------------------------------------------------

_PKG_SRC_RE = re.compile(r"(^|, )(rpm|dpkg):|exec:(rpm|dpkg|apk):")


# CVE check states that are finished ('incomplete': some queries failed)
FINISHED = ("done", "incomplete", "error")


def _apply_severity(results, source):
    import ps_data          # here: ps_data imports this module
    ps_data.apply_severity(results, source)


def row_fingerprint(row, component, cfg):
    """What the CVE result of a host depends on: its OS, every package
    (host and containers, with the container OS), the versions found, the
    component and the settings of the matching. Same fingerprint, same
    packages - the result of the last check still holds (within the cache
    time, after which OSV is asked again for new CVEs)."""
    pk = []
    for f in row.get("findings") or []:
        p = f.get("pkg")
        if p:
            pk.append("|".join(str(p.get(k) or "") for k in ("mgr", "name", "evr", "source", "os_id",
                                                             "os_version_id")) + "|" + (f.get("location") or ""))
    pk.sort()
    data = [component, row.get("os_id"), row.get("os_version_id"), row.get("os_like"), pk,
            sorted(json.dumps(v, sort_keys=True) for v in row.get("versions") or []),
            cfg.get("ecosystems"), bool(cfg.get("include_related_packages")),
            cfg.get("use_osv", True), cfg.get("use_nvd", True), cfg.get("cpe")]
    return hashlib.sha1(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()


# --- CISA KEV: vulnerabilities known to be exploited ------------------------
# The catalog of CVEs that are exploited in the wild (CISA, Known Exploited
# Vulnerabilities, about 1.5 MB of JSON). Loaded once per cache time in the
# background; only the list is fetched, nothing about the hosts is sent.
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV = {}            # CVE ID -> [date added, known ransomware use, due date, required action, name]
KEV_STATE = {"version": 0, "catalog": "", "released": "", "count": 0, "error": "", "source": ""}


def kev_info(cve):
    """-> {"added", "ransomware", "due", "action", "name"} if the CVE is in
    the KEV catalog, else None."""
    k = KEV.get((cve or "").upper())
    if not k:
        return None
    return {"added": k[0], "ransomware": k[1], "due": k[2], "action": k[3], "name": k[4]}


def is_kev(m):
    return (m.get("cve") or "").upper() in KEV


def _kev_compact(raw):
    out = {}
    for v in (raw or {}).get("vulnerabilities") or []:
        cid = (v.get("cveID") or "").upper()
        if cid:
            out[cid] = [v.get("dateAdded", ""), v.get("knownRansomwareCampaignUse", ""), v.get("dueDate", ""),
                        (v.get("requiredAction") or "")[:300], (v.get("vulnerabilityName") or "")[:200]]
    return {"catalog": raw.get("catalogVersion", ""), "released": (raw.get("dateReleased") or "")[:10], "cves": out}


def load_kev(cfg, http, base):
    """Fill KEV from the cache (younger than cache_ttl_hours) or from CISA;
    if the download fails, an older cached copy is used."""
    global KEV
    if not cfg.get("use_kev", True):
        KEV_STATE.update(error="off (setting use_kev)")
        return
    path = os.path.join(base, "kev.json")
    ttl = float(cfg.get("cache_ttl_hours", 24)) * 3600
    data, source = None, ""
    try:
        if time.time() - os.path.getmtime(path) < ttl:
            with open(path) as fh:
                data, source = json.load(fh), "cache"
    except (OSError, IOError, ValueError):
        data = None
    if data is None:
        try:
            data, source = _kev_compact(http.request(cfg.get("kev_url") or KEV_URL)), "CISA"
            if not os.path.isdir(base):
                os.makedirs(base, 0o700)
            tmp = path + ".%d.tmp" % os.getpid()
            with open(tmp, "w") as fh:
                json.dump(data, fh)
            os.rename(tmp, path)
        except (HttpError, OSError, IOError, ValueError) as e:
            KEV_STATE["error"] = "CISA KEV list not loaded: %s" % e
            log.warning("%s", KEV_STATE["error"])
            try:
                with open(path) as fh:
                    data, source = json.load(fh), "cache (older than %.0f h)" % (ttl / 3600)
            except (OSError, IOError, ValueError):
                return
    KEV = dict(data.get("cves") or {})
    KEV_STATE.update(catalog=data.get("catalog", ""), released=data.get("released", ""), count=len(KEV),
                     source=source, version=KEV_STATE["version"] + 1)
    log.info("CISA KEV: %d exploited CVEs (catalog %s of %s, from %s)", len(KEV), KEV_STATE["catalog"],
             KEV_STATE["released"], source)


def _shutdown(executor):
    """Shut an executor down without waiting; queued work is dropped
    (cancel_futures: Python 3.9+)."""
    try:
        executor.shutdown(wait=False, cancel_futures=True)
    except TypeError:
        executor.shutdown(wait=False)


MAX_PROCESSES = 64


def process_count(cfg):
    """Worker processes of the CVE check: cve_processes if set (1 = none),
    else cve_processes_per_core x the cores of this machine; at most 64."""
    n = cfg.get("cve_processes")
    try:
        n = int(n or 0)
    except (TypeError, ValueError):
        n = 0
    if n <= 0:
        try:
            per = float(cfg.get("cve_processes_per_core", 2) or 0)
        except (TypeError, ValueError):
            per = 2
        n = int(round(per * (os.cpu_count() or 1)))
    n = max(1, min(MAX_PROCESSES, n))
    free = mem_available_mb()
    if free and n > 1:
        # each process needs memory of its own (cache, answers being read);
        # with too many the system ran out of memory and the program was
        # killed: at most half of the free memory, PROCESS_MB each
        cap = max(1, int(free * 0.5 // PROCESS_MB))
        if cap < n:
            log.info("CVE check: %d worker processes instead of %d - %.0f MB of memory free", cap, n, free)
            n = cap
    return n


PROCESS_MB = 250            # memory one worker process may need while the cache is built


def mem_available_mb():
    """Free memory in MB (Linux: MemAvailable), None if unknown."""
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) / 1024.0
    except (OSError, IOError, ValueError):
        pass
    return None


class CveChecker(object):
    def __init__(self, cfg, child=False):
        """child: the checker inside a worker process (no queue, no workers)."""
        self.cfg = cfg
        http = Http(cfg)
        self.cache = DiskCache(os.path.join(ps_config.cache_path(cfg), "vuln"), cfg.get("cache_ttl_hours", 24))
        if not child:
            pr = threading.Thread(target=self.cache.prune)      # expired answers, in the background
            pr.daemon = True
            pr.start()
        self.osv = OSV(cfg, http, self.cache)
        self.nvd = NVD(cfg, http, self.cache)
        self.results = {}       # minion -> {"state", "matches", "notes", "ecos"}
        self.sev_source = cfg.get("severity_source", "cvss")   # cvss | distro (ps_data.effective_severity)
        self.lock = threading.Lock()
        self.q = queue.Queue()
        # requests at the same time (keep-alive each); in worker processes
        # fewer each, so that all processes together stay around 128
        self.pool = ThreadPoolExecutor(max_workers=int(cfg.get("_pool_size") or 16))
        self.generation = 0
        # Answers per query (ecosystem, package, version) during one check of
        # many hosts: hosts mostly have the same packages, their answers are
        # evaluated once instead of once per host. Cleared when the queue is
        # empty, so the next check reads the cache (and its expiry) again.
        self.memo = collections.OrderedDict()
        self.memo_lock = threading.Lock()
        self.memo_hits = 0
        if not child:
            # the CISA KEV catalog (exploited CVEs), in the background
            kt = threading.Thread(target=load_kev, args=(cfg, http, ps_config.cache_path(cfg)), name="kev")
            kt.daemon = True
            kt.start()
        self.check_id = 0           # +1 when a check is finished (worker processes clear their memo)
        self.reused = 0             # hosts of this check whose unchanged result was taken over
        self.closing = False        # close(): quitting, nothing new is started
        self.proc_checks = 0        # hosts checked in a worker process
        self.texts = {}             # CVE texts of results from worker processes, each kept once
        self.texts_lock = threading.Lock()
        if child:
            return
        # Full scans are checked in worker processes, one host each, on all
        # cores (cve_processes_per_core, default 2 per core; cve_processes: a
        # fixed number instead): the matching, JSON and the cache reads are
        # CPU work, and in one Python process all threads share one core.
        # Deep searches (NVD with its rate limit) and Python 3.6 stay in
        # threads.
        self.nproc = process_count(cfg) if sys.version_info >= (3, 7) else 1
        self.procs = None
        self.procs_lock = threading.Lock()
        # hosts checked at the same time: the check waits on the network
        # (queries, records), one host after the other left most of it idle
        self.active = 0
        for _ in range(max(self.nproc, min(16, int(cfg.get("cve_parallel_hosts", 4))))):     # max. 64
            t = threading.Thread(target=self._worker)
            t.daemon = True
            t.start()

    # --- Control -------------------------------------------------------------
    def reset(self):
        with self.lock:
            self.generation += 1
            self.results = {}
            self.reused = 0
        self._memo_clear()

    MEMO_LIMIT = 50000          # queries kept (one host has up to a few thousand)

    def _memo_get(self, key):
        with self.memo_lock:
            hit = self.memo.get(key)
            if hit is not None:
                self.memo.move_to_end(key)
                self.memo_hits += 1
            return hit

    def _memo_put(self, key, value):
        with self.memo_lock:
            self.memo[key] = value
            if len(self.memo) > self.MEMO_LIMIT:
                self.memo.popitem(last=False)

    def close(self):
        """Stop at once (quit): queued hosts are dropped, the worker processes
        ended, waiting requests cancelled. -> True if a check was running
        (requests may still hang in threads: the caller should not wait)."""
        busy = self.busy()
        self.closing = True
        with self.lock:
            self.generation += 1            # results of running checks are dropped
        try:
            while True:
                self.q.get_nowait()
        except queue.Empty:
            pass
        procs = getattr(self, "procs", None)
        if procs is not None:
            for p in list((getattr(procs, "_processes", None) or {}).values()):
                try:
                    p.terminate()
                except Exception:
                    pass
            _shutdown(procs)
        _shutdown(self.pool)
        return busy

    def _check(self, row, comp):
        """check_row in a worker process (full scan, several cores), else here."""
        if self.closing:
            return [], [], [], 1
        if comp == "*" and self.nproc > 1:
            try:
                matches, notes, ecos, failed = self._process_pool().submit(
                    _proc_check, self.check_id, self.cache.epoch, row, comp).result()
                self.proc_checks += 1
                return self._share_texts(matches), notes, ecos, failed
            except Exception as e:      # a process died (memory?): this host in threads
                if self.closing:
                    return [], [], [], 1
                log.warning("CVE check %s: worker process failed (%s: %s) - checked in this process",
                            row["minion"], type(e).__name__, e)
                with self.procs_lock:
                    self.procs = None
        return self.check_row(row, comp)

    def _share_texts(self, matches):
        """Results of a worker process carry their own copy of every CVE text
        (description, links) - with many hosts that multiplied the memory
        until the program was killed. Each text is kept once, as in this
        process (_record_texts)."""
        with self.texts_lock:
            for m in matches:
                for k in ("summary", "details", "published"):
                    v = m.get(k)
                    if v:
                        m[k] = self.texts.setdefault(v, v)
                refs = m.get("refs")
                if refs:
                    m["refs"] = self.texts.setdefault(tuple(refs), refs)
        return matches

    def _end_processes(self):
        """The worker processes keep their caches (about 100 MB each): ended
        when a check is done, the next check starts new ones (a second)."""
        with self.procs_lock:
            procs, self.procs = self.procs, None
        if procs is not None:
            _shutdown(procs)

    def _process_pool(self):
        with self.procs_lock:
            if self.procs is None:
                import multiprocessing
                from concurrent.futures import ProcessPoolExecutor
                cfg = json.loads(json.dumps(self.cfg, default=str))
                cfg["_pool_size"] = max(4, min(16, 128 // self.nproc))
                # spawn, not fork: forking a process with running threads can hang
                self.procs = ProcessPoolExecutor(max_workers=self.nproc,
                                                 mp_context=multiprocessing.get_context("spawn"),
                                                 initializer=_proc_init, initargs=(cfg,))
                log.info("CVE check: %d worker processes", self.nproc)
            return self.procs

    def _memo_clear(self):
        self.check_id += 1
        with self.memo_lock:
            if self.memo:
                log.info("CVE check: %d queries evaluated, %d answers reused for further hosts",
                         len(self.memo), self.memo_hits)
            self.memo.clear()
            self.memo_hits = 0

    def submit(self, row, component, prev=None):
        """Check a host. prev: its last CVE result - taken over as it is when
        the host's packages are the same (fingerprint) and it is younger
        than the cache time: a new scan of unchanged hosts needs no check."""
        fp = row_fingerprint(row, component, self.cfg)
        if prev and prev.get("state") == "done" and prev.get("fp") == fp and \
                time.time() - (prev.get("checked") or 0) < self.cache.ttl:
            with self.lock:
                res = dict(prev)
                _apply_severity({row["minion"]: res}, self.sev_source)
                self.results[row["minion"]] = res
                self.reused += 1
            log.info("CVE check %s: packages unchanged - result from %s taken over", row["minion"],
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(prev.get("checked") or 0)))
            return
        with self.lock:
            self.results[row["minion"]] = {"state": "queued", "matches": [], "notes": [], "ecos": []}
            gen = self.generation
        self.q.put((gen, row, component))

    def load(self, results):
        with self.lock:
            self.generation += 1
            self.results = dict(results or {})
            _apply_severity(self.results, self.sev_source)

    def set_severity_source(self, source):
        """cvss | distro - applied to all results at once."""
        with self.lock:
            self.sev_source = source
            _apply_severity(self.results, source)

    def get(self, minion):
        with self.lock:
            return self.results.get(minion)

    def put(self, minion, result):
        """Set the CVE result of one host (e.g. kept from an earlier scan)."""
        with self.lock:
            _apply_severity({minion: result}, self.sev_source)
            self.results[minion] = result

    def export(self):
        with self.lock:
            return dict((k, v) for k, v in self.results.items() if v.get("state") in FINISHED)

    def progress(self):
        with self.lock:
            st = [r.get("state") for r in self.results.values()]
        return (sum(1 for s in st if s in FINISHED), len(st))

    def busy(self):
        done, total = self.progress()
        return done < total

    def _worker(self):
        while True:
            gen, row, comp = self.q.get()
            with self.lock:
                if gen != self.generation:
                    continue
                cur = self.results.get(row["minion"])
                if cur:
                    cur["state"] = "running"
                self.active += 1
            t0 = time.time()
            try:
                with activity("CVE check %s" % row["minion"]):
                    matches, notes, ecos, failed = self._check(row, comp)
                log.info("CVE check %s: %d matches%s in %.0fs, memory %s", row["minion"], len(matches),
                         (", %d queries failed" % failed) if failed else "", time.time() - t0, mem_text())
                res = {"state": "incomplete" if failed else "done", "matches": matches, "notes": notes,
                       "ecos": ecos, "checked": time.time(), "fp": row_fingerprint(row, comp, self.cfg)}
            except Exception as e:  # pragma: no cover - protects the UI thread
                log.exception("CVE check %s failed", row["minion"])
                res = {"state": "error", "matches": [], "notes": ["CVE check failed: %s" % e], "ecos": [],
                   "checked": time.time()}
            import ps_data
            with self.lock:
                if gen == self.generation:
                    _apply_severity({row["minion"]: res}, self.sev_source)
                    ps_data.share_cve(res)  # equal matches of the hosts kept once (memory)
                    self.results[row["minion"]] = res
                self.active -= 1
                last = self.active == 0 and self.q.empty()
            if last:
                self._memo_clear()      # check finished: the next one reads the cache again
                self._end_processes()   # and their memory is given back

    # --- Matching ---------------------------------------------------------------
    def check_row(self, row, component):
        cfg = self.cfg
        notes = []
        tasks = {}   # key -> (kind, params, [ctx])
        host_ecos = ecosystems_for(row.get("os_id"), row.get("os_version_id"), row.get("os_like"), cfg)
        all_ecos = []
        inc_rel = cfg.get("include_related_packages")

        def add(kind, params, ctx):
            k = (kind,) + tuple(params)
            if k not in tasks:
                tasks[k] = (kind, params, [])
            tasks[k][2].append(ctx)

        unknown_os = {}         # container location -> packages not checked
        if cfg.get("use_osv", True):
            for f in row.get("findings") or []:
                p = f.get("pkg")
                cat = f.get("category")
                if not p or cat not in ("package", "package_related", "container_exec"):
                    continue
                main = cat == "package" or (cat == "container_exec" and f.get("version"))
                if not main and not inc_rel:
                    continue
                if p.get("os_id"):
                    ecos = ecosystems_for(p["os_id"], p.get("os_version_id"), "", cfg)
                    scope = "container:%s" % f.get("location")
                    osdesc = "%s %s" % (p["os_id"], p.get("os_version_id", ""))
                elif cat == "container_exec":
                    # container whose OS could not be read: its packages
                    # are not the host's (e.g. Alpine apk packages on a
                    # Rocky host) - matching them against the host's
                    # distribution gave wrong CVEs and wrong updates
                    unknown_os[f.get("location")] = unknown_os.get(f.get("location"), 0) + 1
                    continue
                else:
                    ecos = host_ecos
                    scope = "host"
                    osdesc = "%s %s" % (row.get("os_id"), row.get("os_version_id"))
                if not ecos:
                    n = "No OSV ecosystem configured for '%s' (config: ecosystems) - %s not checked" % (osdesc.strip(), p.get("name"))
                    if n not in notes:
                        notes.append(n)
                    continue
                for e in ecos:
                    if e not in all_ecos:
                        all_ecos.append(e)
                names = []
                for n in (p.get("name"), p.get("source")):
                    if n and n not in names:
                        names.append(n)
                label = "%s:%s %s" % (p.get("mgr"), p.get("name"), p.get("evr"))
                for eco in ecos:
                    for n in names:
                        add("osv", (eco, n, p.get("evr", "")),
                            {"scope": scope, "package": label, "names": names, "installed": p.get("evr", "")})

        for loc, n in sorted(unknown_os.items()):
            notes.append("%s: container OS unknown (no /etc/os-release) - its %d packages are not checked "
                         "for CVEs" % (loc, n))

        # '*' (all packages): distribution packages only, they all go to OSV
        # patterns (php*) have no CPE; their packages are checked via OSV
        if cfg.get("use_nvd", True) and component != "*" and not any(c in component for c in "*?"):
            cpe = cpe_for(component, cfg)
            for v in row.get("versions") or []:
                if _PKG_SRC_RE.search(v.get("sources", "")):
                    continue   # distribution package -> OSV
                if not cpe:
                    n = ("No CPE mapping for '%s' - upstream version %s (%s) not checked (config: cpe)"
                         % (component, v.get("version"), v.get("scope")))
                    notes.append(n)
                    continue
                add("nvd", (cpe[0], cpe[1], v.get("version", "")),
                    {"scope": v.get("scope", "host"), "package": "upstream %s %s" % (component, v.get("version")),
                     "names": [], "installed": v.get("version", "")})
                if "NVD" not in all_ecos:
                    all_ecos.append("NVD")

        def memo_key(task):
            # the answer depends only on the query and the package names, not
            # on the host: reused for every further host with the package
            kind, params, ctxs = task
            return (kind,) + tuple(params) + (tuple(ctxs[0]["names"]),)

        def do(task):
            task, entries, err = run(task)
            if entries is not None:             # failed queries are tried again
                self._memo_put(memo_key(task), (entries, err))
            return task, entries, err

        def run(task):
            kind, params, ctxs = task
            try:
                with activity("%s %s: %s" % (row["minion"], kind.upper(), " ".join(str(x) for x in params))):
                    if kind == "osv":
                        eco, name, ver = params
                        vulns = self.osv.query(eco, name, ver)
                        if len(vulns) > 500:
                            log.info("%s: OSV %s %s %s has %d vulnerabilities", row["minion"], eco, name, ver,
                                     len(vulns))
                        entries = []
                        for v in vulns:
                            entries.extend(osv_entries(v, eco, ctxs[0]["names"]))
                        return task, entries, None
                    entries = self.nvd.by_cpe(*params)
                    return task, entries, None
            except EcosystemUnknown as e:
                return task, [], "OSV does not know the ecosystem '%s' (adjust config: ecosystems)" % e
            except HttpError as e:
                return task, None, "%s query failed: %s" % (kind.upper(), e)

        # answers already evaluated for an earlier host of this check: taken
        # over directly, only the others go to the cache / OSV
        done, todo = [], []
        for task in tasks.values():
            hit = self._memo_get(memo_key(task))
            if hit is not None:
                done.append((task, hit[0], hit[1]))
            else:
                todo.append(task)
        # Many packages (e.g. component '*'): fetch the vuln IDs in batches
        # instead of one request per package and ecosystem
        osv_keys = [tuple(t[1]) for t in todo if t[0] == "osv"]
        log.info("CVE check %s: %d findings, %d containers, %d queries (%d from earlier hosts) (%s), memory %s",
                 row["minion"], len(row.get("findings") or []), len(row.get("containers") or []), len(tasks),
                 len(done), ", ".join(all_ecos) or "-", mem_text())
        if len(osv_keys) > 1:
            with activity("%s: OSV batch of %d queries" % (row["minion"], len(osv_keys))):
                self.osv.prefetch(osv_keys)
            with activity("%s: OSV records" % row["minion"]):
                self.osv.load_records(osv_keys, self.pool)

        merged = {}
        failed = 0
        for task, entries, err in done + list(self.pool.map(do, todo)):
            if err and err not in notes:
                notes.append(err)
            if entries is None:         # query failed: the result is incomplete
                failed += 1
                continue
            for ctx in task[2]:
                for e in entries:
                    k = (ctx["scope"], e["cve"])
                    m = merged.get(k)
                    if m is None:
                        m = dict(e)
                        m["scope"] = ctx["scope"]
                        m["packages"] = []
                        m["installed"] = ctx["installed"]
                        m["advisories"] = list(e["advisories"])
                        m["fixed"] = list(e["fixed"])
                        m["ecos"] = [e["eco"]]
                        m["severity_distro"] = e.get("severity_distro")      # None: NVD / no rating
                        merged[k] = m
                    else:
                        if SEV_RANK.get(e["severity"], 0) > SEV_RANK.get(m["severity"], 0):
                            m["severity"] = e["severity"]
                        ed = e.get("severity_distro")
                        if ed and SEV_RANK.get(ed, 0) > SEV_RANK.get(m.get("severity_distro") or "", 0):
                            m["severity_distro"] = ed
                        if e.get("score") is not None and (m.get("score") is None or e["score"] > m["score"]):
                            m["score"], m["vector"] = e["score"], e.get("vector", "")
                        for a in e["advisories"]:
                            if a not in m["advisories"]:
                                m["advisories"].append(a)
                        for fx in e["fixed"]:
                            if fx not in m["fixed"]:
                                m["fixed"].append(fx)
                        if e["eco"] not in m["ecos"]:
                            m["ecos"].append(e["eco"])
                        # CVE-specific records (DEBIAN-CVE-..., UBUNTU-CVE-...) have the better description
                        if e.get("details") and len(e["details"]) > len(m.get("details", "")):
                            m["details"], m["summary"] = e["details"], e["summary"] or m["summary"]
                    if ctx["package"] not in m["packages"]:
                        m["packages"].append(ctx["package"])

        matches = sorted(merged.values(),
                         key=lambda m: (-SEV_RANK.get(m["severity"], 0), -(m.get("score") or 0), _vt(m["cve"])))
        if failed:
            notes.insert(0, "CVE check incomplete: %d of %d queries failed - 'c' checks again" % (failed, len(tasks)))
        return matches, notes, all_ecos, failed


# --- Worker processes (CveChecker._check) -------------------------------------
_PROC = None        # the checker of this worker process


def _proc_init(cfg):
    global _PROC
    try:
        # the same log file; the parent rotates it
        import logging.handlers  # noqa: F401
        import ps_log
        h = logging.FileHandler(os.path.join(ps_log.log_path(cfg), "pkgscope.log"))
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-5s [cve-" + str(os.getpid())
                                         + " %(threadName)s] %(message)s"))
        log.addHandler(h)
        log.setLevel(logging.DEBUG if cfg.get("log_debug") else logging.INFO)
    except Exception:
        pass
    _watch_parent(os.getppid())
    _PROC = CveChecker(cfg, child=True)
    # several of these run at once: less kept in memory than in one process
    _PROC.cache.MEM_LIMIT = {"osvv": 1500, "nvd": 200}
    _PROC.MEMO_LIMIT = 10000


def _watch_parent(ppid, interval=1.0):
    """End this worker process when the program is gone. Killed by the
    system (out of memory) the program could not end its workers: they
    went on checking and holding memory, and the next start found too
    little free memory and was killed as well."""
    def watch():
        while True:
            time.sleep(interval)
            if os.getppid() != ppid:
                os._exit(1)
    t = threading.Thread(target=watch, name="parentwatch")
    t.daemon = True
    t.start()
    return t


def _proc_check(check_id, epoch, row, comp):
    p = _PROC
    if p.cache.epoch != epoch:          # the cache was cleared (C): drop what this process holds
        with p.cache.lock:
            p.cache.mem = {}
        p.cache.epoch = epoch
        p.osv.bad_ecos.clear()
    if p.check_id != check_id:          # a new check: answers are read from the cache again
        p._memo_clear()
        p.check_id = check_id
        with _TEXTS_LOCK:
            _TEXTS.clear()                  # the texts of the last check
    return p.check_row(row, comp)
