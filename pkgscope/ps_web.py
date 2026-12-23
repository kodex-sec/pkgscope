"""Read-only web view of the saved results (pkgscope.py --web).

Shows the saved full scan of a target in the browser: host table with the
Pkg, Target and CVE filter, severity, distribution and 'vulnerable only',
the five detail tabs, CVE and package details and the CSV exports. It
scans nothing and starts no CVE check: scans run in the console, the
page loads a newer result file by itself.

The filters, STATUS and the detail texts come from the console UI itself
(pkgscope.App without a screen), so both always show the same.

Access needs the token printed at the start (a cookie after the first
visit). Listens on 127.0.0.1 by default; '*:8765' makes it reachable from
other machines under the host name, always over https: with --web-cert,
else with a self-signed certificate made at the first start.

Python standard library only.
"""
import argparse
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

import ps_backend
import ps_config
import ps_data
from ps_log import log

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "ps_web.html")
COOKIE = "pkgscope_token"


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # e.g. a client that speaks http to the https port: log, no traceback
        log.debug("web connection from %s failed: %s", client_address[0], sys.exc_info()[1])


def _cls(attr):
    """Attribute of a console line -> CSS class (the web view's colors are
    names, see View._init_colors; plain curses attributes are bold)."""
    if isinstance(attr, str):
        return attr
    return "bold" if attr else ""


# Key hints of the console texts: the page has its own controls (Severity,
# CVE order, vulnerable only), a click instead of Enter, and scans, CVE checks
# and deep searches only run in the console.
WEB_TEXT = [(re.compile(a), b) for a, b in [
    (r"\s*\(o: change\)", ""),
    (r"\s*\('s' (shows them|changes it)\)", ""),
    (r"\s+'v' shows all packages", ""),
    (r"\s*\(see 'i'\)", ""),
    (r"Enter = details", "click = details"),
    (r"Enter on the CVE", "click the CVE"),
    (r"press 'c'\.", "start it in the console (c)."),
    (r"Press 'c' to check again", "Check again in the console (c)"),
    (r"\('c' checks again\)", "(check again in the console: c)"),
    (r"- 'c' checks again", "- check again in the console (c)"),
    (r"; r rescans this host", "; a rescan in the console (r) replaces it"),
    (r"rescan the host \(r\)", "rescan the host in the console (r)"),
    (r"F6 \(this host\) or F7 \(all hosts\), then the name", "run it in the console (F6/F7)"),
    (r"\s+F6: again, F7: all hosts, X: delete", ""),
    (r"\s*\(F6: again\)", ""),
    (r" - F6 starts it again", ""),
    (r"\bby d \(distro\)", "by the Distro choice"),
    (r"\bby v \(vulnerable only\)", "by 'vulnerable only'"),
]]


def web_text(text):
    for rx, rep in WEB_TEXT:
        text = rx.sub(rep, text)
    return text


def make_view(pk, cfg):
    """pkgscope.App without a screen: only its data, filter and text code."""
    class View(pk.App):
        def _init_colors(self):
            names = ["title", "sel", "head", "dim", "field", "field_f", "ok", "err", "tab", "tab_f"]
            self.A = dict((n, n) for n in names + list(pk.SEV_RANK))

        def busy(self, text):
            self.message(text)

    args = argparse.Namespace(component=None, target=None, run=False, rescan=False)
    v = View(None, cfg, args)
    v.ascii = False
    return v


class Web(object):
    def __init__(self, pk, cfg, target):
        self.pk = pk
        self.cfg = cfg
        self.tgt = target
        self.lock = threading.Lock()
        self.v = make_view(pk, cfg)
        v = self.v
        self.defaults = {"sev": pk.MIN_SEV[v.minsev][1], "sort": pk.SORTS[v.sort],
                         "cvesort": pk.CVE_SORTS[v.cve_sort], "vuln": "1" if v.only_vuln else ""}
        self.mtime = None
        self.info = None
        self.deep_mtime = None
        self.error = ""

    # --- data ------------------------------------------------------------------
    def _deep_path(self):
        for d in ps_backend.results_dirs(self.cfg):
            p = os.path.join(d, ps_backend.DEEP_FILE)
            if os.path.isfile(p):
                return p
        return None

    def refresh(self):
        """Load the saved full scan (again, when its file changed) and the
        saved deep searches. Under self.lock."""
        v = self.v
        p = self._deep_path()
        dm = os.path.getmtime(p) if p else None
        if dm != self.deep_mtime:
            try:
                v.deep = dict((m, d) for m, d in ps_backend.load_deep(self.cfg).items() if d.get("row"))
            except Exception:
                v.deep = {}
            self.deep_mtime = dm
            v._cve_cache.clear()
        info = ps_backend.result_info(self.cfg, "*", self.tgt)
        if not info:
            v.loaded, self.info, self.mtime = None, None, None
            self.error = "No saved full scan of target '%s' - run it in the console first (R)" % self.tgt
            return
        if info["mtime"] == self.mtime:
            return
        v.target.set(self.tgt)
        v.msg = ""
        v.load_saved(comp="*")
        if v.loaded:
            self.mtime, self.info, self.error = info["mtime"], info, ""
            v._cve_cache.clear()
            v.__dict__.pop("_view_cache", None)
        else:
            self.error = v.msg or "Loading failed"

    def apply(self, q):
        """Filters of the request -> the view (each request sends all)."""
        pk, v = self.pk, self.v
        v._screen = getattr(v, "_screen", 0) + 1     # visible(): once per request, like once per screen

        def get(k, default=""):
            return (q.get(k) or [default])[0].strip()
        pkg = get("pkg", "*") or "*"
        v.comp.set(pkg if pk.pkg_terms(pkg) is not None else "*")
        v.filter.set(get("cve", "*") or "*")
        v.target.set(get("target") or self.tgt)
        sev = get("sev", self.defaults["sev"]).upper()
        v.minsev = next((i for i, (_, lvl) in enumerate(pk.MIN_SEV) if lvl == sev), v.minsev)
        d = get("distro", "0")
        v.distro = int(d) if d.isdigit() and int(d) < len(pk.DISTROS) else 0
        s = get("sort", self.defaults["sort"])
        v.sort = pk.SORTS.index(s) if s in pk.SORTS else 0
        s = get("cvesort", self.defaults["cvesort"])
        v.cve_sort = pk.CVE_SORTS.index(s) if s in pk.CVE_SORTS else 0
        v.only_vuln = get("vuln", self.defaults["vuln"]) == "1"
        t = get("tab", "0")
        v.tab = int(t) if t.isdigit() and int(t) < len(pk.TABS) else 0
        # expanded package rows of the CVE tab: kept by each browser
        try:
            v.expanded = set(tuple(g) for g in json.loads(get("open", "[]")) if isinstance(g, list))
        except (ValueError, TypeError):
            v.expanded = set()

    def row_of(self, minion):
        return self.v.rows().get(minion)

    # --- answers ---------------------------------------------------------------
    def state(self):
        pk, v = self.pk, self.v
        rows = v.visible() if v.loaded else []
        out = []
        for r in rows:
            cell, cattr = v.cve_cell(r["minion"])
            fnd, fnd_ok = v.found_cell(r)          # FOUND IN: where the name was found
            err = r.get("error") or ""
            out.append({"minion": r["minion"], "os": r.get("os", ""), "status": v.row_status(r),
                        "found": fnd, "found_ok": fnd_ok,
                        "containers": ps_data.container_cell(r) if not err else "",
                        "packages": err or v.version_str(r, bare=True), "cves": cell, "cves_cls": _cls(cattr),
                        "error": bool(err), "stale": bool(r.get("stale"))})
        d = v.loaded or {}
        status = []
        if d:
            status.append("%d of %d hosts" % (len(rows), len(v.rows())))
            if v.cve_filter():
                status.append("severity: any (CVE filter)")
            else:
                status.append("severity: %s (%s)" % (pk.MIN_SEV[v.minsev][0], v.sev_source_label()))
            h = v.hidden_text(True)
            if h:
                status.append("hidden: " + web_text(h))     # no console keys (d, v)
        return {
            "loaded": {"target": d.get("target", self.tgt),
                       "saved": time.strftime("%Y-%m-%d %H:%M", time.localtime(d.get("saved", 0))) if d else "",
                       "file": os.path.basename(self.info["path"]) if self.info else "",
                       "mb": round(self.info["size"] / 1048576.0, 1) if self.info else 0,
                       "hosts": len(v.rows())},
            "error": self.error,
            "status": status,
            "osv": v.osv_state() or {},     # CVE IDs of the CVE filter known at OSV?
            "rows": out,
            "options": {"sev": [[n, lvl] for n, lvl in pk.MIN_SEV], "distro": [n for n, _ in pk.DISTROS],
                        "sort": pk.SORTS, "cvesort": pk.CVE_SORTS, "tabs": pk.TABS},
            "defaults": self.defaults,
            "pkg_head": "PACKAGES" if v.component() == "*" else "VERSIONS",
        }

    def detail(self, minion):
        """Lines of the shown tab: [{t: text, c: class, k: kind}] - k says
        what a click does: 'group' (expand a package's CVEs; g: its key,
        the browser keeps the expanded ones), 'cve', 'pkg'."""
        r = self.row_of(minion)
        lines = self.v.detail_lines(r)
        out = []
        for i, (text, attr, p) in enumerate(lines):
            ln = {"t": web_text(text), "c": "title" if i == 0 else _cls(attr), "k": ""}
            if isinstance(p, dict):
                if "_group" in p:
                    ln["k"], ln["g"] = "group", list(p["_group"])
                elif "cve" in p:
                    ln["k"] = "cve"
                elif "_pkg" in p:
                    ln["k"] = "pkg"
            out.append(ln)
        return {"minion": minion, "tab": self.v.tab, "lines": out}

    def click(self, minion, idx):
        """Click on line idx of the shown tab (a CVE or a package) -> popup
        {title, lines} or None."""
        v = self.v
        r = self.row_of(minion)
        lines = v.detail_lines(r)
        if not (0 <= idx < len(lines)):
            return None
        p = lines[idx][2]
        if not isinstance(p, dict):
            return None
        names = [x["minion"] for x in v.visible()]
        v.sel = names.index(minion) if minion in names else 0
        v.popup = None
        if "cve" in p:
            v.cve_popup(p)
        elif "_pkg" in p:
            v.pkg_popup(p)
        if not v.popup:
            return None
        return {"title": v.popup["title"], "lines": [web_text(x) for x in v.popup["lines"]]}

    def kev(self):
        """The exploited CVEs (CISA KEV) of all hosts of the result - the
        console's K: one line per CVE with the date it was added, severity,
        hosts and packages. -> popup {title, lines}."""
        import ps_vulndb
        v = self.v
        results = dict((m, v.checker.get(m)) for m in v.rows())
        items = [c for c in ps_data.cve_catalog(results) if ps_vulndb.is_kev(c)]
        st = ps_vulndb.KEV_STATE
        if not st.get("count"):
            return {"title": "Exploited CVEs", "lines": [
                "The CISA KEV catalog is not loaded%s." % ((" (%s)" % st["error"]) if st.get("error") else " yet")]}
        L = ["%d CVEs of this result are in the CISA KEV catalog of %s: exploited in the wild - patch these first."
             % (len(items), st.get("released")),
             "CVE field 'kev': their hosts and only these CVEs.", ""]
        if items:
            L.append("%-16s %-10s %-8s %4s  %-30s %s" % ("CVE", "KEV SINCE", "SEVERITY", "CVSS", "HOSTS", "PACKAGES"))
            for c in items:
                k = ps_vulndb.kev_info(c["cve"])
                L.append("%-16s %-10s %-8s %4s  %-30s %s" % (
                    c["cve"], k["added"], c["severity"], "" if c["score"] is None else "%.1f" % c["score"],
                    ", ".join(sorted(c["hosts"])), ", ".join(c["packages"][:6])))
                L.append("    %s%s" % (k["name"] or c["summary"][:120],
                                       " - used in ransomware campaigns" if (k["ransomware"] or "").lower() == "known" else ""))
        return {"title": "Exploited CVEs (CISA KEV)", "lines": L}

    def export(self, kind):
        fd, path = tempfile.mkstemp(prefix="pkgscope-", suffix=".csv")
        os.close(fd)
        try:
            (self.v.export_csv if kind == "cves" else self.v.export_packages)(path)
            with open(path, "rb") as fh:
                return fh.read()
        finally:
            os.unlink(path)


def handler_for(web, token, version, secure=False):
    page = None

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "pkgscope/%s" % version
        sys_version = ""

        def log_message(self, fmt, *a):
            log.debug("web %s - %s", self.address_string(), fmt % a)

        def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                             "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self, q):
            given = (q.get("token") or [""])[0]
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE:
                    given = given or v
            return hmac.compare_digest(given.encode("utf-8"), token.encode("utf-8"))

        def do_GET(self):
            nonlocal page
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            if not self._authorized(q):
                self._send(403, "Access denied - open the address with ?token=... that pkgscope printed at the start.\n",
                           "text/plain; charset=utf-8")
                return
            if "token" in q and u.path == "/":
                # token from the start URL -> cookie, and out of the address bar
                self._send(303, "", "text/plain", {
                    "Location": "/",
                    "Set-Cookie": "%s=%s; Path=/; Max-Age=2592000; HttpOnly; SameSite=Strict%s"
                                  % (COOKIE, token, "; Secure" if secure else "")})
                return
            try:
                if u.path == "/":
                    if page is None:
                        with open(PAGE, encoding="utf-8") as fh:
                            page = fh.read().replace("{{VERSION}}", version)
                    self._send(200, page, "text/html; charset=utf-8")
                    return
                with web.lock:
                    web.refresh()
                    web.apply(q)
                    if u.path == "/api/state":
                        body = web.state()
                    elif u.path == "/api/detail":
                        body = web.detail((q.get("host") or [""])[0])
                    elif u.path == "/api/kev":
                        body = {"popup": web.kev()}
                    elif u.path == "/api/click":
                        idx = (q.get("line") or [""])[0]
                        pop = web.click((q.get("host") or [""])[0], int(idx) if idx.isdigit() else -1)
                        body = {"popup": pop}
                    elif u.path in ("/export/cves.csv", "/export/packages.csv"):
                        kind = "cves" if "cves" in u.path else "packages"
                        data = web.export(kind)
                        name = "pkgscope-%s-%s.csv" % (kind, time.strftime("%Y%m%d-%H%M"))
                        self._send(200, data, "text/csv; charset=utf-8",
                                   {"Content-Disposition": 'attachment; filename="%s"' % name})
                        return
                    else:
                        self._send(404, "not found\n", "text/plain; charset=utf-8")
                        return
                self._send(200, json.dumps(body))
            except Exception as e:
                log.exception("web request %s failed", u.path)
                self._send(500, json.dumps({"error": "%s: %s" % (type(e).__name__, e)}))

    return Handler


ALL = ("*", "0.0.0.0", "all")


def parse_listen(text):
    """'8765', ':8765', '*:8765' (all interfaces), 'pkgscope.example.com:8765',
    '0.0.0.0:8765', '[::1]:8765' -> (host, port)"""
    text = (text or "").strip()
    host, port = "127.0.0.1", text
    if text.startswith("["):
        host, _, port = text[1:].partition("]")
        port = port.lstrip(":")
    elif ":" in text:
        host, port = text.rsplit(":", 1)
        host = host or "127.0.0.1"
    if host in ALL:
        host = "0.0.0.0"
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("--web expects [HOST:]PORT, e.g. 8765 (this host only), '*:8765' "
                         "(all interfaces) or pkgscope.example.com:8765")
    return host, int(port)


def local_only(host):
    return host in ("127.0.0.1", "localhost", "::1")


def urls(host, port, scheme):
    """Addresses to print: with all interfaces the host name (FQDN) and its
    IP addresses - the ones other machines use."""
    if host not in ("0.0.0.0", "::"):
        return ["%s://%s:%d/" % (scheme, "[%s]" % host if ":" in host else host, port)]
    names = []
    fq = socket.getfqdn()
    for n in (fq, socket.gethostname()):
        if n and n.lower() not in [x.lower() for x in names] and not n.startswith("localhost"):
            names.append(n.lower())
    try:
        for info in socket.getaddrinfo(socket.gethostname(), port, socket.AF_INET, socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in names and not ip.startswith("127."):
                names.append(ip)
    except (OSError, socket.gaierror):
        pass
    return ["%s://%s:%d/" % (scheme, n, port) for n in names] or ["%s://<this host>:%d/" % (scheme, port)]


def tls_context(cert, key):
    """TLS with the given certificate (PEM; key in the same file or extra)."""
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):              # Python 3.7+
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    cert = os.path.expanduser(cert)
    key = os.path.expanduser(key) if key else None
    for what, path in (("certificate", cert), ("key", key)):
        if path and not os.path.isfile(path):
            raise ValueError(
                "%s file not found: %s (without --web-cert / web_cert a self-signed certificate is "
                "made at the first start)" % (what, os.path.abspath(path)))
    try:
        ctx.load_cert_chain(cert, key)
    except ssl.SSLError as e:
        raise ValueError("certificate %s%s not usable: %s (PEM expected; is the key the right one?)"
                         % (cert, " / key %s" % key if key else "", e.reason or e))
    return ctx


AUTO_CERT = os.path.join(os.path.dirname(ps_config.USER_CONFIG), "web-cert.pem")
AUTO_KEY = os.path.join(os.path.dirname(ps_config.USER_CONFIG), "web-key.pem")


def cert_names():
    """Names and addresses the certificate is valid for: what urls() prints."""
    names, ips = [], ["127.0.0.1"]
    for n in (socket.getfqdn(), socket.gethostname(), socket.gethostname().split(".")[0], "localhost"):
        n = (n or "").lower()
        if n and n not in names:
            names.append(n)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM):
            if info[4][0] not in ips:
                ips.append(info[4][0])
    except (OSError, socket.gaierror):
        pass
    return names, ips


def _cert_valid(path):
    """Certificate exists and is valid for at least another day."""
    try:
        r = subprocess.run(["openssl", "x509", "-checkend", "86400", "-noout", "-in", path],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return os.path.isfile(path)         # cannot check: keep it


def auto_cert(cert=AUTO_CERT, key=AUTO_KEY):
    """Self-signed certificate for the web view, created once (again when
    it expires) with the openssl command -> (cert, key, created)."""
    if os.path.isfile(cert) and os.path.isfile(key) and _cert_valid(cert):
        return cert, key, False
    if not shutil.which("openssl"):
        raise ValueError("the openssl command is needed to create the certificate of the web view "
                         "(or give one: --web-cert FILE --web-key FILE)")
    names, ips = cert_names()
    d = os.path.dirname(cert)
    if not os.path.isdir(d):
        os.makedirs(d, 0o700)
    # a config file instead of -addext: also works with OpenSSL 1.0 (RHEL 7)
    conf = "\n".join([
        "[req]", "distinguished_name = dn", "x509_extensions = ext", "prompt = no",
        "[dn]", "CN = %s" % names[0], "O = pkgscope web view",
        "[ext]", "basicConstraints = critical,CA:FALSE", "keyUsage = critical,digitalSignature,keyEncipherment",
        "extendedKeyUsage = serverAuth",
        "subjectAltName = " + ",".join(["DNS:%s" % n for n in names] + ["IP:%s" % i for i in ips]), ""])
    fd, cnf = tempfile.mkstemp(suffix=".cnf")
    old = os.umask(0o077)                   # the key: readable by the owner only
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(conf)
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "825",
                            "-config", cnf, "-keyout", key, "-out", cert],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    finally:
        os.umask(old)
        os.unlink(cnf)
    if r.returncode != 0:
        raise ValueError("creating the certificate failed: %s" % r.stdout.decode("utf-8", "replace").strip()[-300:])
    os.chmod(key, 0o600)
    log.info("web view: certificate created %s for %s", cert, ", ".join(names + ips))
    return cert, key, True


def fingerprint(cert):
    import ssl
    with open(cert) as fh:
        der = ssl.PEM_cert_to_DER_cert(fh.read())
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def serve(pk, cfg, listen, target, version, cert=None, key=None):
    host, port = parse_listen(listen)
    cert = cert or cfg.get("web_cert") or ""
    key = key or cfg.get("web_key") or ""
    created = None
    if not cert and not local_only(host):
        # reachable from other machines: https with a certificate of its own,
        # made at the first start (never the token in clear text)
        cert, key, created = auto_cert()
    ctx = tls_context(cert, key) if cert else None
    scheme = "https" if ctx else "http"
    cfg["auto_cve"] = False         # read only: no CVE check, nothing is saved
    token = cfg.get("web_token") or secrets.token_urlsafe(24)
    web = Web(pk, cfg, target)
    print("Loading the saved full scan of '%s' ..." % target, flush=True)
    with web.lock:
        web.refresh()
    if web.error:
        print(web.error, file=sys.stderr)
    cls = _Server
    if ":" in host:
        class _Server6(_Server):
            address_family = socket.AF_INET6
        cls = _Server6
    srv = cls((host, port), handler_for(web, token, version, secure=bool(ctx)))
    if ctx:
        # the handshake runs in the thread of the connection (first read),
        # so a slow or broken client does not hold up the others
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    port = srv.server_address[1]
    if created is not None:
        print("%s self-signed certificate %s\n  SHA-256 %s\n  The browser warns once: compare the fingerprint "
              "and accept it (or use one of your CA: --web-cert, see README)."
              % ("Created the" if created else "Using the", ps_config.short_path(cert), fingerprint(cert)))
    print("pkgscope web view (read only)%s - open:" % (" with TLS" if ctx else ""))
    for u in urls(host, port, scheme):
        print("  %s?token=%s" % (u, token))
    if not local_only(host):
        print("Firewall: open port %d/tcp on this host (where pkgscope runs) so the other machines can "
              "connect, e.g. firewall-cmd --add-port=%d/tcp or ufw allow %d/tcp." % (port, port, port))
    print("Ctrl-C ends it.", flush=True)
    log.info("web view on %s:%d (%s), target %s, results %s", host, port, scheme, target,
             ps_config.short_path(ps_backend.results_dirs(cfg)[0]))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        srv.server_close()
    return 0
