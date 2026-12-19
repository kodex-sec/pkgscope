"""Unit tests for ps_web (read-only web view)."""

import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pkgscope"))

import pkgscope  # noqa: E402
import ps_backend  # noqa: E402
import ps_config  # noqa: E402
import ps_web  # noqa: E402

ROWS = {
    "web01": {"minion": "web01", "os": "Debian GNU/Linux 12", "os_id": "debian", "os_version_id": "12",
              "status": "FOUND", "findings": [
                  {"category": "package", "location": "host",
                   "pkg": {"name": "openssl", "evr": "3.0.1-1", "mgr": "dpkg", "source": "openssl"}},
                  {"category": "package", "location": "host",
                   "pkg": {"name": "bash", "evr": "5.2-1", "mgr": "dpkg", "source": "bash"}}]},
    "db01": {"minion": "db01", "os": "Rocky Linux 9", "os_id": "rocky", "os_version_id": "9",
             "status": "FOUND", "findings": [
                 {"category": "package", "location": "host",
                  "pkg": {"name": "bash", "evr": "5.1-6.el9", "mgr": "rpm", "source": "bash"}}]},
}
CVE = {"web01": {"state": "done", "ecos": ["Debian:12"], "checked": 0, "notes": [], "matches": [
    {"cve": "CVE-2026-1", "severity": "HIGH", "score": 7.5, "scope": "host", "packages": ["dpkg:openssl 3.0.1-1"],
     "installed": "3.0.1-1", "fixed": ["3.0.2-1"], "advisories": ["DSA-1"], "source": "OSV",
     "ecos": ["Debian:12"], "summary": "openssl bug", "details": "", "refs": [], "published": ""}]},
       "db01": {"state": "done", "ecos": ["Rocky Linux:9"], "checked": 0, "notes": [], "matches": []}}


class ParseListen(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(ps_web.parse_listen("8765"), ("127.0.0.1", 8765))
        self.assertEqual(ps_web.parse_listen(":8765"), ("127.0.0.1", 8765))
        self.assertEqual(ps_web.parse_listen("0.0.0.0:80"), ("0.0.0.0", 80))
        self.assertEqual(ps_web.parse_listen("[::1]:8765"), ("::1", 8765))
        self.assertEqual(ps_web.parse_listen("*:8765"), ("0.0.0.0", 8765))
        self.assertEqual(ps_web.parse_listen("pkgscope.example.com:8765"), ("pkgscope.example.com", 8765))

    def test_urls(self):
        self.assertEqual(ps_web.urls("127.0.0.1", 8765, "http"), ["http://127.0.0.1:8765/"])
        self.assertEqual(ps_web.urls("::1", 8765, "https"), ["https://[::1]:8765/"])
        # all interfaces: the host name, never 0.0.0.0 or localhost
        for u in ps_web.urls("0.0.0.0", 8765, "https"):
            self.assertTrue(u.startswith("https://") and "0.0.0.0" not in u and "localhost" not in u, u)
        for bad in ("", "x", "70000", "host:"):
            self.assertRaises(ValueError, ps_web.parse_listen, bad)


class WebText(unittest.TestCase):
    def test_no_console_keys(self):
        self.assertEqual(ps_web.web_text("5 CVEs   Enter = details   sorted by CVSS (o: change)"),
                         "5 CVEs   click = details   sorted by CVSS")
        self.assertEqual(ps_web.web_text("3 more CVEs below 'high+' ('s' shows them)"), "3 more CVEs below 'high+'")
        self.assertEqual(ps_web.web_text("1 of 2 host packages affected (x)   'v' shows all packages"),
                         "1 of 2 host packages affected (x)")
        self.assertIn("console", ps_web.web_text("CVE check not started yet - press 'c'."))
        self.assertEqual(ps_web.web_text("2 by v (vulnerable only), 1 by d (distro)"),
                         "2 by 'vulnerable only', 1 by the Distro choice")


class Tls(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
    def test_https(self):
        import ssl
        import subprocess
        tmp = tempfile.mkdtemp()
        try:
            crt, key = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", key, "-out", crt],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            web = ps_web.Web.__new__(ps_web.Web)        # no data needed for the 403 / redirect
            srv = ps_web._Server(("127.0.0.1", 0), ps_web.handler_for(web, "secret", "test", secure=True))
            srv.socket = ps_web.tls_context(crt, key).wrap_socket(srv.socket, server_side=True,
                                                                   do_handshake_on_connect=False)
            t = threading.Thread(target=srv.serve_forever)
            t.daemon = True
            t.start()
            try:
                ctx = ssl.create_default_context(cafile=crt)
                ctx.check_hostname = False
                c = http.client.HTTPSConnection("127.0.0.1", srv.server_address[1], context=ctx, timeout=10)
                c.request("GET", "/?token=secret")
                r = c.getresponse()
                r.read()
                self.assertEqual(r.status, 303)
                self.assertIn("Secure", r.getheader("Set-Cookie"))
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            shutil.rmtree(tmp)


class AutoCert(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
    def test_made_once(self):
        tmp = tempfile.mkdtemp()
        try:
            crt, key = os.path.join(tmp, "cfg", "c.pem"), os.path.join(tmp, "cfg", "k.pem")
            self.assertTrue(ps_web.auto_cert(crt, key)[2])
            self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)
            fp = ps_web.fingerprint(crt)
            self.assertFalse(ps_web.auto_cert(crt, key)[2])        # second start: the same one
            self.assertEqual(ps_web.fingerprint(crt), fp)
            ps_web.tls_context(crt, key)                            # usable
        finally:
            shutil.rmtree(tmp)


class Server(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = ps_config.load()
        self.cfg.update({"results_dir": os.path.join(self.tmp, "results"), "cache_dir": os.path.join(self.tmp, "cache"), "use_kev": False,
                         "auto_cve": False, "min_severity": "HIGH"})
        ps_backend.save_data(self.cfg, "*", "*", ROWS, CVE)
        self.web = ps_web.Web(pkgscope, self.cfg, "*")
        self.srv = ps_web._Server(("127.0.0.1", 0), ps_web.handler_for(self.web, "secret", "test"))
        self.thread = threading.Thread(target=self.srv.serve_forever)
        self.thread.daemon = True
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp)

    def get(self, path, cookie="secret"):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=10)
        c.request("GET", path, headers={"Cookie": "%s=%s" % (ps_web.COOKIE, cookie)} if cookie else {})
        r = c.getresponse()
        body = r.read()
        c.close()
        return r, body

    def test_token_required(self):
        self.assertEqual(self.get("/api/state", cookie=None)[0].status, 403)
        self.assertEqual(self.get("/api/state", cookie="wrong")[0].status, 403)
        r, _ = self.get("/?token=secret", cookie=None)
        self.assertEqual(r.status, 303)
        self.assertIn("HttpOnly", r.getheader("Set-Cookie"))
        self.assertEqual(self.get("/api/state?token=secret", cookie=None)[0].status, 200)

    def test_state_filters(self):
        st = json.loads(self.get("/api/state")[1])
        self.assertEqual([r["minion"] for r in st["rows"]], ["db01", "web01"])
        self.assertEqual(st["rows"][1]["cves"].split(), ["1", "H1"])
        st = json.loads(self.get("/api/state?pkg=openssl")[1])
        self.assertEqual([(r["minion"], r["status"]) for r in st["rows"]], [("web01", "FOUND")])
        st = json.loads(self.get("/api/state?vuln=1")[1])
        self.assertEqual([r["minion"] for r in st["rows"]], ["web01"])
        st = json.loads(self.get("/api/state?cve=DSA-1")[1])
        self.assertEqual([r["minion"] for r in st["rows"]], ["web01"])

    def test_detail_and_click(self):
        d = json.loads(self.get("/api/detail?host=web01&tab=0")[1])
        groups = [ln for ln in d["lines"] if ln["k"] == "group"]
        self.assertEqual(len(groups), 1)
        opened = json.dumps([groups[0]["g"]])
        d = json.loads(self.get("/api/detail?host=web01&tab=0&open=" + ps_web.urllib.parse.quote(opened))[1])
        idx = [i for i, ln in enumerate(d["lines"]) if ln["k"] == "cve"]
        self.assertEqual(len(idx), 1)
        res = json.loads(self.get("/api/click?host=web01&tab=0&line=%d&open=%s"
                                  % (idx[0], ps_web.urllib.parse.quote(opened)))[1])
        self.assertEqual(res["popup"]["title"], "CVE-2026-1")
        # without 'open' the row is collapsed again: kept by the browser, not the server
        d = json.loads(self.get("/api/detail?host=web01&tab=0")[1])
        self.assertFalse([ln for ln in d["lines"] if ln["k"] == "cve"])

    def test_exploited_overview(self):
        import ps_vulndb
        old = (ps_vulndb.KEV, dict(ps_vulndb.KEV_STATE))
        try:
            ps_vulndb.KEV = {"CVE-2026-1": ["2026-12-01", "Known", "2026-12-22", "Apply updates.", "OpenSSL RCE"]}
            ps_vulndb.KEV_STATE.update(count=1, released="2026-12-16", version=old[1]["version"] + 1)
            pop = json.loads(self.get("/api/kev")[1])["popup"]
            text = "\n".join(pop["lines"])
            self.assertIn("CVE-2026-1", text)
            self.assertIn("web01", text)
            self.assertIn("ransomware", text)
            st = json.loads(self.get("/api/state?cve=kev")[1])
            self.assertEqual([r["minion"] for r in st["rows"]], ["web01"])
            self.assertIn("KEV1", st["rows"][0]["cves"])
        finally:
            ps_vulndb.KEV = old[0]
            ps_vulndb.KEV_STATE.clear()
            ps_vulndb.KEV_STATE.update(old[1], version=old[1]["version"] + 2)

    def test_export(self):
        r, body = self.get("/export/packages.csv?pkg=bash")
        self.assertEqual(r.status, 200)
        self.assertIn("attachment", r.getheader("Content-Disposition"))
        lines = body.decode("utf-8").strip().split("\n")
        self.assertEqual(len(lines), 3)         # header + bash on both hosts

    def test_newer_file_is_loaded(self):
        self.assertEqual(len(json.loads(self.get("/api/state")[1])["rows"]), 2)
        rows = dict(ROWS)
        rows["app01"] = dict(ROWS["db01"], minion="app01")
        path = ps_backend.save_data(self.cfg, "*", "*", rows, CVE)
        st = os.stat(path)
        os.utime(path, (st.st_atime, st.st_mtime + 5))
        self.assertEqual(len(json.loads(self.get("/api/state")[1])["rows"]), 3)

    def test_nothing_written(self):
        before = sorted(os.listdir(os.path.join(self.tmp, "results")))
        for p in ("/api/state", "/api/detail?host=web01&tab=3", "/export/cves.csv"):
            self.get(p)
        self.assertEqual(sorted(os.listdir(os.path.join(self.tmp, "results"))), before)


if __name__ == "__main__":
    unittest.main()
