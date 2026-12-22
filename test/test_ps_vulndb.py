"""Unit tests for ps_vulndb (memory use of the CVE cache)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pkgscope"))

import copy  # noqa: E402
import json  # noqa: E402
from unittest import mock  # noqa: E402

import ps_config  # noqa: E402
import ps_vulndb as V  # noqa: E402

REC = {
    "id": "RLSA-2026:1", "aliases": ["CVE-2026-1"], "summary": "Important: x", "details": "d" * 9000,
    "published": "2026-01-01", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "references": [{"type": "WEB", "url": "https://example.org/%d" % i} for i in range(30)],
    "affected": [{"package": {"ecosystem": "Rocky Linux:9", "name": "x", "purl": "pkg:rpm/x"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0:1.2-3.el9"}]}],
                  "versions": ["1.%d" % i for i in range(5000)],
                  "ecosystem_specific": {"severity": "Important", "other": "y" * 1000}}],
}


class Ecosystems(unittest.TestCase):
    def test_mapping(self):
        cfg = {"ecosystems": copy.deepcopy(ps_config.DEFAULTS["ecosystems"])}
        e = V.ecosystems_for
        self.assertEqual(e("wolfi", "20230201", "", cfg), ["Wolfi"])
        self.assertEqual(e("wolfi", "", "", cfg), ["Wolfi"])                # rolling, no VERSION_ID
        self.assertEqual(e("chainguard", "20230214", "", cfg), ["Chainguard", "Wolfi"])
        self.assertEqual(e("azurelinux", "3.0", "", cfg), ["Azure Linux:3"])
        self.assertEqual(e("mariner", "2.0", "", cfg), ["Azure Linux:2"])
        # unchanged: a version is still needed where the ecosystem has one
        self.assertEqual(e("debian", "12", "", cfg), ["Debian:12"])
        self.assertEqual(e("debian", "", "", cfg), [])
        self.assertEqual(e("ubuntu", "", "debian", cfg), [])
        self.assertEqual(e("ubuntu", "24.04", "debian", cfg), ["Ubuntu:24.04:LTS"])

    def test_derivative_with_own_version(self):
        """ID_LIKE with a version of its own: not checked (OSV answers a
        made-up ecosystem with no CVEs - a clean host by mistake)."""
        cfg = {"ecosystems": copy.deepcopy(ps_config.DEFAULTS["ecosystems"])}
        e = V.ecosystems_for
        self.assertEqual(e("amzn", "2023", "centos rhel fedora", cfg), [])
        self.assertEqual(e("linuxmint", "21.3", "ubuntu debian", cfg), [])
        self.assertEqual(e("kali", "2024.4", "debian", cfg), [])
        self.assertEqual(e("pop", "22.04", "ubuntu debian", cfg), ["Ubuntu:22.04:LTS"])
        self.assertEqual(e("raspbian", "12", "debian", cfg), ["Debian:12"])
        self.assertEqual(e("eurolinux", "9.4", "rhel fedora centos", cfg)[0], "Red Hat:enterprise_linux:9::baseos")


class Kev(unittest.TestCase):
    RAW = {"catalogVersion": "2026.12.16", "dateReleased": "2026-12-16T12:00:00Z", "vulnerabilities": [
        {"cveID": "CVE-2026-1", "dateAdded": "2026-12-09", "knownRansomwareCampaignUse": "Known",
         "dueDate": "2026-12-30", "requiredAction": "Apply updates.", "vulnerabilityName": "X RCE"}]}

    def tearDown(self):
        V.KEV = {}
        V.KEV_STATE.update(count=0, error="", version=V.KEV_STATE["version"] + 1)

    def test_load_cache_and_fallback(self):
        tmp = tempfile.mkdtemp()

        class Http(object):
            calls, fail = 0, False

            def request(self, url, data=None):
                Http.calls += 1
                if Http.fail:
                    raise V.HttpError(0, "offline")
                return Kev.RAW
        cfg = {"cache_ttl_hours": 24}
        V.load_kev(cfg, Http(), tmp)
        self.assertEqual(V.KEV_STATE["count"], 1)
        self.assertTrue(V.is_kev({"cve": "cve-2026-1"}))
        self.assertEqual(V.kev_info("CVE-2026-1")["ransomware"], "Known")
        V.load_kev(cfg, Http(), tmp)                        # within the cache time: no request
        self.assertEqual(Http.calls, 1)
        os.utime(os.path.join(tmp, "kev.json"), (0, 0))     # expired and offline: the old list is used
        Http.fail = True
        V.KEV = {}
        V.load_kev(cfg, Http(), tmp)
        self.assertTrue(V.is_kev({"cve": "CVE-2026-1"}))
        self.assertIn("older", V.KEV_STATE["source"])
        V.load_kev({"use_kev": False}, Http(), tmp)
        self.assertIn("off", V.KEV_STATE["error"])


class UnchangedHosts(unittest.TestCase):
    ROW = {"minion": "h1", "os_id": "debian", "os_version_id": "12", "containers": [],
           "findings": [{"category": "package", "location": "host",
                         "pkg": {"mgr": "dpkg", "name": "bash", "evr": "5.2-1", "source": "bash"}}]}

    def setUp(self):
        tmp = tempfile.mkdtemp()
        cfg = ps_config.load()
        cfg.update({"cache_dir": tmp, "log_dir": tmp, "cve_processes": 1, "use_nvd": False, "use_kev": False})
        self.c = V.CveChecker(cfg)
        self.prev = {"state": "done", "matches": [{"cve": "CVE-2026-1", "severity": "HIGH"}], "notes": [],
                     "ecos": ["Debian:12"], "checked": V.time.time(),
                     "fp": V.row_fingerprint(self.ROW, "*", cfg)}

    def test_fingerprint(self):
        cfg = self.c.cfg
        fp = V.row_fingerprint(self.ROW, "*", cfg)
        same = copy.deepcopy(self.ROW)
        same["findings"].append({"category": "file", "location": "/usr/bin/bash"})     # not a package
        self.assertEqual(V.row_fingerprint(same, "*", cfg), fp)
        newer = copy.deepcopy(self.ROW)
        newer["findings"][0]["pkg"]["evr"] = "5.2-2"
        self.assertNotEqual(V.row_fingerprint(newer, "*", cfg), fp)
        self.assertNotEqual(V.row_fingerprint(dict(self.ROW, os_version_id="13"), "*", cfg), fp)

    def test_taken_over(self):
        self.c.submit(self.ROW, "*", prev=self.prev)
        self.assertEqual(self.c.get("h1")["matches"], self.prev["matches"])          # at once, no check
        self.assertEqual(self.c.reused, 1)
        self.assertTrue(self.c.q.empty())

    def test_checked_again(self):
        for prev in (dict(self.prev, fp="other"),                                   # packages changed
                     dict(self.prev, checked=V.time.time() - 25 * 3600),             # older than the cache time
                     dict(self.prev, state="incomplete"),                            # queries had failed
                     dict(self.prev, fp=None)):                                      # saved by an older version
            self.c.reset()
            with mock.patch.object(self.c.q, "put") as put:
                self.c.submit(self.ROW, "*", prev=prev)
            self.assertEqual(put.call_count, 1, prev)
            self.assertEqual(self.c.reused, 0)


class WorkerProcesses(unittest.TestCase):
    def test_count(self):
        from unittest import mock
        with mock.patch.object(V.os, "cpu_count", return_value=4), \
                mock.patch.object(V, "mem_available_mb", return_value=None):
            self.assertEqual(V.process_count({}), 8)                                  # default: 2 per core
            self.assertEqual(V.process_count({"cve_processes_per_core": 4}), 16)
            self.assertEqual(V.process_count({"cve_processes_per_core": 100}), 64)    # at most 64
            self.assertEqual(V.process_count({"cve_processes": 3}), 3)                # fixed number first
            self.assertEqual(V.process_count({"cve_processes": 1, "cve_processes_per_core": 4}), 1)
        with mock.patch.object(V.os, "cpu_count", return_value=4), \
                mock.patch.object(V, "mem_available_mb", return_value=1000):
            self.assertEqual(V.process_count({}), 2)                                  # 1 GB free: 2, not 8

    def test_full_scan_checked_in_a_process(self):
        # no packages: no network, but the whole way through a worker process
        tmp = tempfile.mkdtemp()
        cfg = ps_config.load()
        cfg.update({"cache_dir": tmp, "log_dir": tmp, "cve_processes": 2, "use_nvd": False, "use_kev": False})
        c = V.CveChecker(cfg)
        row = {"minion": "h1", "os_id": "debian", "os_version_id": "12", "findings": [], "containers": []}
        try:
            c.submit(row, "*")
            for _ in range(600):
                if not c.busy():
                    break
                V.time.sleep(0.1)
            self.assertEqual(c.get("h1")["state"], "done")
            self.assertEqual(c.proc_checks, 1)              # checked in a worker process
            for _ in range(50):                             # ended when the check is done (memory)
                if c.procs is None:
                    break
                V.time.sleep(0.1)
            self.assertIsNone(c.procs)
        finally:
            if c.procs:
                c.procs.shutdown()


class HttpClient(unittest.TestCase):
    """Keep-alive, gzip, retry on 429, a connection closed by the server."""
    def setUp(self):
        import gzip as gz
        import http.server
        import threading
        st = self.st = {"conns": set(), "n": 0, "fail": 0}

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"           # keep-alive

            def log_message(self, *a):
                pass

            def do_GET(self):
                st["n"] += 1
                st["conns"].add(self.client_address[1])
                if st["fail"]:
                    st["fail"] -= 1
                    self.send_response(429)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = json.dumps({"id": self.path, "x": "y" * 5000}).encode()
                if "gzip" in (self.headers.get("Accept-Encoding") or ""):
                    body = gz.compress(body)
                    self.send_response(200)
                    self.send_header("Content-Encoding", "gzip")
                else:
                    self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                if self.path.endswith("/close"):
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(body)
        import socketserver

        class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True               # an idle keep-alive connection does not block shutdown
        self.srv = S(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]
        self.http = V.Http({"http_timeout": 5})
        self.http.proxied = False

    def tearDown(self):
        for c in self.http.local.__dict__.get("conns", {}).values():
            c.close()
        self.srv.shutdown()
        self.srv.server_close()

    def test_keepalive_gzip(self):
        for i in range(5):
            self.assertEqual(self.http.request(self.base + "/v/%d" % i)["id"], "/v/%d" % i)
        self.assertEqual(len(self.st["conns"]), 1)          # one connection for all

    def test_server_closes(self):
        self.http.request(self.base + "/close")
        self.assertEqual(self.http.request(self.base + "/next")["id"], "/next")
        self.assertEqual(len(self.st["conns"]), 2)

    def test_retry_429(self):
        import unittest.mock as mock
        self.st["fail"] = 1
        with mock.patch.object(V.time, "sleep"):
            self.assertEqual(self.http.request(self.base + "/r")["id"], "/r")
        self.assertEqual(self.st["n"], 2)


class UnchangedRecords(unittest.TestCase):
    def test_same_time(self):
        self.assertTrue(V._same_time("2026-12-05T16:47:32.988217Z", "2026-12-05T16:47:32.988217180Z"))
        self.assertFalse(V._same_time("2026-12-05T16:47:32.988217Z", "2026-12-06T10:00:00.000001Z"))
        self.assertFalse(V._same_time("", "2026-12-05T16:47:32Z"))

    def test_expired_record_reused_while_unchanged(self):
        tmp = tempfile.mkdtemp()
        cache = V.DiskCache(tmp, 24)
        rec = dict(REC, modified="2026-12-05T16:47:32.988217180Z")
        cache.put("osvv", rec["id"], rec)
        p = cache._path("osvv", rec["id"])
        os.utime(p, (0, 0))                                 # older than the cache time
        cache.mem = {}

        class Http(object):
            calls = 0

            def request(self, url, data=None):
                Http.calls += 1
                return dict(REC, modified="2026-12-09T08:00:00Z")
        osv = V.OSV({"osv_url": "https://x/v1"}, Http(), cache)
        self.assertEqual(osv.vuln(rec["id"], "2026-12-05T16:47:32.988217Z")["id"], rec["id"])
        self.assertEqual(Http.calls, 0)                     # unchanged: no request
        self.assertGreater(os.path.getmtime(p), 1)          # and kept for another cache time
        cache.mem = {}
        os.utime(p, (0, 0))
        self.assertEqual(osv.vuln(rec["id"], "2026-12-09T08:00:00Z")["modified"], "2026-12-09T08:00:00Z")
        self.assertEqual(Http.calls, 1)                     # changed at OSV: loaded again


class PagedQueries(unittest.TestCase):
    """Kernel packages: thousands of vulns over several pages - only IDs via
    querybatch, the records one by one (never /v1/query with full records)."""

    def osv(self, tmp, pages, fail_eco=False):
        calls = []

        class Http(object):
            def request(self, url, data=None):
                calls.append((url, data))
                if url.endswith("/querybatch"):
                    if fail_eco:
                        raise V.HttpError(400, "bad ecosystem")
                    res = []
                    for q in data["queries"]:
                        n = int(q.get("page_token") or 0)
                        r = {"vulns": [{"id": "V-%d" % n, "modified": "2026-12-01T00:00:00Z"}]}
                        if n + 1 < pages:
                            r["next_page_token"] = str(n + 1)
                        res.append(r)
                    return {"results": res}
                vid = url.rsplit("/", 1)[1]
                return dict(REC, id=vid, modified="2026-12-01T00:00:00Z")
        return V.OSV({"osv_url": "https://x/v1"}, Http(), V.DiskCache(tmp, 24)), calls

    def test_prefetch_pages(self):
        with tempfile.TemporaryDirectory() as tmp:
            osv, calls = self.osv(tmp, 3)
            osv.good_ecos.add("Ubuntu:22.04:LTS")
            osv.prefetch([("Ubuntu:22.04:LTS", "linux", "5.15.0-1"), ("Ubuntu:22.04:LTS", "bash", "5.1")])
            self.assertEqual([c[0] for c in calls], ["https://x/v1/querybatch"] * 3)
            self.assertEqual(len(calls[1][1]["queries"]), 2)
            self.assertEqual([i[0] for i in osv.cache.get("osvq", "Ubuntu:22.04:LTS|linux|5.15.0-1")],
                             ["V-0", "V-1", "V-2"])
            self.assertFalse([c for c in calls if c[0].endswith("/query")])

    def test_query_ids_then_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            osv, calls = self.osv(tmp, 2)
            vulns = osv.query("Debian:12", "linux", "6.1")
            self.assertEqual([v["id"] for v in vulns], ["V-0", "V-1"])
            self.assertTrue(all(v.get("_compact") for v in vulns))
            self.assertFalse([c for c in calls if c[0].endswith("/query")])
            n = len(calls)
            osv.query("Debian:12", "linux", "6.1")              # cached
            self.assertEqual(len(calls), n)

    def test_unknown_ecosystem(self):
        with tempfile.TemporaryDirectory() as tmp:
            osv, _ = self.osv(tmp, 1, fail_eco=True)
            self.assertRaises(V.EcosystemUnknown, osv.query, "Nope:1", "x", "1")
            self.assertIn("Nope:1", osv.bad_ecos)

    def test_too_many_pages_not_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            osv, _ = self.osv(tmp, 10)
            osv.MAX_PAGES = 3
            self.assertRaises(V.HttpError, osv.query, "Debian:12", "linux", "6.1")
            self.assertIsNone(osv.cache.get("osvq", "Debian:12|linux|6.1"))


class WorkerEndsWithProgram(unittest.TestCase):
    def test_orphan_exits(self):
        import subprocess
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pkgscope")
        child = ("import os, sys, time; sys.path.insert(0, %r); import ps_vulndb; "
                 "ps_vulndb._watch_parent(os.getppid(), 0.1); print(os.getpid(), flush=True); time.sleep(30)" % here)
        parent = ("import subprocess, sys; p = subprocess.Popen([sys.executable, '-c', %r], "
                  "stdout=subprocess.PIPE); print(p.stdout.readline().decode().strip(), flush=True)" % child)
        out = subprocess.run([sys.executable, "-c", parent], stdout=subprocess.PIPE, timeout=30).stdout
        pid = int(out.split()[0])
        for _ in range(100):
            try:
                os.kill(pid, 0)
            except OSError:
                break
            V.time.sleep(0.1)
        else:
            os.kill(pid, 9)
            self.fail("worker still running after its parent ended")


class CompactRecords(unittest.TestCase):
    def test_same_entries(self):
        full = V.osv_entries(REC, "Rocky Linux:9", ["x"])
        small = V.osv_entries(V.compact_osv(REC), "Rocky Linux:9", ["x"])
        self.assertEqual(full, small)
        self.assertEqual(small[0]["fixed"], ["1.2-3.el9"])
        self.assertEqual(small[0]["severity_distro"], "HIGH")

    def test_drops_version_lists(self):
        c = V.compact_osv(REC)
        self.assertNotIn("versions", c["affected"][0])
        self.assertIs(V.compact_osv(c), c)          # idempotent


class MemoryLimit(unittest.TestCase):
    def test_lru(self):
        with tempfile.TemporaryDirectory() as d:
            c = V.DiskCache(d, 24)
            c.MEM_LIMIT = {"osvv": 2}
            for i in range(3):
                c.put("osvv", "k%d" % i, {"id": "k%d" % i})
            self.assertEqual(list(c.mem["osvv"]), ["k1", "k2"])
            self.assertEqual(c.get("osvv", "k0")["id"], "k0")      # read from disk again


class SharedAnswers(unittest.TestCase):
    """Hosts with the same packages: each query is evaluated once per check."""

    def test_second_host_reuses_answers(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = dict(copy.deepcopy(ps_config.DEFAULTS), cache_dir=d, use_nvd=False, use_kev=False)
            ch = V.CveChecker(cfg)
            calls = []
            ch.osv.query = lambda eco, name, ver: calls.append((eco, name, ver)) or [REC]
            ch.osv.prefetch = lambda keys: None

            def row(m):
                return {"minion": m, "os_id": "rocky", "os_version_id": "9.4", "os_like": "rhel",
                        "findings": [{"category": "package", "location": "rpm:x",
                                      "pkg": {"mgr": "rpm", "name": "x", "evr": "1.0-1.el9"}}]}
            first = ch.check_row(row("a"), "*")[0]
            n = len(calls)
            second = ch.check_row(row("b"), "*")[0]
            self.assertTrue(first)
            self.assertEqual(first, second)
            self.assertEqual(len(calls), n)             # nothing queried again
            ch._memo_clear()
            ch.check_row(row("c"), "*")
            self.assertEqual(len(calls), 2 * n)         # after the check: asked again


if __name__ == "__main__":
    unittest.main()
