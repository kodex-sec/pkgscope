"""Unit tests for ps_backend (parsing of the check script's return)."""

import base64
import gzip
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pkgscope"))

import ps_backend as B  # noqa: E402

RES = {"status": "FOUND", "os": "Rocky Linux 9.9", "findings": [{"category": "package", "version": "1"}],
       "containers": [{"location": "podman:a", "image": "nginx", "status": "Up"}]}


class ParseReturn(unittest.TestCase):
    def test_plain_json(self):
        r = B.parse_return("h", {"retcode": 0, "stdout": "note\n" + json.dumps(RES)})
        self.assertEqual((r["status"], r["error"], len(r["containers"])), ("FOUND", "", 1))

    def test_compressed(self):
        data = base64.b64encode(gzip.compress(json.dumps(RES).encode())).decode()
        r = B.parse_return("h", {"retcode": 0, "stdout": B.GZ_PREFIX + data})
        self.assertEqual((r["status"], r["os"], len(r["findings"])), ("FOUND", "Rocky Linux 9.9", 1))

    def test_broken_compressed(self):
        r = B.parse_return("h", {"retcode": 0, "stdout": B.GZ_PREFIX + "bm90IGd6aXA="})
        self.assertEqual(r["status"], "ERROR")

    def test_trimmed_by_salt(self):
        r = B.parse_return("h", {"retcode": 0, "stdout": "VALUE_TRIMMED"})
        self.assertIn("max_event_size", r["error"])



class ScriptVersion(unittest.TestCase):
    def test_kept_and_compared(self):
        ret = {"stdout": json.dumps({"status": "FOUND", "script_version": "1.6.0", "findings": []}), "retcode": 0}
        self.assertEqual(B.parse_return("k3s", ret)["script_version"], "1.6.0")
        rows = {"k3s": {"script_version": "1.6.0"}, "web": {"script_version": "1.7.1"},
                "new": {"script_version": "1.10.0"}, "old-save": {}, "bad": {"error": "x"}}
        self.assertEqual(B.old_scripts(rows, "1.7.1"), [("k3s", "1.6.0")])
        self.assertIn("1 host ran check script 1.6.0 (1.7.1 is current", B.old_scripts_text(rows, "1.7.1"))
        self.assertEqual(B.old_scripts_text(rows, ""), "")

    def test_local_script(self):
        cfg = {"local_script": os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "salt", "pkgscope",
                                            "pkgscope-check.sh")}
        self.assertTrue(B.version_tuple(B.local_script_version(cfg)) >= (1, 7, 1))


class ScriptArgs(unittest.TestCase):
    def test_process_ignore(self):
        import ps_config
        cfg = ps_config.load()
        cfg["process_ignore"] = ps_config.DEFAULTS["process_ignore"]
        self.assertNotIn("--proc-ignore", B.script_args(cfg, "php"))   # default: old scripts keep working
        cfg["process_ignore"] = "salt salt-* ansible*"
        a = B.script_args(cfg, "php")
        self.assertEqual(a[a.index("--proc-ignore") + 1], "salt salt-* ansible*")
        cfg["process_ignore"] = ""
        a = B.script_args(cfg, "php")
        self.assertEqual(a[a.index("--proc-ignore") + 1], "")


class KeepPrevious(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.cfg = {"results_dir": self.tmp}
        # only the temp dir: never the user's results in ~/.cache
        self._dirs = B.results_dirs
        B.results_dirs = lambda cfg: [self.tmp]

    def tearDown(self):
        import shutil
        B.results_dirs = self._dirs
        shutil.rmtree(self.tmp)

    def save(self, hosts, rescan=None):
        class R(object):
            component, target = "*", "*"
        run = R()
        run.rescan = rescan
        run.snapshot = lambda: {h: {"minion": h} for h in hosts}
        return B.save_results(self.cfg, run, {})

    def test_prev(self):
        self.assertIsNone(B.load_results(self.cfg, "*", "*", prev=True))
        path = self.save(["a"])
        self.assertFalse(os.path.exists(path + B.PREV))          # nothing to keep yet
        self.save(["a", "b"])
        self.assertEqual(sorted(B.load_results(self.cfg, "*", "*", prev=True)["rows"]), ["a"])
        self.assertEqual(sorted(B.load_results(self.cfg, "*", "*")["rows"]), ["a", "b"])
        self.assertEqual(os.stat(path + B.PREV).st_mode & 0o777, 0o600)
        self.save(["a", "b", "c"], rescan="c")                     # one host: .prev stays
        self.assertEqual(sorted(B.load_results(self.cfg, "*", "*", prev=True)["rows"]), ["a"])
        self.assertTrue(B.result_info(self.cfg, "*", "*", prev=True))
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith(".tmp")])


class OsName(unittest.TestCase):
    def test_version_added_when_missing(self):
        res = dict(RES, os="Red Hat Enterprise Linux", os_version_id="7.9")
        r = B.parse_return("h", {"retcode": 0, "stdout": json.dumps(res)})
        self.assertEqual(r["os"], "Red Hat Enterprise Linux 7.9")
        self.assertEqual(B.os_name("Rocky Linux 9.9 (Blue Onyx)", "9.9"), "Rocky Linux 9.9 (Blue Onyx)")
        self.assertEqual(B.os_name("Alpine Linux v3.21", "3.21.3"), "Alpine Linux v3.21")

    def test_saved_results(self):
        import tempfile
        tmp = tempfile.mkdtemp()
        cfg = {"results_dir": tmp}
        rows = {"h": {"minion": "h", "os": "Red Hat Enterprise Linux", "os_version_id": "7.9"}}
        B.save_data(cfg, "*", "*", rows, {})
        self.assertEqual(B.load_results(cfg, "*", "*")["rows"]["h"]["os"], "Red Hat Enterprise Linux 7.9")


class StubSalt(object):
    """Minions of a target; the 'down' ones do not respond."""
    def __init__(self, minions, down=()):
        self.minions, self.down = minions, set(down)

    def preview(self, target):
        return B.match_target(self.minions, target) if not target.startswith("G@") else list(self.minions)

    def _worker(self, run):
        for m in run.expected_list:
            run.add_row(B.parse_return(m, "Host did not respond") if m in self.down
                        else B.parse_return(m, {"retcode": 0, "stdout": json.dumps(RES)}))
        run.state = "done"


class StubSsh(object):
    path = "/x/hosts.csv"

    def __init__(self, hosts, dead=()):
        self.names, self.dead = hosts, set(dead)
        self.scanned = []

    def hosts(self):
        return [{"host": h, "user": "", "port": ""} for h in self.names]

    def _worker(self, run):
        for h in B.match_target(self.names, run.scan_target):
            self.scanned.append(h)
            run.add_row(B.parse_return(h, "ssh: connect refused") if h in self.dead
                        else B.parse_return(h, {"retcode": 0, "stdout": json.dumps(RES)}))
        run.state = "done"


class SaltAndSsh(unittest.TestCase):
    def run_(self, salt, ssh, target="*"):
        b = B.CombinedBackend({}, salt=salt, ssh=ssh)
        run = B.Run("*", target)
        b._worker(run)
        return run

    def test_minion_for(self):
        self.assertEqual(B.minion_for("WEB01", ["web01"]), "web01")
        self.assertEqual(B.minion_for("db01.example.com", ["db01", "web01"]), "db01")
        self.assertIsNone(B.minion_for("app01", ["db01"]))

    def test_ssh_only_for_hosts_salt_does_not_scan(self):
        ssh = StubSsh(["web01", "db01.example.com", "app01", "dead01"], dead=["dead01"])
        run = self.run_(StubSalt(["web01", "db01"], down=["db01"]), ssh)
        self.assertEqual(run.state, "done")
        self.assertEqual(sorted(run.rows), ["app01", "db01", "dead01", "web01"])
        self.assertNotIn("web01", ssh.scanned)                  # answered by Salt: not twice
        self.assertEqual(sorted(ssh.scanned), ["app01", "db01.example.com", "dead01"])
        db = run.rows["db01"]                                   # Salt failed, ssh took over: minion name
        self.assertFalse(db["error"])
        self.assertTrue(any("Salt did not reach" in n for n in db["notes"]))
        self.assertIn("ssh", run.rows["dead01"]["error"])
        self.assertEqual(run.rows["web01"]["notes"], [])

    def test_both_fail(self):
        run = self.run_(StubSalt(["db01"], down=["db01"]), StubSsh(["db01"], dead=["db01"]))
        self.assertIn("Salt: Host did not respond; ssh:", run.rows["db01"]["error"])

    def test_rescan_of_a_twin(self):
        # the row is named after the minion, the hosts file has the long name
        ssh = StubSsh(["db01.example.com"])
        run = self.run_(StubSalt(["db01"], down=["db01"]), ssh, "L@db01")
        self.assertEqual(list(run.rows), ["db01"])
        self.assertFalse(run.rows["db01"]["error"])

    def test_grain_target(self):
        ssh = StubSsh(["web01", "app01"])
        run = self.run_(StubSalt(["web01"]), ssh, "G@os:Debian")
        self.assertEqual(list(run.rows), ["web01"])
        self.assertEqual(ssh.scanned, [])
        self.assertIn("without a Salt minion are not scanned", run.error)

    def test_only_with_salt_and_a_hosts_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".csv") as fh:
            fh.write("host\napp01\n")
            fh.flush()
            cfg = {"backend": "salt", "ssh_hosts_file": fh.name, "salt_cmd": ["salt"]}
            self.assertEqual(B.make_backend(cfg).name, "salt+ssh")
            self.assertEqual(B.make_backend(dict(cfg, salt_with_ssh=False)).name, "salt")
            self.assertEqual(B.make_backend(dict(cfg, backend="fake")).name, "fake-salt")   # demo: never real hosts
            self.assertEqual(B.make_backend(dict(cfg, backend="ssh")).name, "ssh")
        from unittest import mock
        with mock.patch.object(B, "hosts_file", return_value="/nonexistent/h.csv"):     # no hosts file anywhere
            self.assertEqual(B.make_backend({"backend": "salt", "salt_cmd": ["salt"]}).name, "salt")


if __name__ == "__main__":
    unittest.main()
