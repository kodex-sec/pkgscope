"""Tests of the data logic (pkgscope/ps_data.py) with small made-up results.

Run from the repository root:  python3 -m unittest discover -s test
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pkgscope"))

import ps_data as D  # noqa: E402


def match(cve, labels, severity="CRITICAL", score=9.8, fixed=None, scope="host", installed=None):
    return {"cve": cve, "packages": labels, "severity": severity, "score": score,
            "fixed": fixed or [], "scope": scope,
            "installed": installed or (labels[0].split(" ", 1)[1] if labels and " " in labels[0] else "")}


def pkg_finding(mgr, name, evr, container=None, os_id=None):
    p = {"mgr": mgr, "name": name, "evr": evr}
    if os_id:
        p["os_id"] = os_id
    if container:
        return {"category": "container_exec", "location": container, "pkg": p}
    return {"category": "package", "location": "%s:%s" % (mgr, name), "pkg": p}


K1, K2, K3 = "5.14.0-687.48.1.el9_8", "5.14.0-687.59.1.el9_8", "5.14.0-741.27.1.el9_9"


class PackageCounting(unittest.TestCase):
    """A CVE names every affected installed version (several kernels): it must
    count once per version, not once per label of the package name."""

    def setUp(self):
        self.ms = [
            match("CVE-2026-1", ["rpm:kernel %s" % K1, "rpm:kernel-core %s" % K1,
                                 "rpm:kernel %s" % K2, "rpm:kernel-core %s" % K2], fixed=[K3]),
            match("CVE-2026-2", ["rpm:kernel %s" % K1, "rpm:kernel %s" % K2, "rpm:kernel %s" % K3]),
        ]
        self.vulns = D.package_vulns(self.ms)

    def test_counted_per_installed_version(self):
        self.assertEqual(self.vulns[("host", "rpm:kernel", K1)]["count"], 2)
        self.assertEqual(self.vulns[("host", "rpm:kernel", K2)]["count"], 2)
        self.assertEqual(self.vulns[("host", "rpm:kernel", K3)]["count"], 1)

    def test_vuln_of_matches_the_version_of_the_finding(self):
        self.assertEqual(D.vuln_of(self.vulns, pkg_finding("rpm", "kernel", K3))["count"], 1)
        self.assertIsNone(D.vuln_of(self.vulns, pkg_finding("rpm", "bash", "5.2")))

    def test_cves_of_package_only_this_version(self):
        self.assertEqual([m["cve"] for m in D.cves_of_package(self.ms, pkg_finding("rpm", "kernel", K3))],
                         ["CVE-2026-2"])
        self.assertEqual(len(D.cves_of_package(self.ms, pkg_finding("rpm", "kernel", K1))), 2)

    def test_label_without_version_matches_every_version(self):
        vulns = D.package_vulns([match("CVE-2026-3", ["rpm:foo"])])
        self.assertEqual(D.vuln_of(vulns, pkg_finding("rpm", "foo", "1.0"))["count"], 1)

    def test_top_severity_and_fixes(self):
        v = D.package_vulns([match("CVE-1", ["dpkg:a 1"], "HIGH", 7.5, ["2"]),
                             match("CVE-2", ["dpkg:a 1"], "CRITICAL", 9.8, ["3"])])[("host", "dpkg:a", "1")]
        self.assertEqual((v["count"], v["top"], sorted(v["fixed"])), (2, "CRITICAL", ["2", "3"]))
        self.assertEqual(D.update_to(v["fixed"]), "3")


class Containers(unittest.TestCase):

    def test_container_package_without_os_release(self):
        # guacd: no /etc/os-release in the container -> no os_id, still a container package
        f = pkg_finding("apk", "musl", "1.2.2-r7", container="podman:guacd")
        self.assertTrue(D.is_container_pkg(f))
        self.assertEqual(D.pkg_scope(f), "container:podman:guacd")
        self.assertFalse(D.is_container_pkg(pkg_finding("rpm", "bash", "5.2")))

    def test_container_cve_does_not_count_for_the_host(self):
        ms = [match("CVE-1", ["dpkg:curl 8.14"], scope="container:podman:web")]
        vulns = D.package_vulns(ms)
        self.assertIsNone(D.vuln_of(vulns, pkg_finding("dpkg", "curl", "8.14")))
        self.assertEqual(D.vuln_of(vulns, pkg_finding("dpkg", "curl", "8.14", container="podman:web"))["count"], 1)

    def test_same_image_groups(self):
        a = [pkg_finding("dpkg", "curl", "8.14", container="podman:a")]
        b = [pkg_finding("dpkg", "curl", "8.14", container="podman:b")]
        c = [pkg_finding("dpkg", "curl", "8.15", container="podman:c")]     # same image, other packages
        d = [pkg_finding("dpkg", "curl", "8.14", container="podman:d")]     # no image known
        by_loc = {"podman:a": a, "podman:b": b, "podman:c": c, "podman:d": d}
        images = {"podman:a": "img:1", "podman:b": "img:1", "podman:c": "img:1"}
        self.assertEqual(D.same_image_groups(by_loc, images), {"podman:b": "podman:a"})

    def test_container_packages(self):
        fs = [pkg_finding("dpkg", "curl", "8.14", container="podman:a"), pkg_finding("rpm", "bash", "5.2"),
              {"category": "container", "location": "podman:a"}]
        self.assertEqual(list(D.container_packages(fs)), ["podman:a"])


class StoppedContainers(unittest.TestCase):

    def test_stopped_listed_with_same_image_hint(self):
        row = {"containers": [
            {"location": "podman:web", "image": "nginx:1.27", "status": "Up 3 days"},
            {"location": "podman:web-old", "image": "nginx:1.27", "status": "Exited (0) 5 days ago"},
            {"location": "podman:db", "image": "postgres:16", "status": "Created"},
            {"location": "podman:legacy", "image": "redis:7"},          # scan before 1.4.0: no status
        ]}
        sc = D.stopped_containers(row)
        self.assertEqual([c["location"] for c in sc], ["podman:db", "podman:web-old"])
        self.assertEqual(dict((c["location"], c["same_as"]) for c in sc),
                         {"podman:db": None, "podman:web-old": "podman:web"})

    def test_is_stopped(self):
        self.assertFalse(D.is_stopped({"status": "Up 2 hours (healthy)"}))
        self.assertTrue(D.is_stopped({"status": "Exited (137) 1 hour ago"}))
        self.assertFalse(D.is_stopped({}))


class Kernels(unittest.TestCase):

    def run_(self, mgr, name, evr, uname):
        return D.kernel_running({"mgr": mgr, "name": name, "evr": evr}, uname)

    def test_rhel(self):
        self.assertTrue(self.run_("rpm", "kernel-core", K3, K3 + ".x86_64"))
        self.assertFalse(self.run_("rpm", "kernel", K1, K3 + ".x86_64"))
        self.assertTrue(self.run_("rpm", "kernel", "0:" + K3, K3 + ".aarch64"))    # epoch

    def test_suse(self):
        self.assertTrue(self.run_("rpm", "kernel-default", "6.4.0-150600.23.25.1", "6.4.0-150600.23.25-default"))
        self.assertFalse(self.run_("rpm", "kernel-default", "6.4.0-150600.23.20.1", "6.4.0-150600.23.25-default"))

    def test_debian_ubuntu(self):
        self.assertTrue(self.run_("dpkg", "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "6.12.48+deb13-amd64"))
        self.assertFalse(self.run_("dpkg", "linux-image-6.12.41+deb13-amd64", "6.12.41-1", "6.12.48+deb13-amd64"))
        self.assertTrue(self.run_("dpkg", "linux-modules-6.8.0-45-generic", "6.8.0-45.45", "6.8.0-45-generic"))

    def test_alpine(self):
        self.assertTrue(self.run_("apk", "linux-lts", "6.6.58-r0", "6.6.58-0-lts"))

    def test_not_a_kernel_or_unknown(self):
        self.assertIsNone(self.run_("dpkg", "linux-image-amd64", "6.12.48-1", "6.12.48+deb13-amd64"))  # meta
        self.assertIsNone(self.run_("dpkg", "linux-libc-dev", "6.12.48-1", "6.12.48+deb13-amd64"))
        self.assertIsNone(self.run_("rpm", "kernel-devel", K3, K3 + ".x86_64"))
        self.assertIsNone(self.run_("rpm", "kernel", K3, ""))          # older scan without 'kernel'

    def test_labels_running_ignores_other_kernel_source_packages(self):
        u = K3 + ".x86_64"
        self.assertFalse(D.labels_running(["rpm:kernel %s" % K1, "rpm:kernel-devel %s" % K3, "rpm:perf %s" % K3], u))
        self.assertTrue(D.labels_running(["rpm:kernel %s" % K1, "rpm:kernel %s" % K3], u))
        self.assertIsNone(D.labels_running(["rpm:perf %s" % K3], u))

    def test_match_running(self):
        row = {"kernel": K3 + ".x86_64"}
        self.assertFalse(D.match_running(match("CVE-1", ["rpm:kernel %s" % K1]), row))
        self.assertIsNone(D.match_running(match("CVE-1", ["rpm:kernel %s" % K1], scope="container:podman:a"), row))
        self.assertIsNone(D.match_running(match("CVE-1", ["rpm:kernel %s" % K1]), {}))


class CveTab(unittest.TestCase):

    def test_one_row_per_installed_kernel_version(self):
        ms = [match("CVE-2026-1", ["rpm:kernel %s" % K1, "rpm:kernel-core %s" % K1, "rpm:kernel %s" % K2]),
              match("CVE-2026-2", ["rpm:kernel %s" % K2])]
        rows = dict((g["installed"], g) for g in D.cve_groups("srv1", ms))
        self.assertEqual(sorted(rows), [K1, K2])
        self.assertEqual(len(rows[K1]["cves"]), 1)
        self.assertEqual(len(rows[K2]["cves"]), 2)
        self.assertEqual(rows[K1]["pkg"], "kernel (+1)")
        self.assertEqual(rows[K2]["labels"], ["rpm:kernel %s" % K2])

    def test_subpackages_with_own_versions_stay_one_row(self):
        # samba: libldb2, libtalloc2 ... have version numbers of their own
        ms = [match("CVE-2026-9", ["dpkg:libldb2 2:2.11.0", "dpkg:libtalloc2 2:2.4.3", "dpkg:libtdb1 2:1.4.13"],
                    installed="2:2.11.0")]
        gs = D.cve_groups("srv1", ms)
        self.assertEqual(len(gs), 1)
        self.assertEqual(gs[0]["pkg"], "libldb2 (+2)")      # shortest name, then A-Z

    def test_order_inside_a_row_and_update(self):
        ms = [match("CVE-2026-10536", ["dpkg:curl 8"], score=9.8, fixed=["9"]),
              match("CVE-2026-9079", ["dpkg:curl 8"], score=9.8),
              match("CVE-2026-500", ["dpkg:curl 8"], score=7.5, severity="HIGH", fixed=["10"])]
        g = D.cve_groups("h", ms)[0]
        # CVSS first, then the CVE number numerically (9079 before 10536)
        self.assertEqual([m["cve"] for m in g["cves"]], ["CVE-2026-9079", "CVE-2026-10536", "CVE-2026-500"])
        self.assertEqual((g["severity"], g["score"]), ("CRITICAL", 9.8))
        self.assertEqual(g["update"], "10 (1 without fix)")

    def test_package_cell(self):
        self.assertEqual(D.package_cell(["rpm:kernel-core 1", "rpm:kernel 1", "rpm:kernel-modules 1"]), "kernel (+2)")
        self.assertEqual(D.package_cell(["dpkg:curl 8"], "container:podman:web"), "curl [web]")


class CveList(unittest.TestCase):

    def test_catalog_merges_hosts_and_sorts_by_cvss(self):
        results = {
            "web01": {"matches": [match("CVE-2026-9079", ["dpkg:curl 8"], "CRITICAL", 9.8),
                                  match("CVE-2026-500", ["dpkg:libxml2 2"], "MEDIUM", 5.5)]},
            "db01": {"matches": [match("CVE-2026-9079", ["rpm:libcurl 8", "rpm:curl 8"], "HIGH", 7.5),
                                 match("CVE-2026-10536", ["rpm:curl 8"], "CRITICAL", 9.8)]},
            "app01": None,                                  # CVE check not run
        }
        cat = D.cve_catalog(results)
        self.assertEqual([c["cve"] for c in cat], ["CVE-2026-9079", "CVE-2026-10536", "CVE-2026-500"])
        c = cat[0]
        self.assertEqual((c["severity"], c["score"], sorted(c["hosts"])), ("CRITICAL", 9.8, ["db01", "web01"]))
        self.assertEqual(c["packages"], ["curl", "libcurl"])

    def test_cve_id(self):
        self.assertTrue(D.CVE_ID_RE.match("CVE-2026-12345"))
        self.assertTrue(D.CVE_ID_RE.match("cve-2026-1234"))
        self.assertFalse(D.CVE_ID_RE.match("CVE-2026-*"))

    def test_osv_affected(self):
        rec = {"affected": [
            {"package": {"ecosystem": "Debian:13", "name": "openssl"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.2-1"}]}]},
            {"package": {"ecosystem": "Debian:12", "name": "openssl"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
            {"ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}]},     # no package: skipped
        ]}
        self.assertEqual(D.osv_affected(rec), [("Debian:13", "openssl", "3.5.2-1"), ("Debian:12", "openssl", None)])


class SeveritySource(unittest.TestCase):
    """One source for the shown severity: the CVSS score or the distribution."""

    def test_cvss(self):
        m = {"score": 9.8, "severity_distro": "LOW"}
        self.assertEqual(D.effective_severity(m, "cvss"), "CRITICAL")
        self.assertEqual(D.effective_severity({"score": 7.5, "severity_distro": None}, "cvss"), "HIGH")
        # no score: the distribution's rating
        self.assertEqual(D.effective_severity({"score": None, "severity_distro": "MEDIUM"}, "cvss"), "MEDIUM")
        self.assertEqual(D.effective_severity({"score": None, "severity_distro": None}, "cvss"), "UNKNOWN")

    def test_distro(self):
        self.assertEqual(D.effective_severity({"score": 9.8, "severity_distro": "LOW"}, "distro"), "LOW")
        # no rating of its own: from the score
        self.assertEqual(D.effective_severity({"score": 9.8, "severity_distro": None}, "distro"), "CRITICAL")

    def test_older_results_without_distro_field(self):
        # results saved before: 'severity' was the distribution's rating
        res = {"web01": {"matches": [{"cve": "CVE-1", "severity": "LOW", "score": 9.8}]}}
        D.apply_severity(res, "cvss")
        m = res["web01"]["matches"][0]
        self.assertEqual((m["severity"], m["severity_distro"]), ("CRITICAL", "LOW"))
        D.apply_severity(res, "distro")                 # switching back keeps the rating
        self.assertEqual(m["severity"], "LOW")


class CveFilterTerms(unittest.TestCase):
    """The CVE filter accepts several terms (written by the CVE list F4)."""

    def setUp(self):
        import pkgscope
        self.hit = pkgscope.App.cve_hit

    def test_several_terms(self):
        m = {"cve": "CVE-2026-9079", "advisories": ["DSA-6001-1"]}
        self.assertTrue(self.hit(m, "cve-2026-1, cve-2026-9079"))
        self.assertTrue(self.hit(m, "dsa-6001"))
        self.assertTrue(self.hit(m, "cve-2025-*, cve-2026-*"))
        self.assertFalse(self.hit(m, "cve-2026-1, cve-2026-2"))


class SearchFields(unittest.TestCase):
    """One rule for Pkg, Target and CVE filter."""

    def test_word_start(self):
        ok = D.search_matcher("len")
        self.assertTrue(ok("Lenovo01"))
        self.assertFalse(D.search_matcher("ovo")("lenovo01"))
        self.assertTrue(D.search_matcher("01")("lenovo-01"))

    def test_pattern_from_start(self):
        for p in ("*", "*o", "*ov", "*ovo", "len*", "l?n"):
            self.assertTrue(D.search_matcher(p)("lenovo01"), p)
        self.assertFalse(D.search_matcher("ov*")("lenovo01"))

    def test_lib_prefix_only_for_packages(self):
        self.assertTrue(D.search_matcher("php", lib=True)("libphp"))
        self.assertFalse(D.search_matcher("php")("libphp"))

    def test_cve_ids(self):
        self.assertTrue(D.search_matcher("2026-9079")("cve-2026-9079"))
        self.assertTrue(D.search_matcher("rhsa-2026:")("rhsa-2026:1234"))
        self.assertFalse(D.search_matcher("079")("cve-2026-9079"))


class ContainerColumn(unittest.TestCase):
    def test_cell(self):
        self.assertEqual(D.container_cell({}), "-")
        up = {"location": "docker:a", "status": "Up 2 days"}
        old = {"location": "docker:b"}                  # scan before 1.4.0: no status
        off = {"location": "docker:c", "status": "Exited (0) 5 days ago"}
        self.assertEqual(D.container_cell({"containers": [up, old]}), "2")
        self.assertEqual(D.container_cell({"containers": [up, off]}), "1 +1 stopped")
        self.assertEqual(D.container_cell({"containers": [off]}), "0 +1 stopped")


class ContainerEnv(unittest.TestCase):
    def test_versions(self):
        c = {"env": "PHP_VERSION=8.2.27 COMPOSER_VERSION=2.7.1 PYTHON_PIP_VERSION=24.0"}
        self.assertEqual(D.container_env(c), [("php", "8.2.27"), ("composer", "2.7.1"), ("python-pip", "24.0")])
        self.assertEqual(D.container_env({}), [])                  # scanned by an older check script


class SharedValues(unittest.TestCase):
    """Equal packages and CVE matches of the hosts are kept once (memory)."""

    def setUp(self):
        D.share_reset()

    def test_findings_of_two_hosts_shared(self):
        a = {"minion": "a", "findings": [pkg_finding("rpm", "bash", "5.2-1"), pkg_finding("rpm", "curl", "8.0-1")]}
        b = {"minion": "b", "findings": [pkg_finding("rpm", "bash", "5.2-1"), pkg_finding("rpm", "curl", "8.0-2")]}
        D.share_row(a)
        D.share_row(b)
        self.assertIs(a["findings"][0], b["findings"][0])           # same package and version
        self.assertIsNot(a["findings"][1], b["findings"][1])        # other version
        self.assertEqual(b["findings"][1]["pkg"]["evr"], "8.0-2")

    def test_finding_with_a_list_is_kept(self):
        f = {"category": "unit", "location": "x", "extra": [1, 2]}
        self.assertIs(D.share_row({"findings": [f]})["findings"][0], f)

    def test_matches_shared_and_severity_still_right(self):
        r1 = {"matches": [match("CVE-1", ["rpm:bash 5.2-1"], severity="LOW", score=9.8)]}
        r2 = {"matches": [match("CVE-1", ["rpm:bash 5.2-1"], severity="LOW", score=9.8)]}
        res = {"a": r1, "b": r2}
        D.apply_severity(res, "cvss")
        D.share_cve(r1)
        D.share_cve(r2)
        self.assertIs(r1["matches"][0], r2["matches"][0])
        # applying the severity again (switching the source) changes the shared
        # match the same way for both hosts - and is the same as unshared
        D.apply_severity(res, "distro")
        self.assertEqual(r2["matches"][0]["severity"], "LOW")
        D.apply_severity(res, "cvss")
        self.assertEqual(r1["matches"][0]["severity"], "CRITICAL")

    def test_json_hook_shares_while_reading(self):
        import json
        one = {"category": "package", "location": "rpm:bash", "pkg": {"mgr": "rpm", "name": "bash", "evr": "5.2-1"}}
        m = {"cve": "CVE-1", "scope": "host", "packages": ["rpm:bash 5.2-1"], "t": 3}
        text = json.dumps({"rows": {"a": {"findings": [one]}, "b": {"findings": [one]}},
                           "cve": {"a": {"matches": [m]}, "b": {"matches": [dict(m)]}}})
        d = json.loads(text, object_hook=D.share_hook)
        self.assertIs(d["rows"]["a"]["findings"][0], d["rows"]["b"]["findings"][0])
        self.assertIs(d["cve"]["a"]["matches"][0], d["cve"]["b"]["matches"][0])
        self.assertEqual(d["rows"]["b"]["findings"][0], one)


if __name__ == "__main__":
    unittest.main()
