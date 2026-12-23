"""Data logic of pkgscope without any display: how packages, CVE matches and
containers of a scan result belong together. Used by the console UI and the
CSV export, covered by test/test_ps_data.py.

Terms:
  finding   one entry of a host row ("category", "location", "pkg": {...})
  match     one CVE of a host from the CVE check ("cve", "scope", "packages",
            "severity", "score", "fixed", ...); "packages" holds labels
            "mgr:name evr", one per affected installed package version
  scope     "host" or "container:<engine>:<name>"
"""

import fnmatch
import re

from ps_vulndb import SEV_RANK, _vt, score_to_sev


# --- Packages ---------------------------------------------------------------------

def is_container_pkg(f):
    """Package finding from inside a running container (also when its OS
    could not be read, i.e. without os_id)."""
    return f.get("category") == "container_exec"


def pkg_scope(f):
    return "container:%s" % f.get("location", "") if is_container_pkg(f) else "host"


def pkg_key(p):
    return "%s:%s" % (p.get("mgr"), p.get("name"))


def split_label(label):
    """'rpm:kernel 5.14.0-687.48.1.el9_8' -> ('rpm:kernel', '5.14.0-687.48.1.el9_8');
    a label without version -> (name, None)."""
    name, _, evr = label.partition(" ")
    return name, (evr or None)


def package_vulns(matches):
    """CVEs per installed package version:
    (scope, "mgr:name", evr or None) -> {"count", "top", "fixed": [...], "cves": set}.
    With several versions of a package installed (kernels), a CVE names every
    affected version; it counts once per version, never twice for one."""
    out = {}
    for m in matches:
        for label in m.get("packages", []):
            key, evr = split_label(label)
            v = out.setdefault((m.get("scope", "host"), key, evr),
                               {"count": 0, "top": "UNKNOWN", "fixed": [], "cves": set()})
            if m["cve"] in v["cves"]:
                continue
            v["cves"].add(m["cve"])
            v["count"] += 1
            if SEV_RANK.get(m["severity"], 0) > SEV_RANK.get(v["top"], 0):
                v["top"] = m["severity"]
            for fx in m.get("fixed", []):
                if fx not in v["fixed"]:
                    v["fixed"].append(fx)
    return out


def vuln_of(vulns, f):
    """The package_vulns() entry of a package finding, or None."""
    p = f.get("pkg") or {}
    scope, key = pkg_scope(f), pkg_key(p)
    return vulns.get((scope, key, p.get("evr") or None)) or vulns.get((scope, key, None))


def cves_of_package(matches, f):
    """The CVE matches of exactly this installed package version."""
    p = f.get("pkg") or {}
    scope, key = pkg_scope(f), pkg_key(p)
    want = ("%s %s" % (key, p.get("evr", "")), key)
    return [m for m in matches if m.get("scope", "host") == scope
            and any(lb in want for lb in m.get("packages", []))]


def update_to(fixed):
    """Highest fixed version of a list (the update that fixes all), or None."""
    return max(fixed, key=_vt) if fixed else None


# --- Kernels ----------------------------------------------------------------------

_RPM_KERNEL = re.compile(r"^kernel(-(core|modules(-core|-extra)?|uek(-core)?|default|rt(-core)?))?$")
_DEB_KERNEL = re.compile(r"^linux-(image|modules|modules-extra|headers)-(unsigned-)?\d")
_APK_KERNEL = re.compile(r"^linux-(lts|virt|edge|rpi)$")
_ARCH_SUFFIX = re.compile(r"\.(x86_64|aarch64|ppc64le|s390x|i686|armv7hl|noarch)$")


def is_kernel_pkg(p):
    """A package that is one specific kernel (not a meta package like
    linux-image-amd64, not linux-libc-dev)."""
    mgr, name = p.get("mgr"), p.get("name", "")
    if mgr == "rpm":
        return bool(_RPM_KERNEL.match(name))
    if mgr == "dpkg":
        return bool(_DEB_KERNEL.match(name))
    if mgr == "apk":
        return bool(_APK_KERNEL.match(name))
    return False


def kernel_running(p, uname_r):
    """True/False: whether this kernel package is the running kernel
    ('uname -r' of the host); None: not a kernel package or unknown."""
    if not uname_r or not is_kernel_pkg(p):
        return None
    mgr, name = p.get("mgr"), p.get("name", "")
    evr = re.sub(r"^\d+:", "", p.get("evr", ""))           # no epoch
    if mgr == "dpkg":
        # the version is in the name: linux-image-6.12.48+deb13-amd64
        return name.endswith("-" + uname_r)
    if mgr == "apk":
        # linux-lts 6.6.58-r0 <-> 6.6.58-0-lts
        return evr.split("-")[0] == uname_r.split("-")[0]
    # rpm: 5.14.0-687.48.1.el9_8 <-> 5.14.0-687.48.1.el9_8.x86_64;
    # SUSE: 6.4.0-150600.23.25.1 <-> 6.4.0-150600.23.25-default
    base = _ARCH_SUFFIX.sub("", uname_r)
    if evr == base or evr.startswith(base + "."):
        return True
    flavorless = base.rsplit("-", 1)[0] if base.count("-") > 1 else base
    return evr == flavorless or evr.startswith(flavorless + ".")


def labels_running(labels, uname_r):
    """For CVE package labels: True if one of them is the running kernel,
    False if they name only kernels that are not running, None if they name
    no kernel at all (or the running kernel is unknown). Other packages of the
    kernel source (kernel-devel, kernel-headers, perf, bpftool ...) do not run
    and are ignored here."""
    if not uname_r:
        return None
    states = []
    for label in labels:
        key, evr = split_label(label)
        mgr, _, name = key.partition(":")
        st = kernel_running({"mgr": mgr, "name": name, "evr": evr or ""}, uname_r)
        if st is not None:
            states.append(st)
    return any(states) if states else None


def match_running(m, row):
    """labels_running() for a host CVE match; None for containers (they run
    on the host kernel, their kernel packages are not booted)."""
    if m.get("scope", "host") != "host":
        return None
    return labels_running(m.get("packages", []), (row or {}).get("kernel"))


# --- CVE tab ----------------------------------------------------------------------

def package_cell(labels, scope="host"):
    """'kernel (+4)' for several subpackages (shortest name first)."""
    names = []
    for lb in labels:
        n = split_label(lb)[0]
        n = n.split(":", 1)[1] if ":" in n else n
        if n not in names:
            names.append(n)
    names.sort(key=lambda n: (len(n), n))
    cell = names[0] if names else "?"
    if len(names) > 1:
        cell += " (+%d)" % (len(names) - 1)
    if scope != "host":
        # package first, so it stays visible when the column is cut
        cell = "%s [%s]" % (cell, scope.split(":")[-1])     # container name without engine
    return cell


def cve_groups(minion, matches):
    """CVE tab rows: one per package and installed version - with several
    versions installed (kernels) a CVE is listed under every affected version.
    -> [{"_group": key, "scope", "pkg", "installed", "cves", "labels" (the
         package labels of this version), "severity", "score", "update"}]"""
    groups = {}
    for m in matches:
        scope = m.get("scope", "host")
        labels_all = m.get("packages", [])
        versions = {}
        for lb in labels_all:
            key, evr = split_label(lb)
            versions.setdefault(key, set()).add(evr)
        if any(len(v) > 1 for v in versions.values()):
            # the same package in several versions (kernels): one row per version
            by_evr = {}
            for lb in labels_all:
                by_evr.setdefault(split_label(lb)[1] or m.get("installed", ""), []).append(lb)
        else:
            # subpackages of one source with their own version numbers
            # (libldb2, libtalloc2 ... of samba) stay one row
            by_evr = {m.get("installed", ""): list(labels_all)}
        for evr, labels in by_evr.items():
            pkg = package_cell(labels or m.get("packages", []), scope)
            g = groups.setdefault((minion, scope, pkg, evr), ([], []))
            if m not in g[0]:
                g[0].append(m)
            for lb in labels:
                if lb not in g[1]:
                    g[1].append(lb)
    out = []
    for key, (cves, labels) in groups.items():
        cves.sort(key=lambda m: (-(m.get("score") or 0), -SEV_RANK.get(m["severity"], 0), _vt(m["cve"])))
        fixes = [fx for m in cves for fx in m.get("fixed", [])]
        unfixed = sum(1 for m in cves if not m.get("fixed"))
        update = update_to(fixes) or "no fix yet"
        if fixes and unfixed:
            update += " (%d without fix)" % unfixed
        scores = [m["score"] for m in cves if m.get("score") is not None]
        top = max(cves, key=lambda m: SEV_RANK.get(m["severity"], 0))["severity"]
        out.append({"_group": key, "scope": key[1], "pkg": key[2], "installed": key[3], "cves": cves, "labels": labels,
                    "severity": top, "score": max(scores) if scores else None, "update": update})
    return out


# --- Containers -------------------------------------------------------------------

def container_packages(findings):
    """location -> [package findings] of the running containers."""
    out = {}
    for f in findings or []:
        if f.get("pkg") and is_container_pkg(f):
            out.setdefault(f.get("location", ""), []).append(f)
    return out


def same_image_groups(by_loc, images):
    """Containers with the same image and identical packages: location ->
    location of the first such container (sorted by name), for the others
    only. Containers of one image with different packages stay separate."""
    seen = {}
    out = {}
    for loc in sorted(by_loc):
        img = images.get(loc)
        if not img:
            continue
        sig = (img, tuple(sorted((pkg_key(f["pkg"]), f["pkg"].get("evr", "")) for f in by_loc[loc])))
        if sig in seen:
            out[loc] = seen[sig]
        else:
            seen[sig] = loc
    return out


def container_env(c):
    """*_VERSION variables of a container (check script 1.6.0+): software that
    official images build from source, not in any package database.
    -> [(name, version)], e.g. [("php", "8.2.12"), ("composer", "2.7.1")]."""
    out = []
    for item in (c or {}).get("env", "").split():
        k, _, v = item.partition("=")
        if k.endswith("_VERSION") and v:
            out.append((k[:-len("_VERSION")].lower().replace("_", "-"), v))
    return out


def is_stopped(c):
    """A container of the 'containers' list that is not running ('Exited (0)
    5 days ago', 'Created' ...). Scans before check script 1.4.0 have no
    status - they only listed running containers."""
    st = (c.get("status") or "").strip()
    return bool(st) and not st.startswith("Up")


def stopped_containers(row):
    """-> [{"location", "image", "status", "same_as"}] of the stopped
    containers of a host; same_as: a running container with the same image
    (its packages and CVEs then apply to the stopped one as well), or None."""
    cs = (row or {}).get("containers") or []
    running = dict((c.get("image"), c.get("location")) for c in sorted(cs, key=lambda c: c.get("location", ""))
                   if not is_stopped(c) and c.get("image"))
    return [{"location": c.get("location", ""), "image": c.get("image", ""), "status": c.get("status", ""),
             "same_as": running.get(c.get("image"))}
            for c in sorted(cs, key=lambda c: c.get("location", "")) if is_stopped(c)]


def container_count(row):
    """-> (running, stopped) containers of a host (host table column)."""
    cs = (row or {}).get("containers") or []
    stopped = sum(1 for c in cs if is_stopped(c))
    return len(cs) - stopped, stopped


def container_cell(row):
    """Host table: '3', '3 +1 stopped', '0 +2 stopped' or '-' (none)."""
    run, stop = container_count(row)
    if not run and not stop:
        return "-"
    return "%d +%d stopped" % (run, stop) if stop else "%d" % run


# --- CVE list (F4) and lookup of unknown CVEs ---------------------------------------

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def cve_catalog(results):
    """All CVEs of a scan for the CVE list (F4), at any severity.
    results: {minion: CVE check result with "matches"}.
    -> [{"cve", "severity", "score", "hosts": set, "packages": [names], "summary"}],
    highest CVSS first, then the CVE number."""
    cat = {}
    for minion, res in (results or {}).items():
        for m in (res or {}).get("matches", []):
            c = cat.setdefault(m["cve"], {"cve": m["cve"], "severity": "UNKNOWN", "score": None,
                                          "hosts": set(), "packages": [], "summary": ""})
            c["hosts"].add(minion)
            if SEV_RANK.get(m.get("severity"), 0) > SEV_RANK.get(c["severity"], 0):
                c["severity"] = m["severity"]
            if m.get("score") is not None and (c["score"] is None or m["score"] > c["score"]):
                c["score"] = m["score"]
            for lb in m.get("packages", []):
                n = split_label(lb)[0]
                n = n.split(":", 1)[1] if ":" in n else n
                if n not in c["packages"]:
                    c["packages"].append(n)
            if not c["summary"] and m.get("summary"):
                c["summary"] = m["summary"]
    out = list(cat.values())
    for c in out:
        c["packages"].sort(key=lambda n: (len(n), n))
    out.sort(key=lambda c: (-(c["score"] if c["score"] is not None else -1), _vt(c["cve"])))
    return out


def osv_affected(record):
    """Distribution packages an OSV record names -> [(ecosystem, package,
    fixed version or None)] (None: no fixed version, i.e. still open)."""
    out = []
    for a in (record or {}).get("affected") or []:
        pk = a.get("package") or {}
        eco, name = pk.get("ecosystem", ""), pk.get("name", "")
        if not eco or not name:
            continue
        fixed = [ev["fixed"] for r in a.get("ranges") or [] for ev in r.get("events") or [] if ev.get("fixed")]
        out.append((eco, name, max(fixed, key=_vt) if fixed else None))
    return out


# --- Severity: one source for labels, colours, counts and the filter -------------

SEVERITY_SOURCES = ("cvss", "distro")


def effective_severity(m, source="cvss"):
    """Shown severity of a CVE match.
    cvss:   from the CVSS score (9.0+ CRITICAL, 7.0+ HIGH, 4.0+ MEDIUM, LOW);
            without a score the distribution's rating.
    distro: the rating of the distribution's security team (Debian urgency,
            Ubuntu priority, Red Hat impact ...); without one from the score.
    Matches of older results have no 'severity_distro': their 'severity'
    was the distribution's rating (or derived from the score)."""
    distro = m["severity_distro"] if "severity_distro" in m else m.get("severity")
    score = m.get("score")
    if source == "distro":
        return distro or score_to_sev(score)
    if score is not None:
        return score_to_sev(score)
    return distro or "UNKNOWN"


def apply_severity(results, source="cvss"):
    """Set 'severity' of all matches of CVE results ({minion: result}) from
    the chosen source; the distribution's rating is kept in 'severity_distro'."""
    for res in (results or {}).values():
        for m in (res or {}).get("matches") or []:
            if "severity_distro" not in m:
                m["severity_distro"] = m.get("severity")
            m["severity"] = effective_severity(m, source)


# --- Search fields (Pkg, Target, CVE filter) -------------------------------
# One rule for all three, so that every prefix of a search that finds a name
# finds it too (nothing disappears while typing):
#   without * or ?  a word of the name starts with the text
#                   (len -> lenovo01, 01 -> lenovo-01, ovo -> not lenovo01)
#   with * or ?     a pattern from the start of the name; more may follow
#                   (*ovo and *ov -> lenovo01, php* -> php-fpm, pyth?n -> python3)

def search_matcher(pat, lib=False):
    """-> function(name) -> bool for one search term (case-insensitive).
    lib=True (package names): php also finds libphp."""
    pat = (pat or "").lower()
    if any(c in pat for c in "*?"):
        rx = re.compile(fnmatch.translate(pat.rstrip("*") + "*"))
        return lambda n: bool(n) and rx.match(n.lower()) is not None
    rx = re.compile(r"(^|[^a-z0-9])" + ("(lib)?" if lib else "") + re.escape(pat))
    return lambda n: bool(n) and rx.search(n.lower()) is not None


# --- Shared values (memory) -------------------------------------------------------
# Hosts of one fleet have mostly the same packages and therefore the same CVE
# matches - but every host row and every CVE result came with copies of its
# own: with 300 hosts about 1.8 GB. Equal values are kept once:
#   findings  whole finding dicts ({"category", "location", "version", "pkg"})
#             - they are never changed after the scan
#   matches   whole match dicts, else their values. Changed afterwards only by
#             _apply_severity (severity from the match's own fields - equal
#             matches get the same) and _unpack_cve when loading (fills the
#             texts in once, the next visit finds nothing to do)
# The pool lives as long as the program; share_reset() starts a new one when
# a result is loaded, so values of results that are gone do not pile up.

_POOL = {}


def share_reset():
    _POOL.clear()


def _share_str(v):
    return _POOL.setdefault(v, v)


def _share_list(v):
    """A list of strings/numbers -> the one equal list kept (never changed
    afterwards: matches are complete when shared)."""
    try:
        key = ("L",) + tuple(v)
        got = _POOL.get(key)
    except TypeError:               # not hashable inside: keep it
        return v
    if got is None:
        got = _POOL.setdefault(key, [_share_str(x) if isinstance(x, str) else x for x in v])
    return got


def _share_finding(f):
    if not isinstance(f, dict):
        return f
    try:
        key = ("F",) + tuple(sorted((k, tuple(sorted(v.items())) if isinstance(v, dict) else v)
                                    for k, v in f.items()))
        got = _POOL.get(key)
    except TypeError:               # a list or deeper dict inside: keep it
        return f
    if got is None:
        new = {}
        for k, v in f.items():
            if isinstance(v, dict):
                v = dict((_share_str(a), _share_str(b) if isinstance(b, str) else b) for a, b in v.items())
            elif isinstance(v, str):
                v = _share_str(v)
            new[_share_str(k)] = v
        got = _POOL.setdefault(key, new)
    return got


def _share_match(m):
    """One CVE match -> the one equal match kept (values shared too)."""
    for k, v in m.items():
        if isinstance(v, str):
            m[k] = _share_str(v)
        elif isinstance(v, list):
            m[k] = _share_list(v)
    try:
        key = ("M",) + tuple(sorted((k, tuple(v) if isinstance(v, list) else v) for k, v in m.items()))
        return _POOL.setdefault(key, m)
    except TypeError:
        return m


def share_hook(d):
    """json.load(object_hook=...): shares while the result is read, so the
    copies are never all in memory at the same time (a saved result of 300
    hosts is hundreds of MB). Inner dicts come first: a finding gets its
    "pkg" dict already decoded."""
    if "category" in d and "location" in d:
        return _share_finding(d)            # a finding
    if "cve" in d and "scope" in d:
        return _share_match(d)              # a CVE match
    return d


def share_row(row):
    """Keep the findings of a host row once (in place) -> row."""
    fs = row.get("findings") if isinstance(row, dict) else None
    if fs:
        row["findings"] = [_share_finding(f) for f in fs]
    return row


def share_cve(res):
    """Keep the matches of a CVE result once (in place) -> res. After
    _apply_severity, so that they equal the loaded ones."""
    if (res or {}).get("matches"):
        res["matches"] = [_share_match(m) for m in res["matches"]]
    return res
