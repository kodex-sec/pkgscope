#!/usr/bin/env python3
"""pkgscope - component and CVE scanner for Salt environments (console UI).

Uses Salt (cmd.script + pkgscope-check.sh) to search all minions for a
component (e.g. php, python3, openssl), shows the versions found and matches
them per distribution against known CVEs (OSV.dev / NVD).

Run on the Salt master:
    ./pkgscope.py                         # interactive
    ./pkgscope.py python3 -t 'web*'       # start the search right away
    ./pkgscope.py php --backend local     # without Salt, this host only
    ./pkgscope.py php --salt-cmd ../test/fake-salt   # Salt code path, no master
    ./pkgscope.py --web '*:8765'          # read-only web view (ps_web), https
    ./pkgscope.py --cron -t '*'           # scan + CVE check without the UI (ps_cron)

Python standard library only (curses), Python >= 3.6.
"""
import argparse
import csv
import curses
import fnmatch
import functools
import locale
import logging
import os
import re
import shlex
import sys
import textwrap
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ps_backend  # noqa: E402
import ps_config   # noqa: E402
import ps_vulndb   # noqa: E402
import ps_data     # noqa: E402
import ps_log      # noqa: E402
from ps_vulndb import SEV_LABEL, SEV_RANK  # noqa: E402

VERSION = "1.0.0"

RHEL_FAMILY = {"rhel", "rocky", "almalinux", "centos", "ol", "fedora", "amzn"}
SUSE_FAMILY = {"sles", "sles_sap", "sled", "opensuse-leap", "opensuse-tumbleweed", "opensuse"}
DISTROS = [
    ("All", None),
    ("RHEL/Rocky/Alma", RHEL_FAMILY),
    ("Debian", {"debian"}),
    ("Ubuntu", {"ubuntu"}),
    ("SUSE", SUSE_FAMILY),
    ("Other", "other"),
]
KNOWN_OS = RHEL_FAMILY | SUSE_FAMILY | {"debian", "ubuntu"}
MIN_SEV = [("all", "UNKNOWN"), ("low+", "LOW"), ("medium+", "MEDIUM"),
           ("high+", "HIGH"), ("critical only", "CRITICAL")]
SORTS = ["Target", "OS", "Containers", "Packages", "CVEs"]      # order of the table columns
SORT_ALIASES = {"Version": "Packages", "Host": "Target"}   # saved by older versions
CVE_SORTS = ["CVSS", "Package", "CVEs", "Severity"]   # CVE tab (o with the focus in the tab)
TABS = ["CVEs", "Host packages", "Containers/images", "Files/processes", "Notes"]
NAME_RE = re.compile(r"^(\*|(?=.*[A-Za-z0-9])[A-Za-z0-9._+*?-]+)$")   # '*' = all installed
# packages; php* / *php / pyth?n = patterns (ps_data.search_matcher)


def pkg_terms(text):
    """Pkg field: one name or several separated by comma or space
    (httpd,apache2 - the same package under different names on different
    distributions). -> the names, [] for empty / '*', None if one is invalid."""
    terms = [t for t in re.split(r"[,\s]+", (text or "").strip()) if t]
    if not terms or terms == ["*"]:
        return []
    if any(t == "*" or not NAME_RE.match(t) for t in terms):
        return None
    return terms

HELP = """\
PkgScope %s - key bindings

Search
  The three fields Pkg, Target and CVE filter search the same way:
  without * or ?  a word of the name starts with the text
                  (len -> lenovo01, 01 -> lenovo-01, ovo -> not lenovo01)
  with * or ?     a pattern from the start of the name, more may follow
                  (*ovo and *ov -> lenovo01, php* -> php-fpm)
  The basis is a full scan of the target: every installed package (rpm/dpkg,
  rpm/dpkg/apk in running containers) of every host, saved in results/.
  Enter loads it if it exists, otherwise it is scanned once.
  p  or F2        Pkg field = search in the full scan (no new scan):
                  php (php, php8.2-fpm, libphp ...), php* (starts with php),
                  *php (contains php), pyth?n (one character); several
                  separated by comma: httpd,apache2 (one of them - the
                  same package under different names). Shows the
                  hosts with matching packages or containers and only their
                  packages and CVEs. Empty or * = everything
  F6              deep search on the selected host only: asks for the name
                  (offered: the one of tab 4 or the Pkg search; typing
                  replaces it) - the Pkg search stays, e.g. Pkg openssh
                  and a deep search for sshd. Searches files, programs,
                  processes, systemd units, container ENV/files - shown
                  in tab 4. A Pkg search that covers the name (ghostscript:
                  also ghostscrip*, ghostscrip, *script) counts the result:
                  STATUS shows it, and hosts where neither the packages
                  nor the deep search found the name are hidden
                  (NOT_FOUND, and HINTS_ONLY: only weak hints such as the
                  name in a command line). The column FOUND IN says
                  where: pkg (packages), ctr (containers), file (programs,
                  libraries, directories), proc (processes, ports), unit
                  (systemd), img (container/image ENV and files). First
                  the Pkg search, after | the deep search with its name:
                  'pkg | sshd: proc unit'
  F7              the same on all hosts of the target (tab 4 of every host);
                  deep search results are saved and shown again at the next
                  start (the last search of each host) until the next full
                  scan (R) or rescan (r) of the host
  X               delete deep search results without a new scan: of all
                  hosts (y / Enter) or only of the selected host (h)
  t               enter target: globs (*, pod*, web?1), several separated by
                  comma or space (web*,db01), L@a,b; with Salt also compound
                  targets (G@os_family:Debian). Enter filters the shown
                  hosts (len or *ovo -> lenovo01; L@ lists: exact names)
                  and scans only if the shown scan does not contain the
                  target
  F3  or T        select hosts from a list (type to filter, Space: toggle,
                  Ctrl-A: all/none, Enter: apply as target; nothing
                  selected: all hosts, target *)
  f               CVE filter (no new scan): shows only the hosts with a CVE
                  whose ID or advisory ID matches the text, at any severity
                  - e.g. CVE-2026-1234, 2026-1234, RHSA-2026:, DSA-5. The CVE
                  counts above and all tabs below then show only these CVEs
                  (packages: v hides the unaffected ones). With a Pkg search
                  only its CVEs count. Patterns: CVE-2026-*, CVE-2026-1185?.
                  Several terms separated by comma: one of them is enough.
                  kev: only the CVEs that are exploited in the wild (CISA
                  KEV catalog) - marked KEV in the table and the CVE tab,
                  shown at any severity.
                  CVE IDs (CVE-2026-1234 or just 2026-1234) that no host
                  has are looked up at OSV: next to the filter the title
                  bar shows OSV with a green check mark (all known, even
                  if no host has them) or a red cross (not known to OSV;
                  2/3: only two of three known - the others are named in
                  the message line).
                  * or empty = everything. All three fields start with *;
                  the first character typed replaces it, a field left
                  empty shows * again.
  K               exploited CVEs: the CVE list (F4) with only the CVEs of
                  the CISA KEV catalog - exploited in the wild, patch
                  these first - with the date they were added, the hosts
                  and packages; Ctrl-A, Enter: their hosts as CVE filter
  F4              CVE list: all CVEs of the result (any severity) with
                  severity, CVSS, hosts, package and summary - type to filter,
                  Space: select (several), Ctrl-N: clear the selection,
                  Enter: apply as CVE filter (nothing selected: remove it). A full
                  CVE ID that is in no result: Enter looks it up at OSV (known?
                  which Debian/Ubuntu/Alpine packages, fixed in?)
  Enter           in Pkg, Target and CVE filter: search - typing alone does
                  not search (the status line says so)
  Esc             leave the input field (typed text not searched yet is
                  undone)
  *               reset the search: Pkg, Target and CVE filter show
                  everything again (outside the fields; in a field
                  Ctrl-U empties it)
  r               rescan only the selected host (the others keep their results)
  R  or F5        new full scan of all hosts of the target - replaces the
                  saved result
  Esc  or x       cancel the running scan (finished hosts keep their results)
  l               load the saved full scan of the target (or deep search)
  L               load the full scan before it (kept when R saves a new one:
                  a scan that went wrong does not lose the last good one)

View
  Arrow keys      select host or entry, PgUp/PgDn scrolls
  Tab / Shift-Tab next / previous area: Pkg, target, filter, host table,
                  details (on the tab that is shown) - and back to Pkg
  <- ->  up/down  in the details: switch the tab / move in it
  1-5 / <- ->     detail tabs: CVEs, host packages, containers/images (with their packages),
                  files/processes (deep search F6/F7), notes (1-5 also moves the focus into the tab)
  Enter           in the table: into the shown detail tab; on a package row in the CVE tab:
                  expand/collapse its CVEs (also Space); on a CVE: detail view;
                  on a package in tabs 2 and 3: package info with its CVEs
  /  n  N         in the details (all tabs; / also from the host table):
                  search, next match, previous match; empty = last search
                  (also in this help and the other windows)
  gg  G           first / last row (table and details)
  d               filter by distribution (All, RHEL/Rocky/Alma, Debian, Ubuntu, SUSE)
  s               minimum severity (all, low+ ... critical only; default: high+).
                  The severity comes from the CVSS score (default) or from
                  the distribution's rating - setting 'Severity from'; the
                  CVE detail (Enter) shows both
  v               vulnerable only on/off: hides hosts without CVEs and
                  unaffected packages (default: off = everything is shown)
  o               sort order of the host table, in the order of its
                  columns: target, OS, containers, packages, CVEs; with the
                  focus in the CVE tab: its order (CVSS - highest first,
                  package name, number of CVEs, severity)
  D               distribution overview (ecosystems, vulnerable hosts)

CVE check
  c               (re)start the CVE check for all hosts (asks first)
  C               clear the cache and restart the CVE check (asks first)
  e               export CVEs as CSV (one line per host and CVE)
  E               export packages as CSV (one line per host and package,
                  as in tabs 2 and 3: search, filter and v apply)

  S               settings, saved in ~/.config/pkgscope/config.json:
                  connection (salt, ssh, local, fake; hosts file, salt
                  command), containers (on/off, exec, rootless), deep search (--version,
                  image layers, file search and its directories), limits
                  (timeouts, ssh parallel, Salt batch), display (severity,
                  vulnerable only, sort, target, message seconds), CVE sources
                  (NVD, API key, proxy, cache hours)
  i               info (Salt command, configuration, cache)
  ?               this help
  q               quit

Sources
  Distribution packages are matched against OSV.dev (advisories from
  Rocky, Alma, Red Hat, Debian, Ubuntu, SUSE/openSUSE). OSV compares using
  rpm/dpkg rules, so backported fixes are taken into account.
  Upstream versions without a package (e.g. python:3.12 images, /usr/local)
  are checked against the NVD via CPE (slow without an API key: 5 requests/30 s).

What runs on the hosts
  Only pkgscope-check.sh, as root. ssh: piped to a temp file in /tmp and
  run with bash (sudo -n if not root), then deleted; Salt: cmd.script.
  CVE matching runs here, the hosts need no internet access.

  Full scan (Pkg '*' / empty):
    rpm -qa / dpkg-query -W                  host packages
    docker|podman|nerdctl ps                 running containers (rootless
                                             via runuser -u <user>)
    <engine> exec <id> sh -c '...'           rpm -qa / dpkg-query / apk info
                                             and /etc/os-release inside
    <engine> cp <id>:<package db> -          fallback without shell/tool
                                             (rpm db read with rpm --dbpath)
    <engine> inspect                         main process, *_VERSION env
    crictl ps, crictl inspect                Kubernetes (containerd, CRI-O,
      (K3s: k3s crictl)                      K3s): the running pods
    /proc/<pid>/root of a pod                its package database, read on
                                             the node - nothing runs in the
                                             pod
  Single component (e.g. python3), additionally:
    find, stat                               files in the default paths
                                             (--deep: whole file system)
    <binary> --version / -v                  found programs, 5 s timeout, only
                                             root-owned, not in /home or /tmp
    ps -eo, readlink /proc/<pid>/exe         processes
    systemctl list-units / show              systemd units
    find                                     compose files, Dockerfiles,
                                             Quadlets
    <engine> ps -a / inspect / images /      containers, images and their
      image inspect / exec, find in layers   layers on disk
    crictl ps -a / images                    Kubernetes (deep search: names)
  Writes only the temp script (and a temp dir for the cp fallback), both
  removed afterwards. Nothing is installed, changed or restarted.
  Switch off (config check_args): --no-version, --no-exec, --no-containers,
  --no-files.
""" % VERSION


# ---------------------------------------------------------------------------
# Input field
# ---------------------------------------------------------------------------

class LineEdit(object):
    def __init__(self, text=""):
        self.set(text)

    def set(self, text):
        self.text = text
        self.applied = text         # what the search uses: set, or typed and confirmed (Enter)
        self.pos = len(text)
        self.typed = False          # True once the user changed the text

    def pending(self):
        """Typed, but not confirmed with Enter yet."""
        return self.text.strip() != self.applied.strip()

    def handle(self, k):
        t, p = self.text, self.pos
        if k not in (curses.KEY_LEFT, curses.KEY_RIGHT, curses.KEY_HOME, curses.KEY_END, "\x01", "\x05"):
            self.typed = True
        if isinstance(k, str) and len(k) == 1 and k.isprintable():
            self.text = t[:p] + k + t[p:]
            self.pos += 1
        elif k in (curses.KEY_BACKSPACE, "\x7f", "\x08"):
            if p > 0:
                self.text = t[:p - 1] + t[p:]
                self.pos -= 1
        elif k == curses.KEY_DC:
            self.text = t[:p] + t[p + 1:]
        elif k == curses.KEY_LEFT:
            self.pos = max(0, p - 1)
        elif k == curses.KEY_RIGHT:
            self.pos = min(len(t), p + 1)
        elif k in (curses.KEY_HOME, "\x01"):
            self.pos = 0
        elif k in (curses.KEY_END, "\x05"):
            self.pos = len(t)
        elif k == "\x15":            # Ctrl-U
            self.text, self.pos = "", 0
        elif k == "\x0b":            # Ctrl-K
            self.text = t[:p]
        else:
            return False
        return True

    def view(self, width):
        """visible slice + cursor position within it"""
        if width <= 1:
            return "", 0
        start = max(0, self.pos - width + 1)
        return self.text[start:start + width], self.pos - start


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

def is_enter(k):
    return k in ("\n", "\r", curses.KEY_ENTER)


class App(object):
    def __init__(self, scr, cfg, args):
        self.scr = scr
        self.cfg = cfg
        # values given on the command line (this run only; see _settings_save)
        self.cli_values = dict((k, cfg.get(k)) for k in (cfg.get("_cli_overrides") or {}))
        self.backend = ps_backend.make_backend(cfg)
        self.checker = ps_vulndb.CveChecker(cfg)
        self.comp = LineEdit(args.component or "*")
        self.target = LineEdit(args.target or cfg.get("default_target", "*"))
        self.filter = LineEdit("*")
        self.focus = "table" if args.component else "comp"
        self.distro = 0
        # initial severity filter from the config ("min_severity", default HIGH)
        want = str(cfg.get("min_severity", "HIGH")).upper()
        self.minsev = next((i for i, (_, lvl) in enumerate(MIN_SEV) if lvl == want), 0)
        srt = SORT_ALIASES.get(cfg.get("sort"), cfg.get("sort"))
        self.sort = SORTS.index(srt) if srt in SORTS else 0
        self.cve_sort = CVE_SORTS.index(cfg.get("cve_sort")) if cfg.get("cve_sort") in CVE_SORTS else 0
        self.only_vuln = bool(cfg.get("only_vulnerable", False))
        self.tab = 0
        self.sel = 0
        self.top = 0
        self.dsel = 0
        self.dtop = 0
        self.run = None
        self.loaded = None          # loaded results {"rows", "component", "target", "saved"}
        self.msg = ""
        self.msg_err = False
        self.msg_t = 0
        self.popup = None           # {"title", "lines", "top"}
        self.cvepick = None         # CVE list (F4): {"items", "sel", "cur", "top", "filter", "lookup"}
        self.confirm = None         # yes/no question: {"title", "lines", "cb"}
        self.prompt = None          # {"title", "edit", "cb"}
        self.picker = None          # minion picker, see open_picker()
        self.settings = None        # settings page, see open_settings()
        self.expanded = set()       # expanded CVE groups (minion, scope, package, installed)
        self.dsearch = ""           # last search in the detail table ('/', n, N)
        self.psearch = ""           # last search in a popup (help, CVE, info)
        # F6/F7 deep searches: minion -> {"comp", "run", "row", "time"} (tab 4), saved
        try:
            self.deep = dict((m, d) for m, d in ps_backend.load_deep(cfg).items() if d.get("row"))
        except Exception:
            self.deep = {}
        self.deep_dirty = False
        self.last_host = None       # last selected host (F6 after the Pkg search hid it)
        self.last_deep = ""         # name of the last deep search (offered by F6/F7)
        self.last_g = 0             # time of the last 'g' (for 'gg')
        self.quit_armed = 0
        self.saved_run = None
        self.loaded_dirty = False   # loaded result with new CVE data, not saved yet
        self._cve_cache = {}        # minion -> (result, filter key, row, cve_of() result)
        self.osv_known = {}         # CVE ID of the CVE filter -> OSV lookup {"state", "known", ...}
        self.ascii = "UTF-8" not in (locale.getpreferredencoding() or "").upper()
        self._init_colors()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        if args.run and (args.component or args.target):
            # full scan of the target: loaded if saved, else scanned (R / F5 rescans)
            if getattr(args, "rescan", False):
                self.start_search("*")
            else:
                self.search_or_load()
        elif args.run and not args.component:
            # no arguments: show the saved full scan of the default target, if any
            try:
                if ps_backend.result_info(self.cfg, "*", self.target.text.strip() or "*"):
                    self.load_saved(comp="*")
            except Exception:
                pass
        elif args.component:
            self._hint_saved()
        problem = ps_backend.backend_problem(cfg)
        if cfg.get("_demo"):
            self.message("Demo: an anonymized scan of three hosts with real packages and CVEs - p: search, Enter: "
                         "details, ?: help. Scanning is off")
        elif problem:
            self.message("Connection '%s': %s - change it in the settings (S)" % (cfg.get("backend"), problem), True)
        elif cfg.get("_first_backend"):
            self.message("Connection '%s' saved in the settings - change it there (S) if needed" % cfg["_first_backend"])

    # --- Colors ------------------------------------------------------------
    def _init_colors(self):
        self.A = {}
        a = self.A
        a["title"] = curses.A_REVERSE | curses.A_BOLD
        a["sel"] = curses.A_REVERSE
        a["head"] = curses.A_BOLD | curses.A_UNDERLINE
        a["dim"] = curses.A_DIM
        a["field"] = curses.A_UNDERLINE
        a["field_f"] = curses.A_REVERSE
        a["ok"] = curses.A_BOLD
        a["err"] = curses.A_BOLD
        a["tab"] = curses.A_NORMAL
        a["tab_f"] = curses.A_REVERSE | curses.A_BOLD
        a["osv_ok"] = a["osv_no"] = a["title"]
        for s in SEV_RANK:
            a[s] = curses.A_NORMAL
        a["CRITICAL"] = curses.A_BOLD
        if not curses.has_colors():
            return
        curses.start_color()
        bg = curses.COLOR_BLACK
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            pass
        pairs = [
            ("title", curses.COLOR_WHITE, curses.COLOR_BLUE, curses.A_BOLD),
            ("sel", curses.COLOR_BLACK, curses.COLOR_CYAN, 0),
            ("CRITICAL", curses.COLOR_MAGENTA, bg, curses.A_BOLD),
            ("HIGH", curses.COLOR_RED, bg, curses.A_BOLD),
            ("MEDIUM", curses.COLOR_YELLOW, bg, 0),
            ("LOW", curses.COLOR_GREEN, bg, 0),
            ("ok", curses.COLOR_GREEN, bg, curses.A_BOLD),
            ("err", curses.COLOR_RED, bg, curses.A_BOLD),
            # black on yellow, never bold: many terminals show bold black as grey
            ("field_f", curses.COLOR_BLACK, curses.COLOR_YELLOW, 0),
            ("tab_f", curses.COLOR_WHITE, curses.COLOR_BLUE, curses.A_BOLD),
            ("head", curses.COLOR_CYAN, bg, curses.A_BOLD),
            # OSV check mark / cross in the title bar (blue)
            ("osv_ok", curses.COLOR_GREEN, curses.COLOR_BLUE, curses.A_BOLD),
            ("osv_no", curses.COLOR_RED, curses.COLOR_BLUE, curses.A_BOLD),
        ]
        for i, (name, fg, b, extra) in enumerate(pairs, 1):
            try:
                curses.init_pair(i, fg, b)
                a[name] = curses.color_pair(i) | extra
            except curses.error:
                pass

    # --- Data ----------------------------------------------------------------
    def component(self):
        if self.run:
            return self.run.component
        if self.loaded:
            return self.loaded.get("component", "")
        return self.comp.text.strip()

    def rows(self):
        if self.run:
            return self.run.snapshot()
        if self.loaded:
            return self.loaded.get("rows", {})
        return {}

    def data_target(self):
        if self.run:
            return self.run.target
        if self.loaded:
            return self.loaded.get("target", "")
        return ""

    def target_view(self):
        """Target (confirmed with Enter) that filters the shown hosts, with the
        rule of the Pkg field (ps_data.search_matcher: *ov and len find
        lenovo01, ovo does not): list of match functions, or None (no data,
        empty, the target of the data, or a grain target that needs Salt)."""
        t = self.target.applied.strip()
        if not (self.run or self.loaded) or t in ("", "*") or t == self.data_target():
            return None
        pats = ps_backend.target_patterns(t)
        if not pats:
            return None
        if t.startswith("L@"):                  # host list (picker T): exact names
            names = set(x.lower() for x in pats)
            return [lambda n: (n or "").lower() in names]
        return [ps_data.search_matcher(x) for x in pats]

    def target_covered(self, tgt):
        """The shown scan contains every host of the target: Enter only
        filters, no new scan (data of all hosts, or the same target)."""
        if not (self.run or self.loaded):
            return False
        dt = self.data_target() or "*"
        return dt == tgt or (dt == "*" and ps_backend.target_patterns(tgt) is not None)

    # --- Package search in a full scan ---------------------------------------
    # The shown data is normally a full scan ('*': every package of every
    # host). The component field then only searches in it - no new scan.
    def view(self):
        """Component text that filters a full scan ('' = everything)."""
        if self.component() != "*" or not (self.run or self.loaded):
            return ""
        terms = pkg_terms(self.comp.applied)
        return ",".join(terms) if terms else ""

    @staticmethod
    def _matcher(pat):
        """php -> a word starts with it (php, php8.2-fpm, libphp ...);
        php* / *php / pyth?n -> pattern from the start of the name
        (ps_data.search_matcher, the same rule as Target and CVE filter);
        httpd,apache2 -> one of them."""
        oks = [ps_data.search_matcher(t, lib=True) for t in (pkg_terms(pat) or [pat])]
        if len(oks) == 1:
            return oks[0]
        return lambda name: any(ok(name) for ok in oks)

    def view_match(self, r):
        """-> (set of package finding indexes, set of container locations)
        that match the package search; cached per host."""
        pat = self.view()
        if not pat:
            return None
        key = (pat, id(r), len(r.get("findings") or []), len(r.get("containers") or []))
        cache = self.__dict__.setdefault("_view_cache", {})
        hit = cache.get(r["minion"])
        if hit and hit[0] == key:
            return hit[1]
        ok = self._matcher(pat)
        ctrs = set()
        for c in r.get("containers") or []:
            loc, img = c.get("location", ""), c.get("image", "")
            repo = img.rsplit("/", 1)[-1].split("@")[0].split(":")[0]
            # also by the software of its *_VERSION variables (PHP_VERSION ->
            # php): official images build it from source, it is no package
            if ok(loc.split(":", 1)[-1]) or ok(repo) or any(ok(n) for n, _ in ps_data.container_env(c)):
                ctrs.add(loc)
        pk = set()
        for i, f in enumerate(r.get("findings") or []):
            p = f.get("pkg")
            if p and (ok(p.get("name")) or ok(p.get("source"))):
                pk.add(i)
        res = (pk, ctrs)
        cache[r["minion"]] = (key, res)
        return res

    def view_pkg_ok(self, r, i, f):
        """Package finding i of host r is part of the search result: its name
        matches, or it belongs to a matching container."""
        vm = self.view_match(r)
        if vm is None:
            return True
        p = f.get("pkg") or {}
        return i in vm[0] or (ps_data.is_container_pkg(f) and f.get("location") in vm[1])

    def view_cve_ok(self, r, m):
        vm = self.view_match(r)
        if vm is None:
            return True
        sc = m.get("scope", "host")
        if sc.startswith("container:") and sc[len("container:"):] in vm[1]:
            return True
        ok = self._matcher(self.view())
        for label in m.get("packages", []):
            n = label.split(" ")[0]
            if ok(n.split(":", 1)[1] if ":" in n else n):
                return True
        return False

    def cve_filter_hit(self, r, f):
        """CVE filter: r has a CVE (any severity) whose ID or advisory ID
        contains f (lower case)."""
        res = self.checker.get(r["minion"]) or {}
        view = self.view()
        key = (f, view, id(res), id(r), ps_vulndb.KEV_STATE["version"])
        cache = self.__dict__.setdefault("_hit_cache", {})
        hit = cache.get(r["minion"])
        if hit and hit[0] == key and hit[1] is res:
            return hit[2]
        out = False
        for m in res.get("matches", []):
            if self.cve_hit(m, f) and (not view or self.view_cve_ok(r, m)):
                out = True
                break
        cache[r["minion"]] = (key, res, out)
        return out

    def cve_filter(self):
        """Active CVE filter in lower case; '' for an empty field or '*'."""
        t = self.filter.applied.strip()
        return "" if t in ("", "*") else t.lower()

    def osv_ids(self):
        """The full CVE IDs of the CVE filter, in order, without duplicates
        (2026-127227 counts as CVE-2026-127227); patterns, advisory IDs and
        kev are left out."""
        out = []
        for t in re.split(r"[,\s]+", self.filter.applied.strip().upper()):
            if re.match(r"^\d{4}-\d{4,}$", t):
                t = "CVE-" + t
            if ps_data.CVE_ID_RE.match(t) and t not in out:
                out.append(t)
        return out

    def _osv_check(self, cve):
        """OSV state of one CVE ID: {"state": "running" | "known" | "unknown"
        | "error", "host": True when a host has it}. A CVE on a host is known
        at once; the others are looked up once in a thread (same lookup as
        the CVE list F4); a failed lookup is asked again after a minute."""
        lk = self.osv_known.get(cve)
        if lk is not None and lk["state"] == "error" and time.time() - lk.get("t", 0) > 60:
            lk = None
        if lk is not None:
            return lk
        for m in self.rows():
            r = self.checker.get(m) or {}
            if any(x.get("cve", "").upper() == cve for x in r.get("matches") or []):
                lk = self.osv_known[cve] = {"state": "known", "host": True}
                return lk
        lk = self.osv_known[cve] = {"state": "running"}

        def run():
            try:
                res = self.checker.osv.lookup_cve(cve)
                res["state"] = "known" if res.get("known") else "unknown"
            except Exception as e:      # network, proxy ...
                res = {"state": "error", "error": str(e)[:200], "t": time.time()}
            self.osv_known[cve] = res
        t = threading.Thread(target=run)
        t.daemon = True
        t.start()
        return lk

    def osv_state(self):
        """Are the CVE IDs of the CVE filter known - also when no host has
        them? -> {"state", "cves", "known", "unknown", "error"} (the lists
        name the IDs); state: running (a lookup still runs), known (all),
        unknown (none), partial, error (a lookup failed, the rest known).
        None without a full CVE ID in the filter or with use_osv off."""
        ids = self.osv_ids()
        if not ids or not self.cfg.get("use_osv", True):
            return None
        by = dict((c, self._osv_check(c)["state"]) for c in ids)
        out = {"cves": ids}
        for k in ("known", "unknown", "error", "running"):
            out[k] = [c for c in ids if by[c] == k]
        if out["running"]:
            out["state"] = "running"
        elif len(out["known"]) == len(ids):
            out["state"] = "known"
        elif out["unknown"]:
            out["state"] = "partial" if out["known"] else "unknown"
        else:
            out["state"] = "error"
        return out

    def osv_badge(self):
        """Title bar after the CVE filter: [(text, attr)] - OSV with a green
        check mark (all known), a red cross (unknown; 2/3 when only some are
        known), ? (a lookup failed). Which ones OSV does not know: once in
        the message line."""
        o = self.osv_state()
        if not o:
            return []
        st = o["state"]
        if st in ("partial", "unknown", "error") and getattr(self, "_osv_told", None) != (o["cves"], st):
            self._osv_told = (o["cves"], st)
            if len(o["cves"]) > 1 and o["unknown"]:
                self.message("Not known at OSV: %s" % ", ".join(o["unknown"]), True)
            elif st == "error":
                self.message("OSV lookup failed (asked again in a minute): %s"
                             % self.osv_known[o["error"][0]].get("error", ""), True)
        cross = "no" if self.ascii else "\u2718"
        mark = {"running": ("...", self.A["title"]),
                "known": ("ok" if self.ascii else "\u2714", self.A["osv_ok"]),
                "unknown": (cross, self.A["osv_no"]),
                "partial": ("%d/%d %s" % (len(o["known"]), len(o["cves"]), cross), self.A["osv_no"]),
                "error": ("?", self.A["osv_no"])}[st]
        return [(" OSV ", self.A["title"] | curses.A_BOLD), (mark[0] + " ", mark[1])]

    @staticmethod
    def cve_hit(m, f):
        """CVE ID or an advisory ID of match m found by f (lower case), with
        the rule of all search fields (ps_data.search_matcher): 2026-9079 or
        9079 (a word starts with it), CVE-2026-*, *-1185 (pattern).
        Several terms separated by comma or space: one of them is enough
        (the CVE list F4 writes 'cve-2026-9079, cve-2026-10536').
        'kev': the CVEs that are exploited in the wild (CISA KEV)."""
        if App._cve_wants_kev(f) and ps_vulndb.is_kev(m):
            return True
        oks = App._cve_matchers(f)
        ids = [i.lower() for i in [m.get("cve", "")] + list(m.get("advisories") or [])]
        return any(ok(i) for ok in oks for i in ids)

    @staticmethod
    @functools.lru_cache(maxsize=64)
    def _cve_matchers(f):
        """Match functions of the terms of a CVE filter - made once per
        filter text, not for every CVE of every host (with many hosts that
        was most of the time of a screen)."""
        return tuple(ps_data.search_matcher(t) for t in re.split(r"[,\s]+", f) if t and t != "kev")

    @staticmethod
    @functools.lru_cache(maxsize=64)
    def _cve_wants_kev(f):
        return "kev" in re.split(r"[,\s]+", f)

    def cve_of(self, minion):
        """-> (state, matches, count per severity): within the severity
        setting - or, with a CVE filter, only the CVEs matching it (at any
        severity: a CVE that is searched for is never hidden)."""
        r = self.checker.get(minion)
        if not r:
            return None, [], {}
        # cached until the CVE result, the row or a filter changes (the
        # table, status line and tabs ask for it many times per screen)
        row = self.rows().get(minion) if self.view() else None
        key = (self.minsev, self.cve_filter(), self.view(), id(row), ps_vulndb.KEV_STATE["version"])
        hit = self._cve_cache.get(minion)
        if hit and hit[0] is r and hit[1] == key and hit[2] is row:
            return hit[3]
        f = self.cve_filter()
        if f:
            ms = [m for m in r.get("matches", []) if self.cve_hit(m, f)]
        else:
            # an exploited CVE (CISA KEV) is shown at any severity
            minrank = SEV_RANK[MIN_SEV[self.minsev][1]]
            ms = [m for m in r.get("matches", [])
                  if SEV_RANK.get(m.get("severity"), 0) >= minrank or ps_vulndb.is_kev(m)]
        if self.view():
            row = self.rows().get(minion)
            if row:
                ms = [m for m in ms if self.view_cve_ok(row, m)]
        cnt = {}
        for m in ms:
            cnt[m["severity"]] = cnt.get(m["severity"], 0) + 1
        out = (r.get("state"), ms, cnt)
        self._cve_cache[minion] = (r, key, row, out)
        return out

    def visible(self):
        """Hosts shown in the table, filtered and sorted. One screen asks
        several times (table, status line, hidden counts): computed once per
        screen and filter state, the next screen computes it again."""
        key = (getattr(self, "_screen", 0), id(self.rows()), len(self.rows()), self.distro, self.cve_filter(),
               self.target.applied, self.view(), self.only_vuln, self.minsev, self.sort, len(self.deep))
        hit = getattr(self, "_vis_cache", None)
        if hit and hit[0] == key:
            self._hidden = hit[2]
            return list(hit[1])
        out = self._visible()
        self._vis_cache = (key, out, self._hidden)
        return list(out)

    def _visible(self):
        rows = list(self.rows().values())
        dset = DISTROS[self.distro][1]
        f = self.cve_filter()
        out = []
        hidden = {}                 # why hosts are not listed -> count (hidden_text())
        tv = self.target_view()
        for r in rows:
            if tv and not any(ok(r.get("minion")) for ok in tv):
                hidden["t"] = hidden.get("t", 0) + 1
                continue
            oid = (r.get("os_id") or "").lower()
            if dset == "other":
                if oid in KNOWN_OS:
                    hidden["d"] = hidden.get("d", 0) + 1
                    continue
            elif dset is not None and oid not in dset:
                hidden["d"] = hidden.get("d", 0) + 1
                continue
            # Pkg search: only hosts where the name was found - in the
            # packages or by the deep search (F6/F7), also while it runs or
            # when it failed; weak hints only (HINTS_ONLY) do not count
            deep_hit = bool(self.deep_for(r))
            if self.view() and not r.get("error") and self.row_status(r) in ("NOT_FOUND", "HINTS_ONLY"):
                hidden["p"] = hidden.get("p", 0) + 1
                continue
            if f:
                # CVE filter: only hosts with a CVE whose ID or advisory ID
                # matches the text - at any severity; with a Pkg search only
                # the CVEs of the matching packages count. The details below
                # stay complete.
                if not self.cve_filter_hit(r, f):
                    hidden["f"] = hidden.get("f", 0) + 1
                    continue
                out.append(r)       # found explicitly: not hidden by 'vulnerable only'
                continue
            if self.only_vuln and not deep_hit:
                # hide only minions whose CVE check is finished without a match;
                # pending, unchecked and failed minions stay visible
                st, ms, _ = self.cve_of(r["minion"])
                if st == "done" and not ms:
                    hidden["v"] = hidden.get("v", 0) + 1
                    continue
            out.append(r)
        self._hidden = hidden
        s = SORTS[self.sort]
        if s == "CVEs":
            def key(r):
                st, ms, cnt = self.cve_of(r["minion"])
                top = max([SEV_RANK.get(m["severity"], 0) for m in ms] or [-1])
                return (-top, -len(ms), r["minion"])
            out.sort(key=key)
        elif s == "Packages":
            if self.component() == "*":
                # full scan: most packages first - with a Pkg search the matching ones
                def npkg(r):
                    vm = self.view_match(r) if self.view() else None
                    if vm is not None:
                        return len(vm[0]) + len(vm[1])
                    return sum(1 for f in r.get("findings") or [] if f.get("pkg"))
                out.sort(key=lambda r: (-npkg(r), r["minion"]))
            else:
                # deep search result: by the version found
                out.sort(key=lambda r: (ps_vulndb._vt(self.version_str(r, short=True)), r["minion"]))
        elif s == "OS":
            out.sort(key=lambda r: (r.get("os", ""), r["minion"]))
        elif s == "Containers":
            # most running containers first, then the stopped ones
            def nctr(r):
                run, stop = ps_data.container_count(r)
                return (-run, -stop, r["minion"])
            out.sort(key=nctr)
        else:
            out.sort(key=lambda r: r["minion"])
        return out

    def deep_for(self, r):
        """The deep search (F6/F7) of host r that belongs to the Pkg search:
        searched for the same name or one the search covers (a deep search
        for ghostscript also counts for ghostscrip*, ghostscrip, *script).
        -> {"comp", "run", "row"} or None."""
        v = self.view()
        d = self.deep.get(r["minion"]) if v else None
        if not d or not d.get("comp"):
            return None
        return d if d["comp"] == v or self._matcher(v)(d["comp"]) else None

    # FOUND IN column: where the name was found - finding category -> kind
    FOUND_KINDS = ["pkg", "ctr", "file", "proc", "unit", "img"]
    FOUND_CAT = {"file_bin": "file", "file_lib": "file", "file_dir": "file", "file_link": "file",
                 "alternatives": "file", "snap": "file", "flatpak": "file",
                 "process": "proc", "process_lib": "proc", "listen_port": "proc",
                 "unit": "unit",
                 "container": "ctr", "cri_container": "ctr", "container_exec": "ctr", "container_def": "ctr",
                 "container_env": "img", "container_files": "img", "image": "img", "cri_image": "img",
                 "image_env": "img", "image_files": "img"}

    def found_kinds(self, row):
        """Kinds (FOUND_KINDS) of the findings of a deep search result.
        Weak hints (the name only in a command line: process_args) count not."""
        out = set()
        for f in (row or {}).get("findings") or []:
            cat = f.get("category", "")
            if f.get("pkg") or cat in ("package", "package_related"):
                out.add("pkg")
            elif cat in self.FOUND_CAT:
                out.add(self.FOUND_CAT[cat])
        return out

    def found_cell(self, r):
        """FOUND IN column of host r: where the Pkg search and the deep search
        (F6/F7) found their name - 'pkg ctr file proc unit img': the Pkg
        search first, after '|' always the deep search with its name -
        'pkg | sshd: proc unit', 'sshd: proc unit'. pkg of a deep search the
        Pkg search covers is left out there (already on the left).
        -> (text, found): found = something was found (green); ('', False)
        when there is nothing to say."""
        if r.get("error"):
            return "", False
        kinds = set()
        v = self.view()
        vm = self.view_match(r) if v else None
        if vm:
            if vm[0]:
                kinds.add("pkg")
            if vm[1]:
                kinds.add("ctr")
        d = self.deep.get(r["minion"])
        deep, found_deep = "", False
        if d and d.get("comp"):
            run, row = d.get("run"), d.get("row")
            if not row and run and run.state in ("starting", "running"):
                deep = "searching ..."
            elif row and not row.get("error"):
                dk = self.found_kinds(row)
                if "pkg" in kinds and self.deep_for(r) and dk - {"pkg"}:
                    dk.discard("pkg")               # the same packages as on the left
                if not dk:
                    deep = "hints only" if row.get("status") == "HINTS_ONLY" else "not found"
                else:
                    deep = " ".join(k for k in self.FOUND_KINDS if k in dk)
                    found_deep = True
            if deep:
                deep = "%s: %s" % (d["comp"], deep)
        out = " ".join(k for k in self.FOUND_KINDS if k in kinds)
        found = bool(kinds) or found_deep
        if deep and kinds:
            return out + " | " + deep, found
        return out or deep, found

    def row_status(self, r):
        """STATUS of a host. With a Pkg search: the result for the searched
        name - the full scan says FOUND on every host (it found packages),
        which is no answer to 'is nginx there?'. FOUND when the packages or
        the deep search (F6/F7) found it, else the status of the deep search
        (HINTS_ONLY, NOT_FOUND, ERROR), SEARCHING while it runs."""
        st = r.get("status", "")
        v = self.view()
        if not v or r.get("error"):
            return st
        vm = self.view_match(r)
        if vm and (vm[0] or vm[1]):
            return "FOUND"
        d = self.deep_for(r)
        if d:
            if d.get("row"):
                return d["row"].get("status") or "?"
            run = d.get("run")
            if run and run.state in ("starting", "running"):
                return "SEARCHING"
        return "NOT_FOUND"

    def version_str(self, r, short=False, bare=False):
        """bare: package count without the word 'packages' (table column
        PACKAGES); the CSV export keeps '1567 packages'."""
        vm = self.view_match(r) if self.view() else None
        if vm is not None and not short:
            fs = r.get("findings") or []
            names = []
            for i in sorted(vm[0]):
                p = fs[i].get("pkg") or {}
                where = "" if not ps_data.is_container_pkg(fs[i]) else " [%s]" % fs[i].get("location", "").split(":")[-1]
                s_ = "%s %s%s" % (p.get("name"), p.get("evr"), where)
                if s_ not in names:
                    names.append(s_)
            ok = self._matcher(self.view())
            env = dict((c.get("location"), [(n, ver) for n, ver in ps_data.container_env(c) if ok(n)])
                       for c in r.get("containers") or [])
            ctrs = ["container %s%s" % (loc.split(":", 1)[-1], (" (%s)" % ", ".join(
                "%s %s" % nv for nv in env[loc])) if env.get(loc) else "") for loc in sorted(vm[1])]
            head = []
            if len(names) > 2:
                head.append("%d packages" % len(names))
            if len(ctrs) > 2:
                head.append("%d containers" % len(ctrs))
            return (", ".join(head) + ": " if head else "") + ", ".join(names + ctrs)
        parts = []
        for v in r.get("versions") or []:
            s = v.get("version", "")
            sc = v.get("scope", "")
            if sc != "host" and not short:
                kind = sc.split(":", 1)[0]
                name = sc.split(":")[-1]
                s += " [%s:%s]" % (kind, name)
            parts.append(s)
        if not parts and not short:
            # component '*': no version summary, show the number of packages
            n = sum(1 for f in r.get("findings") or [] if f.get("pkg"))
            if n:
                return str(n) if bare else "%d packages" % n
        return ", ".join(parts)

    # --- Actions --------------------------------------------------------------
    def message(self, text, err=False):
        self.msg, self.msg_err, self.msg_t = text, err, time.time()

    def busy(self, text):
        """Show text at once, before work that blocks the screen (loading a
        large result): in a small window in the middle - the message line
        alone was easy to miss - or at the start a plain screen."""
        self.message(text)
        try:
            self.draw()
            self._busy_box(text)
            self.scr.refresh()
        except Exception:
            try:
                self.scr.erase()
                H, W = self.scr.getmaxyx()
                self.scr.addstr(H // 2, max(0, (W - len(text)) // 2), text[:W - 1])
                self.scr.refresh()
            except curses.error:
                pass

    def _busy_box(self, text):
        """Window in the middle of the screen: 'Loading ...' and the text."""
        H, W = self.scr.getmaxyx()
        w = max(30, min(W - 4, 76))
        lines = [""] + textwrap.wrap(text, w - 6) + [""]
        h = len(lines) + 2
        y, x = max(0, (H - h) // 2), max(0, (W - w) // 2)
        self._box(y, x, h, w, "Loading ...")
        for i, line in enumerate(lines):
            self.put(y + 1 + i, x + 3, line.center(w - 6), curses.A_BOLD, w - 6)
        self.cursor = None

    def _hint_saved(self):
        try:
            d = ps_backend.result_info(self.cfg, self.comp.text.strip(), self.target.text.strip() or "*")
        except Exception:
            d = None
        if d:
            self.message("Saved result from %s available - press 'l' to load, Enter loads, R scans again"
                         % time.strftime("%Y-%m-%d %H:%M", time.localtime(d["mtime"])))

    def demo_off(self, what):
        """--demo: nothing is scanned, checked or saved in the settings."""
        if not self.cfg.get("_demo"):
            return False
        self.message("Demo: %s is off - start pkgscope without --demo to scan your own hosts" % what, True)
        return True

    def start_search(self, comp=None):
        """Scan the target: comp '*' = full scan (all packages), otherwise the
        deep search for one component (files, processes, containers ...)."""
        if self.demo_off("scanning"):
            return
        comp = comp if comp is not None else self.comp.text.strip()
        tgt = self.target.text.strip() or "*"
        if not comp:
            self.focus = "comp"
            self.message("Please enter a package name (Pkg, key p)", True)
            return
        if not NAME_RE.match(comp):
            self.message("Invalid Pkg name (allowed: A-Z a-z 0-9 . _ + -, patterns such as php* or *php*, or * alone for all packages)", True)
            return
        if self.run and self.run.state in ("starting", "running"):
            self.run.cancel()
        # the shown data of the same scan: hosts that fail now keep it (STALE)
        same = (self.run or self.loaded) and self.component() == comp and self.data_target() == tgt
        prev_rows = self.rows() if same else {}
        prev_cve = self.checker.export() if same else {}
        self.checker.reset()
        if comp == "*":
            # a new full scan replaces the shown result: the pool of shared
            # values starts anew, so those of the old one do not pile up
            ps_data.share_reset()
        run = ps_backend.Run(comp, tgt)

        def on_row(row, comp=comp):
            if row.get("error") and self._keep_old(run, row, prev_rows.get(row["minion"]),
                                                   prev_cve.get(row["minion"]), comp):
                return
            if not row.get("error") and comp == "*":
                self.drop_deep(row["minion"], run.started)     # new full scan of the host
            if not row.get("error") and self.cfg.get("auto_cve", True):
                # unchanged packages: the last CVE result is taken over
                self.checker.submit(row, comp, prev=prev_cve.get(row["minion"]))
        run.on_row = on_row
        self.backend.start(run)
        self.run = run
        self.loaded = None
        self.sel = self.top = self.dsel = self.dtop = 0
        self.focus = "table"
        self.saved_run = None
        if comp == "*":
            self.message("Full scan (all packages) of '%s' started (%s)%s" % (
                tgt, self.backend_label(), (" - then showing '%s'" % self.view()) if self.view() else ""))
        else:
            self.message("Deep search for '%s' on '%s' started (%s): packages, files, processes, containers"
                         % (comp, tgt, self.backend_label()))

    def _keep_old(self, run, row, old, old_cve, comp):
        """A host failed (unreachable, timeout ...): keep its last good data,
        marked STALE, instead of losing it. -> True if the old data was kept."""
        if not old or old.get("error"):
            return False
        old = dict(old)
        old.pop("_rescan_old", None)
        prev = old.get("stale") or {}
        old["stale"] = {"error": row.get("error", ""), "tried": time.time(),
                        "since": prev.get("since") or old.get("received") or 0}
        old["status"] = "STALE"
        with run.lock:
            run.rows[row["minion"]] = old
        if old_cve:
            self.checker.put(row["minion"], old_cve)
        elif self.cfg.get("auto_cve", True):
            self.checker.submit(old, comp)
        return True

    def rescan_selected(self):
        """R: scan only the selected host again; the other hosts keep their results."""
        if self.demo_off("scanning"):
            return
        vis = self.visible()
        if not vis:
            self.message("No host selected", True)
            return
        if self.run and self.run.state in ("starting", "running"):
            self.message("A search is still running - rescan when it is done ('x' cancels it)", True)
            return
        old = self.rows()
        m = vis[min(self.sel, len(vis) - 1)]["minion"]
        comp = self.component()
        tgt = self.run.target if self.run else (self.loaded or {}).get("target") or self.target.text.strip() or "*"
        run = ps_backend.Run(comp, tgt)
        run.scan_target = "L@" + m
        run.rescan = m
        run.rows = dict(old)
        run.rows[m] = dict(old[m], status="RESCAN", _rescan_old=old[m])
        old_cve = self.checker.get(m)

        def on_row(row, comp=comp, m=m):
            if row.get("minion") != m:
                return
            if row.get("error"):
                # unreachable now: keep the last good data (STALE)
                if not self._keep_old(run, row, old[m], old_cve, comp):
                    with self.checker.lock:
                        self.checker.results.pop(m, None)
            else:
                self.drop_deep(m, run.started)                  # new scan of the host
                if self.cfg.get("auto_cve", True):
                    self.checker.submit(row, comp, prev=old_cve)
        run.on_row = on_row
        self.backend.start(run)
        self.run = run
        self.loaded = None
        self.saved_run = None
        self.dsel = self.dtop = 0
        self.message("Rescan of '%s' started (%s)" % (m, self.backend_label()))

    def cancel_scan(self):
        """Stop a running scan (Esc / x). Hosts already done keep their results.
        -> True if something was running"""
        run = self.run
        if not run or run.state not in ("starting", "running"):
            # no scan of the view: the F6 deep search of the selected host
            running = self.deep_running()
            for r_ in running:
                r_.cancel()
            if running:
                self.message("Deep search cancelled (%s)" % ", ".join(sorted(h for hs in running.values() for h in hs)))
                return True
            return False
        run.cancel()
        if run.rescan:
            self.message("Rescan of '%s' cancelled - previous result kept" % run.rescan)
        else:
            self.message("Scan cancelled - %d hosts finished, their results are kept" % len(run.rows))
        return True

    def _finish_rescan(self):
        """Restore the old row if the rescan returned nothing for the host."""
        run = self.run
        if not run or not run.rescan or run.state in ("starting", "running"):
            return
        with run.lock:
            r = run.rows.get(run.rescan)
            if not r or "_rescan_old" not in r:
                return
            run.rows[run.rescan] = r["_rescan_old"]
        why = run.error if run.state == "error" and run.error else ""
        if run.state == "cancelled":
            return
        if run.state == "done":
            run.state = "error"
            run.error = "no result"
        self.message("Rescan of '%s' returned no result - previous result kept%s"
                     % (run.rescan, (" (%s)" % why[:150]) if why else ""), True)

    def search_or_load(self):
        """Enter / start. The basis is the full scan of the target (all
        packages of every host); the component only searches in it:
        - full scan of this target shown already -> just show the search
        - saved full scan of the target -> load it
        - otherwise -> start the full scan
        R / F5 scans again, F6/F7 start the deep search for the Pkg name
        (selected host / all hosts)."""
        comp = self.comp.text.strip()
        tgt = self.target.text.strip() or "*"
        if comp and pkg_terms(comp) is None:
            self.message("Invalid Pkg name (allowed: A-Z a-z 0-9 . _ + -, patterns such as php* or *php*, several "
                         "separated by comma: httpd,apache2; * / empty for all packages)", True)
            return
        if self.component() == "*" and self.target_covered(tgt):
            self.focus = "table"
            self.sel = self.top = self.dsel = self.dtop = 0
            self.view_message()
            return
        try:
            if ps_backend.result_info(self.cfg, "*", tgt):
                self.load_saved(comp="*")
                return
        except Exception:
            pass
        self.start_search("*")

    def view_message(self):
        """Footer message after a package search in the full scan."""
        when = ""
        if self.loaded:
            when = " of %s" % time.strftime("%Y-%m-%d %H:%M", time.localtime(self.loaded.get("saved", 0)))
        v = self.view()
        if v:
            deep = "F6/F7: deep search (host/all)"
            self.message("%d of %d hosts have packages or containers matching '%s' (full scan%s) - "
                         "R/F5: new full scan, %s" % (len(self.visible()), len(self.rows()), v, when, deep))
        else:
            self.message("All packages (full scan%s) - p: search a package in it, R/F5: new full scan, r: rescan host" % when)

    def load_saved(self, comp=None, prev=False):
        """Load a saved result: the full scan of the target, else (key l) the
        deep search result of the component. prev (key L): the full scan
        before the last one."""
        tgt = self.target.text.strip() or "*"
        if comp is None:
            comp = "*"
            text = self.comp.text.strip()
            try:
                if not ps_backend.result_info(self.cfg, "*", tgt) and text not in ("", "*"):
                    comp = text
            except Exception:
                pass
        info = ps_backend.result_info(self.cfg, comp, tgt, prev)
        if info and info["size"] > 2 * 1024 * 1024:
            # tens of MB take seconds - say so before the screen stands still
            self.busy("Loading the %s %s of '%s' (%.0f MB, from %s) ..." % (
                "previous" if prev else "saved",
                "full scan" if comp == "*" else "deep search for '%s'" % comp, tgt, info["size"] / 1048576.0,
                time.strftime("%Y-%m-%d %H:%M", time.localtime(info["mtime"]))))
        try:
            d = ps_backend.load_results(self.cfg, comp, tgt, prev)
        except Exception as e:
            hint = "" if prev or comp != "*" or not ps_backend.result_info(self.cfg, comp, tgt, True) else \
                " - L loads the full scan before it"
            self.message("Loading failed: %s%s" % (str(e)[:200], hint), True)
            return
        if not d:
            self.message("No %s for '%s' / '%s'" % (
                "previous full scan (kept from the second full scan on)" if prev else "saved result",
                comp, tgt), True)
            return
        if self.run and self.run.state in ("starting", "running"):
            self.run.cancel()
        self.run = None
        self.loaded = d
        self.loaded_dirty = False
        self.checker.load(d.get("cve") or {})
        self.sel = self.top = self.dsel = self.dtop = 0
        self.focus = "table"
        if comp == "*" and prev:
            n = len(d.get("rows") or {})
            self.message("Previous full scan from %s loaded (%d host%s) - l: the latest one, R/F5: new full scan"
                         % (time.strftime("%Y-%m-%d %H:%M", time.localtime(d.get("saved", 0))), n,
                            "" if n == 1 else "s"))
        elif comp == "*":
            self.view_message()
            old = ps_backend.old_scripts_text(d.get("rows"), ps_backend.local_script_version(self.cfg))
            if old:
                self.message(old, True)
        else:
            self.message("Saved deep search for '%s' from %s loaded (%d hosts) - R/F5: search again"
                         % (comp, time.strftime("%Y-%m-%d %H:%M", time.localtime(d.get("saved", 0))), len(d.get("rows", {}))))
        self.refresh_old_cves()

    def refresh_old_cves(self):
        """After loading: CVE results older than the cache time (cache_ttl_hours)
        or incomplete ones are matched again - the packages stay, nothing is
        scanned. New CVEs thus show up without a new scan."""
        if not self.loaded or not self.cfg.get("auto_cve", True):
            return
        limit = time.time() - float(self.cfg.get("cache_ttl_hours", 24)) * 3600
        comp = self.component()
        todo = []
        for m, r in self.rows().items():
            if r.get("error"):
                continue
            res = self.checker.get(m)
            checked = (res or {}).get("checked") or self.loaded.get("saved", 0)
            if not res or res.get("state") != "done" or checked < limit:
                todo.append(r)
        for r in todo:
            self.checker.submit(r, comp)
        if todo:
            self.loaded_dirty = True
            self.message("CVE data of %d hosts is older than %s h or incomplete - checking again (no new scan)"
                         % (len(todo), self.cfg.get("cache_ttl_hours", 24)))

    def recheck_cves(self, clear_cache=False):
        rows = self.rows()
        if not rows:
            self.message("No results available", True)
            return
        if clear_cache:
            self.checker.cache.clear()
            self.checker.osv.bad_ecos.clear()
        self.checker.reset()
        comp = self.component()
        n = 0
        for r in rows.values():
            if not r.get("error"):
                self.checker.submit(r, comp)
                n += 1
        self.saved_run = None
        if self.loaded:
            self.loaded_dirty = True        # saved again when the check is done
        self.message("CVE check started for %d hosts%s" % (n, " (cache cleared)" if clear_cache else ""))

    def autosave(self):
        """When a scan has ended: save it and report the status once in the
        footer (the bottom progress line disappears)."""
        run = self.run
        self._finish_rescan()
        if self.deep_dirty and not any(d.get("run") and d["run"].state in ("starting", "running")
                                       for d in list(self.deep.values())):
            self.save_deep()
        if not run and self.loaded and getattr(self, "loaded_dirty", False) and not self.checker.busy():
            # loaded result with fresh CVE data: save it (packages unchanged)
            self.loaded_dirty = False
            d = self.loaded
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(d.get("saved", 0)))
            try:
                data = ps_backend.prepare_data(d.get("component", "*"), d.get("target", "*"), d.get("rows", {}),
                                               self.checker.export(), saved=d.get("saved"))
            except Exception as e:
                self.message("Saving the CVE data failed: %s" % e, True)
                return

            def done(path, e):
                if e:
                    self.message("Saving the CVE data failed: %s" % e, True)
                else:
                    self.message("CVE data updated and saved (scan from %s)" % when)
            self.save_in_background(data, done)
            return
        if not run or run.state in ("starting", "running") or self.saved_run is run or self.checker.busy():
            return
        self.saved_run = run
        if run.state == "cancelled":
            return                  # cancel_scan() already reported it
        if run.state != "done":
            self.message(self.run_summary(run), True)
            return
        old = ps_backend.old_scripts_text(run.snapshot(), ps_backend.local_script_version(self.cfg))
        self.save_error = None
        summary = self.run_summary(run)
        try:
            # a new full scan: the one it replaces is kept as .prev (key L
            # loads it); not for the rescan of one host
            data = ps_backend.prepare_data(run.component, run.target, run.snapshot(), self.checker.export(),
                                           keep_prev=not getattr(run, "rescan", None))
        except Exception as e:
            self.save_error = e
            self.message("%s - saving failed: %s" % (summary, e), True)
            return

        def done(path, e):
            if e:
                self.save_error = e
                self.message("%s - saving failed: %s" % (summary, e), True)
            else:
                # red when hosts ran an old check script: easy to miss otherwise
                self.message("%s - result saved: %s%s" % (summary, ps_config.short_path(path),
                                                           (" - " + old) if old else ""), bool(old))
        self.message("%s - saving the result ..." % summary)
        self.save_in_background(data, done)

    def save_in_background(self, data, done):
        """Write a result (ps_backend.prepare_data) in a thread: with hundreds
        of hosts json.dump takes seconds, the screen stayed frozen for that
        long. One write at a time, in order; done(path, error) reports it.
        'q' waits for it (wait_for_saves)."""
        lock = self.__dict__.setdefault("_save_lock", threading.Lock())

        def run():
            with lock:
                try:
                    path, err = ps_backend.write_data(self.cfg, data), None
                except Exception as e:
                    path, err = None, e
            done(path, err)
        t = threading.Thread(target=run, name="save")       # not a daemon: the program waits for it at exit
        self.__dict__.setdefault("_saves", []).append(t)
        t.start()

    def wait_for_saves(self):
        """Before quitting: let a result that is being written finish."""
        saves = [t for t in self.__dict__.get("_saves", []) if t.is_alive()]
        if saves:
            self.message("Saving the result ...")
            try:
                self.draw()
            except Exception:
                pass
            for t in saves:
                t.join()

    def export_csv(self, path):
        path = os.path.expanduser(path.strip())
        rows = self.visible()
        try:
            with open(path, "w", newline="") as fh:
                w = csv.writer(fh, delimiter=";")
                w.writerow(["host", "os", "status", "scope", "package", "installed", "cve",
                            "severity", "cvss", "fixed_in", "advisories", "source",
                            "ecosystem", "summary", "distro_severity", "kev_added"])
                for r in rows:
                    st, ms, _ = self.cve_of(r["minion"])
                    if not ms:
                        w.writerow([r["minion"], r.get("os", ""), self.row_status(r), "",
                                    self.version_str(r), "", "", "", "", "", "", "", "",
                                    r.get("error") or ("no known CVEs" if st == "done" else (st or "not checked"))])  # incomplete: says so
                    for m in ms:
                        w.writerow([r["minion"], r.get("os", ""), self.row_status(r), m.get("scope", ""),
                                    ", ".join(m.get("packages", [])), m.get("installed", ""), m["cve"],
                                    m.get("severity", ""), m.get("score") if m.get("score") is not None else "",
                                    ", ".join(m.get("fixed", [])), ", ".join(m.get("advisories", [])),
                                    m.get("source", ""), ", ".join(m.get("ecos", [])), m.get("summary", ""),
                                    m.get("severity_distro") or "",
                                    (ps_vulndb.kev_info(m["cve"]) or {}).get("added", "")])
            self.message("Export written: %s (%d hosts)" % (ps_config.short_path(os.path.abspath(path)), len(rows)))
        except (OSError, IOError) as e:
            self.message("Export failed: %s" % e, True)

    def export_packages(self, path):
        """Package list of the shown hosts, as in tabs 2 and 3 (package search,
        filter and 'vulnerable only' apply)."""
        path = os.path.expanduser(path.strip())
        rows = self.visible()
        n = 0
        try:
            with open(path, "w", newline="") as fh:
                w = csv.writer(fh, delimiter=";")
                w.writerow(["host", "os", "scope", "container", "image", "container_os", "manager",
                            "package", "version", "source_package", "cves", "top_severity", "update_to"])
                for r in rows:
                    imgs = self.container_images(r)
                    st, pkgs, shown = self.host_packages(r)
                    for f, p, key, v in shown:
                        if ps_data.is_container_pkg(f):
                            loc = f.get("location", "")
                            scope, ctr, img = "container", loc.split(":", 1)[-1], imgs.get(loc, "")
                            cos = "%s %s" % (p.get("os_id", ""), p.get("os_version_id", ""))
                        else:
                            scope, ctr, img, cos = "host", "", "", ""
                        fixed = max(v[2], key=ps_vulndb._vt) if v and v[2] else ("no fix yet" if v else "")
                        w.writerow([r["minion"], r.get("os", ""), scope, ctr, img, cos.strip(), p.get("mgr", ""),
                                    p.get("name", ""), p.get("evr", ""), p.get("source") or p.get("name", ""),
                                    v[0] if v else 0, v[1] if v else "", fixed])
                        n += 1
            self.message("Package export written: %s (%d packages, %d hosts)" % (ps_config.short_path(os.path.abspath(path)), n, len(rows)))
        except (OSError, IOError) as e:
            self.message("Export failed: %s" % e, True)

    # --- Popups -----------------------------------------------------------------
    def show_popup(self, title, text_or_lines):
        lines = text_or_lines if isinstance(text_or_lines, list) else text_or_lines.split("\n")
        self.popup = {"title": title, "lines": lines, "top": 0, "hit": None}
        self.psearch = ""

    @staticmethod
    def kev_text(m):
        """CVE details: is it exploited in the wild (CISA KEV)?"""
        k = ps_vulndb.kev_info(m.get("cve"))
        st = ps_vulndb.KEV_STATE
        if k:
            out = "YES - in the CISA KEV catalog of exploited vulnerabilities since %s" % k["added"]
            if (k["ransomware"] or "").lower() == "known":
                out += ", used in ransomware campaigns"
            if k["action"]:
                out += ". Required action (US agencies, by %s): %s" % (k["due"], k["action"])
            return out
        if st.get("count"):
            return "not known (not in the CISA KEV catalog of %s)" % st.get("released")
        return "unknown - the CISA KEV catalog is not loaded%s" % ((" (%s)" % st["error"]) if st.get("error") else "")

    def cve_popup(self, m):
        vis = self.visible()
        sc = "" if m.get("score") is None else "CVSS %.1f" % m["score"]
        L = [
            "%s   %s   %s" % (m["cve"], SEV_LABEL.get(m["severity"], m["severity"]), sc),
            "",
            "Severity:      %s - %s" % (SEV_LABEL.get(m["severity"], m["severity"]), self.sev_source_text()),
            "CVSS:          %s" % (("%.1f (%s)" % (m["score"], m.get("vector") or "no vector"))
                                   if m.get("score") is not None else "none published"),
            "Distribution:  %s" % (SEV_LABEL.get(m.get("severity_distro"), m.get("severity_distro"))
                                   if m.get("severity_distro") else "no rating of its own")
            + "   (the rating of the distribution's security team for this package)",
            "Exploited:     %s" % self.kev_text(m),
            "Scope:         %s" % m.get("scope", ""),
        ] + ([
            "Image:         %s" % self.image_of(vis[min(self.sel, len(vis) - 1)]["minion"], m.get("scope", ""))
        ] if m.get("scope", "").startswith("container:") and vis else []) + [
            "Package(s):    %s" % ", ".join(m.get("packages", [])),
            "Installed:     %s" % m.get("installed", ""),
            "Fixed in:      %s" % (", ".join(m.get("fixed", [])) or
                                   "no fix yet - the distribution lists this CVE as open for the installed "
                                   "version, without a fixed version"),
            "Advisories:    %s" % (", ".join(m.get("advisories", [])) or "-"),
            "Source:        %s  (%s)" % (m.get("source", ""), ", ".join(m.get("ecos", []))),
            "Published:     %s" % (m.get("published", "")[:10] or "-"),
            "",
            "Summary:",
            "  " + (m.get("summary") or "-"),
            "",
            "Description:",
        ]
        for para in (m.get("details") or "-").split("\n"):
            L.append("  " + para)
        L += ["", "References:"] + ["  " + u for u in m.get("refs", [])]
        self.show_popup(m["cve"], L)

    def info_popup(self):
        cfg = self.cfg
        L = ["Backend:        %s%s" % (self.backend.name, (
                 "  (Salt, then ssh for the hosts of %s that Salt does not reach)"
                 % ps_config.short_path(self.backend.path)) if self.backend.name == "salt+ssh" else ""),
             "Config:         %s" % (", ".join(ps_config.short_path(f) for f in cfg.get("_loaded_from") or [])
                                  or "defaults only"),
             "Results:        %s" % ps_config.short_path(ps_backend.results_dirs(cfg)[0]),
             "Check script:   %s %s%s" % (
                 ps_backend.local_script_version(cfg) or "?", ps_config.short_path(cfg.get("local_script", "")),
                 ("  (Salt: %s)" % cfg.get("script_src")) if self.backend.name.startswith("salt") else ""),
             "Exploited CVEs: %s" % ((
                 "CISA KEV catalog %s of %s, %d CVEs (from %s)" % (
                     ps_vulndb.KEV_STATE["catalog"], ps_vulndb.KEV_STATE["released"], ps_vulndb.KEV_STATE["count"],
                     ps_vulndb.KEV_STATE["source"])) if ps_vulndb.KEV_STATE["count"] else
                 (ps_vulndb.KEV_STATE["error"] or "CISA KEV catalog loading ...")),
             "CVE check:      %d worker processes for full scans (%s, %d cores%s)" % (
                 self.checker.nproc, ("fixed: cve_processes" if int(cfg.get("cve_processes") or 0) > 0 else
                                      "%s per core" % cfg.get("cve_processes_per_core", 2)), os.cpu_count() or 1,
                 ", fewer: %.0f MB of memory free" % ps_vulndb.mem_available_mb()
                 if ps_vulndb.mem_available_mb() and int(cfg.get("cve_processes") or 0) <= 0 and self.checker.nproc <
                 round(float(cfg.get("cve_processes_per_core", 2) or 0) * (os.cpu_count() or 1)) else ""),
             "Cache:          %s (TTL %s h)" % (ps_config.short_path(ps_config.cache_path(cfg)),
                                                cfg.get("cache_ttl_hours")),
             "OSV:            %s" % (cfg["osv_url"] if cfg.get("use_osv", True) else "off"),
             "NVD:            %s%s" % (cfg["nvd_url"] if cfg.get("use_nvd", True) else "off",
                                       "  (API key set)" if self.checker.nvd.key else "  (no API key: slow)"),
             "Proxy:          %s" % (cfg.get("proxy") or os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or "-"),
             ""]
        if self.run:
            L += ["Last command:", "  " + (self.run.cmdline or "(not started yet)"), ""]
            if self.run.stderr.strip():
                L += ["stderr:"] + ["  " + x for x in self.run.stderr.strip().split("\n")[-30:]]
        old_s = ps_backend.old_scripts(self.rows(), ps_backend.local_script_version(cfg))
        if old_s:
            L += ["", "Hosts with an older check script (copy it to the Salt file server, then R):"] + \
                 ["  %-30s %s" % (m, v) for m, v in old_s]
        if self.checker.osv.bad_ecos:
            L += ["", "Ecosystems not recognized by OSV:"] + ["  " + e for e in sorted(self.checker.osv.bad_ecos)]
        self.show_popup("Info", L)

    def distro_popup(self):
        rows = list(self.rows().values())
        groups = {}
        for r in rows:
            k = (r.get("os_id") or "?", r.get("os_version_id") or "?")
            g = groups.setdefault(k, {"hosts": 0, "vuln": 0, "os": r.get("os", ""), "cves": set(), "ecos": set(), "versions": set()})
            g["hosts"] += 1
            st, ms, _ = self.cve_of(r["minion"])
            if ms:
                g["vuln"] += 1
            for m in ms:
                g["cves"].add(m["cve"])
            res = self.checker.get(r["minion"]) or {}
            for e in res.get("ecos", []):
                g["ecos"].add(e)
            for v in r.get("versions") or []:
                g["versions"].add(v.get("version", ""))
        L = ["%-34s %6s %8s %6s  %-28s %s" % ("DISTRIBUTION", "HOSTS", "VULN", "CVEs", "VERSIONS", "ECOSYSTEMS (matched)"), ""]
        for k in sorted(groups):
            g = groups[k]
            ecos = ", ".join(sorted(g["ecos"])) or ", ".join(
                ps_vulndb.ecosystems_for(k[0], k[1], "", self.cfg)) or "none configured"
            vers = ", ".join(sorted(g["versions"], key=ps_vulndb._vt)) or "-"
            L.append("%-34s %6d %8d %6d  %-28s %s" % ((g["os"] or "%s %s" % k)[:34], g["hosts"], g["vuln"],
                                                      len(g["cves"]), vers[:28], ecos))
        L += ["", "Severity filter: %s" % MIN_SEV[self.minsev][0],
              "Distribution -> ecosystem mapping: config 'ecosystems' (see 'i')"]
        self.show_popup("Distributions", L)

    # --- Drawing ------------------------------------------------------------------
    def put(self, y, x, s, attr=0, w=None):
        H, W = self.scr.getmaxyx()
        if y < 0 or y >= H or x >= W:
            return
        maxw = W - x if w is None else min(w, W - x)
        if maxw <= 0:
            return
        s = str(s)
        if self.ascii:
            s = s.encode("ascii", "replace").decode("ascii")
        try:
            self.scr.addnstr(y, x, s, maxw, attr)
        except curses.error:
            pass

    def hline(self, y, x, w, attr=0):
        self.put(y, x, ("-" if self.ascii else "─") * w, attr)

    def draw_field(self, y, x, label, edit, w, name):
        self.put(y, x, label, self.A["title"])
        x += len(label)
        focused = self.focus == name
        txt, cur = edit.view(w)
        self.put(y, x, txt.ljust(w), self.A["field_f"] if focused else self.A["field"], w)
        if focused:
            self.cursor = (y, x + cur)
        return x + w + 1

    def draw(self):
        scr = self.scr
        H, W = scr.getmaxyx()
        self._screen = getattr(self, "_screen", 0) + 1     # visible(): computed again for this screen
        # an input field left empty shows '*' again (= everything) - or, when
        # it was emptied without Enter, the search that is still shown
        for name, edit in (("comp", self.comp), ("target", self.target), ("filter", self.filter)):
            if self.focus != name and not edit.text.strip():
                edit.set(edit.applied if edit.applied.strip() else "*")
        scr.erase()
        self.cursor = None
        if H < 16 or W < 70:
            self.put(0, 0, "Window too small (min. 70x16) - currently %dx%d" % (W, H))
            scr.refresh()
            return

        # Line 0: title + input fields
        self.put(0, 0, " " * W, self.A["title"])
        # program name + version on the left, date and time on the right (if there is room)
        # narrow windows: first the clock goes, then the version, then the fields shrink
        name = " PkgScope %s " % VERSION if W >= 100 else " PkgScope "
        fw_in = 22 if W >= 100 else 14
        self.put(0, 0, name, self.A["title"] | curses.A_BOLD)
        x = self.draw_field(0, len(name) + 1, " Pkg: ", self.comp, fw_in, "comp")
        x = self.draw_field(0, x, " Target: ", self.target, fw_in, "target")
        clock = time.strftime("%Y-%m-%d %H:%M") + " "
        label = " CVE Filter: "
        badge = self.osv_badge()
        bw = sum(len(t) for t, _ in badge)
        # room for the filter next to the OSV badge and the clock; narrow: the clock goes first, then the badge
        fw = min(24, W - x - len(label) - 1 - len(clock) - bw)
        show_clock = fw >= 8
        if not show_clock:
            fw = min(24, W - x - len(label) - 1 - bw)
            if fw < 8:
                badge = []
                fw = max(8, min(24, W - x - len(label)))
        xb = self.draw_field(0, x, label, self.filter, fw, "filter")
        for t, a in badge:
            self.put(0, xb, t, a)
            xb += len(t)
        if show_clock:
            self.put(0, W - len(clock), clock, self.A["title"] | curses.A_BOLD)

        # Line 1: status
        self.draw_status(1, W)

        # Table
        rows = self.visible()
        if self.sel >= len(rows):
            self.sel = max(0, len(rows) - 1)
        table_h = max(4, (H - 5) * 2 // 5)
        self.draw_table(2, table_h, W, rows)

        # Tabs + details
        y = 3 + table_h
        self.draw_tabs(y, W)
        detail_y = y + 1
        # progress line above the key list, only while a scan runs
        # Above the key list: the message (message_seconds) and, while something runs,
        # the progress line - the key list itself always stays visible
        progress = self.progress_line(W)
        msg = self.msg if self.msg and time.time() - self.msg_t < int(self.cfg.get("message_seconds", 5)) else ""
        extra = (1 if progress else 0) + (1 if msg else 0)
        bar_h = len(self.KEY_BAR)
        detail_h = H - detail_y - bar_h - extra
        cur = rows[self.sel] if rows else None
        if cur:
            self.last_host = cur["minion"]  # F6 uses it when typing a name hides the host
        self.draw_detail(detail_y, detail_h, W, cur)
        yb = H - bar_h - extra
        if msg:
            # all status information: yellow with black text above the key list
            self.put(yb, 0, ((" ! " if self.msg_err else " ") + msg).ljust(W), self.A["field_f"])
            yb += 1
        if progress:
            line, scanning = progress
            hint = "  Esc: cancel " if scanning else ""
            line = line[:max(0, W - len(hint))]
            self.put(yb, 0, line.ljust(W - len(hint)) + hint, self.A["field_f"])

        # Footer: the key list
        for i, line in enumerate(self.key_bar(W)):
            self.put(H - bar_h + i, 0, line.ljust(W), self.A["title"])

        if self.popup:
            self.draw_popup()
        if self.settings:
            self.draw_settings()
        if self.prompt:
            self.draw_prompt()
        if self.confirm:
            self.draw_confirm()
        if self.picker:
            self.draw_picker()
        if self.cvepick:
            self.draw_cvepick()

        if self.cursor and not (self.popup and not self.prompt) and not self.picker and not self.cvepick \
                and not self.confirm and not (self.settings and not self.prompt):
            try:
                curses.curs_set(1)
                scr.move(*self.cursor)
            except curses.error:
                pass
        else:
            try:
                curses.curs_set(0)
            except curses.error:
                pass
        scr.refresh()

    def backend_label(self):
        return {"salt": "Salt", "ssh": "SSH", "local": "Local", "salt+ssh": "Salt, then SSH"}.get(
            self.backend.name, self.backend.name)

    def now_scanning(self, run, W):
        """'db01: container podman:nginx-1 . web01: host packages +2' - hosts being
        scanned and their current step (ssh/local); Salt reports nothing while the
        script runs, so there the hosts without a result yet are listed."""
        act = run.active_hosts()
        if act:
            items = ["%s: %s" % (h, step) for h, step in sorted(act)]
            prefix = "Scanning   "
        elif run.expected_list:
            have = run.snapshot()
            items = [m for m in run.expected_list
                     if m not in have or (run.rescan and "_rescan_old" in have[m])]
            prefix = "Waiting for result   "
        else:
            return ""
        if not items:
            return ""
        room = max(30, W - 2)
        out = ""
        for i, it in enumerate(items):
            more = len(items) - i
            cand = (out + ("  ;  " if self.ascii else "  \u00b7  ") if out else "") + it
            if len(prefix + cand) > room and out:
                return "%s%s  +%d" % (prefix, out, more)
            out = cand
        return prefix + out[:room]

    def run_summary(self, run):
        """'SSH running: 2/3 hosts 0:42', 'SSH done: 3/3 hosts in 2:07' ..."""
        el = int(run.elapsed())
        t = "%d:%02d" % (el // 60, el % 60)
        # salt+ssh: the connection in use now (Salt, then SSH), not both
        b = run.part or self.backend_label()
        if run.state not in ("starting", "running") and run.by:
            b = " + ".join("%s %d" % (k, run.by[k]) for k in ("Salt", "SSH") if run.by.get(k)) or b
        if run.rescan:
            return {"starting": "%s rescan of %s running  %s" % (b, run.rescan, t),
                    "running": "%s rescan of %s running  %s" % (b, run.rescan, t),
                    "done": "%s rescan of %s done in %s" % (b, run.rescan, t),
                    "cancelled": "Rescan of %s cancelled" % run.rescan,
                    }.get(run.state, "Rescan of %s returned no result (%s) - previous result kept" % (run.rescan, run.error))
        n = len(run.rows)
        exp = "/%d" % run.expected if run.expected else ""
        return {"starting": "%s starting  %s" % (b, t),
                "running": "%s running: %d%s hosts  %s" % (b, n, exp, t),
                "done": "%s done: %d%s hosts in %s%s" % (b, n, exp, t, (" - " + run.error) if run.error else ""),
                "cancelled": "Scan cancelled (%d hosts finished)" % n,
                }.get(run.state, "%s ERROR: %s" % (b, run.error))

    def progress_line(self, W):
        """Bottom line while something runs (scan and/or CVE check), else ''."""
        run = self.run
        parts = []
        scanning = run is not None and run.state in ("starting", "running")
        if scanning:
            parts.append(self.run_summary(run))
            now = self.now_scanning(run, W)
            if now:
                parts.append(now)
        done, total = self.checker.progress()
        if total and done < total:
            parts.append("CVE check %d/%d%s ..." % (done, total, (" (%d unchanged, taken over)" % self.checker.reused)
                                                   if self.checker.reused else ""))
        deep = self.deep_progress()
        if deep:
            parts.append(deep)
            scanning = True             # Esc cancels it
        if not parts:
            return ""
        spin = "|/-\\"[int(time.time() * 4) % 4]
        return " %s %s" % (spin, "  |  ".join(parts)), scanning

    def deep_running(self):
        """Running F6/F7 deep search runs -> {run: [hosts still waiting]}"""
        out = {}
        for m, d in list(self.deep.items()):
            run = d.get("run")
            if run and not d.get("row") and run.state in ("starting", "running"):
                out.setdefault(run, []).append(m)
        return out

    def deep_progress(self):
        """'Deep search 'nginx': srv1 processes  0:04' for the progress line."""
        parts = []
        for run, hosts in self.deep_running().items():
            steps = dict(run.active_hosts())
            el = int(time.time() - run.started)
            who = ", ".join(("%s %s" % (h, steps[h])) if steps.get(h) else h for h in sorted(hosts)[:3])
            if len(hosts) > 3:
                who += " +%d" % (len(hosts) - 3)
            parts.append("Deep search '%s': %s  %d:%02d" % (run.component, who, el // 60, el % 60))
        return "  |  ".join(parts)

    def draw_status(self, y, W):
        """Top line: what is shown (the run status is at the bottom)."""
        parts = []
        attr = 0
        if self.loaded and not self.run:
            parts.append("loaded: %s / %s from %s" % (
                self.loaded.get("component"), self.loaded.get("target"),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(self.loaded.get("saved", 0)))))
        elif not self.run:
            parts.append("Enter a target (t) and press Enter for the full scan, then search packages (p)")
        parts.append("Distro: %s" % DISTROS[self.distro][0])
        if self.cve_filter():
            parts.append("Severity: any (CVE filter)")
        else:
            parts.append("Severity: %s (%s)" % (MIN_SEV[self.minsev][0], self.sev_source_label()))
        pend = [n for n, e in (("Pkg", self.comp), ("Target", self.target), ("CVE filter", self.filter))
                if e.pending()]
        if pend:
            # typed text only counts after Enter - say so, it is not shown yet
            parts.insert(0, "%s typed: Enter searches, Esc restores" % "/".join(pend))
            attr = self.A["field_f"]
        tgt = self.target.applied.strip() or "*"
        if (self.run or self.loaded) and tgt != (self.data_target() or "*"):
            if self.target_covered(tgt):
                parts.append("Target '%s': %d of %d hosts" % (tgt, len(self.visible()), len(self.rows())))
            else:
                parts.append("Target '%s' not in the shown scan - Enter loads/scans it" % tgt)
        if self.view():
            parts.append("Packages '%s': %d of %d hosts" % (self.view(), len(self.visible()), len(self.rows())))
        elif self.component() not in ("*", "") and (self.run or self.loaded):
            parts.append("Deep search '%s'" % self.component())
        if self.cve_filter():
            parts.append("CVE filter '%s': %d of %d hosts" % (self.filter.applied.strip(), len(self.visible()), len(self.rows())))
        if self.only_vuln:
            parts.append("vulnerable only")
        self.visible()
        if self.hidden_text():
            parts.append("hidden: " + self.hidden_text())
            attr = self.A["err"] if not self.visible() else attr
        parts.append("Sort: %s" % SORTS[self.sort])
        self.put(y, 0, " " + "  |  ".join(parts), attr)

    def cve_cell(self, minion):
        st, ms, cnt = self.cve_of(minion)
        if st is None:
            return "-", self.A["dim"]
        if st in ("queued", "running"):
            return "checking ...", self.A["dim"]
        if st == "error":
            return "error", self.A["err"]
        if st == "incomplete" and not ms:
            return "incomplete", self.A["err"]      # never 'none' when queries failed
        if not ms:
            return "none", self.A["ok"]
        top = max(ms, key=lambda m: SEV_RANK.get(m["severity"], 0))["severity"]
        detail = " ".join("%s%d" % (k[0], cnt[k]) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") if cnt.get(k))
        kev = sum(1 for m in ms if ps_vulndb.is_kev(m))
        if kev:
            detail = "KEV%d %s" % (kev, detail)      # exploited in the wild: first, never cut off
        if st == "incomplete":
            detail += " +?"                          # more may be missing
        return "%3d  %s" % (len(ms), detail), self.A.get(top, 0)

    def draw_table(self, y, h, W, rows):
        w_min = min(30, max([6] + [len(r["minion"]) for r in rows]))
        w_os = min(28, max([2] + [len(r.get("os", "")) for r in rows]))
        w_st = 10
        w_cve = 22
        w_ctr = max(10, max([0] + [len(ps_data.container_cell(r)) for r in rows]))
        found = dict((r["minion"], self.found_cell(r)) for r in rows)
        # FOUND IN only when something was searched (Pkg search or a deep search)
        w_fnd = min(32, max([8] + [len(t) for t, _ in found.values()])) if any(t for t, _ in found.values()) else 0
        w_ver = max(10, W - (w_min + w_os + w_st + w_ctr + w_cve + 11 + (w_fnd + 2 if w_fnd else 0)))
        ver_head = "PACKAGES" if self.component() == "*" else "VERSIONS"
        cols = [("TARGET", w_min), ("OS", w_os), ("STATUS", w_st)] + ([("FOUND IN", w_fnd)] if w_fnd else []) + \
               [("CONTAINERS", w_ctr), (ver_head, w_ver), ("CVEs  (C/H/M/L)", w_cve)]
        x = 1
        for name, w in cols:
            self.put(y, x, name.ljust(w), self.A["head"], w)
            x += w + 2
        body = h
        if self.sel < self.top:
            self.top = self.sel
        if self.sel >= self.top + body:
            self.top = self.sel - body + 1
        if not rows:
            msg = ("no matches for the current filters - hidden: %s" % self.hidden_text(True)) if self.rows() else ""
            if not msg and self.run and self.run.state == "error":
                msg = self.run_summary(self.run)
            self.put(y + 1, 2, msg, self.A["dim"])
        for i, r in enumerate(rows[self.top:self.top + body]):
            idx = self.top + i
            yy = y + 1 + i
            selected = idx == self.sel
            base = self.A["sel"] if selected and self.focus == "table" else (curses.A_BOLD if selected else 0)
            if selected:
                self.put(yy, 0, " " * W, base)
            st = self.row_status(r)
            st_attr = self.A["ok"] if st == "FOUND" else (self.A["err"] if st in ("ERROR", "STALE") else self.A["dim"])
            ver = self.version_str(r, bare=True) if not r.get("error") else r["error"]
            cell, cattr = self.cve_cell(r["minion"])
            ctr = ps_data.container_cell(r) if not r.get("error") else ""
            fnd, fnd_ok = found[r["minion"]]
            fnd_attr = self.A["ok"] if fnd_ok else self.A["dim"]
            vals = [(r["minion"], base), (r.get("os", ""), base), (st, base if selected else st_attr)] + \
                ([(fnd or "-", base if selected else fnd_attr)] if w_fnd else []) + [
                    (ctr, base if selected or ctr != "-" else self.A["dim"]), (ver, base), (cell, base if selected and self.focus == "table" else cattr)]
            x = 1
            for (v, a), (_, w) in zip(vals, cols):
                self.put(yy, x, str(v)[:w].ljust(w), a, w)
                x += w + 2
        # shown hosts of the list: at the right end of the tab line below
        # (draw_tabs); when the tabs fill it, in the header instead of
        # '(C/H/M/L)' - never over the column names
        total = len(rows)
        page = ("%d-%d/%d" % (self.top + 1, min(total, self.top + body), total)) if total > body else ""
        tabs_w = 2 + sum(len(" %d %s " % (i + 1, t)) + 1 for i, t in enumerate(TABS))
        self._page = page if tabs_w + len(page) + 4 <= W else ""
        if page and not self._page:
            x_cve = sum(w + 2 for _, w in cols[:-1]) + 1
            self.put(y, x_cve, "CVEs".ljust(w_cve), self.A["head"], w_cve)
            self.put(y, max(x_cve + 5, W - len(page) - 1), page, self.A["dim"])

    def draw_tabs(self, y, W):
        self.hline(y, 0, W, self.A["dim"])
        x = 2
        for i, t in enumerate(TABS):
            label = " %d %s " % (i + 1, t)
            a = self.A["tab_f"] if i == self.tab else self.A["tab"]
            if i == self.tab and self.focus == "detail":
                a |= curses.A_UNDERLINE
            self.put(y, x, label, a)
            x += len(label) + 1
        page = getattr(self, "_page", "")
        if page:
            self.put(y, W - len(page) - 3, " %s " % page, self.A["dim"])

    @staticmethod
    def container_images(r):
        """Container location ('podman:nginx-1') -> image, from the 'containers'
        list of the check script, else from the 'image=' in finding details."""
        imgs = {}
        for c in (r or {}).get("containers") or []:
            if c.get("location"):
                imgs[c["location"]] = c.get("image", "")
        for f in (r or {}).get("findings") or []:
            if f.get("category", "").startswith("container") and f.get("location") not in imgs:
                mt = re.search(r"\bimage=(\S+)", f.get("detail", ""))
                if mt:
                    imgs[f["location"]] = mt.group(1)
        return imgs

    @staticmethod
    def short_image(img):
        """docker.io/library/nginx:1.27 -> nginx:1.27, docker.io/example/app -> example/app"""
        for pre in ("docker.io/library/", "docker.io/", "localhost/"):
            if img.startswith(pre):
                return img[len(pre):]
        return img

    def image_of(self, minion, scope, imgs=None):
        if not scope or not scope.startswith("container:"):
            return ""
        if imgs is None:
            imgs = self.container_images(self.rows().get(minion))
        return self.short_image(imgs.get(scope[len("container:"):], "") or "?")

    CTR_MATCH = {"container": "name/image", "container_env": "ENV", "container_files": "files",
                 "container_exec": "inside", "cri_container": "name (CRI)"}
    IMG_MATCH = {"image": "name", "image_env": "ENV", "image_files": "files", "cri_image": "name (CRI)"}

    def container_lines(self, r, ms):
        """Tab 2: every scanned container with its image, what matched the
        component, number of packages and CVEs; then the matching images."""
        A = self.A
        imgs = self.container_images(r)
        info = {}               # location -> {"match": set, "pkgs": n}
        img_hits = {}           # location (engine:repo) -> set
        for f in r.get("findings") or []:
            cat, loc = f.get("category", ""), f.get("location", "")
            if cat in self.CTR_MATCH:
                d = info.setdefault(loc, {"match": set(), "pkgs": 0})
                if cat == "container_exec" and f.get("pkg"):
                    d["pkgs"] += 1
                    if self.component() != "*" and f.get("version"):
                        d["match"].add("package")
                else:
                    d["match"].add(self.CTR_MATCH[cat])
            elif cat in self.IMG_MATCH:
                img_hits.setdefault(loc, set()).add(self.IMG_MATCH[cat])
        env = dict((c.get("location"), ps_data.container_env(c)) for c in r.get("containers") or [])
        stopped = set(c["location"] for c in ps_data.stopped_containers(r))
        for loc in imgs:
            if loc not in stopped:          # stopped ones: own section below (tab 3)
                info.setdefault(loc, {"match": set(), "pkgs": 0})
        view = self.view()
        if view:
            # package search in a full scan: only the matching containers
            vm = self.view_match(r)
            fs = r.get("findings") or []
            ok = self._matcher(view)
            for loc in vm[1]:
                m = info.setdefault(loc, {"match": set(), "pkgs": 0})["match"]
                hit = ["%s %s (ENV)" % nv for nv in env.get(loc) or [] if ok(nv[0])]
                m.update(hit or ["name/image"])
            for i in vm[0]:
                if ps_data.is_container_pkg(fs[i]):
                    info.setdefault(fs[i].get("location", ""), {"match": set(), "pkgs": 0})["match"].add("package")
            info = dict((k, v) for k, v in info.items() if v["match"])
        others = 0
        if not view and self.component() != "*":
            # deep search for a component: only the containers that matched it
            others = sum(1 for v in info.values() if not v["match"])
            info = dict((k, v) for k, v in info.items() if v["match"])
        if not info and not img_hits:
            if others:
                return [("", 0, None), ("no container matches '%s' (%d other containers on this host: "
                                        "full scan with an empty Pkg shows all)" % (self.component(), others),
                                        A["dim"], None)]
            return []
        cves = {}
        for m in ms:
            sc = m.get("scope", "")
            if sc.startswith("container:"):
                cves[sc[len("container:"):]] = cves.get(sc[len("container:"):], 0) + 1
        star = self.component() == "*" and not view
        what = view or self.component()
        out = [("", 0, None)]
        if info:
            rows = sorted(info.items(), key=lambda kv: (not kv[1]["match"], -cves.get(kv[0], 0), kv[0]))
            w_c = max(9, min(60, max(len(k) for k in info)))
            w_i = max(5, min(55, max([len(self.short_image(imgs.get(k, "") or "?")) for k in info] or [5])))
            out.append(("CONTAINERS (%d)%s" % (len(info), "" if star else
                        " - MATCH: what matched '%s'" % what), A["dim"], None))
            if star:
                fmt = "%%-%ds  %%-%ds  %%8s  %%5s  %%s" % (w_c, w_i)
                out.append((fmt % ("CONTAINER", "IMAGE", "PACKAGES", "CVEs", "SOFTWARE (ENV, no package)"),
                            A["head"], None))
            else:
                fmt = "%%-%ds  %%-%ds  %%-24s  %%8s  %%5s" % (w_c, w_i)
                out.append((fmt % ("CONTAINER", "IMAGE", "MATCH", "PACKAGES", "CVEs"), A["head"], None))
            ell = "..." if self.ascii else "\u2026"
            for loc, d in rows:
                img = self.short_image(imgs.get(loc, "") or "?")
                if len(img) > w_i:
                    img = ell + img[-(w_i - len(ell)):]
                cols = [loc[:w_c], img]
                if not star:
                    cols.append((", ".join(sorted(d["match"])) or "-")[:24])
                cols += [d["pkgs"] or "-", cves.get(loc, "") or "-"]
                if star:
                    cols.append(", ".join("%s %s" % nv for nv in env.get(loc) or [])[:60])
                out.append((fmt % tuple(cols), A["ok"] if (d["match"] and not star) else 0, None))
            if others:
                out.append(("(%d other containers without a match)" % others, A["dim"], None))
            if any("(ENV)" in x for d in info.values() for x in d["match"]) or (star and any(env.values())):
                out.append(("Software from a *_VERSION variable (PHP_VERSION ...) or an image label (Kubernetes: "
                            "logstash 8.17.0) is built into the image, not a package: the full scan finds it, its "
                            "CVEs are checked by the deep search (F6, NVD)", A["dim"], None))
        if img_hits:
            out.append(("", 0, None))
            out.append(("IMAGES matching '%s' (%d)" % (what, len(img_hits)), A["dim"], None))
            w = max(5, min(70, max(len(k) for k in img_hits)))
            out.append((("%%-%ds  %%s" % w) % ("IMAGE", "MATCH"), A["head"], None))
            for loc in sorted(img_hits):
                out.append((("%%-%ds  %%s" % w) % (loc[:w], ", ".join(sorted(img_hits[loc]))), A["ok"], None))
        return out

    def hidden_text(self, searches=False):
        """'2 by v (vulnerable only), 1 by d (distro)' - hosts the filters hide;
        the Pkg search and the CVE filter only with searches=True (the status
        line shows their 'x of y hosts' anyway)."""
        names = {"p": "the Pkg search", "f": "the CVE filter", "d": "d (distro)", "v": "v (vulnerable only)",
                 "t": "the Target"}
        h = getattr(self, "_hidden", {}) or {}
        keys = ("v", "d", "f", "p", "t") if searches else ("v", "d")
        return ", ".join("%d by %s" % (h[k], names[k]) for k in keys if h.get(k))

    # Footer keys, two lines: the first only changes the view (instant, no
    # host access), in screen order (header fields, then the status line);
    # the second does something (scans, CVE queries, files), by effort.
    # (label, drop order when the terminal is too narrow; 0 = always)
    KEY_BAR = [
        [("p:Pkg", 0), ("t/F3:Target", 0), ("f/F4:CVE filter", 0), ("K:Exploited", 1), ("*:Reset", 1), ("d:Distro", 2),
         ("s:Severity", 0), ("v:Vulnerable", 1), ("o:Sort", 3)],
        [("r:Rescan host", 0), ("R/F5:Full scan", 0), ("F6/F7:Deep search", 0), ("c:CVE check", 0),
         ("e/E:Export", 1), ("S:Settings", 2), ("?:Help", 0), ("q:Quit", 0)],
    ]

    def key_bar(self, width):
        """The key lines of the footer; a line too long for the terminal drops
        its less important keys first (all are in the help ?)."""
        out = []
        for keys in self.KEY_BAR:
            sep = "  "
            if len(" " + sep.join(k for k, _ in keys)) > width:
                sep = " "                       # narrow: single spaces first
            drop = sorted(n for _, n in keys if n)
            while drop and len(" " + sep.join(k for k, _ in keys)) > width:
                n = drop.pop(0)
                keys = [e for e in keys if e[1] != n]
            out.append(" " + sep.join(k for k, _ in keys))
        return out

    def sev_source_label(self):
        return "CVSS" if self.cfg.get("severity_source", "cvss") == "cvss" else "distribution"

    def sev_source_text(self):
        if self.cfg.get("severity_source", "cvss") == "cvss":
            return "from the CVSS score (without one: the distribution's rating); setting 'Severity from'"
        return "the distribution's rating (without one: from the CVSS score); setting 'Severity from'"

    def cves_hidden_by_severity(self, minion):
        """CVEs of a host below the severity setting (0 with a CVE filter: it
        shows the searched CVEs at any severity)."""
        r = self.checker.get(minion)
        if not r or self.cve_filter():
            return 0
        minrank = SEV_RANK[MIN_SEV[self.minsev][1]]
        ms = [m for m in r.get("matches", [])
              if SEV_RANK.get(m.get("severity"), 0) < minrank and not ps_vulndb.is_kev(m)]
        if self.view():
            row = self.rows().get(minion)
            ms = [m for m in ms if row and self.view_cve_ok(row, m)]
        return len(ms)

    def cve_sort_label(self):
        return {"CVSS": "CVSS (highest first)", "Package": "package name", "CVEs": "number of CVEs",
                "Severity": "severity"}[CVE_SORTS[self.cve_sort]]

    def cve_group_key(self, g):
        """Order of the package rows in the CVE tab (o with the focus there)."""
        score = -(g["score"] if g["score"] is not None else -1)
        sev = -SEV_RANK.get(g["severity"], 0)
        name = (g["pkg"].lower(), ps_vulndb._vt(g["installed"]))
        s = CVE_SORTS[self.cve_sort]
        if s == "Package":
            return (name, score)
        kev = 0 if any(ps_vulndb.is_kev(m) for m in g["cves"]) else 1      # exploited first
        return (kev,) + self._cve_group_order(s, g, score, sev, name)

    @staticmethod
    def _cve_group_order(s, g, score, sev, name):
        if s == "Package":
            return (name, score)
        if s == "CVEs":
            return (-len(g["cves"]), score, name)
        if s == "Severity":
            return (sev, -len(g["cves"]), name)
        return (score, sev, -len(g["cves"]), name)          # CVSS, highest first

    def cve_group_lines(self, minion, ms):
        """CVE tab: one row per affected package and installed version with the
        update that fixes all of its CVEs; Enter expands a row into its CVEs."""
        A = self.A
        glist = ps_data.cve_groups(minion, ms)
        row = self.rows().get(minion)
        for g in glist:
            # kernels: is this the running one? (None: no kernel / unknown)
            g["running"] = ps_data.labels_running(g["labels"], (row or {}).get("kernel")) \
                if g["scope"] == "host" else None
        glist.sort(key=self.cve_group_key)
        # IMAGE column only when containers are affected
        imgs = self.container_images(self.rows().get(minion))
        for g in glist:
            g["image"] = self.image_of(minion, g["_group"][1], imgs) or "-"
        show_img = any(g["_group"][1].startswith("container:") for g in glist)

        def width(vals, lo, hi):
            return max(lo, min(hi, max([len(v) for v in vals] or [lo])))
        w_pkg = width([g["pkg"] for g in glist], 7, 56)
        w_img = width([g["image"] for g in glist], 5, 40) if show_img else 0
        for g in glist:
            if g["running"] is not None:
                g["installed"] += "  (running)" if g["running"] else "  (not running)"
        w_ins = width([g["installed"] for g in glist], 9, 44)
        w_upd = width([g["update"] for g in glist], 9, 34)
        # KEV: how many of the CVEs are exploited in the wild (CISA KEV)
        if show_img:
            fmt = "%%s %%-8s %%5s %%5s %%3s  %%-%ds  %%-%ds  %%-%ds  %%-%ds  %%s" % (w_pkg, w_img, w_ins, w_upd)
            head = (" ", "SEVERITY", "CVSS", "CVEs", "KEV", "PACKAGE", "IMAGE", "INSTALLED", "UPDATE TO (fixes all)",
                    "CVE IDS")
        else:
            fmt = "%%s %%-8s %%5s %%5s %%3s  %%-%ds  %%-%ds  %%-%ds  %%s" % (w_pkg, w_ins, w_upd)
            head = (" ", "SEVERITY", "CVSS", "CVEs", "KEV", "PACKAGE", "INSTALLED", "UPDATE TO (fixes all)", "CVE IDS")
        exp_c, col_c = ("-", "+") if self.ascii else ("▾", "▸")
        out = [(fmt % head, A["head"], None)]
        for g in glist:
            expanded = g["_group"] in self.expanded
            sc = "" if g["score"] is None else "%.1f" % g["score"]
            ids = ", ".join(m["cve"] for m in g["cves"])
            kev = sum(1 for m in g["cves"] if ps_vulndb.is_kev(m))
            vals = [exp_c if expanded else col_c, SEV_LABEL.get(g["severity"], "?"), sc, len(g["cves"]),
                    kev or "", g["pkg"][:w_pkg]]
            if show_img:
                img = g["image"]
                if len(img) > w_img:        # keep the end: name and tag matter most
                    img = ("..." if self.ascii else "\u2026") + img[-(w_img - (3 if self.ascii else 1)):]
                vals.append(img)
            vals += [g["installed"][:w_ins], g["update"][:w_upd], ids]
            # kernels that are not running: shown, but dimmed
            out.append((fmt % tuple(vals), A["dim"] if g["running"] is False else A.get(g["severity"], 0), g))
            if expanded:
                for m in g["cves"]:
                    msc = "" if m.get("score") is None else "%.1f" % m["score"]
                    fixed = ("fixed in " + max(m.get("fixed", []), key=ps_vulndb._vt)) if m.get("fixed") \
                        else "no fix yet"
                    out.append(("      %-8s %5s  %-16s %-3s  %-35s  %s" % (
                        SEV_LABEL.get(m["severity"], "?"), msc, m["cve"], "KEV" if ps_vulndb.is_kev(m) else "",
                        fixed, m.get("summary", "")),
                        A.get(m["severity"], 0), m))
        return out

    def host_packages(self, r):
        """Packages of a host (tab 2: host, tab 3: containers) and the package export.
        -> (CVE state, all packages, shown packages) with entries
        (finding, pkg, "mgr:name", [CVE count, top severity, fixes] or None);
        the package search and 'vulnerable only' are applied, affected first."""
        st, ms, _ = self.cve_of(r["minion"])
        vulns = ps_data.package_vulns(ms)       # per installed version (several kernels)
        pkgs = []
        for i, f in enumerate(r.get("findings") or []):
            p = f.get("pkg")
            if not p or not self.view_pkg_ok(r, i, f):
                continue
            v = ps_data.vuln_of(vulns, f)
            pkgs.append((f, p, ps_data.pkg_key(p), [v["count"], v["top"], v["fixed"]] if v else None))
        shown = [x for x in pkgs if x[3]] if (self.only_vuln and st in ("done", "incomplete")) else list(pkgs)
        shown.sort(key=lambda x: (-(SEV_RANK.get(x[3][1], 0) + 1) if x[3] else 0, -(x[3][0] if x[3] else 0), x[2]))
        return st, pkgs, shown

    def package_table(self, L, items, r):
        """Package rows (tab 2 for the host, tab 3 per container): the same
        columns in both tabs. items: entries of host_packages(); each row is
        selectable, Enter shows the package info (pkg_popup)."""
        A = self.A
        rows_out = []
        for item in items:
            f, p, key, v = item
            fixed = max(v[2], key=ps_vulndb._vt) if v and v[2] else ("no fix yet" if v else "")
            cnt, top = (v[0], SEV_LABEL.get(v[1], "?")) if v else ("", "")
            evr, attr = p.get("evr", ""), (A.get(v[1], 0) if v else 0)
            run = None if ps_data.is_container_pkg(f) else ps_data.kernel_running(p, r.get("kernel"))
            if run is not None:
                evr += "  (running)" if run else "  (not running)"
                if not run:
                    attr = A["dim"]         # old kernel: affected only after a reboot into it
            rows_out.append((key, evr, cnt, top, fixed, p.get("source", ""), attr,
                             {"_pkg": item, "minion": r["minion"]}))
        if not rows_out:
            return

        def width(i, lo, hi, head):
            return max(lo, len(head), min(hi, max(len(str(x[i])) for x in rows_out)))
        w_pkg = width(0, 12, 40, "PACKAGE")
        w_evr = width(1, 13, 48, "VERSION (EVR)")
        w_upd = width(4, 10, 30, "UPDATE TO (fixes all)")
        fmt = "%%-%ds  %%-%ds  %%5s  %%-8s  %%-%ds  %%s" % (w_pkg, w_evr, w_upd)
        L.append((fmt % ("PACKAGE", "VERSION (EVR)", "CVEs", "TOP", "UPDATE TO (fixes all)", "SOURCE PACKAGE"),
                  A["head"], None))
        for key, evr, cnt, top, fixed, src, attr, payload in rows_out:
            L.append((fmt % (key[:w_pkg], evr[:w_evr], cnt, top, fixed[:w_upd], src), attr, payload))

    def pkg_popup(self, payload):
        """Enter on a package (tabs 2 and 3): what the scan knows about it and
        its CVEs - from the shown result, without asking the host."""
        f, p, key, v = payload["_pkg"]
        m = payload["minion"]
        r = self.rows().get(m) or {}
        ctr = ps_data.is_container_pkg(f)
        loc = f.get("location", "")
        scope = "container:%s" % loc if ctr else "host"
        st, ms, _ = self.cve_of(m)
        # only the CVEs of this installed version (several kernels can be installed)
        cves = ps_data.cves_of_package(ms, f)
        cves.sort(key=lambda c: (-(c.get("score") or 0), -SEV_RANK.get(c["severity"], 0), ps_vulndb._vt(c["cve"])))
        L = ["%s   %s" % (p.get("name", ""), p.get("evr", "")), ""]
        L.append("Manager:        %s" % p.get("mgr", ""))
        L.append("Source package: %s" % (p.get("source") or p.get("name", "")))
        L.append("Host:           %s  (%s)" % (m, r.get("os", "")))
        run = ps_data.kernel_running(p, r.get("kernel")) if not ctr else None
        if run is not None:
            L.append("Kernel:         %s" % ("RUNNING (uname -r: %s)" % r.get("kernel") if run else
                                             "not running (running: %s) - affected only after a reboot into it"
                                             % r.get("kernel")))
        elif ps_data.is_kernel_pkg(p) and not ctr:
            L.append("Kernel:         running kernel unknown (scanned with an older check script: rescan)")
        if ctr:
            L.append("Container:      %s" % loc)
            L.append("Image:          %s" % (self.container_images(r).get(loc) or "?"))
            L.append("Container OS:   %s" % (("%s %s" % (p.get("os_id"), p.get("os_version_id", ""))).strip()
                                             if p.get("os_id") else "unknown (no /etc/os-release: no CVE check)"))
        L.append("")
        if st in (None, "queued", "running"):
            L.append("CVEs:           CVE check not finished yet")
        elif not cves:
            L.append("CVEs:           none known (filter: %s)" % MIN_SEV[self.minsev][0])
        else:
            fixes = [fx for c in cves for fx in c.get("fixed", [])]
            unfixed = sum(1 for c in cves if not c.get("fixed"))
            L.append("CVEs:           %d   (highest: %s, filter: %s)" % (
                len(cves), SEV_LABEL.get(v[1], "?") if v else "?", MIN_SEV[self.minsev][0]))
            L.append("Update to:      %s%s" % (max(fixes, key=ps_vulndb._vt) if fixes else "no fix yet",
                                               (" (%d without fix)" % unfixed) if fixes and unfixed else ""))
            L.append("")
            L.append("%-8s %5s  %-16s  %s" % ("SEVERITY", "CVSS", "CVE", "FIXED IN"))
            for c in cves:
                sc = "" if c.get("score") is None else "%.1f" % c["score"]
                fx = max(c.get("fixed", []), key=ps_vulndb._vt) if c.get("fixed") else "no fix yet"
                L.append("%-8s %5s  %-16s  %s" % (SEV_LABEL.get(c["severity"], "?"), sc, c["cve"], fx))
                if c.get("summary"):
                    L.append("      " + c["summary"])      # wrapped with this indent
        if st == "incomplete":
            L += ["", "Note: the CVE check of this host is INCOMPLETE - more CVEs may be missing ('c' checks again)."]
        L += ["", "Data from the scan (no query on the host). CVE details: tab 1, Enter on the CVE."]
        self.show_popup(key, L)

    def stopped_lines(self, L, r):
        """Tab 3: stopped containers - only listed, nothing is read from them."""
        A = self.A
        sc = ps_data.stopped_containers(r)
        if not sc:
            return
        L.append(("", 0, None))
        L.append(("STOPPED CONTAINERS (%d) - not checked (nothing is read, nothing is started): after a start "
                  "rescan the host (r), remove them if not needed" % len(sc), A["err"], None))
        w_c = max(9, min(60, max(len(c["location"]) for c in sc)))
        w_i = max(5, min(55, max(len(self.short_image(c["image"] or "?")) for c in sc)))
        fmt = "%%-%ds  %%-%ds  %%-28s  %%s" % (w_c, w_i)
        L.append((fmt % ("CONTAINER", "IMAGE", "STATUS", "NOTE"), A["head"], None))
        ell = "..." if self.ascii else "\u2026"
        for c in sc:
            img = self.short_image(c["image"] or "?")
            if len(img) > w_i:
                img = ell + img[-(w_i - len(ell)):]
            note = ("same image as the running %s - its packages and CVEs apply" % c["same_as"]) if c["same_as"] \
                else "not checked"
            L.append((fmt % (c["location"][:w_c], img, c["status"][:28], note), 0, None))

    def container_package_lines(self, L, r, ms):
        """Tab 3: one section per container with its image and OS, then its
        packages as in tab 2 (package search and 'v' apply)."""
        A = self.A
        st, pkgs, shown = self.host_packages(r)
        by_loc = {}
        for x in pkgs:
            if ps_data.is_container_pkg(x[0]):
                by_loc.setdefault(x[0].get("location", ""), [[], []])[0].append(x)
        for x in shown:
            if ps_data.is_container_pkg(x[0]):
                by_loc[x[0].get("location", "")][1].append(x)
        if not by_loc:
            return
        cves = {}
        for m in ms:
            sc = m.get("scope", "")
            if sc.startswith("container:"):
                cves[sc[len("container:"):]] = cves.get(sc[len("container:"):], 0) + 1
        imgs = self.container_images(r)
        # same image and identical packages: shown once, the others refer to it
        same = ps_data.same_image_groups(dict((k, [x[0] for x in v[0]]) for k, v in by_loc.items()), imgs)
        filtered = self.only_vuln and st in ("done", "incomplete")
        rule = "-" if self.ascii else "\u2500"
        for loc in sorted(by_loc, key=lambda k: (-cves.get(k, 0), k)):
            allp, shp = by_loc[loc]
            p0 = allp[0][1]
            L.append(("", 0, None))
            if loc in same:
                L.append(("%s %s   same image and packages as %s (%d packages, %d CVEs) - not repeated %s" % (
                    rule * 2, loc, same[loc], len(allp), cves.get(loc, 0), rule * 2), curses.A_BOLD, None))
                continue
            cos = ("%s %s" % (p0.get("os_id"), p0.get("os_version_id", ""))).strip() if p0.get("os_id") \
                else "unknown (no /etc/os-release: no CVE check)"
            L.append(("%s %s   image: %s   container OS: %s %s" % (
                rule * 2, loc, self.short_image(imgs.get(loc, "") or "?"), cos, rule * 2), curses.A_BOLD, None))
            n_aff = sum(1 for x in allp if x[3])
            if filtered:
                L.append(("%d of %d packages affected   'v' shows all packages" % (len(shp), len(allp)),
                          A["dim"], None))
            else:
                L.append(("%d packages, %d affected" % (len(allp), n_aff), A["dim"], None))
            self.package_table(L, shp, r)

    # Tab 4: what the deep search found outside of the package lists, grouped.
    # Packages are in tabs 2/3, the container overview and definitions in tab 3.
    FP_GROUPS = [
        ("PROGRAMS", ("file_bin", "alternatives", "snap", "flatpak")),
        ("LIBRARIES", ("file_lib",)),
        ("DIRECTORIES AND LINKS", ("file_dir", "file_link")),
        ("PROCESSES AND SERVICES", ("process", "process_args", "process_lib", "unit", "listen_port")),
        ("IN CONTAINERS AND IMAGES (ENV, files)", ("container_env", "container_files", "image_env", "image_files")),
    ]
    FP_SKIP = ("container", "image", "cri_container", "cri_image", "container_def", "container_exec")

    def deep_name_default(self):
        """Name offered by F6/F7: the deep search shown in tab 4, else the Pkg
        search (one name), else the last deep search of the host or at all."""
        m = self.selected_name() or self.last_host
        d = self.deep.get(m) or {}
        comp = self.comp.applied.strip()
        if self.tab == 3 and d.get("comp"):
            return d["comp"]
        if comp not in ("", "*") and len(pkg_terms(comp) or []) == 1:
            return comp
        return d.get("comp") or self.last_deep or ""

    def ask_deep_search(self, all_hosts=False):
        """F6/F7: the name to search for, in a field of its own - the Pkg
        search stays as it is (search processes for sshd while Pkg shows
        openssh). Offered: see deep_name_default(); typing replaces it."""
        if self.demo_off("the deep search"):
            return
        if all_hosts:
            where = "all %d hosts of '%s' (F7)" % (len(self.rows()), self.data_target() or self.target.text.strip() or "*")
        else:
            m = self.selected_name() or (self.last_host if self.last_host in self.rows() else None)
            if not m:
                self.message("No host selected - F7 searches all hosts of the target", True)
                return
            where = "'%s' (F6)" % m

        def go(text):
            text = text.strip()
            if text in ("", "*"):
                self.message("Deep search: no name entered - nothing started")
                return
            self.deep_search(text, all_hosts=all_hosts)
        self.prompt = {"title": "Deep search on %s - files, processes, units, containers, images" % where,
                       "edit": LineEdit(self.deep_name_default()), "cb": go, "replace": True}

    def deep_search(self, comp, all_hosts=False):
        """F6: deep search for comp on the selected host; F7: on all hosts of
        the target. A run of its own next to the shown full scan: the results
        go to tab 4 of each host and are saved (deep-searches.json)."""
        if self.demo_off("the deep search"):
            return
        terms = pkg_terms(comp)
        if terms and len(terms) > 1:
            # one deep search result per host: several names would replace each other
            self.message("The deep search (F6/F7) takes one name at a time - not: %s" % ", ".join(terms), True)
            return
        if not NAME_RE.match(comp) or comp == "*":
            self.message("Invalid name (allowed: A-Z a-z 0-9 . _ + -, patterns such as php* or *php*)", True)
            return
        self.last_deep = comp
        if all_hosts:
            tgt = self.data_target() or self.target.text.strip() or "*"
            hosts = list(self.rows())
            label = "all hosts of '%s'" % tgt
        else:
            # the selected host - or the last one when typing the name hid it
            m = self.selected_name() or (self.last_host if self.last_host in self.rows() else None)
            if not m:
                self.message("No host selected - F7 searches all hosts of the target", True)
                return
            tgt, hosts, label = "L@" + m, [m], "'%s'" % m
        for m in hosts:
            old = self.deep.get(m)
            if old and old.get("run") and old["run"].state in ("starting", "running"):
                old["run"].cancel()
        run = ps_backend.Run(comp, tgt)
        run.scan_target = tgt

        def on_row(row, comp=comp, run=run):
            # worker thread: one host done - its result replaces the old one
            # (not when it was deleted with X meanwhile)
            if (self.deep.get(row["minion"]) or {}).get("run") is not run:
                return
            self.deep[row["minion"]] = {"comp": comp, "run": run, "row": row, "time": time.time()}
            self.deep_dirty = True
            if not all_hosts:
                full = self.rows().get(row["minion"]) or row
                st = self.row_status(full) if self.deep_for(full) else row.get("status", "")
                self.message("Deep search for '%s' on '%s': %s%s" % (
                    comp, row["minion"], st,
                    " - hidden by the Pkg search (empty the Pkg field to list all hosts)"
                    if st in ("NOT_FOUND", "HINTS_ONLY") and self.deep_for(full) else ""), st == "ERROR")
        run.on_row = on_row
        for m in hosts:
            self.deep[m] = {"comp": comp, "run": run}
        self.backend.start(run)
        if not all_hosts:
            self.reselect(hosts[0])     # listed again if the package search hid it
        self.tab = 3
        self.dsel = self.dtop = 0
        self.message("Deep search for '%s' on %s started (%s) - results in tab 4, the full scan stays"
                     % (comp, label, self.backend_label()))

    def drop_deep(self, m, since):
        """A new scan of host m came back: its deep search from before is
        outdated - removed (also from deep-searches.json). A deep search that
        is still running or was started after this scan stays."""
        d = self.deep.get(m)
        if d and d.get("row") and (d.get("time") or 0) < since:
            self.deep.pop(m, None)
            self.deep_dirty = True

    def ask_delete_deep(self):
        """X: delete deep search results (tab 4, saved in deep-searches.json)
        without a new scan - of the selected host or of all hosts."""
        if not self.deep:
            self.message("No deep search results to delete")
            return
        comps = {}
        for d in self.deep.values():
            comps[d.get("comp", "?")] = comps.get(d.get("comp", "?"), 0) + 1
        what = ", ".join("'%s' (%d host%s)" % (c, n, "" if n == 1 else "s") for c, n in sorted(comps.items()))
        n_all = len(self.deep)
        m = self.selected_name()
        all_cb = lambda: self.delete_deep(list(self.deep))
        if m in self.deep and n_all > 1:
            # y / Enter: all of them - what X is pressed for most; h: this host only
            self.ask("Delete deep search results?",
                     ["y / Enter: of all %d hosts - %s" % (n_all, what),
                      "h: only of the selected host '%s' (search '%s')" % (m, self.deep[m].get("comp", "?")),
                      "The full scan stays; hosts found only by the deep search are hidden again."],
                     all_cb, {"h": ("this host only", lambda: self.delete_deep([m]))})
        else:
            self.ask("Delete deep search results?",
                     ["Of %s: %s" % ("'%s'" % m if m in self.deep else "all %d hosts" % n_all, what),
                      "The full scan stays; hosts found only by the deep search are hidden again."],
                     (lambda: self.delete_deep([m])) if m in self.deep else all_cb)

    def delete_deep(self, hosts):
        """Remove the deep search results of hosts; a search still running
        is cancelled when none of its hosts is kept."""
        gone = [self.deep.pop(m) for m in hosts if m in self.deep]
        for run in set(d["run"] for d in gone if d.get("run")):
            if run.state in ("starting", "running") and \
                    not any(d.get("run") is run for d in list(self.deep.values())):
                run.cancel()
        self.message("Deep search results deleted (%s)" % (
            "'%s'" % hosts[0] if len(hosts) == 1 else "%d hosts" % len(gone)))
        self.save_deep()                # a failure replaces the message

    def save_deep(self):
        """Keep the finished deep searches (one per host) for the next start."""
        self.deep_dirty = False
        keep = dict((m, {"comp": d["comp"], "time": d.get("time"), "row": d["row"]})
                    for m, d in list(self.deep.items()) if d.get("row") and not d["row"].get("error"))
        try:
            ps_backend.save_deep(self.cfg, keep)
        except (OSError, IOError) as e:
            self.message("Saving the deep search failed: %s" % e, True)

    def deep_lines(self, L, m, d):
        """Tab 4 after F6/F7: state and result of the deep search of host m."""
        A = self.A
        run, row = d.get("run"), d.get("row")
        if not row and run and run.state in ("starting", "running"):
            L.append(("Deep search for '%s' on this host is running - progress in the status line above the "
                      "keys (Esc/x: cancel, F6: restart)" % d["comp"], 0, None))
            return
        if not row and run and run.state == "cancelled":
            L.append(("Deep search for '%s' cancelled - F6 starts it again" % d["comp"], A["dim"], None))
            return
        if not row or row.get("error"):
            err = (row or {}).get("error") or (run.error if run else "") or "no result"
            L.append(("Deep search for '%s' failed: %s   (F6: again)" % (d["comp"], err[:200]), A["err"], None))
            return
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(d.get("time") or 0))
        L.append(("Deep search for '%s' on this host (%s, status %s)   F6: again, F7: all hosts, X: delete"
                  % (d["comp"], when, row.get("status", "")), A["dim"], None))
        self.file_process_lines(L, row, d["comp"])

    def file_process_lines(self, L, r, comp):
        A = self.A
        groups = dict((name, []) for name, _ in self.FP_GROUPS)
        cat_group = dict((c, name) for name, cats in self.FP_GROUPS for c in cats)
        other = []
        for f in r.get("findings") or []:
            cat = f.get("category", "")
            if f.get("pkg") or cat in self.FP_SKIP or cat.startswith("package"):
                continue
            (groups[cat_group[cat]] if cat in cat_group else other).append(f)
        if other:
            groups["OTHER HINTS"] = other
        order = [name for name, _ in self.FP_GROUPS] + ["OTHER HINTS"]
        if not any(groups.values()):
            if comp == "*":
                L.append(("The full scan only reads the package lists (tabs 2 and 3).", A["dim"], None))
                L.append(("Programs, libraries, processes and services are searched by the deep search: "
                          "F6 (this host) or F7 (all hosts), then the name.", A["dim"], None))
            else:
                L.append(("no programs, libraries, processes or services found for '%s' outside of the packages"
                          % comp, A["dim"], None))
            return
        L.append(("Not covered by the CVE check - it matches the rpm/dpkg/apk packages only (tabs 1-3). "
                  "Check and update software found here yourself.", A["dim"], None))
        for name in order:
            fs = groups.get(name)
            if not fs:
                continue
            fs.sort(key=lambda f: (f.get("category", ""), f.get("location", "")))
            w_loc = max(8, min(60, max(len(f.get("location", "")) for f in fs)))
            w_ver = max(7, min(20, max(len(f.get("version_full") or f.get("version") or "") for f in fs)))
            fmt = "%%-%ds  %%-%ds  %%-12s  %%s" % (w_loc, w_ver)
            L.append(("", 0, None))
            L.append(("%s (%d)" % (name, len(fs)), A["dim"], None))
            L.append((fmt % ("LOCATION", "VERSION", "TYPE", "DETAIL"), A["head"], None))
            for f in fs:
                ver = f.get("version_full") or f.get("version") or ""
                L.append((fmt % (f.get("location", "")[:w_loc], ver[:w_ver], f.get("category", ""),
                                 f.get("detail", "")), A["ok"], None))

    def detail_lines(self, r):
        """-> list of (text, attr, payload)"""
        if r is None:
            return [("No host selected.", self.A["dim"], None)]
        A = self.A
        L = []
        title = "%s  -  %s" % (r["minion"], r.get("os", ""))
        L.append((title, curses.A_BOLD, None))
        if r.get("stale"):
            stl = r["stale"]
            L.append(("STALE: the last scan failed (%s) - shown is the data from %s; r rescans this host"
                      % (stl.get("error", "")[:120],
                         time.strftime("%Y-%m-%d %H:%M", time.localtime(stl.get("since") or 0))), A["err"], None))
        if self.tab == 0:
            st, ms, cnt = self.cve_of(r["minion"])
            res = self.checker.get(r["minion"]) or {}
            if r.get("error"):
                L.append(("Error: %s" % r["error"], A["err"], None))
            elif st is None:
                L.append(("CVE check not started yet - press 'c'.", A["dim"], None))
            elif st in ("queued", "running"):
                L.append(("CVE check running ...", A["dim"], None))
            elif st == "incomplete" and not ms:
                L.append(("CVE check INCOMPLETE - queries failed, so no result is no all-clear. "
                          "Press 'c' to check again (see the notes below).", A["err"], None))
            elif not ms and not res.get("ecos") and not any(f.get("pkg") for f in r.get("findings") or []):
                L.append(("No CVE check possible: no package with a version was found for '%s'" % self.component(),
                          A["dim"], None))
                L.append(("(found only by name - container, image, process or file; see tabs 3 and 4. CVEs are "
                          "matched for rpm/dpkg/apk packages, also inside containers: full scan)", A["dim"], None))
            elif not ms:
                L.append(("No known CVEs (filter: %s) - checked against: %s"
                          % (MIN_SEV[self.minsev][0], ", ".join(res.get("ecos", [])) or "-"), A["ok"], None))
            else:
                if st == "incomplete":
                    L.append(("CVE check INCOMPLETE - some queries failed, more CVEs may be missing ('c' checks again)",
                              A["err"], None))
                L.append(("%d CVEs  (checked against: %s)   severity from %s   Enter = details   sorted by %s (o: change)"
                          % (len(ms), ", ".join(res.get("ecos", [])), self.sev_source_label(), self.cve_sort_label()),
                          A["dim"], None))
                old_k = sum(1 for m in ms if ps_data.match_running(m, r) is False)
                if old_k:
                    L.append(("%d of them only in kernels that are not running (dimmed: affected only after a "
                              "reboot into them - removing old kernels clears them)" % old_k, A["dim"], None))
                below = self.cves_hidden_by_severity(r["minion"])
                if below:
                    L.append(("%d more CVEs below '%s' ('s' shows them)" % (below, MIN_SEV[self.minsev][0]),
                              A["dim"], None))
                L.extend(self.cve_group_lines(r["minion"], ms))
            for n in res.get("notes", []):
                L.append(("Note: " + n, A["dim"], None))
        elif self.tab == 1:
            # the OSV ecosystems are in the CVE tab ("checked against") and in 'D'
            L.append(("OS ID: %s %s" % (r.get("os_id", "?"), r.get("os_version_id", "")), 0, None))
            if r.get("versions") or self.component() != "*":
                hv = [v for v in r.get("versions") or [] if v.get("scope", "host") == "host"]
                L.append(("", 0, None))
                L.append(("%-10s %-48s %s" % ("VERSION", "SCOPE", "SOURCES"), A["head"], None))
                for v in hv:
                    L.append(("%-10s %-48s %s" % (v.get("version"), v.get("scope"), v.get("sources")), 0, None))
                if not hv:
                    L.append(("no version determined on the host%s" % (
                        " (containers: tab 3)" if r.get("versions") else ""), A["dim"], None))
            L.append(("", 0, None))

            st, pkgs, shown = self.host_packages(r)
            pkgs = [x for x in pkgs if not ps_data.is_container_pkg(x[0])]      # containers: tab 3
            shown = [x for x in shown if not ps_data.is_container_pkg(x[0])]
            filtered = self.only_vuln and st in ("done", "incomplete")
            if filtered and pkgs:
                why = ("CVE filter '%s'" % self.filter.applied.strip()) if self.cve_filter() \
                    else ("severity: %s" % MIN_SEV[self.minsev][0])
                L.append(("%d of %d host packages affected (%s)   'v' shows all packages"
                          % (len(shown), len(pkgs), why), A["dim"], None))
            elif pkgs:
                L.append(("%d host packages, %d affected%s   (packages in containers: tab 3)"
                          % (len(pkgs), sum(1 for x in pkgs if x[3]),
                             {"done": "", "incomplete": " (CVE check INCOMPLETE)"}.get(st, " (CVE check not finished)")),
                          A["dim"], None))
            if not pkgs:
                L.append(("no rpm/dpkg package named like '%s' on the host" % (self.view() or self.component())
                          if self.component() != "*" or self.view() else "no host packages", A["dim"], None))
            self.package_table(L, shown, r)
            if not shown and pkgs:
                L.append(("no affected packages for this severity filter ('s' changes it)", A["ok"], None))
        elif self.tab == 2:
            # containers, matching images and container definitions (compose, Quadlets ...)
            st, ms, _ = self.cve_of(r["minion"])
            cl = self.container_lines(r, ms)
            if cl:
                L.extend(cl[1:])
            elif self.view():
                L.append(("no container matching '%s' (name, image or a package in it)" % self.view(), A["dim"], None))
            else:
                L.append(("no running containers found (docker, podman, nerdctl)", A["dim"], None))
            cv = [v for v in r.get("versions") or [] if v.get("scope", "host") != "host"]
            if cv:
                L.append(("", 0, None))
                L.append(("VERSIONS in containers (%d)" % len(cv), A["dim"], None))
                L.append(("%-10s %-48s %s" % ("VERSION", "SCOPE", "SOURCES"), A["head"], None))
                for v in cv:
                    L.append(("%-10s %-48s %s" % (v.get("version"), v.get("scope"), v.get("sources")), 0, None))
            self.container_package_lines(L, r, ms)
            self.stopped_lines(L, r)
            if self.component() == "*" and (r.get("containers") or
                                            any(ps_data.is_container_pkg(f) for f in r.get("findings") or [])):
                L.append(("", 0, None))
                L.append(("Checked: the packages inside running containers. Stopped containers (listed above) and "
                          "images without a container are not checked.", A["dim"], None))
            defs = [f for f in r.get("findings") or [] if f.get("category") == "container_def"]
            if defs:
                L.append(("", 0, None))
                L.append(("CONTAINER DEFINITIONS matching '%s' (%d)" % (self.component(), len(defs)), A["dim"], None))
                for f in defs:
                    L.append(("%s  %s" % (f.get("location", ""), f.get("detail", "")), A["ok"], None))
        elif self.tab == 3:
            d = self.deep.get(r["minion"])
            if d:
                self.deep_lines(L, r["minion"], d)
            else:
                self.file_process_lines(L, r, self.component())
        else:
            if r.get("error"):
                L.append(("Error: %s" % r["error"], A["err"], None))
            sv, cur = r.get("script_version"), ps_backend.local_script_version(self.cfg)
            if sv:
                if ps_backend.old_scripts({r["minion"]: r}, cur):
                    L.append(("Check script %s on this host - %s is current: copy pkgscope-check.sh to the Salt "
                              "file server (%s) and rescan (r)" % (sv, cur, self.cfg.get("script_src")),
                              A["err"], None))
                else:
                    L.append(("- Check script: %s" % sv, A["dim"], None))
            for n in r.get("notes") or []:
                L.append(("- " + n, 0, None))
            res = self.checker.get(r["minion"]) or {}
            for n in res.get("notes", []):
                L.append(("- CVE: " + n, 0, None))
            if r.get("distro_packages"):
                L.append(("- Distribution packages: backported fixes are taken into account via OSV (package release).", A["dim"], None))
            if len(L) == 1:
                L.append(("no notes", A["dim"], None))
        if self.tab != 0:
            # every content line gets a cursor (like the CVE tab), so the
            # search highlights its match; the title and headers stay plain
            line = {"_line": True}
            L = [L[0]] + [(t, a, line if p is None and t.strip() and a != A["head"] else p)
                          for t, a, p in L[1:]]
        return L

    def draw_detail(self, y, h, W, r):
        lines = self.detail_lines(r)
        self._detail_cache = lines
        selectable = [i for i, l in enumerate(lines) if l[2] is not None]
        if self.focus == "detail":
            if selectable:
                self.dsel = max(min(self.dsel, len(lines) - 1), 0)
                if lines[self.dsel][2] is None:
                    self.dsel = selectable[0]
            # Scrolling
            if self.dsel < self.dtop:
                self.dtop = self.dsel
            if self.dsel >= self.dtop + h:
                self.dtop = self.dsel - h + 1
        self.dtop = max(0, min(self.dtop, max(0, len(lines) - h)))
        for i, (txt, attr, payload) in enumerate(lines[self.dtop:self.dtop + h]):
            idx = self.dtop + i
            a = attr
            if self.focus == "detail" and idx == self.dsel and payload is not None:
                a = self.A["sel"]
                self.put(y + i, 0, " " * W, a)
            self.put(y + i, 1, txt, a, W - 2)
        if len(lines) > h:
            self.put(y + h - 1, W - 14, " [%d/%d] " % (min(len(lines), self.dtop + h), len(lines)), self.A["dim"])

    def _box(self, y, x, h, w, title):
        A = self.A
        hl, vl = ("-", "|") if self.ascii else ("─", "│")
        tl, tr, bl, br = ("+", "+", "+", "+") if self.ascii else ("┌", "┐", "└", "┘")
        self.put(y, x, tl + hl * (w - 2) + tr, A["title"])
        for i in range(1, h - 1):
            self.put(y + i, x, " " * w)
            self.put(y + i, x, vl, A["title"])
            self.put(y + i, x + w - 1, vl, A["title"])
        self.put(y + h - 1, x, bl + hl * (w - 2) + br, A["title"])
        self.put(y, x + 2, " %s " % title, A["title"])

    def draw_popup(self):
        H, W = self.scr.getmaxyx()
        p = self.popup
        w = min(W - 4, 130)
        h = H - 4
        y, x = 2, (W - w) // 2
        wrapped = []
        for line in p["lines"]:
            if not line:
                wrapped.append("")
                continue
            indent = len(line) - len(line.lstrip(" "))
            wrapped.extend(textwrap.wrap(line, w - 4, subsequent_indent=" " * indent,
                                         break_long_words=True, break_on_hyphens=False) or [""])
        p["wrapped"] = wrapped
        body = h - 3
        p["body"] = body
        p["top"] = max(0, min(p["top"], max(0, len(wrapped) - body)))
        self._box(y, x, h, w, p["title"])
        needle = (self.psearch or "").lower()
        for i, line in enumerate(wrapped[p["top"]:p["top"] + body]):
            self.put(y + 1 + i, x + 2, line, 0, w - 4)
            if not needle:
                continue
            low, pos = line.lower(), 0
            hit_line = p["top"] + i == p.get("hit")
            while True:                     # mark every match, the current line stronger
                pos = low.find(needle, pos)
                if pos < 0 or pos >= w - 4:
                    break
                self.put(y + 1 + i, x + 2 + pos, line[pos:pos + len(needle)],
                         self.A["sel"] if hit_line else curses.A_REVERSE, w - 4 - pos)
                pos += len(needle)
        foot = " Arrows/PgUp/PgDn: scroll   / n N: search   Esc/Enter/q: close "
        if p.get("note"):
            foot += " %s " % p["note"]
        if len(wrapped) > body:
            foot += " [%d/%d] " % (min(len(wrapped), p["top"] + body), len(wrapped))
        self.put(y + h - 2, x + 2, foot, self.A["dim"], w - 4)

    # --- Settings page (S) -----------------------------------------------------
    # (kind, key, label, type/choices) - "flag": on/off, "int"/"str"/"batch":
    # edited with Enter, a list: Space/Enter cycles through it
    SETTINGS = [
        ("head", None, "Connection (asked at the first start)", None),
        ("value", "backend", "How the hosts are checked", ["salt", "ssh", "local", "fake"]),
        ("flag", "salt_with_ssh", "salt: then ssh for the hosts of the hosts file Salt does not reach", None),
        ("value", "ssh_hosts_file", "ssh: hosts file (empty = hosts.csv in the usual places)", "str"),
        ("value", "salt_cmd", "Salt command (e.g. sudo salt)", "cmd"),
        ("value", "script_src", "Salt: check script in the file server", "str"),
        ("value", "ssh_cmd", "ssh command with options (-i key, -J jump host ...)", "cmd"),
        ("head", None, "", None),
        ("head", None, "Containers (full scan and deep search)", None),
        ("flag", "scan_containers", "Check containers (docker, podman, nerdctl)", None),
        ("flag", "container_exec", "Look into running containers (exec: packages, programs)", None),
        ("flag", "rootless", "Rootless containers of the users", None),
        ("head", None, "", None),
        ("head", None, "Deep search (F6/F7) - files and programs on the hosts", None),
        ("flag", "bin_version", "Call found programs with --version (root-owned, not in /home, /tmp)", None),
        ("value", "process_ignore", "Processes: skip argument matches of these commands and their children (patterns)", "str"),
        ("flag", "image_layers", "Search image layers on disk", None),
        ("flag", "file_search", "File search (find)", None),
        ("flag", "deep_search", "Whole file system / (slow; the paths below are then ignored)", None),
        ("flag", "include_remote", "Also search network file systems (NFS, CIFS, sshfs)", None),
        ("paths", None, "Search paths  (~/x = x in the home of root and every user)", None),
        ("head", None, "", None),
        ("head", None, "Limits", None),
        ("value", "timeout", "Timeout per host (seconds)", "int"),
        ("value", "cmd_timeout", "Timeout per command on the host (seconds)", "int"),
        ("value", "find_timeout", "Timeout of the file search (seconds)", "int"),
        ("value", "ssh_parallel", "ssh: hosts at the same time", "int"),
        ("value", "batch", "Salt: batch size (e.g. 20 or 10%, empty = all at once)", "batch"),
        ("head", None, "", None),
        ("head", None, "Display (applied now as well)", None),
        ("value", "min_severity", "Severity", [lvl for _, lvl in MIN_SEV]),
        ("value", "severity_source", "Severity from: cvss (score) or distro (rating of the distribution)",
         list(ps_data.SEVERITY_SOURCES)),
        ("flag", "only_vulnerable", "Vulnerable only (v)", None),
        ("value", "sort", "Sort order", list(SORTS)),
        ("value", "cve_sort", "Sort order of the CVE tab", list(CVE_SORTS)),
        ("value", "default_target", "Target", "str"),
        ("value", "message_seconds", "Show messages above the key list (seconds)", "int"),
        ("head", None, "", None),
        ("head", None, "CVE check", None),
        ("flag", "auto_cve", "Check CVEs automatically after a scan (else 'c'; applies now)", None),
        ("head", None, "", None),
        ("head", None, "CVE sources (from the next start)", None),
        ("flag", "use_osv", "OSV for the distribution packages (off: inventory only)", None),
        ("value", "osv_url", "OSV API URL (CVEs of the distribution packages)", "url"),
        ("flag", "use_nvd", "NVD for versions without a package (containers, /usr/local)", None),
        ("value", "nvd_url", "NVD API URL (CVEs via CPE)", "url"),
        ("value", "nvd_api_key", "NVD API key (raises the NVD rate limit)", "secret"),
        ("value", "proxy", "Proxy, e.g. http://proxy:3128 (empty = HTTPS_PROXY)", "str"),
        ("value", "http_timeout", "Timeout per CVE query (seconds)", "int"),
        ("value", "cache_ttl_hours", "Keep CVE answers (hours)", "int"),
        ("value", "cve_processes_per_core", "CVE check: processes per core (full scan; from the next start)", "int"),
        ("flag", "use_kev", "Mark exploited CVEs (CISA KEV catalog, from the next start)", None),
        ("value", "kev_url", "CISA KEV catalog URL (exploited CVEs; from the next start)", "url"),
        ("head", None, "", None),
        ("head", None, "Storage (scan results: now, CVE cache and log: from the next start)", None),
        ("value", "results_dir", "Scan results (empty = results/ in the program directory)", "dir"),
        ("value", "cache_dir", "CVE cache (empty = cache/ in the program directory)", "dir"),
        ("value", "log_dir", "Log file pkgscope.log (empty = log/ in the program directory)", "dir"),
        ("flag", "log_debug", "Log every OSV/NVD request (from the next start)", None),
        ("head", None, "", None),
        ("note", None, "OSV ecosystems per distribution and CPE names for the NVD ('ecosystems', 'cpe'): "
                       "in the config file", None),
    ]

    def open_settings(self):
        if self.demo_off("the settings page"):
            return
        cfg = self.cfg
        rows = []
        for kind, key, label, typ in self.SETTINGS:
            # options given on the command line apply to this run only: the
            # page shows (and saves) the configured value
            file_v = (cfg.get("_cli_overrides") or {})
            if kind == "head":
                rows.append({"kind": "head", "label": label})
            elif kind == "note":
                rows.append({"kind": "head", "label": "%s (%s)" % (label, ps_config.short_path(ps_config.USER_CONFIG)),
                             "dim": True})
            elif kind == "flag":
                rows.append({"kind": "flag", "key": key, "label": label,
                             "on": bool(file_v[key] if key in file_v else cfg.get(key, ps_config.DEFAULTS.get(key)))})
            elif kind == "value":
                v = file_v[key] if key in file_v else cfg.get(key, ps_config.DEFAULTS.get(key))
                if key == "sort":
                    v = SORT_ALIASES.get(v, v)
                if typ == "cmd":
                    v = " ".join(shlex.quote(x) for x in (v or []))
                rows.append({"kind": "value", "key": key, "label": label, "type": typ,
                             "val": "" if v is None else str(v)})
            elif kind == "paths":
                rows.append({"kind": "head", "label": label})
                on = set(cfg.get("search_paths") or [])
                own = [p for p in cfg.get("search_paths_extra") or [] if p not in ps_config.DEFAULT_SEARCH_PATHS]
                own += [p for p in on if p not in ps_config.DEFAULT_SEARCH_PATHS and p not in own]
                for path in list(ps_config.DEFAULT_SEARCH_PATHS) + own:
                    rows.append({"kind": "path", "path": path, "on": path in on,
                                 "own": path not in ps_config.DEFAULT_SEARCH_PATHS})
                rows.append({"kind": "add", "label": "+ add a path ..."})
        first = next(i for i, r in enumerate(rows) if r["kind"] != "head")
        self.settings = {"rows": rows, "cur": first, "top": 0, "dirty": False}

    def _settings_add(self, text):
        st = self.settings
        path = text.strip().rstrip("/") or text.strip()
        if not st or not path:
            return
        if not (path.startswith("/") or path.startswith("~/")) or ":" in path or " " in path:
            self.message("Invalid path '%s' - absolute (/var/lib/app) or ~/x, no ':' or spaces" % path, True)
            return
        rows = st["rows"]
        for r in rows:
            if r["kind"] == "path" and r["path"] == path:
                r["on"] = True
                st["dirty"] = True
                return
        add = next(i for i, r in enumerate(rows) if r["kind"] == "add")
        rows.insert(add, {"kind": "path", "path": path, "on": True, "own": True})
        st["cur"] = add
        st["dirty"] = True

    # upper limits of the number settings (protect the hosts and this machine)
    INT_LIMITS = {"timeout": 86400, "cmd_timeout": 3600, "find_timeout": 86400, "ssh_parallel": 100,
                  "cache_ttl_hours": 720, "message_seconds": 60, "http_timeout": 600,
                  "cve_processes_per_core": 16}

    def _settings_set(self, row, text):
        """Check and store the edited value of a 'value' row."""
        t = text.strip()
        typ = row["type"]
        if typ == "int":
            hi = self.INT_LIMITS.get(row["key"], 10 ** 6)
            if not t.isdigit() or not 1 <= int(t) <= hi:
                self.message("'%s': a whole number from 1 to %d is needed" % (row["label"], hi), True)
                return
        elif typ == "cmd" and not t:
            self.message("'%s' must not be empty" % row["label"], True)
            return
        elif typ == "cmd":
            try:
                shlex.split(t)
            except ValueError as e:
                self.message("'%s': %s" % (row["label"], e), True)
                return
        elif typ == "dir" and t and not (t.startswith("/") or t.startswith("~")):
            self.message("'%s': an absolute path (/... or ~/...) is needed" % row["label"], True)
            return
        elif row["key"] == "script_src" and not t:
            t = ps_config.DEFAULTS["script_src"]
        elif typ == "batch" and t and not re.match(r"^\d+%?$", t):
            self.message("Batch size: a number (20) or a percentage (10%), empty = all at once", True)
            return
        elif typ == "url" and not re.match(r"^https?://[^\s/]+(/\S*)?$", t):
            self.message("'%s': an http(s) URL is needed - default: %s"
                         % (row["label"], ps_config.DEFAULTS.get(row["key"], "https://...")), True)
            return
        elif row["key"] == "default_target" and not t:
            t = "*"
        row["val"] = t
        self.settings["dirty"] = True

    def _settings_save(self):
        st = self.settings
        rows = st["rows"]
        upd = {}
        for r in rows:
            if r["kind"] == "flag":
                upd[r["key"]] = r["on"]
            elif r["kind"] == "value":
                if r["type"] == "int":
                    upd[r["key"]] = int(r["val"])
                elif r["type"] == "cmd":
                    upd[r["key"]] = shlex.split(r["val"])
                else:
                    upd[r["key"]] = r["val"]
        upd["search_paths"] = [r["path"] for r in rows if r["kind"] == "path" and r["on"]]
        upd["search_paths_extra"] = [r["path"] for r in rows if r["kind"] == "path" and r["own"]]
        conn_keys = ("backend", "salt_with_ssh", "ssh_hosts_file", "salt_cmd", "ssh_cmd", "script_src")
        old = dict((k, self.cfg.get(k)) for k in conn_keys)
        self.cfg.update(upd)
        # command line options stay in force for this run unless changed here
        cli = self.cfg.get("_cli_overrides") or {}
        for k, saved in list(cli.items()):
            if upd.get(k) == saved:
                self.cfg[k] = self.cli_values[k]
            else:
                cli.pop(k)              # changed on the page: the new value applies
        conn_changed = any(self.cfg.get(k) != old[k] for k in conn_keys)
        if conn_changed:
            self.backend = ps_backend.make_backend(self.cfg)
        # display settings apply right away
        self.minsev = next((i for i, (_, lvl) in enumerate(MIN_SEV) if lvl == upd["min_severity"]), self.minsev)
        if upd.get("severity_source") in ps_data.SEVERITY_SOURCES:
            self.checker.set_severity_source(upd["severity_source"])
            self._cve_cache = {}
        self.sort = SORTS.index(upd["sort"]) if upd["sort"] in SORTS else self.sort
        self.cve_sort = CVE_SORTS.index(upd["cve_sort"]) if upd.get("cve_sort") in CVE_SORTS else self.cve_sort
        name = self.selected_name()
        self.only_vuln = upd["only_vulnerable"]
        self.reselect(name)
        try:
            path = ps_config.save_user(upd)
            problem = ps_backend.backend_problem(self.cfg) if conn_changed else ""
            if problem:
                self.message("Settings saved - connection '%s': %s" % (self.cfg["backend"], problem), True)
            else:
                self.message("Settings saved to %s - scan settings apply to the next scan (R / F5, r)" % ps_config.short_path(path))
        except (OSError, IOError, ValueError) as e:
            self.message("Settings active for this session, saving failed: %s" % e, True)
        self.settings = None

    def handle_settings(self, k):
        st = self.settings
        rows = st["rows"]
        sel = [i for i, r in enumerate(rows) if r["kind"] != "head"]
        pos = sel.index(st["cur"]) if st["cur"] in sel else 0
        r = rows[sel[pos]]
        H, _ = self.scr.getmaxyx()
        if k == "\x1b":
            if st["dirty"]:
                self.message("Settings not saved (s saves, Esc discards)")
            self.settings = None
        elif k == "s":
            self._settings_save()
        elif k == " " or is_enter(k):
            if r["kind"] in ("flag", "path"):
                r["on"] = not r["on"]
                st["dirty"] = True
            elif r["kind"] == "value" and isinstance(r["type"], list):
                ch = r["type"]
                r["val"] = ch[(ch.index(r["val"]) + 1) % len(ch)] if r["val"] in ch else ch[0]
                st["dirty"] = True
            elif r["kind"] == "value":
                self.prompt = {"title": r["label"], "edit": LineEdit(r["val"]),
                               "cb": lambda text, row=r: self._settings_set(row, text)}
            elif r["kind"] == "add":
                self.prompt = {"title": "Add search path (absolute, or ~/x for every home directory)",
                               "edit": LineEdit(""), "cb": self._settings_add}
        elif k == "a":
            self.prompt = {"title": "Add search path (absolute, or ~/x for every home directory)",
                           "edit": LineEdit(""), "cb": self._settings_add}
        elif k in ("d", curses.KEY_DC) and r["kind"] == "path":
            if r["own"]:
                rows.remove(r)
                st["dirty"] = True
                pos = min(pos, len(sel) - 2)
            else:
                self.message("Default paths cannot be removed - Space switches them off", True)
        elif k == "r":
            # everything back to the defaults
            d = ps_config.DEFAULTS
            for x in rows:
                if x["kind"] == "flag":
                    x["on"] = bool(d.get(x["key"]))
                elif x["kind"] == "value":
                    v = d.get(x["key"])
                    if x["type"] == "cmd":
                        v = " ".join(shlex.quote(c) for c in (v or []))     # ['ssh', '-o', ...] -> ssh -o ...
                    x["val"] = "" if v is None else str(v)
                elif x["kind"] == "path":
                    x["on"] = not x["own"]
            st["dirty"] = True
        elif k == curses.KEY_DOWN:
            pos += 1
        elif k == curses.KEY_UP:
            pos -= 1
        elif k == curses.KEY_NPAGE:
            pos += max(1, H - 10)
        elif k == curses.KEY_PPAGE:
            pos -= max(1, H - 10)
        elif k == curses.KEY_HOME:
            pos = 0
        elif k == curses.KEY_END:
            pos = 10 ** 6
        if self.settings:
            sel = [i for i, x in enumerate(rows) if x["kind"] != "head"]
            st["cur"] = sel[max(0, min(pos, len(sel) - 1))]

    def draw_settings(self):
        H, W = self.scr.getmaxyx()
        st = self.settings
        A = self.A
        w = min(W - 4, 132)                     # wide enough for the API URLs
        h = H - 4
        y, x = 2, (W - w) // 2
        self._box(y, x, h, w, "Settings%s" % ("  (changed)" if st["dirty"] else ""))
        rows = st["rows"]
        body = h - 4
        if st["cur"] < st["top"]:
            st["top"] = st["cur"]
        if st["cur"] >= st["top"] + body:
            st["top"] = st["cur"] - body + 1
        t = st["cur"]                           # keep the section title visible
        while t > 0 and rows[t - 1]["kind"] == "head":
            t -= 1
        if t < st["top"] <= st["cur"]:
            st["top"] = t
        flags = dict((r["key"], r["on"]) for r in rows if r["kind"] == "flag")
        paths_off = flags.get("deep_search") or not flags.get("file_search", True)
        lw = min(66, w - 26)
        for i, r in enumerate(rows[st["top"]:st["top"] + body]):
            idx = st["top"] + i
            a = 0
            if r["kind"] == "head":
                txt, a = r["label"], (A["head"] if r["label"] and not r["label"].startswith("Search paths")
                                      and not r.get("dim") else A["dim"])
            elif r["kind"] == "add":
                txt = "    " + r["label"]
            elif r["kind"] == "flag":
                txt = " %s %s" % ("[x]" if r["on"] else "[ ]", r["label"])
            elif r["kind"] == "path":
                txt = " %s %s%s" % ("[x]" if r["on"] else "[ ]", r["path"], "   (own)" if r["own"] else "")
                a = A["dim"] if paths_off else 0
            else:
                val = r["val"]
                if r["type"] == "secret" and val:
                    val = val[:4] + "..." if len(val) > 4 else "****"
                elif r["key"] == "min_severity":
                    val = next((l for l, lvl in MIN_SEV if lvl == val), val)
                elif r["type"] == "dir":
                    val = ps_config.short_path(val)
                room = w - 4 - 6 - lw                # what is left for the value
                if len(val) > room > 4:
                    val = val[:room - 1] + ("~" if self.ascii else "\u2026")
                txt = "     %s %s" % ((r["label"] + " ").ljust(lw, "."), val if val != "" else "-")
            if idx == st["cur"]:
                a = A["sel"]
            self.put(y + 1 + i, x + 2, txt.ljust(w - 4), a, w - 4)
        if len(rows) > body:
            self.put(y, x + w - 14, " [%d/%d] " % (min(len(rows), st["top"] + body), len(rows)), A["title"])
        self.put(y + h - 2, x + 2, "Space/Enter: change  a: add path  d: remove own path  r: defaults  "
                 "s: save  Esc: cancel", A["dim"], w - 4)
        self.cursor = None

    # --- Minion picker ---------------------------------------------------------
    def open_picker(self):
        """List of all minions (salt --preview-target '*' plus minions of the
        current result) with checkboxes; the selection becomes an L@ target."""
        if self.picker:
            return
        p = {"items": None, "sel": set(), "cur": 0, "top": 0, "filter": LineEdit(""), "error": ""}
        self.picker = p

        def load():
            names = set()
            try:
                names |= set(self.backend.preview("*") or [])
            except Exception as e:  # pragma: no cover - shown in the picker
                p["error"] = str(e)
            names |= set(self.rows().keys())
            items = sorted(names)
            if not items and not p["error"]:
                p["error"] = "No hosts found (salt --preview-target '*' returned nothing)"
            p["sel"] = self._preselect(items)
            p["items"] = items
        t = threading.Thread(target=load)
        t.daemon = True
        t.start()

    def _preselect(self, items):
        """Hosts of the current target (globs, web*,db01, L@a,b)."""
        tgt = self.target.text.strip()
        if not tgt or tgt == "*":
            return set()
        try:
            return set(ps_backend.match_target(items, tgt))
        except ValueError:
            return set()

    def _picker_visible(self):
        p = self.picker
        f = p["filter"].text.strip().lower()
        return [m for m in (p["items"] or []) if f in m.lower()]

    def handle_picker(self, k):
        p = self.picker
        if k == "\x1b":
            self.picker = None
            return
        if p["items"] is None:
            return                              # still loading
        vis = self._picker_visible()
        H, _ = self.scr.getmaxyx()
        page = max(1, H - 10)
        if is_enter(k):
            if not p["sel"] or p["sel"] >= set(p["items"]):
                # nothing or everything selected: no restriction = all hosts
                tgt = "*"
            else:
                tgt = "L@" + ",".join(sorted(p["sel"]))
            self.target.set(tgt)
            self.picker = None
            self.focus = "table"
            self.message("Target: %s (%d hosts) - Enter loads or scans it"
                         % (tgt if len(tgt) < 60 else tgt[:57] + "...",
                            len(p["sel"]) if tgt != "*" else len(p["items"])))
            return
        if k == " ":
            if vis:
                m = vis[min(p["cur"], len(vis) - 1)]
                p["sel"].symmetric_difference_update([m])
        elif k == "\x01":                       # Ctrl-A: all/none of the visible
            if set(vis) <= p["sel"]:
                p["sel"] -= set(vis)
            else:
                p["sel"] |= set(vis)
        elif k == curses.KEY_DOWN:
            p["cur"] += 1
        elif k == curses.KEY_UP:
            p["cur"] -= 1
        elif k == curses.KEY_NPAGE:
            p["cur"] += page
        elif k == curses.KEY_PPAGE:
            p["cur"] -= page
        elif k == curses.KEY_HOME:
            p["cur"] = 0
        elif k == curses.KEY_END:
            p["cur"] = len(vis) - 1
        elif p["filter"].handle(k):
            p["cur"] = p["top"] = 0
        p["cur"] = max(0, min(p["cur"], len(self._picker_visible()) - 1))

    def draw_picker(self):
        H, W = self.scr.getmaxyx()
        p = self.picker
        A = self.A
        w = min(W - 4, 72)
        h = H - 4
        y, x = 2, (W - w) // 2
        items = p["items"]
        if items is None:
            title = "Select hosts"
        else:
            title = "Select hosts (%d of %d selected)" % (len(p["sel"]), len(items))
        self._box(y, x, h, w, title)
        self.put(y + 1, x + 2, "Filter: ", A["dim"])
        self.put(y + 1, x + 10, (p["filter"].text + "_").ljust(w - 13), A["field_f"], w - 13)
        body = h - 5
        if items is None:
            self.put(y + 3, x + 2, "loading host list ...", A["dim"])
        elif p["error"] and not items:
            self.put(y + 3, x + 2, p["error"], A["err"], w - 4)
        else:
            vis = self._picker_visible()
            if p["cur"] < p["top"]:
                p["top"] = p["cur"]
            if p["cur"] >= p["top"] + body:
                p["top"] = p["cur"] - body + 1
            if not vis:
                self.put(y + 3, x + 2, "no host matches the filter", A["dim"])
            for i, m in enumerate(vis[p["top"]:p["top"] + body]):
                idx = p["top"] + i
                mark = "[x]" if m in p["sel"] else "[ ]"
                a = A["sel"] if idx == p["cur"] else 0
                self.put(y + 3 + i, x + 2, (" %s %s" % (mark, m)).ljust(w - 4), a, w - 4)
            if len(vis) > body:
                self.put(y + 2, x + w - 14, "[%d-%d/%d]" % (p["top"] + 1, min(len(vis), p["top"] + body), len(vis)), A["dim"])
        self.put(y + h - 2, x + 2, "Space: toggle  Ctrl-A: all/none  type: filter  Enter: apply (nothing selected: all)  Esc: cancel",
                 A["dim"], w - 4)
        self.cursor = None

    # --- CVE list (F4) -------------------------------------------------------------
    def open_cvepick(self, text=""):
        """All CVEs of the shown result (any severity) to pick for the CVE
        filter; a CVE ID that is not in the list can be looked up at OSV.
        Exploited CVEs (CISA KEV) first; text 'kev' (key K): only them."""
        results = dict((m, self.checker.get(m)) for m in self.rows())
        items = ps_data.cve_catalog(results)
        for c in items:
            c["kev"] = (ps_vulndb.kev_info(c["cve"]) or {}).get("added", "")
        items.sort(key=lambda c: 0 if c["kev"] else 1)          # stable: CVSS order within
        cur = set(t.upper() for t in re.split(r"[,\s]+", self.filter.text.strip()) if t)
        self.cvepick = {"items": items, "sel": set(c["cve"] for c in items if c["cve"] in cur),
                        "cur": 0, "top": 0, "filter": LineEdit(text), "lookup": None}
        if text == "kev" and not any(c["kev"] for c in items):
            st = ps_vulndb.KEV_STATE
            self.message("No CVE of the shown result is in the CISA KEV catalog%s" % (
                (" of %s" % st["released"]) if st.get("count") else
                " - it is not loaded%s" % ((" (%s)" % st["error"]) if st.get("error") else " yet")))
        elif not items:
            self.message("No CVEs in the shown result yet (scan / CVE check first) - "
                         "type a CVE ID and press Enter to look it up at OSV")

    def _cvepick_visible(self):
        p = self.cvepick
        f = p["filter"].text.strip().lower()
        if not f:
            return p["items"]
        if f == "kev":                          # exploited in the wild (CISA KEV)
            return [c for c in p["items"] if c.get("kev")]
        return [c for c in p["items"] if f in c["cve"].lower() or f in c["summary"].lower()
                or any(f in n.lower() for n in c["packages"])]

    def _cvepick_lookup(self, cve):
        """OSV lookup of a CVE that is in no result (thread)."""
        p = self.cvepick
        p["lookup"] = {"cve": cve, "state": "running"}

        def run():
            try:
                res = self.checker.osv.lookup_cve(cve)
                res.update(cve=cve, state="done")
            except Exception as e:      # network, proxy ... - shown in the list
                res = {"cve": cve, "state": "error", "error": str(e)[:200]}
            if self.cvepick is p:
                p["lookup"] = res
        t = threading.Thread(target=run)
        t.daemon = True
        t.start()

    def handle_cvepick(self, k):
        p = self.cvepick
        if k == "\x1b" or k == curses.KEY_F4:
            self.cvepick = None
            return
        vis = self._cvepick_visible()
        H, _ = self.scr.getmaxyx()
        page = max(1, H - 12)
        if is_enter(k):
            typed = p["filter"].text.strip().upper()
            if not vis and ps_data.CVE_ID_RE.match(typed):
                self._cvepick_lookup(typed)             # in no result: ask OSV (the selection stays)
                return
            name = self.selected_name()
            if not p["sel"]:
                # nothing selected: the CVE filter is removed
                self.filter.set("*")
                self.cvepick = None
                self.focus = "table"
                self.reselect(name)
                self.message("CVE filter removed - all CVEs shown (severity: %s)" % MIN_SEV[self.minsev][0])
                return
            self.filter.set(", ".join(sorted(p["sel"], key=ps_vulndb._vt)))
            self.cvepick = None
            self.focus = "table"
            self.reselect(name)
            self.message("CVE filter: %d CVEs - %d of %d hosts affected"
                         % (len(p["sel"]), len(self.visible()), len(self.rows())))
            return
        if k == " ":
            if vis:
                p["sel"].symmetric_difference_update([vis[min(p["cur"], len(vis) - 1)]["cve"]])
        elif k == "\x01":                       # Ctrl-A: all/none of the visible
            ids = set(c["cve"] for c in vis)
            p["sel"] = (p["sel"] - ids) if ids <= p["sel"] else (p["sel"] | ids)
        elif k == "\x0e":                       # Ctrl-N: nothing selected (also hidden ones)
            p["sel"] = set()
        elif k == curses.KEY_DOWN:
            p["cur"] += 1
        elif k == curses.KEY_UP:
            p["cur"] -= 1
        elif k == curses.KEY_NPAGE:
            p["cur"] += page
        elif k == curses.KEY_PPAGE:
            p["cur"] -= page
        elif k == curses.KEY_HOME:
            p["cur"] = 0
        elif k == curses.KEY_END:
            p["cur"] = len(vis) - 1
        elif p["filter"].handle(k):
            p["cur"] = p["top"] = 0
            p["lookup"] = None
        p["cur"] = max(0, min(p["cur"], len(self._cvepick_visible()) - 1))

    def draw_cvepick(self):
        H, W = self.scr.getmaxyx()
        p = self.cvepick
        A = self.A
        w = min(W - 4, 150)
        h = H - 4
        y, x = 2, (W - w) // 2
        nkev = sum(1 for c in p["items"] if c.get("kev"))
        self._box(y, x, h, w, "CVEs of the result (%d of %d selected, %d exploited - type kev) - all severities"
                  % (len(p["sel"]), len(p["items"]), nkev))
        self.put(y + 1, x + 2, "Filter: ", A["dim"])
        self.put(y + 1, x + 10, (p["filter"].text + "_").ljust(w - 13), A["field_f"], w - 13)
        body = h - 6
        vis = self._cvepick_visible()
        fmt = " %s %-16s %-10s %-8s %4s %5s  %-22s %-22s %s"
        self.put(y + 2, x + 2, fmt % ("   ", "CVE", "KEV SINCE", "SEVERITY", "CVSS", "#", "HOSTS", "PACKAGE",
                                      "SUMMARY"), A["head"], w - 4)
        typed = p["filter"].text.strip().upper()
        if not vis:
            lines = self._cvepick_lookup_lines(typed)
            for i, (txt, a) in enumerate(lines[:body]):
                self.put(y + 3 + i, x + 2, txt.ljust(w - 4), a, w - 4)
        else:
            if p["cur"] < p["top"]:
                p["top"] = p["cur"]
            if p["cur"] >= p["top"] + body:
                p["top"] = p["cur"] - body + 1
            for i, c in enumerate(vis[p["top"]:p["top"] + body]):
                idx = p["top"] + i
                pk = c["packages"][0] if c["packages"] else "-"
                if len(c["packages"]) > 1:
                    pk += " (+%d)" % (len(c["packages"]) - 1)
                hs = sorted(c["hosts"])
                hn = ", ".join(hs[:2]) + (" +%d" % (len(hs) - 2) if len(hs) > 2 else "")
                txt = fmt % ("[x]" if c["cve"] in p["sel"] else "[ ]", c["cve"], c.get("kev") or "",
                             SEV_LABEL.get(c["severity"], "?"), "" if c["score"] is None else "%.1f" % c["score"],
                             len(hs), hn[:22], pk[:22], c["summary"])
                a = A["sel"] if idx == p["cur"] else A.get(c["severity"], 0)
                self.put(y + 3 + i, x + 2, txt.ljust(w - 4), a, w - 4)
            if len(vis) > body:
                self.put(y + 2, x + w - 16, "[%d-%d/%d]" % (p["top"] + 1, min(len(vis), p["top"] + body), len(vis)),
                         A["dim"])
        self.put(y + h - 2, x + 2, "Space: select  Ctrl-A: all/none shown  Ctrl-N: clear selection  type: filter "
                 "(kev: exploited)  Enter: apply (nothing selected: remove the CVE filter; unknown CVE ID: ask OSV)  Esc: cancel",
                 A["dim"], w - 4)
        self.cursor = None

    def _cvepick_lookup_lines(self, typed):
        """Text when the filter matches no CVE of the result."""
        A = self.A
        p = self.cvepick
        if not typed:
            return [("no CVEs in the shown result", A["dim"])]
        if not ps_data.CVE_ID_RE.match(typed):
            return [("no CVE of the result matches '%s'" % p["filter"].text.strip(), A["dim"]),
                    ("type a full CVE ID (CVE-2026-1234) and press Enter to look it up at OSV", A["dim"])]
        lk = p.get("lookup")
        if not lk or lk.get("cve") != typed:
            return [("%s: not found on any host of the result" % typed, A["ok"]),
                    ("Enter: look it up at OSV - is it known, and for which distribution packages?", A["dim"])]
        if lk["state"] == "running":
            return [("%s: not found on any host - asking OSV ..." % typed, A["dim"])]
        if lk["state"] == "error":
            return [("%s: not found on any host - OSV lookup failed: %s" % (typed, lk["error"]), A["err"])]
        L = [("%s: not found on any host of the result" % typed, A["ok"]), ("", 0)]
        if not lk["known"]:
            L += [("OSV does not know this CVE (yet) - no statement possible; check again later.", A["err"])]
            return L
        L += [("OSV knows it%s: %s" % ((" (published %s)" % lk["published"]) if lk["published"] else "",
                                         lk["summary"] or "-"), 0)]
        if lk["affected"]:
            L += [("", 0), ("Distribution packages named by OSV (Debian, Ubuntu, Alpine records):", A["head"])]
            for eco, name, fixed in lk["affected"][:30]:
                L.append(("  %-28s %-30s %s" % (eco, name, ("fixed in " + fixed) if fixed else "no fix yet"), 0))
            if len(lk["affected"]) > 30:
                L.append(("  ... %d more" % (len(lk["affected"]) - 30), A["dim"]))
        else:
            L += [("No Debian/Ubuntu/Alpine package record for it.", A["dim"])]
        L += [("", 0), ("Red Hat, Rocky, Alma and SUSE list CVEs in their advisories (RHSA, RLSA ...), usually once "
                         "a fix exists - they cannot be looked up by CVE ID.", A["dim"])]
        return L

    def ask(self, title, lines, cb, extra=None):
        """Yes/no question; cb() runs on y / j / Enter. extra: more answers
        {key: (label, cb)}, e.g. {"a": ("all hosts", fn)}."""
        self.confirm = {"title": title, "lines": lines, "cb": cb, "extra": extra or {}}

    def draw_confirm(self):
        H, W = self.scr.getmaxyx()
        c = self.confirm
        w = min(W - 4, max(60, max(len(l) for l in c["lines"]) + 6))
        h = len(c["lines"]) + 5
        y, x = max(1, (H - h) // 2), (W - w) // 2
        self._box(y, x, h, w, c["title"])
        for i, line in enumerate(c["lines"]):
            self.put(y + 1 + i, x + 3, line.ljust(w - 6), 0, w - 6)
        keys = "y / Enter: yes      " + "".join("%s: %s      " % (k, v[0]) for k, v in sorted(c.get("extra", {}).items()))
        self.put(y + h - 2, x + 3, (keys + "n / Esc: no").ljust(w - 6), self.A["field_f"], w - 6)

    def ask_recheck_cves(self, clear_cache=False):
        """c / C: the CVE check of all hosts can take minutes - ask first."""
        if self.demo_off("the CVE check"):
            return
        n = sum(1 for r in self.rows().values() if not r.get("error"))
        if not n:
            self.message("No results available", True)
            return
        if clear_cache:
            title = "Clear the CVE cache and check again?"
            lines = ["The CVEs of %d hosts are checked again, every answer is fetched again" % n,
                     "from OSV%s - this can take several minutes." % (
                         " and the NVD (without an API key the NVD is slow)"
                         if self.cfg.get("use_nvd", True) and self.component() != "*" else ""),   # full scan: OSV only
                     "The shown CVE results are replaced when the check is done."]
        else:
            title = "Check the CVEs again?"
            lines = ["The CVEs of %d hosts are checked again. Answers from the last %s h" % (
                         n, self.cfg.get("cache_ttl_hours", 24)),
                     "come from the cache, the rest from OSV - this can take a few minutes.",
                     "The shown CVE results are replaced when the check is done."]
        self.ask(title, lines, lambda: self.recheck_cves(clear_cache=clear_cache))

    def draw_prompt(self):
        H, W = self.scr.getmaxyx()
        p = self.prompt
        w = min(W - 4, 100)
        y, x = H // 2 - 2, (W - w) // 2
        self._box(y, x, 5, w, p["title"])
        txt, cur = p["edit"].view(w - 6)
        self.put(y + 2, x + 3, txt.ljust(w - 6), self.A["field_f"], w - 6)
        self.put(y + 3, x + 3, "Enter: OK   Esc: Cancel", self.A["dim"])
        self.cursor = (y + 2, x + 3 + cur)
        try:
            curses.curs_set(1)
            self.scr.move(*self.cursor)
        except curses.error:
            pass

    # --- Keyboard -------------------------------------------------------------------
    def handle(self, k):
        """False -> exit the program"""
        if k == curses.KEY_RESIZE:
            return True
        if self.confirm:
            c, self.confirm = self.confirm, None
            if k in ("y", "Y", "j", "J") or is_enter(k):
                c["cb"]()
            elif k in c.get("extra", {}):
                c["extra"][k][1]()
            else:
                self.message("Cancelled")
            return True
        if self.prompt:
            p = self.prompt
            if k == "\x1b":
                self.prompt = None
            elif is_enter(k):
                self.prompt = None
                p["cb"](p["edit"].text)
            else:
                e = p["edit"]
                if p.get("replace") and not e.typed and isinstance(k, str) and len(k) == 1 and k.isprintable():
                    e.set("")               # like the search fields: typing replaces the offered name
                p["edit"].handle(k)
            return True
        if self.popup:
            p = self.popup
            body = p.get("body", 10)
            if k in ("\x1b", "q", "\n", "\r", curses.KEY_ENTER, " "):
                self.popup = None
                self.psearch = ""           # the search belongs to this window only
            elif k == "/":
                last = (", Enter: '%s' again" % self.psearch) if self.psearch else ""
                self.prompt = {"title": "Search in %s (n/N: next/previous%s)" % (p["title"], last),
                               "edit": LineEdit(""), "cb": self.popup_search}
            elif k in ("n", "N"):
                if self.psearch:
                    self.popup_find(1 if k == "n" else -1)
            elif k == curses.KEY_DOWN:
                p["top"] += 1
            elif k == curses.KEY_UP:
                p["top"] = max(0, p["top"] - 1)
            elif k == curses.KEY_NPAGE:
                p["top"] += body
            elif k == curses.KEY_PPAGE:
                p["top"] = max(0, p["top"] - body)
            elif k == curses.KEY_HOME:
                p["top"] = 0
            elif k == curses.KEY_END:
                p["top"] = 10 ** 6
            return True
        if self.picker:
            self.handle_picker(k)
            return True
        if self.settings:
            self.handle_settings(k)
            return True
        if self.cvepick:
            self.handle_cvepick(k)
            return True
        if k == curses.KEY_F4:
            self.open_cvepick()
            return True
        if k == curses.KEY_F3 or (k == "T" and self.focus not in ("comp", "target", "filter")):
            self.open_picker()
            return True

        # Input fields (function keys work there too: F1 help, F5 rescan, F6/F7 deep search)
        if self.focus in ("comp", "target", "filter") and \
                k not in (curses.KEY_F1, curses.KEY_F4, curses.KEY_F5, curses.KEY_F6, curses.KEY_F7):
            edit = {"comp": self.comp, "target": self.target, "filter": self.filter}[self.focus]
            if k == "\x1b":
                for e in (self.comp, self.target, self.filter):
                    if e.pending():
                        e.set(e.applied)    # back to the shown search
                self.focus = "table"
            elif k in ("\t", curses.KEY_BTAB):
                self.focus_step(-1 if k == curses.KEY_BTAB else 1)
            elif is_enter(k):
                # typing only edits; Enter searches (with many hosts a search
                # at every character made the screen lag)
                name = self.selected_name()
                self.apply_fields()
                if self.focus == "filter":
                    self.focus = "table"
                else:
                    self.search_or_load()
                self.reselect(name)         # stay on the host while it is still listed
            elif k in (curses.KEY_DOWN,):
                self.focus = "table"
            elif isinstance(k, str) and k.isprintable() and edit.text == "*" and not edit.typed:
                # the field shows the preset '*' (= everything): the first character
                # replaces it; a '*' typed by the user stays (*ovo matches Lenovo)
                applied = edit.applied
                edit.set("")
                edit.applied = applied
                edit.handle(k)
            elif not edit.handle(k):
                pass
            return True

        # Commands
        if k == "q":
            if self.run and self.run.state in ("starting", "running") and time.time() - self.quit_armed > 3:
                self.quit_armed = time.time()
                self.message("Search is still running - press 'q' again to quit (the run will be cancelled)", True)
                return True
            if self.run:
                self.run.cancel()
            for d in list(self.deep.values()):
                if d.get("run"):
                    d["run"].cancel()
            self.wait_for_saves()
            return False
        # less-like keys in the detail table: / n N search, gg top, G bottom
        if self.focus in ("detail", "table") and k == "/":
            self.focus = "detail"
            last = (", Enter: '%s' again" % self.dsearch) if self.dsearch else ""
            self.prompt = {"title": "Search in %s (n/N: next/previous%s)" % (TABS[self.tab], last),
                           "edit": LineEdit(""), "cb": self.detail_search}
            return True
        if self.focus == "detail" and k in ("n", "N"):
            if not self.dsearch and self.cve_filter() and not any(ch in self.cve_filter() for ch in "*?, "):
                self.dsearch = self.filter.applied.strip()
            if self.dsearch:
                self.detail_find(self.dsearch, 1 if k == "n" else -1)
            return True
        if self.focus in ("detail", "table") and k in ("g", "G"):
            if k == "G":
                k = curses.KEY_END
            elif time.time() - self.last_g < 1.0:
                self.last_g = 0
                k = curses.KEY_HOME
            else:
                self.last_g = time.time()
                return True
            if self.focus == "table":
                self.handle_table(k)
            else:
                self.handle_detail(k)
            return True

        if k in ("p", curses.KEY_F2):
            self.focus = "comp"
        elif k == "t":
            self.focus = "target"
        elif k == "f":
            self.focus = "filter"
        elif k == "K":
            self.open_cvepick("kev")            # the exploited CVEs of all hosts (CISA KEV)
        elif k == "*":
            self.reset_fields()
        elif k in ("R", curses.KEY_F5):
            # new scan of the same kind as shown: full scan, or the deep search
            self.start_search(self.component() if (self.run or self.loaded) and self.component() != "*" else "*")
        elif k in (curses.KEY_F6, curses.KEY_F7):
            if self.focus == "comp":
                self.apply_fields()         # F6 in the Pkg field confirms the name, like Enter
            self.ask_deep_search(all_hosts=(k == curses.KEY_F7))
        elif k == "r":
            self.rescan_selected()
        elif k == "S":
            self.open_settings()
        elif k == "x":
            self.cancel_scan()
        elif k == "X":
            self.ask_delete_deep()
        elif k == "l":
            self.load_saved()
        elif k == "L":
            self.load_saved(comp="*", prev=True)
        elif k in ("c", "C"):
            self.ask_recheck_cves(clear_cache=(k == "C"))
        elif k in ("d", "s", "v", "o"):
            # view changes keep the selected host (if it is still listed)
            name = self.selected_name()
            if k == "d":
                self.distro = (self.distro + 1) % len(DISTROS)
            elif k == "s":
                self.minsev = (self.minsev + 1) % len(MIN_SEV)
            elif k == "v":
                self.only_vuln = not self.only_vuln
            elif self.focus == "detail" and self.tab == 0:
                self.cve_sort = (self.cve_sort + 1) % len(CVE_SORTS)
                self.dsel = self.dtop = 0
                self.message("CVE tab sorted by %s" % self.cve_sort_label())
            else:
                self.sort = (self.sort + 1) % len(SORTS)
            self.reselect(name)
        elif k == "D":
            self.distro_popup()
        elif k in ("e", "E"):
            what = self.view() or self.component() or "export"
            what = "ALL" if what == "*" else re.sub(r"[^A-Za-z0-9._-]+", "_", what)
            stamp = time.strftime("%Y%m%d-%H%M")
            if k == "e":
                default = os.path.join(os.getcwd(), "pkgscope_cves_%s_%s.csv" % (what, stamp))
                self.prompt = {"title": "CSV export: CVEs (one line per host and CVE)",
                               "edit": LineEdit(default), "cb": self.export_csv}
            else:
                default = os.path.join(os.getcwd(), "pkgscope_packages_%s_%s.csv" % (what, stamp))
                self.prompt = {"title": "CSV export: packages (one line per host and package, as in tabs 2 and 3)",
                               "edit": LineEdit(default), "cb": self.export_packages}
        elif k == "i":
            self.info_popup()
        elif k in ("?", "h", curses.KEY_F1):
            self.show_popup("Help", HELP)
        elif k in [str(i + 1) for i in range(len(TABS))]:
            # choosing a tab moves the focus into it, so / n N gg G work there
            self.tab = int(k) - 1
            self.focus = "detail"
            self.dsel = self.dtop = 0
        elif k in ("\t", curses.KEY_BTAB):
            self.focus_step(-1 if k == curses.KEY_BTAB else 1)
        elif k == "\x1b":
            # Esc stops a running scan; otherwise it returns to the host table
            if not self.cancel_scan():
                self.focus = "table"
        elif k in (curses.KEY_LEFT, curses.KEY_RIGHT):
            self.tab = (self.tab + (1 if k == curses.KEY_RIGHT else -1)) % len(TABS)
            self.dsel = self.dtop = 0
        elif self.focus == "table":
            self.handle_table(k)
        elif self.focus == "detail":
            self.handle_detail(k)
        return True

    # Tab / Shift-Tab: Pkg -> target -> filter -> host table -> details -> Pkg.
    # The details keep the tab that is shown; there <- -> switch the tab and
    # the up/down keys move in it.
    FOCUS_ORDER = ["comp", "target", "filter", "table", "detail"]

    def focus_step(self, direction):
        order = self.FOCUS_ORDER
        i = order.index(self.focus) if self.focus in order else order.index("table")
        self.focus = order[(i + direction) % len(order)]

    def reset_fields(self):
        """*: Pkg, Target and CVE filter back to everything - Target to the
        target of the shown scan, so nothing is scanned."""
        name = self.selected_name()
        self.comp.set("*")
        self.filter.set("*")
        self.target.set(self.data_target() or self.target.applied.strip() or "*")
        self.focus = "table"
        self.message("Search reset: Pkg, Target and CVE filter show everything")
        self.reselect(name)

    def apply_fields(self):
        """Enter: the typed Pkg, Target and CVE filter text counts."""
        for e in (self.comp, self.target, self.filter):
            e.applied = e.text
        for c in [c for c, lk in self.osv_known.items() if lk.get("state") == "error"]:
            del self.osv_known[c]           # failed OSV lookup: Enter asks again

    def selected_name(self):
        vis = self.visible()
        if not vis:
            return None
        return vis[min(self.sel, len(vis) - 1)]["minion"]

    def reselect(self, name):
        """Put the selection back on host 'name' after the list changed; if it
        is no longer listed, stay at the same position (clamped)."""
        vis = [r["minion"] for r in self.visible()]
        if name in vis:
            self.sel = vis.index(name)
        else:
            self.sel = max(0, min(self.sel, len(vis) - 1))
            self.dsel = self.dtop = 0

    def handle_table(self, k):
        n = len(self.visible())
        H, _ = self.scr.getmaxyx()
        page = max(1, (H - 5) * 2 // 5 - 1)
        old = self.sel
        if k == curses.KEY_DOWN:
            self.sel = min(n - 1, self.sel + 1)
        elif k == curses.KEY_UP:
            self.sel = max(0, self.sel - 1)
        elif k == curses.KEY_NPAGE:
            self.sel = min(n - 1, self.sel + page)
        elif k == curses.KEY_PPAGE:
            self.sel = max(0, self.sel - page)
        elif k == curses.KEY_HOME:
            self.sel = 0
        elif k == curses.KEY_END:
            self.sel = n - 1
        elif is_enter(k):
            self.focus = "detail"           # stays on the tab that is shown
        self.sel = max(0, self.sel)
        if self.sel != old:
            self.dsel = self.dtop = 0

    def handle_detail(self, k):
        lines = getattr(self, "_detail_cache", [])
        sel_idx = [i for i, l in enumerate(lines) if l[2] is not None]
        H, _ = self.scr.getmaxyx()
        page = max(1, H // 3)
        if sel_idx:
            pos = sel_idx.index(self.dsel) if self.dsel in sel_idx else 0
            if k == curses.KEY_DOWN:
                pos = min(len(sel_idx) - 1, pos + 1)
            elif k == curses.KEY_UP:
                if pos == 0:
                    self.dtop = 0
                pos = max(0, pos - 1)
            elif k == curses.KEY_NPAGE:
                pos = min(len(sel_idx) - 1, pos + page)
            elif k == curses.KEY_PPAGE:
                pos = max(0, pos - page)
            elif k == curses.KEY_HOME:
                pos = 0
                self.dtop = 0
            elif k == curses.KEY_END:
                pos = len(sel_idx) - 1
            elif is_enter(k) or k == " ":
                payload = lines[self.dsel][2]
                if payload and "_group" in payload:
                    self.expanded.symmetric_difference_update([payload["_group"]])
                elif payload and is_enter(k) and "cve" in payload:
                    self.cve_popup(payload)
                elif payload and is_enter(k) and "_pkg" in payload:
                    self.pkg_popup(payload)
                return
            self.dsel = sel_idx[pos]
        else:
            if k == curses.KEY_DOWN:
                self.dtop += 1
            elif k == curses.KEY_UP:
                self.dtop = max(0, self.dtop - 1)
            elif k == curses.KEY_NPAGE:
                self.dtop += page
            elif k == curses.KEY_PPAGE:
                self.dtop = max(0, self.dtop - page)
            elif k == curses.KEY_HOME:
                self.dtop = 0
            elif k == curses.KEY_END:
                self.dtop = 10 ** 6         # clamped in draw_detail

    def popup_search(self, text):
        # like less: an empty search repeats the last one
        if text.strip():
            self.psearch = text.strip()
            self.popup_find(1, include_current=True)
        elif self.psearch:
            self.popup_find(1)

    def popup_find(self, direction, include_current=False):
        """Jump to the next/previous popup line containing psearch
        (case-insensitive, on the wrapped lines as shown)."""
        p = self.popup
        if not p:
            return
        lines = p.get("wrapped") or p["lines"]
        n = len(lines)
        needle = self.psearch.lower()
        cur = p["hit"] if p.get("hit") is not None else p["top"]
        if p.get("hit") is None:
            include_current = True
        for step in range(0 if include_current else 1, n + 1):
            i = (cur + direction * step) % n
            if needle in lines[i].lower():
                p["hit"] = i
                body = p.get("body", 10)
                if not p["top"] <= i < p["top"] + body:
                    p["top"] = max(0, i - 2)
                wrapped = (direction > 0 and i < cur) or (direction < 0 and i > cur)
                p["note"] = "/%s%s" % (self.psearch, " (wrapped)" if wrapped else "")
                return
        p["hit"] = None
        p["note"] = "not found: %s" % self.psearch

    def detail_search(self, text):
        # like less: an empty search repeats the last one
        if text.strip():
            self.dsearch = text.strip()
            self.detail_find(self.dsearch, 1, include_current=True)
        elif self.dsearch:
            self.detail_find(self.dsearch, 1)

    def detail_find(self, text, direction, include_current=False):
        """Jump to the next/previous detail line containing text (case-insensitive).
        CVE groups also match on all their CVE IDs, even when collapsed."""
        lines = getattr(self, "_detail_cache", [])
        if not lines:
            return
        needle = text.lower()
        has_sel = any(l[2] is not None for l in lines)
        cur = self.dsel if has_sel else self.dtop
        n = len(lines)
        start = 0 if include_current else 1
        for step in range(start, n + start):
            i = (cur + direction * step) % n
            txt, _, payload = lines[i]
            hay = txt
            if payload and "_group" in payload:
                hay += " " + " ".join(m["cve"] for m in payload["cves"])
            if needle not in hay.lower():
                continue
            if has_sel and payload is None:
                continue                    # headers/notes are not selectable
            if has_sel:
                self.dsel = i
            else:
                self.dtop = i
            wrapped = (direction > 0 and i < cur) or (direction < 0 and i > cur)
            self.message("/%s%s" % (text, "  (search wrapped)" if wrapped else ""))
            return
        self.message("Pattern not found: %s" % text, True)

    # --- Main loop ----------------------------------------------------------------------
    # Fallback for terminals (tmux/screen/some SSH clients) that send arrow
    # keys as raw escape sequences even though curses requests keypad mode
    ESC_SEQ = {
        "[A": curses.KEY_UP, "[B": curses.KEY_DOWN, "[C": curses.KEY_RIGHT, "[D": curses.KEY_LEFT,
        "OA": curses.KEY_UP, "OB": curses.KEY_DOWN, "OC": curses.KEY_RIGHT, "OD": curses.KEY_LEFT,
        "[H": curses.KEY_HOME, "[F": curses.KEY_END, "OH": curses.KEY_HOME, "OF": curses.KEY_END,
        "[1~": curses.KEY_HOME, "[4~": curses.KEY_END, "[7~": curses.KEY_HOME, "[8~": curses.KEY_END,
        "[5~": curses.KEY_PPAGE, "[6~": curses.KEY_NPAGE, "[3~": curses.KEY_DC,
        "OP": curses.KEY_F1, "OQ": curses.KEY_F2, "[11~": curses.KEY_F1, "[12~": curses.KEY_F2,
        "OR": curses.KEY_F3, "OS": curses.KEY_F4, "[13~": curses.KEY_F3, "[14~": curses.KEY_F4,
        "[15~": curses.KEY_F5, "[17~": curses.KEY_F6, "[18~": curses.KEY_F7,
    }

    def read_key(self):
        k = self.scr.get_wch()
        if k != "\x1b":
            return k
        self.scr.nodelay(True)
        seq = ""
        try:
            while len(seq) < 5:
                try:
                    c = self.scr.get_wch()
                except curses.error:
                    break
                if not isinstance(c, str):
                    break
                seq += c
                if seq in self.ESC_SEQ:
                    return self.ESC_SEQ[seq]
                if len(seq) >= 2 and (c.isalpha() or c == "~"):
                    break
        finally:
            self.scr.nodelay(False)
            self.scr.timeout(250)
        return "\x1b" if not seq else self.ESC_SEQ.get(seq, "\x1b")

    def loop(self):
        self.scr.timeout(250)
        self.scr.keypad(True)
        while True:
            self.autosave()
            self.draw()
            try:
                k = self.read_key()
            except curses.error:
                continue
            except KeyboardInterrupt:
                k = "q"
            if not self.handle(k):
                break


def choose_backend(cfg):
    """Startup menu when no Salt master is available -> backend name or None."""
    path = ps_backend.hosts_file(cfg)
    try:
        hosts = ps_backend.load_hosts(path) if os.path.isfile(path) else None
    except (OSError, IOError, ValueError) as e:
        hosts, path = None, "%s (%s)" % (path, e)
    opts = []
    if hosts:
        opts.append(("ssh", "ssh   - run on %d hosts from %s (%s)" % (
            len(hosts), path, ", ".join(h["host"] for h in hosts[:5]) + (", ..." if len(hosts) > 5 else ""))))
    opts.append(("local", "local - this host only (%s)" % ps_backend.socket.gethostname()))
    opts.append(("fake", "fake  - fake-salt: Salt code path with this host as minion (test)"))
    print("No Salt master found: '%s' is not available." % " ".join(cfg.get("salt_cmd") or ["salt"]))
    if not hosts:
        print("(ssh: no hosts file found - create hosts.csv with a 'hosts' column or use --hosts FILE;")
        print(" searched: %s)" % ", ".join(ps_backend.hosts_file_candidates(cfg)))
    print("\nHow should the checks run? (saved - later changed in the settings, key S)")
    for i, (_, text) in enumerate(opts, 1):
        print("  %d) %s" % (i, text))
    print("  q) quit")
    while True:
        try:
            a = input("Choice [1]: ").strip().lower() or "1"
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if a in ("q", "quit"):
            return None
        if a.isdigit() and 1 <= int(a) <= len(opts):
            return opts[int(a) - 1][0]
        for name, _ in opts:
            if a == name:
                return name


DEMO_DATA = os.path.join(os.path.dirname(HERE), "demo", "demo-scan.json.gz")


def setup_demo(cfg):
    """--demo: the anonymized demo scan (demo/demo-scan.json.gz) in a
    temporary directory, with its own results, cache and log; nothing is
    scanned and the user's settings and results stay untouched.
    -> the directory (removed at the end) or None."""
    import gzip
    import shutil
    import tempfile
    if not os.path.isfile(DEMO_DATA):
        print("Demo data not found: %s" % DEMO_DATA, file=sys.stderr)
        return None
    d = tempfile.mkdtemp(prefix="pkgscope-demo-")
    res = os.path.join(d, "results")
    os.makedirs(res, 0o700)
    with gzip.open(DEMO_DATA, "rb") as src, \
            open(os.path.join(res, ps_backend._result_name("*", "*")), "wb") as dst:
        shutil.copyfileobj(src, dst)
    cfg.update({"results_dir": res, "cache_dir": os.path.join(d, "cache"), "log_dir": os.path.join(d, "log"),
                "backend": "fake", "salt_with_ssh": False, "auto_cve": False, "default_target": "*",
                "_demo": True})
    return d


def main():
    ap = argparse.ArgumentParser(
        description="pkgscope - component and CVE scanner via Salt (console UI)")
    ap.add_argument("component", nargs="?", metavar="pkg",
                    help="package to search for in the full scan, e.g. php, 'php*', '*ssl*'")
    ap.add_argument("-t", "--target", help="Salt target (default: *)")
    ap.add_argument("--backend", choices=["salt", "ssh", "local", "fake"],
                    help="salt, ssh (hosts from a CSV file), local (this host only) or fake "
                         "(fake-salt test) for this run only; otherwise the connection saved in "
                         "the settings (chosen at the first start, changed with key S)")
    ap.add_argument("--hosts", metavar="FILE", help="hosts CSV for --backend ssh (column 'host', optional 'user', 'port')")
    ap.add_argument("--salt-cmd", help="Salt command, e.g. 'sudo salt' or test/fake-salt (default: salt)")
    ap.add_argument("--config", help="additional config file (JSON)")
    ap.add_argument("--check-args", help="extra arguments for pkgscope-check.sh, e.g. '--deep'")
    ap.add_argument("--batch", help="Salt batch size, e.g. 20 or 10%%")
    ap.add_argument("--timeout", type=int, help="Salt timeout in seconds")
    ap.add_argument("--rescan", action="store_true",
                    help="scan even if a saved result exists (default: load it)")
    ap.add_argument("--no-run", dest="run", action="store_false",
                    help="do not start the search right away (even if a component is given)")
    ap.add_argument("--no-cve", action="store_true", help="do not start the CVE check automatically")
    ap.add_argument("--no-nvd", action="store_true", help="no NVD queries (OSV only)")
    ap.add_argument("--write-config", metavar="FILE", help="write an example config and exit")
    ap.add_argument("--web", metavar="[HOST:]PORT",
                    help="read-only web view of the saved full scan of the target instead of the "
                         "console UI: --web 8765 (this host only), --web '*:8765' (from other "
                         "machines, by host name) - scans nothing, see README")
    ap.add_argument("--demo", action="store_true",
                    help="try it without servers: an anonymized scan of three hosts with real packages and "
                         "CVEs (also with --web); nothing is scanned")
    ap.add_argument("--cron", action="store_true",
                    help="no console UI: full scan of the target, CVE check, result saved - for cron, "
                         "see README")
    ap.add_argument("--csv-dir", metavar="DIR",
                    help="--cron: also write the CVE and package lists as CSV into DIR")
    ap.add_argument("--web-cert", metavar="FILE", help="TLS certificate (PEM) for --web: https instead of http")
    ap.add_argument("--web-key", metavar="FILE", help="private key of --web-cert, if not in the same file")
    ap.add_argument("--version", action="version", version="pkgscope %s" % VERSION)
    args = ap.parse_args()

    if args.write_config:
        ps_config.write_example(args.write_config)
        print("Example config written: %s" % args.write_config)
        return 0

    cfg = ps_config.load(args.config)
    before = dict(cfg)
    if args.backend:
        cfg["backend"] = args.backend
    if args.salt_cmd:
        cfg["salt_cmd"] = shlex.split(args.salt_cmd)
    if args.hosts:
        cfg["ssh_hosts_file"] = args.hosts
    if args.check_args is not None:
        cfg["check_args"] = args.check_args
    if args.batch:
        cfg["batch"] = args.batch
    if args.timeout:
        cfg["timeout"] = args.timeout
    if args.no_cve:
        cfg["auto_cve"] = False
    if args.no_nvd:
        cfg["use_nvd"] = False
    # configured values of what the command line changed (settings page shows/saves these)
    cfg["_cli_overrides"] = dict((k, before.get(k)) for k in
                                 ("backend", "salt_cmd", "ssh_hosts_file", "check_args", "batch", "timeout",
                                  "auto_cve", "use_nvd") if cfg.get(k) != before.get(k))
    if args.component and pkg_terms(args.component) is None:
        print("Invalid component name: %s" % args.component, file=sys.stderr)
        return 2
    demo_dir = None
    if args.demo:
        if args.cron:
            print("--demo and --cron do not go together (the demo scans nothing)", file=sys.stderr)
            return 2
        args.target = None
        demo_dir = setup_demo(cfg)
        if not demo_dir:
            return 1
        import atexit
        import shutil
        import signal
        atexit.register(shutil.rmtree, demo_dir, True)
        # ended with kill (SIGTERM): exit normally, so the directory is removed
        signal.signal(signal.SIGTERM, lambda *a: sys.exit(143))
    if args.web:
        # browser instead of curses: shows saved results only - no scan, no
        # connection to the hosts, no CVE check (ps_web)
        import ps_web
        ps_log.setup(cfg, VERSION)
        try:
            return ps_web.serve(sys.modules[__name__], cfg, args.web,
                                args.target or cfg.get("default_target", "*") or "*", VERSION,
                                cert=args.web_cert, key=args.web_key)
        except (ValueError, OSError) as e:
            print("--web: %s" % e, file=sys.stderr)
            return 2
    if args.cron:
        # scan without the console (cron): same code as R (ps_cron)
        import ps_cron
        ps_log.setup(cfg, VERSION)
        try:
            return ps_cron.run(sys.modules[__name__], cfg, args.target or cfg.get("default_target", "*") or "*",
                               csv_dir=args.csv_dir, cve=not args.no_cve)
        except KeyboardInterrupt:
            return 130
    if not sys.stdout.isatty():
        print("pkgscope needs a terminal (TTY).", file=sys.stderr)
        return 2

    # Connection: --backend, else the one saved in the settings. Only at the
    # first start (nothing saved yet) it is detected: Salt if available,
    # otherwise the user is asked; the choice is saved (settings page S).
    if not args.backend and not args.demo and "backend" not in ps_config.user_settings():
        if ps_backend.salt_available(cfg):
            choice = "salt"
        else:
            choice = choose_backend(cfg)
            if not choice:
                return 1
        cfg["backend"] = choice
        try:
            ps_config.save_user({"backend": choice})
            cfg["_first_backend"] = choice
        except (OSError, IOError, ValueError) as e:
            print("Could not save the choice (%s) - you will be asked again" % e, file=sys.stderr)

    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")

    ps_log.setup(cfg, VERSION)

    apps = []

    def run(scr):
        apps.append(App(scr, cfg, args))
        apps[0].loop()

    def stop_checks():
        """End the CVE check at once: its worker processes, queued hosts.
        -> True if it was running - then Python would wait at exit for the
        requests still open (up to http_timeout each), half a minute."""
        try:
            return bool(apps) and apps[0].checker.close()
        except Exception:
            return False

    try:
        curses.wrapper(run)
    except KeyboardInterrupt:
        ps_log.log.info("---- ended by Ctrl-C, memory %s", ps_log.mem_text())
        if stop_checks():
            logging.shutdown()
            os._exit(130)
        raise
    except BaseException:
        ps_log.log.exception("---- crashed, memory %s", ps_log.mem_text())
        stop_checks()
        raise
    busy = stop_checks()
    ps_log.log.info("---- ended%s, memory %s", " (CVE check stopped)" if busy else "", ps_log.mem_text())
    if busy:
        # the check's results are not saved anyway; do not wait for open requests
        logging.shutdown()
        os._exit(0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
