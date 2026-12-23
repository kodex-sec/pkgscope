"""Runs pkgscope-check.sh via Salt (or locally for testing).

Results arrive per minion as soon as each one returns
(salt --out=json without --static), so the UI updates live.
"""
import base64
import csv
import fnmatch
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

import ps_config
import ps_data
from ps_log import log, activity, mem_text

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE_SALT = os.path.join(REPO, "test", "fake-salt")


GZ_PREFIX = "PKGSCOPE-GZ:"      # large result of the check script (1.5.0+): gzip + base64


def unpack_line(line):
    """JSON text of a result line: as it is, or 'PKGSCOPE-GZ:<base64 gzip>'."""
    if line.startswith(GZ_PREFIX):
        return gzip.decompress(base64.b64decode(line[len(GZ_PREFIX):])).decode("utf-8")
    return line


def os_name(name, version_id):
    """OS name with its version. PRETTY_NAME of some systems has none (RHEL 7:
    'Red Hat Enterprise Linux', VERSION_ID 7.9): then VERSION_ID is added.
    A name with any digit is left as it is (Alpine Linux v3.21: 3.21.3)."""
    name = (name or "").strip()
    v = (version_id or "").strip()
    if name and v and not re.search(r"\d", name):
        return "%s %s" % (name, v)
    return name


def parse_return(minion, ret):
    """Salt return of one minion (cmd.script dict or error text) -> row."""
    row = _parse_return(minion, ret)
    out = ret.get("stdout") or "" if isinstance(ret, dict) else ""
    if row.get("error"):
        log.warning("scan %s: %s", minion, row["error"][:300])
    else:
        log.info("scan %s: %s, %d findings, %d containers, %d bytes%s, memory %s", minion, row.get("status"),
                 len(row.get("findings") or []), len(row.get("containers") or []), len(out),
                 " (compressed)" if GZ_PREFIX in out else "", mem_text())
    return row


def _parse_return(minion, ret):
    row = {
        "minion": minion, "status": "ERROR", "os": "", "os_id": "", "os_version_id": "",
        "os_like": "", "versions": [], "findings": [], "notes": [], "counts": {},
        "distro_packages": False, "error": "", "received": time.time(),
    }
    if not isinstance(ret, dict):
        row["error"] = str(ret)[:300]
        return row
    stdout = (ret.get("stdout") or "").strip()
    res = None
    if stdout:
        # last line that looks like JSON
        for line in reversed(stdout.splitlines()):
            line = line.strip()
            if line.startswith("{") or line.startswith(GZ_PREFIX):
                try:
                    res = json.loads(unpack_line(line))
                except (ValueError, OSError, EOFError, zlib.error):
                    res = None
                break
    if not res:
        err = (ret.get("stderr") or stdout or "").strip()
        if "VALUE_TRIMMED" in stdout or "VALUE_TRIMMED" in err:
            row["error"] = ("result larger than Salt's max_event_size (default 1 MB) - Salt cut it off. "
                            "Update the check script in the Salt file server (1.5.0 compresses large "
                            "results) or raise max_event_size in the master config")
            return row
        row["error"] = ("retcode=%s %s" % (ret.get("retcode"), err[:300])).strip()
        return row
    for k in ("status", "os", "os_id", "os_version_id", "os_like", "kernel", "versions",
              "findings", "notes", "counts", "distro_packages", "containers", "script_version"):
        if k in res:
            row[k] = res[k]
    row["os"] = os_name(row.get("os"), row.get("os_version_id"))
    if res.get("host"):
        row["host"] = res["host"]
    return row


def version_tuple(v):
    """'1.7.1' -> (1, 7, 1); None if it is no version."""
    m = re.match(r"^\s*(\d+(?:\.\d+)*)", v or "")
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


_SCRIPT_VER = {}


def local_script_version(cfg):
    """SCRIPT_VERSION of the check script next to pkgscope (the one ssh and
    local runs send, and the one to copy to the Salt file server)."""
    path = cfg.get("local_script") or ""
    try:
        mt = os.path.getmtime(path)
    except OSError:
        return ""
    if _SCRIPT_VER.get(path, (None,))[0] != mt:
        v = ""
        try:
            with open(path, errors="replace") as fh:
                for line in fh:
                    m = re.match(r'^SCRIPT_VERSION="([^"]+)"', line)
                    if m:
                        v = m.group(1)
                        break
        except OSError:
            pass
        _SCRIPT_VER[path] = (mt, v)
    return _SCRIPT_VER[path][1]


def old_scripts(rows, expected):
    """Hosts whose check script is older than expected: [(host, version)].
    Hosts without a version (results saved before it was kept, failed
    hosts) are not listed."""
    want = version_tuple(expected)
    if not want:
        return []
    out = []
    for m, r in (rows or {}).items():
        v = (r or {}).get("script_version")
        t = version_tuple(v)
        if t and t < want:
            out.append((m, v))
    return sorted(out)


def old_scripts_text(rows, expected, limit=5):
    """'3 hosts ran check script 1.6.0 (1.7.1 is current): web01, ...' or ''."""
    old = old_scripts(rows, expected)
    if not old:
        return ""
    vers = sorted({v for _, v in old}, key=lambda x: version_tuple(x) or ())
    names = ", ".join(m for m, _ in old[:limit]) + (" ..." if len(old) > limit else "")
    return "%d host%s ran check script %s (%s is current - copy it to the Salt file server, then R): %s" % (
        len(old), "" if len(old) == 1 else "s", "/".join(vers), expected, names)


class Run(object):
    """One search run (component + target)."""

    def __init__(self, component, target):
        self.component = component
        self.target = target
        self.scan_target = target     # what is actually scanned (rescan: only one host)
        self.rescan = None            # minion name when this run rescans a single host
        self.active = {}              # host -> current step (ssh/local, from '@@phase' lines)
        self.state = "starting"       # starting | running | done | error | cancelled
        self.expected = None          # expected minions (from --preview-target)
        self.rows = {}                # minion -> row
        self.error = ""
        self.stderr = ""
        self.cmdline = ""
        self.started = time.time()
        self.finished = None
        self.lock = threading.Lock()
        self._proc = None
        self._cancel = False
        self.on_row = None            # callback(row) for new results
        self.expected_list = None
        self.stdout_tail = ""         # non-JSON output (e.g. "No minions matched")
        self.part = None              # salt+ssh: "Salt" or "SSH" - the connection used right now
        self.by = {}                  # salt+ssh: hosts per connection {"Salt": n, "SSH": n}

    def add_row(self, row):
        ps_data.share_row(row)          # equal packages of the hosts kept once (memory)
        with self.lock:
            self.rows[row["minion"]] = row
        if self.on_row:
            try:
                self.on_row(row)
            except Exception:
                pass

    def set_phase(self, host, text):
        with self.lock:
            if text is None:
                self.active.pop(host, None)
            else:
                self.active[host] = text

    def active_hosts(self):
        """-> [(host, step)] of the hosts being scanned right now"""
        with self.lock:
            return list(self.active.items())

    def snapshot(self):
        with self.lock:
            return dict(self.rows)

    def cancel(self):
        """Stop the run: the scan processes and everything they started
        (bash, docker/podman exec ...) - they run in their own process group."""
        self._cancel = True
        for sub in list(getattr(self, "_subs", [])):    # salt+ssh: the part running now
            sub.cancel()
        procs = [p for p in [self._proc] + list(getattr(self, "_procs", [])) if p]
        for p in procs:
            kill_tree(p)

        def hard():
            for p in procs:
                kill_tree(p, signal.SIGKILL)
        t = threading.Timer(3, hard)    # whatever ignores SIGTERM
        t.daemon = True
        t.start()

    def elapsed(self):
        return (self.finished or time.time()) - self.started


def _descendants(pid):
    """PIDs of all child processes of pid (recursively), via ps."""
    try:
        out = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=5).stdout.decode()
    except (OSError, subprocess.SubprocessError):
        return []
    kids = {}
    for line in out.splitlines():
        f = line.split()
        if len(f) == 2 and f[0].isdigit() and f[1].isdigit():
            kids.setdefault(int(f[1]), []).append(int(f[0]))
    res, todo = [], [pid]
    while todo:
        for c in kids.get(todo.pop(), []):
            res.append(c)
            todo.append(c)
    return res


def kill_tree(p, sig=signal.SIGTERM):
    """Signal a scan process and everything it started. Its process group
    (start_new_session=True) is not enough: 'timeout' puts its command into
    a group of its own, so the descendants are signalled one by one too."""
    # once the leader is reaped its PID may be reused: then only its group
    alive = p.poll() is None
    pids = ([p.pid] + _descendants(p.pid)) if alive else []
    try:
        os.killpg(p.pid, sig)
    except (OSError, AttributeError):
        pass
    for pid in pids:
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def _communicate_progress(p, stdin_data, timeout, on_phase):
    """Like Popen.communicate(), but '@@phase <text>' lines on stderr (from
    pkgscope-check.sh --progress) go to on_phase() while the process runs.
    -> (stdout bytes, stderr text without phase lines, timed_out)"""
    out, timed = [], [False]

    def feed():
        try:
            if stdin_data:
                p.stdin.write(stdin_data)
            p.stdin.close()
        except (OSError, ValueError):
            pass

    def kill():
        timed[0] = True
        kill_tree(p, signal.SIGKILL)

    threads = [threading.Thread(target=lambda: out.append(p.stdout.read()))]
    if p.stdin:
        threads.append(threading.Thread(target=feed))
    for t in threads:
        t.daemon = True
        t.start()
    timer = threading.Timer(timeout, kill)
    timer.daemon = True
    timer.start()
    err = []
    try:
        for raw in iter(p.stderr.readline, b""):
            line = raw.decode("utf-8", "replace")
            if line.startswith("@@phase "):
                on_phase(line[8:].strip())
            else:
                err.append(line)
        p.wait()
    finally:
        timer.cancel()
    for t in threads:
        t.join(5)
    return b"".join(out), "".join(err), timed[0]


def start_worker(worker, run):
    """Run a backend worker in a thread; an unexpected exception ends the run
    with state 'error' instead of leaving it 'running' forever."""
    def safe():
        try:
            worker(run)
        except Exception as e:      # noqa: BLE001 - shown to the user
            for p in [run._proc] + list(getattr(run, "_procs", [])):
                if p:
                    kill_tree(p)
            run.error = "internal error: %s: %s" % (type(e).__name__, e)
            run.state = "error"
            run.finished = run.finished or time.time()
    t = threading.Thread(target=safe)
    t.daemon = True
    t.start()


def _is_compound(target):
    return bool(re.search(r"[A-Z]@|\band\b|\bor\b|\bnot\b", target))


class _StreamDecoder(object):
    """Splits a stream of concatenated JSON objects.
    Non-JSON text (e.g. Salt batch messages) is skipped."""

    def __init__(self):
        self.buf = ""
        self.dec = json.JSONDecoder()

    def feed(self, text):
        self.buf += text
        out = []
        while True:
            i = self.buf.find("{")
            if i < 0:
                self.buf = ""
                break
            try:
                obj, end = self.dec.raw_decode(self.buf, i)
            except ValueError:
                # incomplete -> wait for more data
                self.buf = self.buf[i:]
                break
            out.append(obj)
            self.buf = self.buf[end:]
        return out


class SaltBackend(object):
    name = "salt"

    def __init__(self, cfg, salt_cmd=None):
        self.cfg = cfg
        self._salt_cmd = salt_cmd        # fake-salt: own command, cfg stays unchanged

    def salt_cmd(self):
        return list(self._salt_cmd or self.cfg["salt_cmd"])

    def _tgt(self, target):
        target = (target or "*").strip()
        pats = None if target.startswith("L@") else target_patterns(target)
        if pats and len(pats) > 1:
            # several patterns: a list (-L) or, with wildcards, a compound "a or b"
            if not any(c in p for p in pats for c in "*?["):
                return ["-L", ",".join(pats)]
            return ["-C", " or ".join(pats)]
        return (["-C"] if _is_compound(target) else []) + [target]

    def preview(self, target):
        cmd = self.salt_cmd() + ["--preview-target", "--out=json"] + self._tgt(target)
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, _ = p.communicate(timeout=60)
            text = out.decode("utf-8", "replace").strip()
            if p.returncode != 0 or not text:
                return None
            data = json.loads(text)
            if isinstance(data, list):
                return data
            if isinstance(data, dict):
                return list(data.keys())
        except Exception:
            pass
        return None

    def build_cmd(self, run):
        cfg = self.cfg
        args = " ".join(shlex.quote(a) for a in script_args(cfg, run.component))
        cmd = self.salt_cmd() + self._tgt(run.scan_target)
        if cfg.get("batch"):
            cmd += ["--batch-size", str(cfg["batch"])]
        cmd += ["-t", str(cfg["timeout"]), "--out=json", "--out-indent=-1",
                "cmd.script", cfg["script_src"],
                "args=%s" % args.strip(), "timeout=%s" % cfg["timeout"]]
        return cmd

    def start(self, run):
        start_worker(self._worker, run)

    def _worker(self, run):
        # salt+ssh already asked for the minions of the target
        lst = run.expected_list if run.expected_list is not None else self.preview(run.scan_target)
        if lst is not None:
            run.expected = len(lst)
            run.expected_list = lst
        if run._cancel:
            run.state = "cancelled"
            run.finished = time.time()
            return
        cmd = self.build_cmd(run)
        run.cmdline = " ".join(shlex.quote(c) for c in cmd)
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 start_new_session=True)
        except OSError as e:
            run.state = "error"
            run.error = "could not start salt: %s" % e
            run.finished = time.time()
            return
        run._proc = p
        run.state = "running"

        err_chunks = []

        def drain_err():
            for line in iter(p.stderr.readline, b""):
                err_chunks.append(line.decode("utf-8", "replace"))
        te = threading.Thread(target=drain_err)
        te.daemon = True
        te.start()

        dec = _StreamDecoder()
        fd = p.stdout.fileno()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            text = chunk.decode("utf-8", "replace")
            run.stdout_tail = (run.stdout_tail + text)[-2000:]
            for obj in dec.feed(text):
                if not isinstance(obj, dict):
                    continue
                for minion, ret in obj.items():
                    run.add_row(parse_return(minion, ret))
        p.wait()
        te.join(2)
        run.stderr = "".join(err_chunks)
        run.finished = time.time()

        # minions from the preview that did not respond
        if run.expected_list and not run._cancel:
            have = run.snapshot()
            for m in run.expected_list:
                if m not in have:
                    run.add_row(parse_return(m, "Host did not respond"))

        if run._cancel:
            run.state = "cancelled"
        elif p.returncode not in (0, 1, 2, 11, 20) and not run.rows:
            run.state = "error"
            run.error = "salt exit code %s: %s" % (p.returncode, run.stderr.strip()[-500:])
        elif not run.rows:
            run.state = "error"
            run.error = (run.stderr.strip()[-500:] or run.stdout_tail.strip()[-500:]
                         or "No hosts found / no return")
        else:
            run.state = "done"


class LocalBackend(object):
    """Runs pkgscope-check.sh directly on this host (testing without Salt)."""
    name = "local"

    def __init__(self, cfg):
        self.cfg = cfg

    def preview(self, target):
        return [socket.gethostname()]

    def start(self, run):
        start_worker(self._worker, run)

    def _worker(self, run):
        cfg = self.cfg
        script = cfg["local_script"]
        run.expected = 1
        cmd = ["bash", script] + script_args(cfg, run.component, progress=True)
        run.cmdline = " ".join(shlex.quote(c) for c in cmd)
        host = socket.gethostname()
        if not os.path.isfile(script):
            run.state = "error"
            run.error = "Script not found: %s" % script
            run.finished = time.time()
            return
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 start_new_session=True)
        except OSError as e:
            run.state = "error"
            run.error = str(e)
            run.finished = time.time()
            return
        run._proc = p
        run.state = "running"
        run.set_phase(host, "starting")
        out, run.stderr, timed = _communicate_progress(p, None, int(cfg.get("timeout", 900)),
                                                       lambda t: run.set_phase(host, t))
        run.set_phase(host, None)
        run.finished = time.time()
        if run._cancel:
            run.state = "cancelled"
            return
        ret = {"retcode": p.returncode, "stdout": out.decode("utf-8", "replace"), "stderr": run.stderr}
        if timed:
            ret = "timeout after %ss" % cfg.get("timeout", 900)
        row = parse_return(host, ret)
        run.add_row(row)
        run.state = "done" if not row["error"] else "error"
        if row["error"]:
            run.error = row["error"]


# --- SSH (without a Salt master) ---------------------------------------------

def hosts_file_candidates(cfg):
    """Search order for the hosts file: --hosts/config, current directory,
    next to pkgscope.py, ~/.config/pkgscope/, repository root."""
    cands = [cfg.get("ssh_hosts_file") or "",
             os.path.join(os.getcwd(), "hosts.csv"),
             os.path.join(os.path.dirname(os.path.abspath(__file__)), "hosts.csv"),
             "~/.config/pkgscope/hosts.csv",
             os.path.join(REPO, "hosts.csv")]
    out = []
    for c in cands:
        c = os.path.abspath(os.path.expanduser(c)) if c else ""
        if c and c not in out:
            out.append(c)
    return out


def hosts_file(cfg):
    """First existing hosts file (see hosts_file_candidates); if none exists,
    the configured path or ./hosts.csv."""
    cands = hosts_file_candidates(cfg)
    for c in cands:
        if os.path.isfile(c):
            return c
    return cands[0]


def load_hosts(path):
    """Hosts CSV: header line with a 'host'/'hosts' column, optional 'user'
    and 'port' columns; ',' or ';' as separator; '#' starts a comment.
    Without a known header, the first column is the host.
    -> [{"host", "user", "port"}]"""
    with open(path) as fh:
        lines = [l for l in fh.read().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if not lines:
        return []
    delim = ";" if ";" in lines[0] and "," not in lines[0] else ","
    rows = [[c.strip() for c in r] for r in csv.reader(lines, delimiter=delim)]
    head = [c.lower() for c in rows[0]]
    if head and head[0] in ("host", "hosts", "hostname", "name"):
        rows = rows[1:]
    else:
        head = ["host"]
    col = dict((name, head.index(name)) for name in ("user", "port") if name in head)
    out, seen = [], set()
    for r in rows:
        if not r or not r[0] or r[0] in seen:
            continue
        seen.add(r[0])
        h = {"host": r[0], "user": "", "port": ""}
        for name, i in col.items():
            if i < len(r):
                h[name] = r[i]
        out.append(h)
    return out


def script_args(cfg, component, progress=False):
    """Arguments for pkgscope-check.sh: component, JSON output, the file
    search settings (settings page / config) and check_args."""
    a = [component, "-o", "json"]
    if progress:
        a.append("--progress")
    if not cfg.get("scan_containers", True):
        a.append("--no-containers")
    else:
        if not cfg.get("container_exec", True):
            a.append("--no-exec")
        if not cfg.get("rootless", True):
            a.append("--no-rootless")
    if not cfg.get("bin_version", True):
        a.append("--no-version")
    if not cfg.get("image_layers", True):
        a.append("--no-layers")
    a += ["--cmd-timeout", str(int(cfg.get("cmd_timeout", 30))),
          "--find-timeout", str(int(cfg.get("find_timeout", 300)))]
    paths = [p for p in cfg.get("search_paths") or [] if p]
    if not cfg.get("file_search", True) or (not paths and not cfg.get("deep_search")):
        a.append("--no-files")
    elif cfg.get("deep_search"):
        a.append("--deep")
    else:
        a += ["--paths", ":".join(paths)]
    if cfg.get("include_remote"):
        a.append("--include-remote")
    ign = cfg.get("process_ignore")
    if ign is not None and ign != ps_config.DEFAULTS["process_ignore"]:
        # only when changed: a check script before 1.7.2 in the Salt file
        # server does not know the option (it has no ignore list at all)
        a += ["--proc-ignore", ign]
    return a + shlex.split(cfg.get("check_args", ""))


def target_patterns(target):
    """'web*,db01' / 'web* db01' / 'web* or db*' -> ['web*', 'db01'];
    None if the target is something else (grains, 'and'/'not', ...)."""
    target = (target or "*").strip()
    if target.startswith("L@") and " " not in target:
        return [p for p in target[2:].split(",") if p]
    words = [w for w in re.split(r"[,\s]+", target) if w]
    if any(re.match(r"^[A-Za-z]@", w) for w in words) or \
            any(w.lower() in ("and", "not") or w.startswith("(") or w.endswith(")") for w in words):
        return None
    return [w for w in words if w.lower() != "or"] or ["*"]


def match_target(names, target):
    """Salt-like targeting for a plain host list: globs (*, pod*, web?1),
    several of them separated by comma or space (web*,db01), or L@a,b.
    Host names are compared case-insensitively. Grain targets raise ValueError."""
    pats = target_patterns(target)
    if pats is None:
        raise ValueError("target '%s' needs Salt (grains); use globs such as pod*, web*,db1 or L@host1,host2" % target)
    pats = [p.lower() for p in pats]
    return [n for n in names if any(fnmatch.fnmatchcase(n.lower(), p) for p in pats)]


# Copies the script (stdin) to a temp file and runs it as root: directly if
# logged in as root, otherwise with 'sudo -n' (no password prompt possible).
# The trap removes it on every exit - also after a timeout or a cancel.
_SSH_REMOTE = ('f=$(mktemp /tmp/pkgscope.XXXXXX) || exit 97; '
               'trap \'rm -f "$f"\' EXIT; trap \'exit 143\' HUP INT TERM PIPE; cat > "$f"; '
               'if [ "$(id -u)" = 0 ]; then bash "$f" %(args)s; else sudo -n bash "$f" %(args)s; fi')


class SSHBackend(object):
    """Runs pkgscope-check.sh on the hosts of a CSV file via ssh, in parallel."""
    name = "ssh"

    def __init__(self, cfg):
        self.cfg = cfg
        self.path = hosts_file(cfg)

    def hosts(self):
        return load_hosts(self.path)

    def preview(self, target):
        return match_target([h["host"] for h in self.hosts()], target)

    def start(self, run):
        start_worker(self._worker, run)

    def ssh_cmd(self, h, args):
        cmd = list(self.cfg.get("ssh_cmd") or ["ssh"])
        if h.get("port"):
            cmd += ["-p", h["port"]]
        cmd.append("%s@%s" % (h["user"], h["host"]) if h.get("user") else h["host"])
        cmd.append(_SSH_REMOTE % {"args": " ".join(shlex.quote(a) for a in args)})
        return cmd

    def _worker(self, run):
        cfg = self.cfg
        try:
            hosts = self.hosts()
            names = match_target([h["host"] for h in hosts], run.scan_target)
            with open(cfg["local_script"], "rb") as fh:
                script = fh.read()
        except (OSError, IOError, ValueError) as e:
            run.state, run.error, run.finished = "error", str(e), time.time()
            return
        hosts = [h for h in hosts if h["host"] in names]
        run.expected, run.expected_list = len(hosts), [h["host"] for h in hosts]
        if not hosts:
            run.state, run.finished = "error", time.time()
            run.error = "No host in %s matches target '%s'" % (self.path, run.scan_target)
            return
        args = script_args(cfg, run.component, progress=True)
        par = max(1, min(100, int(cfg.get("ssh_parallel", 10))))
        run.cmdline = "%s  (%d hosts from %s, %d in parallel)" % (
            " ".join(shlex.quote(c) for c in self.ssh_cmd(hosts[0], args)[:-1]) + " <remote script>",
            len(hosts), self.path, par)
        run._procs = []
        run.state = "running"
        errs = []

        def one(h):
            if run._cancel:
                return
            run.set_phase(h["host"], "connecting")
            try:
                one_host(h)
            finally:
                run.set_phase(h["host"], None)

        def one_host(h):
            try:
                p = subprocess.Popen(self.ssh_cmd(h, args), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     start_new_session=True)
                run._procs.append(p)
                if run._cancel:             # cancelled while starting
                    kill_tree(p)
            except OSError as e:
                run.add_row(parse_return(h["host"], "ssh could not be started: %s" % e))
                return
            out, err, timed = _communicate_progress(p, script, int(cfg.get("timeout", 900)),
                                                    lambda t: run.set_phase(h["host"], t))
            if timed:
                run.add_row(parse_return(h["host"], "timeout after %ss" % cfg.get("timeout", 900)))
                return
            if run._cancel:
                return
            if err.strip():
                errs.append("%s: %s" % (h["host"], err.strip()[-300:]))
            if p.returncode == 255:         # ssh itself failed (connection, auth, host key)
                msg = (err.strip().splitlines() or ["exit 255"])[-1]
                run.add_row(parse_return(h["host"], msg if msg.startswith("ssh:") else "ssh: " + msg))
                return
            if "sudo:" in err and "password is required" in err:
                run.add_row(parse_return(h["host"], "sudo needs a password - connect as root (column 'user') "
                                                    "or allow NOPASSWD sudo for this user"))
                return
            run.add_row(parse_return(h["host"], {"retcode": p.returncode,
                                                 "stdout": out.decode("utf-8", "replace"), "stderr": err}))

        with ThreadPoolExecutor(max_workers=par) as pool:
            list(pool.map(one, hosts))
        run.stderr = "\n".join(errs)
        run.finished = time.time()
        run.state = "cancelled" if run._cancel else "done"


def _short(name):
    return (name or "").lower().split(".")[0]


def minion_for(host, minions):
    """The Salt minion that is the same machine as a host of the hosts file:
    the same name (case-insensitive), else the same short name
    (web01 / web01.example.com) - or None."""
    h = host.lower()
    for m in minions:
        if m.lower() == h:
            return m
    for m in minions:
        if _short(m) == _short(host):
            return m
    return None


class CombinedBackend(object):
    """Salt and ssh together (backend 'salt' with a hosts file): Salt for its
    minions and, at the same time, ssh for the hosts of the hosts file
    without a minion; after Salt, ssh for the minions that did not answer.
    A machine that is both is scanned once; its row keeps the minion name."""
    name = "salt+ssh"

    def __init__(self, cfg, salt=None, ssh=None):
        self.cfg = cfg
        self.salt = salt or SaltBackend(cfg)
        self.ssh = ssh or SSHBackend(cfg)
        self.path = self.ssh.path

    def preview(self, target):
        names = list(self.salt.preview(target) or [])
        try:
            extra = self.ssh.preview(target)
        except (OSError, IOError, ValueError):
            extra = []
        return names + [h for h in extra if not minion_for(h, names)]

    def start(self, run):
        start_worker(self._worker, run)

    def _sub(self, run, on_row):
        sub = Run(run.component, run.target)
        sub.scan_target = run.scan_target
        sub.on_row = on_row
        sub.set_phase = run.set_phase           # ssh steps show in the main run
        run._subs.append(sub)
        return sub

    def _worker(self, run):
        run._subs = []
        run.state = "running"
        tgt = run.scan_target
        # what each part will scan
        minions = self.salt.preview(tgt)        # None: unknown (salt is asked anyway)
        ssh_note = ""
        try:
            names = [h["host"] for h in self.ssh.hosts()]
        except (OSError, IOError, ValueError) as e:
            names, ssh_note = [], "hosts file %s: %s" % (self.path, e)
        try:
            ssh_names = match_target(names, tgt)
        except ValueError:
            # grain/compound target: hosts without a minion have no grains
            ssh_names = []
            if any(not minion_for(h, minions or []) for h in names):
                ssh_note = "grain target: the hosts of %s without a Salt minion are not scanned" % (
                    os.path.basename(self.path))
        # a minion of the target with another name in the hosts file
        # (db01 / db01.example.com): its ssh twin, in case Salt does not reach it
        ssh_names += [h for h in names if h not in ssh_names and minion_for(h, minions or [])]
        twin = dict((h, minion_for(h, minions or [])) for h in ssh_names)     # ssh host -> minion
        only_ssh = [h for h in ssh_names if not twin[h]]
        run.expected_list = list(minions or []) + only_ssh
        run.expected = len(run.expected_list)
        errs, cmds = [], []
        parts = []                              # connections running now (status line)

        def part(name, on):
            with run.lock:
                if on:
                    parts.append(name)
                elif name in parts:
                    parts.remove(name)
                order = [p for p in ("Salt", "SSH") if p in parts]
                run.part = " + ".join(order) or None

        def count(name):
            with run.lock:
                run.by[name] = run.by.get(name, 0) + 1

        held = {}                               # minion -> its Salt error (ssh tries it next)
        fallback = dict((m, h) for h, m in twin.items() if m)

        def ssh_part(hosts_, name_of):
            """ssh scan of some hosts; name_of: ssh host -> minion name
            (the ssh twin of a minion that Salt did not reach)."""
            def ssh_row(row):
                h = row["minion"]
                m = name_of.get(h)
                if m:
                    row = dict(row, minion=m)
                    if row.get("error"):
                        row["error"] = ("Salt: %s; ssh: %s" % (held[m].get("error", ""), row["error"]))[:400]
                row["notes"] = list(row.get("notes") or []) + [
                    "scanned via ssh (%s)%s" % (os.path.basename(self.path),
                                                "; Salt did not reach the minion" if m else "")]
                count("SSH")
                run.add_row(row)
            part("SSH", True)
            try:
                sub = self._sub(run, ssh_row)
                sub.scan_target = "L@" + ",".join(hosts_)
                self.ssh._worker(sub)
            finally:
                part("SSH", False)
            cmds.append(sub.cmdline)
            if sub.state == "error" and sub.error:
                errs.append("ssh: %s" % sub.error)
            if sub.stderr.strip():
                with run.lock:
                    run.stderr += ("\n" if run.stderr else "") + sub.stderr

        # 1. at once and at the same time: ssh for the hosts without a minion
        # (they do not depend on Salt - waiting for Salt, a new host showed up
        # only after the last minion had answered or timed out) ...
        early = only_ssh if minions is not None else []
        t_ssh = None
        if early and not run._cancel:
            t_ssh = threading.Thread(target=ssh_part, args=(early, {}))
            t_ssh.daemon = True
            t_ssh.start()

        # ... and Salt for the minions; an error of a minion that is also in
        # the hosts file is held back: ssh tries it afterwards
        def salt_row(row):
            if row.get("error") and row["minion"] in fallback:
                held[row["minion"]] = row
                return
            count("Salt")
            run.add_row(row)
        if minions != [] and not run._cancel:
            part("Salt", True)
            try:
                sub = self._sub(run, salt_row)
                sub.expected_list = minions
                self.salt._worker(sub)
            finally:
                part("Salt", False)
            cmds.insert(0, sub.cmdline)
            if sub.state == "error" and sub.error:
                errs.append("Salt: %s" % sub.error)
            if sub.stderr.strip():
                with run.lock:
                    run.stderr += sub.stderr
        if t_ssh:
            t_ssh.join()

        # 2. after Salt: ssh for the minions Salt did not reach, and (without
        # a Salt preview, the minions known only now) the hosts without one
        answered = [m for m, r in run.snapshot().items() if not r.get("error")]
        late = [h for h in only_ssh if h not in early and not minion_for(h, answered)]
        late += [fallback[m] for m in held]
        if late and not run._cancel:
            ssh_part(late, dict((fallback[m], m) for m in held))
        elif held:
            for row in held.values():           # cancelled before ssh
                count("Salt")
                run.add_row(row)
        if ssh_note:
            errs.append(ssh_note)

        run.cmdline = "  +  ".join(c for c in cmds if c)
        run.finished = time.time()
        if run._cancel:
            run.state = "cancelled"
        elif not run.rows:
            run.state = "error"
            run.error = "; ".join(errs) or "No hosts found / no return"
        else:
            run.state = "done"
            if errs:
                run.error = "; ".join(errs)


def salt_available(cfg):
    """True if the configured salt command can be found (the binary after
    sudo/env and their options)."""
    for c in cfg.get("salt_cmd") or ["salt"]:
        if c in ("sudo", "env") or c.startswith("-") or "=" in c:
            continue
        return bool(shutil.which(c) or (os.path.isfile(c) and os.access(c, os.X_OK)))
    return False


def backend_problem(cfg):
    """Why the configured backend cannot work right now, or ''."""
    b = cfg.get("backend") or "salt"
    if b == "salt" and not salt_available(cfg):
        return "salt command '%s' not found" % " ".join(cfg.get("salt_cmd") or ["salt"])
    if b == "ssh":
        path = hosts_file(cfg)
        if not os.path.isfile(path):
            return "no hosts file (searched: %s)" % ", ".join(hosts_file_candidates(cfg))
    return ""


def make_backend(cfg):
    b = cfg.get("backend")
    if (b or "salt") == "salt" and cfg.get("salt_with_ssh", True) and os.path.isfile(hosts_file(cfg)):
        # Salt, and ssh for the hosts of the hosts file that Salt does not reach
        return CombinedBackend(cfg)
    if b == "local":
        return LocalBackend(cfg)
    if b == "ssh":
        return SSHBackend(cfg)
    if b == "fake":
        sb = SaltBackend(cfg, salt_cmd=[FAKE_SALT])
        sb.name = "fake-salt"
        return sb
    return SaltBackend(cfg)


# --- Save / load results ----------------------------------------------------

def results_dirs(cfg):
    """Where scan results are kept: results_dir (default: results/ in the
    program directory), then ~/.cache/pkgscope/results (fallback if the program
    directory is not writable, and the location of older versions)."""
    first = os.path.expanduser(cfg.get("results_dir") or "") or os.path.join(REPO, "results")
    out = [first]
    for old in (os.path.join(ps_config.HOME_CACHE, "results"),):
        if os.path.abspath(old) not in [os.path.abspath(x) for x in out]:
            out.append(old)
    return out


def _legacy_result_name(component, target):
    """File name of older versions (pod* and pod? collided)."""
    if component == "*":
        component = "ALL-PACKAGES"
    else:
        component = component.replace("*", "STAR").replace("?", "Q")
    return re.sub(r"[^A-Za-z0-9._-]+", "_", "%s__%s" % (component, target))[:120] + ".json"


def _result_name(component, target):
    """component + target -> file name; a target that loses characters when
    made safe (pod*, pod?, a,b) gets a short hash, so it never collides."""
    if component == "*":
        component = "ALL-PACKAGES"
    else:
        component = component.replace("*", "STAR").replace("?", "Q")
    safe_t = re.sub(r"[^A-Za-z0-9._-]+", "_", target)
    if safe_t != target:
        safe_t += "~" + hashlib.sha1(target.encode("utf-8")).hexdigest()[:8]
    return re.sub(r"[^A-Za-z0-9._~-]+", "_", "%s__%s" % (component, safe_t))[:140] + ".json"


def _result_path(cfg, component, target):
    """Existing result file (first location that has it, also under the
    name of older versions), else the path to write."""
    for name in (_result_name(component, target), _legacy_result_name(component, target)):
        for d in results_dirs(cfg):
            if os.path.isfile(os.path.join(d, name)):
                return os.path.join(d, name)
    return os.path.join(results_dirs(cfg)[0], _result_name(component, target))


# CVE texts are stored once per distinct text, not with every host and match
_TEXT_FIELDS = ("summary", "details", "refs", "published")


def _pack_cve(cve_results):
    texts, index, out = [], {}, {}
    for host, res in (cve_results or {}).items():
        res = dict(res)
        ms = []
        for m in res.get("matches") or []:
            m = dict(m)
            t = [m.pop(k, None) for k in _TEXT_FIELDS]
            key = json.dumps(t, sort_keys=True)
            if key not in index:
                index[key] = len(texts)
                texts.append(t)
            m["t"] = index[key]
            ms.append(m)
        res["matches"] = ms
        out[host] = res
    return out, texts


def _unpack_cve(cve, texts):
    for res in (cve or {}).values():
        for m in res.get("matches") or []:
            i = m.pop("t", None)
            if i is not None and texts and 0 <= i < len(texts):
                for k, v in zip(_TEXT_FIELDS, texts[i]):
                    if v is not None:
                        m[k] = v
    return cve


PREV = ".prev"      # the result before the last scan: results/<name>.json.prev


def _fsync_dir(d):
    try:
        fd = os.open(d or ".", os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_private(path, data, keep_prev=False):
    """Write JSON readable only by the owner (results hold the software
    inventory of the hosts). Written to a temp file, synced and renamed: a
    crash or power loss leaves the old file or the new one, never half of
    it. keep_prev: the file it replaces stays as <path>.prev (a new scan
    that went wrong - Salt master down, many hosts failed - does not lose
    the last good one)."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, separators=(",", ":"))
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    if keep_prev and os.path.isfile(path):
        prev, ptmp = path + PREV, path + PREV + ".tmp"
        try:
            # a hard link: no copy of tens of MB, and the current file stays
            # in place until the new one replaces it
            if os.path.lexists(ptmp):
                os.remove(ptmp)
            os.link(path, ptmp)
            os.replace(ptmp, prev)
        except OSError:
            try:
                shutil.copyfile(path, ptmp)
                os.chmod(ptmp, 0o600)
                os.replace(ptmp, prev)
            except OSError as e:
                log.warning("previous result not kept (%s): %s", prev, e)
    os.replace(tmp, path)
    _fsync_dir(os.path.dirname(path))


DEEP_FILE = "deep-searches.json"


def save_deep(cfg, entries):
    """Deep search results per host (F6/F7: the last search of every host):
    {minion: {"comp", "time", "row"}} -> path"""
    d = results_dirs(cfg)[0]
    if not os.path.isdir(d):
        os.makedirs(d, 0o700)
    path = os.path.join(d, DEEP_FILE)
    _write_private(path, {"format": 1, "hosts": entries})
    return path


def load_deep(cfg):
    """-> {minion: {"comp", "time", "row"}} of the saved deep searches"""
    for d in results_dirs(cfg):
        path = os.path.join(d, DEEP_FILE)
        if os.path.isfile(path):
            try:
                with open(path) as fh:
                    return (json.load(fh) or {}).get("hosts") or {}
            except (OSError, IOError, ValueError):
                return {}
    return {}


def save_data(cfg, component, target, rows, cve_results, saved=None, keep_prev=False):
    """Write a result; it stays until the next scan of the same component and
    target replaces it. -> path"""
    return write_data(cfg, prepare_data(component, target, rows, cve_results, saved, keep_prev))


def prepare_data(component, target, rows, cve_results, saved=None, keep_prev=False):
    """First half of save_data, fast (tens of ms for hundreds of hosts): a
    copy of the result that later changes of the program do not touch -
    write_data() can then write it in a thread (json.dump of tens of MB
    takes seconds)."""
    log.info("saving %s / %s: %d hosts, memory %s", component, target, len(rows), mem_text())
    with activity("saving the result %s / %s" % (component, target)):
        cve, texts = _pack_cve(cve_results)
    rows = dict((m, dict(r) if isinstance(r, dict) else r) for m, r in (rows or {}).items())
    return {"format": 2, "component": component, "target": target, "saved": saved or time.time(),
            "rows": rows, "cve": cve, "cve_texts": texts, "_keep_prev": keep_prev}


def write_data(cfg, data):
    """Second half of save_data: write what prepare_data() made. -> path"""
    data = dict(data)
    keep_prev = data.pop("_keep_prev", False)
    component, target = data["component"], data["target"]
    name = _result_name(component, target)
    err = None
    for d in results_dirs(cfg):
        path = os.path.join(d, name)
        try:
            if not os.path.isdir(d):
                os.makedirs(d, 0o700)
            try:
                os.chmod(d, 0o700)          # only the owner may list the results
            except OSError:
                pass
            _write_private(path, data, keep_prev)
        except (OSError, IOError) as e:
            err = err or e
            continue
        # an older file name of the same result would otherwise shadow nothing,
        # but keeps the stale copy around: drop it (same component + target)
        old = os.path.join(d, _legacy_result_name(component, target))
        if old != path and os.path.isfile(old):
            try:
                os.remove(old)
            except OSError:
                pass
        return path
    raise err


def save_results(cfg, run, cve_results):
    # a new full scan: the one it replaces is kept as .prev (key L loads it);
    # not for the rescan of one host - it would push out the last full scan
    return save_data(cfg, run.component, run.target, run.snapshot(), cve_results,
                     keep_prev=not getattr(run, "rescan", None))


def result_info(cfg, component, target, prev=False):
    """Saved result without reading it: -> {"path", "size", "mtime"} or None.
    (A full scan of many hosts is tens of MB - reading it only to see
    whether it exists doubled the start time.) prev: the one before it."""
    path = _result_path(cfg, component, target) + (PREV if prev else "")
    try:
        st = os.stat(path)
    except OSError:
        return None
    return {"path": path, "size": st.st_size, "mtime": st.st_mtime}


def load_results(cfg, component, target, prev=False):
    """The saved result (prev: the one before the last scan) or None."""
    path = _result_path(cfg, component, target) + (PREV if prev else "")
    if not os.path.isfile(path):
        return None
    t0 = time.time()
    ps_data.share_reset()
    with open(path) as fh:
        # equal packages and CVE values of the hosts kept once, already while
        # reading (memory: hundreds of MB with hundreds of hosts)
        data = json.load(fh, object_hook=ps_data.share_hook)
    _unpack_cve(data.get("cve"), data.pop("cve_texts", None))
    for r in (data.get("rows") or {}).values():     # saved before os_name(): RHEL 7 without version
        if isinstance(r, dict) and r.get("os"):
            r["os"] = os_name(r["os"], r.get("os_version_id"))
    log.info("loaded %s: %d hosts, %.1f MB in %.1f s, memory %s", os.path.basename(path),
             len(data.get("rows") or {}), os.path.getsize(path) / 1048576.0, time.time() - t0, mem_text())
    return data
