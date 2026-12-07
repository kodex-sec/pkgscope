"""Log file of pkgscope: what runs (scans, CVE checks, OSV/NVD requests) and
how much memory the process uses.

The process can end without a trace (e.g. killed by the kernel when memory
runs out); the log then shows what it was doing. Every line is written at
once. A watchdog thread logs the memory whenever it grew noticeably, together
with the work in progress (activity()).

Default file: log/pkgscope.log in the program directory (fallback
~/.cache/pkgscope/log), setting 'log_dir'. Rotated at 5 MB, 3 old files kept.
"""

import logging
import logging.handlers
import os
import threading
import time

import ps_config

log = logging.getLogger("pkgscope")
log.addHandler(logging.NullHandler())   # nothing is written before setup()

_path = None
_active = {}                # thread id -> text: work in progress
_active_lock = threading.Lock()


def log_path(cfg):
    """Directory of the log: log_dir, else log/ in the program directory,
    else (not writable) ~/.cache/pkgscope/log."""
    if cfg.get("log_dir"):
        return os.path.expanduser(cfg["log_dir"])
    d = os.path.join(ps_config.REPO, "log")
    return d if ps_config._writable(d) else os.path.join(ps_config.HOME_CACHE, "log")


def setup(cfg, version=""):
    """Open the log file and start the memory watchdog. -> path or None."""
    global _path
    d = log_path(cfg)
    try:
        if not os.path.isdir(d):
            os.makedirs(d, 0o700)               # owner only, like results and cache
        p = os.path.join(d, "pkgscope.log")
        h = logging.handlers.RotatingFileHandler(p, maxBytes=5 * 1024 * 1024, backupCount=3)
        os.chmod(p, 0o600)
    except (OSError, IOError):
        return None
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-5s [%(threadName)s] %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.DEBUG if cfg.get("log_debug") else logging.INFO)
    _path = p
    log.info("---- pkgscope %s started (pid %d), memory %s, total RAM %s, backend %s",
             version, os.getpid(), mem_text(), total_ram_text(), cfg.get("backend"))
    t = threading.Thread(target=_watchdog, name="memwatch")
    t.daemon = True
    t.start()
    return p


def path():
    return _path


# --- Memory -------------------------------------------------------------------

def rss_mb():
    """Resident memory of this process in MB (Linux: current, else: peak)."""
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except (OSError, IOError, ValueError):
        pass
    try:
        import resource
        r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return r / 1048576.0 if os.uname()[0] == "Darwin" else r / 1024.0     # bytes / kB
    except Exception:
        return 0.0


def mem_text():
    return "%.0f MB" % rss_mb()


def total_ram_text():
    try:
        with open("/proc/meminfo") as fh:
            info = dict(l.split(":", 1) for l in fh if ":" in l)
        return "%.0f MB (available %.0f MB)" % (int(info["MemTotal"].split()[0]) / 1024.0,
                                                int(info.get("MemAvailable", "0 kB").split()[0]) / 1024.0)
    except (OSError, IOError, KeyError, ValueError):
        return "?"


# --- Work in progress (shown by the watchdog) -----------------------------------

class activity(object):
    """with activity("OSV query ..."): marks what the current thread does."""

    def __init__(self, text):
        self.text = text

    def __enter__(self):
        with _active_lock:
            _active[threading.get_ident()] = (self.text, time.time())
        return self

    def __exit__(self, *exc):
        with _active_lock:
            _active.pop(threading.get_ident(), None)
        return False


def active_text(limit=8):
    now = time.time()
    with _active_lock:
        items = sorted(_active.values(), key=lambda x: x[1])
    return "; ".join("%s (%.0fs)" % (t, now - since) for t, since in items[:limit]) or "-"


def _watchdog():
    """Log the memory when it grew by 100 MB (or 25 %) since the last such
    line - with the work in progress, so the last lines before a kill show
    what used the memory."""
    last = rss_mb()
    while True:
        time.sleep(2)
        cur = rss_mb()
        if cur - last >= max(100, last * 0.25):
            log.warning("memory %.0f MB (+%.0f MB), RAM %s - in progress: %s",
                        cur, cur - last, total_ram_text(), active_text())
            last = cur
        elif cur < last * 0.7:
            last = cur                          # freed again: report the next growth
