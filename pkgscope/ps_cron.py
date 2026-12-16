"""Full scan without the console, e.g. from cron (pkgscope.py --cron).

Does what R does in the console: full scan of the target (all packages)
with the configured connection (Salt, ssh or both), CVE check, result
saved in results/ (the console and the web view load it). Hosts that do
not answer keep their last data (STALE), as in the console. Only with
--csv-dir DIR are the CVE and package lists also written there as CSV.

The console UI's own code runs without a screen (pkgscope.App, as in the web
view), so a cron scan is the same as one started with R.

    15 2 * * *  /opt/pkgscope/pkgscope/pkgscope.py --cron -t '*' >> /var/log/pkgscope-cron.log 2>&1

Exit code: 0 done (also with unreachable hosts - the output names them),
1 the scan or saving failed, 3 another cron scan is still running.
"""
import fcntl
import logging
import os
import re
import sys
import time

import ps_backend
import ps_config
import ps_web
from ps_log import log


def say(text):
    line = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)
    print(line, flush=True)
    log.info("cron: %s", text)


def csv_paths(csv_dir, target, stamp):
    tag = "" if target == "*" else "-" + re.sub(r"[^A-Za-z0-9._-]+", "_", target)[:40]
    return (os.path.join(csv_dir, "pkgscope-cves%s-%s.csv" % (tag, stamp)),
            os.path.join(csv_dir, "pkgscope-packages%s-%s.csv" % (tag, stamp)))


def run(pk, cfg, target, csv_dir=None, cve=True):
    results = ps_backend.results_dirs(cfg)[0]
    csv_dir = os.path.abspath(os.path.expanduser(csv_dir)) if csv_dir else None     # CSV only on request
    for d in (results, csv_dir):
        if d and not os.path.isdir(d):
            os.makedirs(d, 0o700)        # inventory and vulnerabilities: owner only

    # one cron scan at a time (a slow scan must not overlap the next one)
    lock = open(os.path.join(results, ".cron.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        say("another cron scan is still running - nothing done")
        return 3

    cfg["auto_cve"] = bool(cve)
    v = ps_web.make_view(pk, cfg)
    v.target.set(target)
    # the saved scan: hosts that do not answer now keep its data (STALE)
    try:
        d = ps_backend.load_results(cfg, "*", target)
    except Exception as e:
        d = None
        say("saved result not readable (%s) - unreachable hosts have no old data" % e)
    if d:
        v.loaded = d
        v.checker.load(d.get("cve") or {})

    say("full scan of '%s' started (%s)" % (target, v.backend_label()))
    try:
        return _scan(v, target, csv_dir)
    except KeyboardInterrupt:
        # Ctrl-C: stop scan and CVE check at once, do not wait for open requests
        say("stopped (Ctrl-C) - nothing saved")
        if v.run:
            v.run.cancel()
        v.checker.close()
        logging.shutdown()
        os._exit(130)


def _scan(v, target, csv_dir):
    v.start_search("*")
    run_ = v.run
    last = 0
    while True:
        v.autosave()                    # saves once the scan and its CVE check are done
        if run_.state not in ("starting", "running") and not v.checker.busy() and v.saved_run is run_:
            break
        if time.time() - last >= 300:   # a sign of life in long runs (log, cron mail)
            last = time.time()
            done, total = v.checker.progress()
            log.info("cron: %s, CVE check %d/%d hosts", v.run_summary(run_), done, total)
        time.sleep(1)

    say(v.msg or v.run_summary(run_))
    if run_.state == "error" or v.msg_err:
        return 1
    rows = run_.snapshot()
    bad = sorted(m for m, r in rows.items() if r.get("error") or r.get("stale"))
    if bad:
        say("%d of %d hosts not scanned (unreachable or failed%s): %s" % (
            len(bad), len(rows), ", their last data kept as STALE" if any(rows[m].get("stale") for m in bad) else "",
            ", ".join(bad[:30]) + (" ..." if len(bad) > 30 else "")))

    if not csv_dir:
        return 0
    # --csv-dir: every host, every severity, all packages (the console's
    # e / E without its view filters)
    v.comp.set("*")
    v.filter.set("*")
    v.target.set(target)
    v.distro = 0
    v.minsev = 0
    v.only_vuln = False
    cves, pkgs = csv_paths(csv_dir, target, time.strftime("%Y%m%d-%H%M"))
    ok = True
    for fn, path in ((v.export_csv, cves), (v.export_packages, pkgs)):
        fn(path)
        say(v.msg)
        ok = ok and not v.msg_err
    try:
        for p in (cves, pkgs):
            os.chmod(p, 0o600)
    except OSError:
        pass
    return 0 if ok else 1
