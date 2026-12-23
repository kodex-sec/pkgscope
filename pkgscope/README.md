# PkgScope - the console UI

The UI of PkgScope (curses, Python 3.6+, standard library only). It collects
every installed package of the hosts once (full scan) via Salt or ssh, lets
you search in it (e.g. `php`, `*ssl*`, `nginx`) and matches the versions per
distribution against known CVEs. For an overview see the
[main README](../README.md).

## How it works

1. **Full scan** - Enter (or the first start) scans the target once: every
   installed package of every host (rpm/dpkg, and rpm/dpkg/apk in running
   containers). The result is saved in `results/` and loaded at the next
   start, so the hosts are not scanned again.
2. **Search** - the Pkg field (key `p`) only searches in the full scan, without
   a new scan: `php` (php, php8.2-fpm, libphp ...), `php*` (starts with php),
   `*php` (contains php), `pyth?n` (one character). The table shows the
   hosts with matching packages or containers (PACKAGES: the matching
   packages), the tabs only their packages, containers and CVEs. Empty or
   `*` shows everything.
3. **Rescan** - `R`/`F5` scans the target again (full scan), `r` only the selected host.
4. **Deep search** - searches for a name itself, also in files, processes,
   systemd units and container ENV/layers (software that is not a package,
   e.g. in /opt). `F6`/`F7` ask for the name (offered: the Pkg search); the
   Pkg search stays as it is, so Pkg `openssh` and a deep search for `sshd`
   work side by side. `F6` searches only the selected host: the result
   is shown in tab 4 (files/processes), the full scan stays in the table.
   `F7` does the same on all hosts of the target. The last deep search of
   every host is saved (`results/deep-searches.json`) and shown again at the
   next start, until a new full scan (`R`) or rescan (`r`) of the host
   returns - then it is removed (a host that does not respond keeps it).
   `X` deletes them without a new scan (all hosts, or `h`: the selected one).
   Software found this way is not covered by the CVE check.
5. **Export** - `E` writes the package list (as in tabs 2 and 3), `e` the CVEs.

```
 PkgScope   Pkg: python3            Target: *            CVE Filter:
 Salt done: 38/40 hosts in 2:41  |  CVE check 38/38 done  |  Distro: All
 TARGET  OS                   STATUS  CONTAINERS    VERSIONS                     CVEs  (C/H/M/L)
 web01   Rocky Linux 9.4      FOUND   -             3.9.18, 3.11.7                12  H9 M3
 web02   Debian GNU/Linux 12  FOUND   -             3.11.2                         4  H1 M3
 app01   Ubuntu 22.04.4 LTS   FOUND   3 +1 stopped  3.10.12, 3.12.8 [container]    7  C1 H2 M4
── 1 CVEs ─ 2 Host packages ─ 3 Findings ─ 4 Notes ──────────────────────────────
 SEVERITY  CVSS  CVE              FIXED IN                SCOPE / PACKAGE   SUMMARY
 HIGH       8.1  CVE-2025-13837   3.12.13-2.el10_2        rpm:python3       Important: ...
```

The host table shows per host: OS, STATUS, FOUND IN (only after a
search, see below), CONTAINERS (running
containers, `+n stopped` for stopped ones that are listed but not read,
`-` none), PACKAGES (number of packages, with a Pkg search the matching
versions) and the CVEs by severity.

FOUND IN says where the Pkg search and the deep search found their
name: `pkg` packages, `ctr` containers, `file` programs, libraries and
directories, `proc` processes and their ports, `unit` systemd units,
`img` ENV and files of containers and images. A deep search that the Pkg
search does not cover shows with its name (`sshd: proc unit`, or
`pkg | sshd: proc unit` next to a Pkg search); `not found`, `hints only`
and `searching ...` as its result. The web view shows the same column.

STATUS is the state of the scan (`FOUND`, `ERROR`, `STALE` ...). With a
Pkg search it answers whether the searched name is on the host: `FOUND`
when its packages or the deep search (F6/F7) found it, otherwise the
result of the deep search (`HINTS_ONLY`, `NOT_FOUND`), `SEARCHING` while
it runs. A Pkg search lists only the hosts with a find: `NOT_FOUND` and
`HINTS_ONLY` hosts (weak hints only, such as the name in a command line)
are hidden and counted in the status line. Empty the Pkg field to list
all hosts. A deep search also counts for Pkg searches that cover its
name: the one for `ghostscript` for `ghostscrip*`, `ghostscrip` and
`*script` too.

## Requirements

- Salt master with the `salt` CLI. pkgscope must run with Salt permissions,
  usually as root.
- `pkgscope-check.sh` in the Salt file server at
  `salt://pkgscope/pkgscope-check.sh`
  (`cp -r salt/pkgscope /srv/salt/`). Copy it there again after every
  update: ssh and local runs send the script next to pkgscope, Salt runs
  the copy in the file server. After a scan pkgscope compares the version
  each host ran with the one next to it and names hosts with an older one
  (message line in red, Notes tab, `i`, cron output).
- Python 3.6 or newer, standard library only. The system Python
  (RHEL/Rocky 8: 3.6) or Salt's Python (`/opt/saltstack/salt/bin/python3`)
  is enough.
- For CVE matching, HTTPS access to `api.osv.dev` and optionally
  `services.nvd.nist.gov`, directly or via a proxy.

## Running

```bash
cd pkgscope/pkgscope
./pkgscope.py                          # interactive (loads the saved full scan)
./pkgscope.py python3                  # full scan of '*' (or the saved one), search python3
./pkgscope.py 'php*' -t 'pod*'         # search php* on the pod* hosts
./pkgscope.py --rescan                 # new full scan even if one is saved
./pkgscope.py php -t 'G@os_family:RedHat' --batch 20
./pkgscope.py openssl --check-args='--no-exec'
./pkgscope.py '*' -t 'L@web01,web02'   # all installed packages on two minions
./pkgscope.py --web '*:8765'           # web view in the browser, from other machines (https)
./pkgscope.py --web 8765               # web view, this host only (http://127.0.0.1:8765/)
./pkgscope.py --cron -t '*'            # full scan + CVE check, without the UI (cron)
./pkgscope.py --demo                   # try it: anonymized scan of three hosts, nothing is scanned
```

Values for `--check-args` that start with `-` need the `=` form
(`--check-args='--deep'`), otherwise they are read as a pkgscope option.

### Without the UI: cron (`--cron`)

```bash
./pkgscope.py --cron                       # target '*' (or default_target)
./pkgscope.py --cron -t 'web*'             # the web* hosts only
```

Does what `R` does in the console, without a screen: full scan of the
target (all packages) with the configured connection - Salt, ssh or both
(see "Salt and ssh together") - then the CVE check, and saves the result in
`results/`. The console (at its next start or with `l`) and the web view
show it. Hosts that do not answer keep their last data (STALE), as in the
console.

No CSV files are written. With `--csv-dir DIR` the CVE and package lists
are also written there, as `e` and `E` in the console but for every host,
every severity and all packages (`pkgscope-cves-YYYYMMDD-HHMM.csv`,
`pkgscope-packages-YYYYMMDD-HHMM.csv`, readable by the owner only; old
files are not deleted).

The output is a few lines with the time (for the cron mail or a log file):

```
2026-12-16 02:15:00  full scan of '*' started (Salt, then SSH)
2026-12-16 02:21:40  Salt 58 + SSH 3 done: 61/61 hosts in 6:40 - result saved: ~/pkgscope/results/...
2026-12-16 02:21:40  CVE check of 61 hosts: 4 checked, 57 unchanged (result taken over) - 812 different CVEs, 9876 findings on the hosts (120 critical, 2400 high, ...)
```

A CVE on several hosts is one CVE but several findings; "INCOMPLETE" there
means queries failed and CVEs may be missing.

Exit code 0 = done (also when hosts were unreachable - the output names
them), 1 = the scan or saving failed, 3 = another cron scan is still
running (nothing is done; a slow scan never overlaps the next one).
`--no-cve` skips the CVE check.

Crontab of the user who runs the console (root on the Salt master,
because of `salt`), every night at 02:15:

```
15 2 * * *  /opt/pkgscope/pkgscope/pkgscope.py --cron >> /var/log/pkgscope-cron.log 2>&1
```

### Web view (`--web`)

```bash
./pkgscope.py --web 8765                  # this host only: http://127.0.0.1:8765/
./pkgscope.py --web 8765 -t 'web*'        # the saved full scan of web*
./pkgscope.py --web '*:8765'              # from other machines: https://<host name>:8765/
```

Shows the saved full scan of the target in the browser: the host table
with Pkg, Target and CVE filter, severity, distribution, sort order and
"vulnerable only", the five detail tabs, CVE and package details (click)
and both CSV exports. The filters, STATUS and the tab contents come from
the console UI's own code, so both show the same.

It is read only: no scan, no deep search, no CVE check, nothing is saved.
Scans keep running in the console; the page loads a newer result file and
new deep search results by itself (checked on every request, the page asks
every minute). CVE data is shown as saved - the console renews it when it
loads the result.

**Access.** The start prints the address(es) with a token
(`/?token=...`); the browser then keeps the token in a cookie for 30 days.
A new token is made at every start; a fixed one for bookmarks can be set
with the config key `web_token`. The filters are kept in the address, so a
view can be bookmarked or sent to someone who has the token.

**From other machines.** Without an address the server listens on
`127.0.0.1` only. `*:PORT` listens on all interfaces (or give one address
or host name, `pkgscope.example.com:8765`); the start then prints the
address with the host name (FQDN) and the IP. The port has to be open in
the firewall of the host where pkgscope runs, not on the machines with the
browser (`firewall-cmd --add-port=8765/tcp --permanent`, `ufw allow
8765/tcp`).

From other machines it always runs over https - the token and the results
(your hosts' packages and vulnerabilities) never go over the network in
clear text. At the first start PkgScope creates a self-signed certificate
for the host name and its IP addresses with the `openssl` command
(`~/.config/pkgscope/web-cert.pem` and `web-key.pem`, readable by the owner
only) and uses it from then on; it is made again only when it expires
(after 825 days) - delete both files to make a new one, e.g. after the
host name changed. The start prints its SHA-256 fingerprint: the browser
warns once about the unknown certificate, compare the fingerprint and
accept it.

Without the browser warning: a certificate of your internal CA for the host
name, given with `--web-cert FILE` (PEM, with the key in it or in
`--web-key FILE`) or once in `~/.config/pkgscope/config.json`:

```json
{"web_cert": "/etc/pki/tls/certs/saltmaster.pem", "web_key": "/etc/pki/tls/private/saltmaster.key"}
```

`--web 8765` (this host only) stays plain http, with no certificate; from
another machine it can then be reached through an ssh tunnel
(`ssh -L 8765:127.0.0.1:8765 saltmaster`, then open the printed URL on your
workstation).

Pkg, Target and CVE search when Enter is pressed (a field with text not
searched yet is marked, Esc puts the shown search back); the selections
apply at once. "Reset" (or `*`) empties all three. Keys in the page:
up/down host, left/right or 1-5 tab, `/` Pkg field, `*` reset.

### The full scan (`*`)

The full scan collects **every installed distribution package**: rpm/dpkg
on the host and rpm/dpkg/apk in running containers. It is the basis of the
search. Quote patterns in the shell (`'*'`, `'php*'`).

- Files, processes, systemd units, images and stopped containers are
  skipped in this mode, because only packages have a version that can be
  matched reliably.
- CVE matching uses OSV only (no NVD). The package versions are queried in
  batches (`/v1/querybatch`, up to 1000 queries per request), and the
  answers are cached, so hosts with the same packages cost almost nothing.
- The table shows the number of packages instead of versions. The CVE tab
  shows one row per affected package and installed version, with the
  number of CVEs, the highest severity, the update that fixes all of them
  and the CVE IDs (several subpackages of one source, e.g. the kernel, as
  `kernel (+4)`). For packages in containers the package cell names the
  container (`curl [nginx-1]`) and an extra IMAGE column shows its image
  (only when containers are affected; long registry names are shortened
  at the front, the CVE detail shows the full name). Enter expands the
  row into the single CVEs. The
  containers/images tab lists every container of the host with its image
  (with component `*`: number of packages and CVEs; with a single
  component: what matched - name/image, ENV, files, package), the
  matching images and container definitions (compose files, Quadlets), and
  below one section per container (image, container OS) with its packages.
  Software that an image builds from source is in no package database
  (the official `php`, `node`, `python` images and the app images based on
  them: PHP in `/usr/local/bin`); the full scan finds it by the image's
  `*_VERSION` variable (check script 1.6.0+): the Pkg search `php` lists
  the container (`container app (php 8.2.27)`), the tab shows a column
  SOFTWARE (ENV). Its CVEs are checked by the deep search (`F6`, NVD).
  Kubernetes pods (containerd, CRI-O, K3s; check script 1.7.0+, on K3s
  1.7.1+) are in
  the same tab, as `k8s:<namespace>/<pod>/<container>`: the check script
  reads their packages on the node (scan the nodes as hosts, as root).
  The Pkg search also finds them by namespace or pod name, and by the
  software their image declares in its labels (`logstash`, `kibana`,
  `elasticsearch` with the version).
  The host packages tab lists only the packages of the host OS. Both list
  the packages with their number of CVEs, highest severity and the version
  that fixes all of them ("update to"). Containers with the same image and
  identical packages are shown once; the others refer to it.
- **Several kernels installed:** every installed version gets its own row
  and its own CVE count. The running kernel (`uname -r`, sent by check
  script 1.3.0 and later - rescan older results) is marked `(running)`;
  kernels that are not running are dimmed and marked `(not running)`: their
  CVEs only matter after a reboot into them, removing old kernels clears
  them. The CVE tab says how many CVEs only affect such kernels.
- **Hidden data:** the status line names hosts hidden by `v` and `d`
  (`hidden: 2 by v (vulnerable only)`), the CVE tab the number of CVEs below
  the severity setting.
- A host with a few thousand packages returns roughly 0.5 MB via Salt. Salt
  trims returns above `max_event_size` on the master (default 1 MB); the
  host then shows the error "result larger than Salt's max_event_size".
  The check script 1.5.0 and later compresses results above 400 KB (about
  6-7 times smaller), so this should only happen with an older copy of the
  script in the Salt file server - update it. For hosts that are still too
  large, raise the limit in `/etc/salt/master`, e.g.
  `max_event_size: 4194304`, and restart the master.
- **Log:** `log/pkgscope.log` in the program directory (setting "Log file";
  rotated at 5 MB). It records every scanned host (status, size of the
  result), the loading of saved results (size, duration), every CVE check
  (number of queries, matches, duration) and the
  memory of the process; when the memory grows by 100 MB or more it also
  names the work in progress. If pkgscope ends without a message ("Killed":
  the kernel stopped it because memory ran out), the last lines show what
  it was doing. "Log every OSV/NVD request" adds each request.

### Selecting hosts

`F3` (or `T`) opens a list of all hosts (Salt: `salt --preview-target '*'`, ssh: the hosts file).
Type to filter, Space toggles a host, Ctrl-A selects or deselects all
visible ones, Enter applies the selection as target, e.g.
`L@web01,web02` (all hosts selected = `*`). The list preselects the
hosts of the current target.

### Without a Salt master

At the first start PkgScope uses Salt if the `salt` command is available;
otherwise it asks how to run the checks:

```
No Salt master found: 'salt' is not available.

How should the checks run? (saved - later changed in the settings, key S)
  1) ssh   - run on 3 hosts from /opt/pkgscope/hosts.csv (web01, web02, db01)
  2) local - this host only (admin01)
  3) fake  - fake-salt: Salt code path with this host as minion (test)
  q) quit
Choice [1]:
```

The choice is saved in `~/.config/pkgscope/config.json` and used at every
later start; it is changed on the settings page (`S`, "Connection").
`--backend ssh|local|fake` sets it for one run only.

**SSH:** pkgscope copies `pkgscope-check.sh` to each host via ssh, runs it
there as root and removes it again (10 hosts in parallel, `ssh_parallel`).
The hosts come from a CSV file; pkgscope uses the first one it finds:
`--hosts FILE` or `ssh_hosts_file` in the config, `hosts.csv` in the
current directory, next to `pkgscope.py`, in `~/.config/pkgscope/`, in the
repository root. `hosts.csv` is ignored by git everywhere in the
repository; see `hosts.csv.example`. If none is found, the start menu
lists the searched paths.

```
host
web01.example.com
web02.example.com
db01.example.com
```

Optional columns `user` and `port` (header `host,user,port`, separator `,`
or `;`). Requirements on the target hosts:

- ssh login without a password prompt (key or agent): pkgscope runs ssh
  with `BatchMode=yes`. The host key must already be known
  (`ssh-keyscan host >> ~/.ssh/known_hosts` or one manual login).
- root: either log in as root (`user` column) or the user needs sudo
  without a password (`sudo -n`).
- bash; CVE matching still runs on the machine where pkgscope runs.

Targets with ssh: `*`, globs such as `web*` and lists `L@host1,host2` (also
from the minion picker `T`). Grain targets such as `G@os_family:Debian`
need Salt.

### Salt and ssh together

Some hosts have a Salt minion, others can only be reached by ssh. With the
connection `salt` and a hosts file (found as above), every full scan,
rescan (`r`) and deep search (`F6`/`F7`) runs in two steps:

1. At once and at the same time: Salt for the minions of the target, and
   ssh for the hosts of the hosts file without a minion - they show up as
   soon as they are done, without waiting for the last minion.
2. After Salt: ssh for the minions that did not answer (their ssh result
   keeps the minion name; if ssh fails too, the error names both).

A machine that is a minion and in the hosts file is scanned once - by
Salt, by ssh only when Salt did not reach it. Hosts and minions are the
same machine when their names are equal (case-insensitive) or their short
names are (`db01` / `db01.example.com`). The host table shows all hosts
together; the notes (tab 5) of a host scanned by ssh say so, the info
(`i`) shows the connection as `salt+ssh`. The status line names what runs
now (`Salt + SSH running`, then `Salt running` ...) and at the end how many
hosts each scanned (`Salt 12 + SSH 3 done`).

Globs and `L@` lists select the hosts of both; a grain target
(`G@os_family:Debian`) only selects minions, the hosts without a minion
are then skipped (the status line says so).

Switch it off on the settings page (`S`, "salt: then ssh for the hosts of
the hosts file Salt does not reach") or with `"salt_with_ssh": false`. The
connection `fake` never adds ssh (its demo data stays without real hosts).

### Unit tests

The data logic (`ps_data.py`: counting per package version, CVE tab rows,
running kernel, containers), the CVE check and the web view have tests with
made-up data:

```bash
python3 -m unittest discover -s test      # from the repository root
```

### Testing without Salt

```bash
sudo ./pkgscope.py python3 --backend local
```

`local` runs `../salt/pkgscope/pkgscope-check.sh` directly on this
host. The UI and CVE matching are identical to Salt operation.

### Testing with fake-salt

`test/fake-salt` replaces the `salt` CLI. pkgscope then runs through the
Salt backend, with the minion preview, live results per minion and
detection of minions that do not respond, but without a Salt master. The
check script runs once locally, and every fake minion returns that result.

From the repository root:

```bash
sudo ./pkgscope/pkgscope.py python3 --salt-cmd "$PWD/test/fake-salt"

# several minions, db01 does not respond, target web*
sudo env FAKE_SALT_MINIONS=web01,web02,db01 FAKE_SALT_SILENT=db01 \
    ./pkgscope/pkgscope.py python3 --salt-cmd "$PWD/test/fake-salt" -t 'web*'
```

| Variable | Meaning |
|---|---|
| `FAKE_SALT_MINIONS` | minion IDs, comma-separated (default: short host name) |
| `FAKE_SALT_DELAY` | seconds between two returns (default: 0.5) |
| `FAKE_SALT_SILENT` | minion IDs that never respond |

Glob targets (`*`, `web*`) and list targets (`L@web01,web02`, e.g. from the
minion picker) are evaluated. Other compound targets such as
`G@os_family:Debian` match all fake minions, because there are no grains.
Instead of `--salt-cmd` you can also set `"salt_cmd": ["/path/to/test/fake-salt"]`
in the configuration.

## Progress

While a search runs, a highlighted line above the key list shows what is
being done right now, and disappears when the search is finished. Over ssh
and locally that is each host with its current step, e.g.
`Scanning   web01: host packages · db01: container podman:nginx-1 +3`
(`connecting`, `host packages`, `containers`, each container, `writing
result`; the check script reports its steps with `--progress`). Salt only
returns a host's result at the end, so there the line lists the hosts
without a result yet (`Waiting for result   web02 · db01`).

The UI says "host" for both backends; with Salt a host is a minion.

## Keys

| Key | Function |
|---|---|
| `K` | exploited CVEs: every CVE of all hosts that is in the CISA KEV catalog (exploited in the wild), with the date it was added, hosts and packages - the CVE list (`F4`) filtered to `kev` |
| `p` `t` `f` | enter Pkg / target / CVE filter (`F2` also enters Pkg). All three start with `*` (= everything); the first character typed replaces it; a field left empty shows `*` again. All three search the same way: without `*`/`?` a word of the name starts with the text (`len` finds `lenovo01`, `ovo` does not); with `*`/`?` a pattern from the start of the name, more may follow (`*ovo` and `*ov` find `lenovo01`). Pkg: a name (`php` also finds `php8.2-fpm`, `libphp`), a pattern (`php*`, `*php`, `pyth?n` = one character), several separated by comma or space (`httpd,apache2` - one of them is enough, for a package named differently on different distributions) or `*` alone for all packages; the deep search (`F6`/`F7`) asks for its own name, one at a time. Target: globs (`pod*`, `web?1`), several separated by comma or space (`web*,db01`), `L@a,b`; with Salt also compound targets |
| `f` CVE filter | shows only the hosts with a CVE whose ID or advisory ID matches the text - e.g. `CVE-2026-1234`, `2026-1234`, `RHSA-2026:`, `DSA-5` - and everywhere only these CVEs: the CVE counts in the host table and all tabs below (at any severity; in the packages tab `v` hides the unaffected packages). With a Pkg search only its CVEs count. Patterns: `CVE-2026-*`, `CVE-2026-1185?`; several terms separated by comma (one of them is enough); `*` or empty = no filter. No new scan. The status line shows `CVE filter 'x': n of m hosts` |
| `F4` CVE list | all CVEs of the shown result at any severity, with severity, CVSS, number of hosts, package and summary. Typing filters (ID, package, text), Space selects (several), Ctrl-A selects or clears all shown, Ctrl-N clears the whole selection; Enter applies the selection as CVE filter - with nothing selected it removes the CVE filter. A full CVE ID that is in no result: Enter looks it up at OSV - whether it is known and which Debian, Ubuntu or Alpine packages it names (fixed in / no fix yet). Red Hat, Rocky, Alma and SUSE publish advisories that cannot be looked up by CVE ID |
| `F3` / `T` | select hosts from a list, applied as `L@…` target (nothing or everything selected: target `*`) |
| arrows, PgUp/PgDn | select host or CVE |
| Tab / Shift-Tab | next / previous field: component → target → filter → host table → detail tabs 1–5 → component |
| `1`–`5`, ← → | tabs: CVEs, host packages, containers/images (with their packages), files/processes (deep search, F6/F7), notes (`1`–`5` also moves the focus into the tab) |
| Enter / Space | CVE tab: expand/collapse a package row into its CVEs; Enter on a CVE: detail view (fix version, advisory, CVSS, description, links); Enter on a package in tabs 2 and 3: package info (manager, version, source package, container/image/OS, update to, its CVEs) from the scan |
| `/` `n` `N` | in the details (all tabs; `/` also from the host table): search, next/previous match; empty search repeats the last one; CVE IDs of collapsed rows are found too |
| `gg` / `G` | first / last row, in the host table and in the details |
| `*` | reset the search: Pkg, Target and CVE filter show everything again (Target: the target of the shown scan, nothing is scanned); in an input field Ctrl-U empties it |
| `d` | filter by distribution: All, RHEL/Rocky/Alma, Debian, Ubuntu, SUSE, Other |
| `D` | distribution overview: hosts, vulnerable hosts, CVEs, queried ecosystems |
| `s` | minimum severity (default: high and critical, config `min_severity`). The severity is derived from the CVSS score (default) or is the rating of the distribution's security team - setting "Severity from" (`severity_source`); the CVE detail shows both |
| `v` | vulnerable only: hides hosts without CVEs and, in the host packages and containers tabs, unaffected packages (default: off - all hosts and packages are shown; config `only_vulnerable`) |
| `o` | sort order of the host table, in the order of its columns (target name, OS, containers - most running first, number of packages - most first, CVEs); with the focus in the CVE tab its order: CVSS (highest first, default), package name, number of CVEs, severity |
| `c` / `C` | restart CVE matching / with an emptied cache - both ask first (`y` or Enter: yes, `n` or Esc: no), since checking many hosts can take minutes |
| `e` | export the CVEs of the shown hosts as CSV (one line per host and CVE; `severity` as shown, `cvss` and, in the last column, `distro_severity`, the distribution's own rating) |
| `E` | export the packages of the shown hosts as CSV, as in tabs 2 and 3 (search, filter and `v` apply): host, os, scope, container, image, manager, package, version, source package, CVEs, top severity, update to |
| Enter (in Pkg/target/CVE filter) | Pkg: search in the full scan of the target (no new scan); target: filters the shown hosts (`len` or `*ovo` finds `lenovo01`; `L@` lists match exact names) and only loads the saved full scan of the target, or scans it once, if the shown scan does not contain it (e.g. it was a scan of `web*` only); CVE filter: applies it. Typing alone does not search - the status line says so, Esc undoes it |
| `F6` | deep search on the selected host only (files, processes, systemd units, container ENV/layers): asks for the name - offered is the one of tab 4 or the Pkg search, typing replaces it; the Pkg search stays. Shown in tab 4, the full scan stays |
| `F7` | the same on all hosts of the target - shown in tab 4 of every host, the full scan stays; the last deep search of each host is saved |
| `X` | delete deep search results without a new scan: of all hosts (`y`/Enter) or only of the selected host (`h`); the full scan stays |
| `R` / `F5` | new full scan of the target (replaces the saved result) |
| `S` | settings page, saved in `~/.config/pkgscope/config.json` - **Connection**: salt, ssh, local or fake, hosts file, Salt command, check script in the Salt file server, ssh command with options (chosen at the first start, changed here); **Containers**: check containers, look into them (exec), rootless containers of the users; **Deep search**: call found programs with `--version`, processes to skip when only their arguments match (patterns; default: Salt commands and the jobs they run - `ps aux | grep php` sent by Salt is no finding; changed lists need check script 1.7.2), search image layers, file search on/off, whole file system, which directories (defaults can be switched off, own paths added), network file systems (NFS, CIFS, sshfs) on/off; **Limits**: timeout per host, per command, of the file search, ssh hosts in parallel, Salt batch size; **Display**: severity, vulnerable only, sort order, sort order of the CVE tab, target at start, how long messages stay above the key list (default 5 s) - applied at once; **CVE check**: automatically after a scan on/off; **CVE sources**: OSV on/off, OSV API URL, NVD on/off, NVD API URL, NVD API key, proxy, timeout per query, cache hours (from the next start; the URLs are the only internet addresses pkgscope contacts); **Storage**: scan results and CVE cache directories. Options given on the command line (`--backend`, `--no-cve` ...) apply to that run only and are not saved from this page. Space/Enter changes a line, `s` saves, `r` resets everything to the defaults |
| `l` | load the saved result for component and target |
| `L` | load the full scan before it: `R` keeps the result it replaces as `.prev` - a scan that went wrong (Salt master overloaded, many hosts failed) does not lose the last good one. A CVE check of it saves it as the current result |
| `r` | rescan only the selected host; the other hosts keep their results, the result file is updated |
| `Esc` / `x` | cancel the running scan or rescan: the scan processes and everything they started are stopped, hosts already finished keep their results (a cancelled rescan keeps the previous result). Without a running scan, `Esc` leaves an input field or returns to the host table |
| `i` | info: Salt command, stderr, configuration |
| `?` | help |
| `q` | quit |

Results are saved after every complete scan (and after `r`) in `results/`
in the program directory, one file per component and target (e.g.
`results/ALL-PACKAGES___~df58248c.json`; targets with `*`, `?`, `,` get a
short hash so that `pod*` and `pod?` never share a file). They are never
deleted automatically; the next scan of the same component and target
replaces the file and keeps the one before as `<file>.prev` (one step back,
key `L`; not for the rescan `r` of a single host). Files are written to a
temp file, synced to disk and renamed, so a crash or power loss leaves the
old or the new file, never half of one. At start and with Enter, pkgscope loads such a result
instead of scanning again - `R` or `F5` (or `--rescan` on the command line)
starts a new scan. Another directory can be set with `results_dir` in the
configuration; if the program directory is not writable,
`~/.cache/pkgscope/results/` is used (results of older versions are read
from there as well). `results/` and `cache/` are in `.gitignore`.

The files hold the software inventory of the hosts, so they are written
readable by the owner only (files 0600, directory 0700); the same applies to
`~/.config/pkgscope/config.json` (NVD API key, proxy). CVE descriptions are
stored once per distinct text, not with every host.

### Reliability

- **Unreachable hosts keep their data.** If a host fails in a scan (ssh
  error, timeout, no Salt return), its last good packages and CVEs stay,
  marked `STALE` with the error and the date of the data; `r` tries again.
- **Incomplete CVE checks are never shown as clean.** If OSV/NVD queries
  fail (network, proxy, rate limit), the host shows `incomplete` (or the
  found CVEs with `+?`) instead of `none`, the CVE tab says so, and the
  check is repeated at the next load or with `c`.
- **Old CVE data is refreshed on load.** CVE results older than
  `cache_ttl_hours` (24 h) are matched again when a result is loaded - the
  packages stay, no host is scanned - and saved.
- A scan never hangs on an internal error: it ends with state `error` and
  the message. Over ssh the temporary copy of the check script is removed
  on every exit, also after a timeout or a cancel.

## How CVE matching works

| What | Source | Compared |
|---|---|---|
| Distribution packages on the host (rpm/dpkg) | [OSV.dev](https://osv.dev) | full package version incl. release, e.g. `3.12.5-1.el10`, using rpm or dpkg rules |
| Distribution packages in containers (rpm/dpkg/apk) | OSV.dev, ecosystem from the container's `/etc/os-release` | as above |
| Upstream versions without a package (image `python:3.12`, `/usr/local`) | NVD via CPE | upstream version, e.g. `3.11.4` |

Because the full package version is compared, **backported fixes** are
correctly treated as fixed. "Fixed in" shows the package version named in
the advisory.

Ecosystems queried per distribution (configurable):

| Distribution | OSV ecosystems |
|---|---|
| RHEL 8/9 | `Red Hat:enterprise_linux:<major>::baseos/appstream/crb` |
| RHEL 10 | `Red Hat:enterprise_linux:10.0` … `10.<minor>` |
| Rocky / Alma | `Rocky Linux:<major>` or `AlmaLinux:<major>`, **plus** Red Hat (the Rocky data in OSV has gaps, the packages have the same versions as RHEL) |
| Debian | `Debian:<major>` (source packages) |
| Ubuntu | `Ubuntu:<version>:LTS` or `Ubuntu:<version>` (source packages) |
| SLES | `SUSE:Linux Enterprise Server …` plus modules (Basesystem, Web and Scripting, Python 3, …) |
| openSUSE | `openSUSE:Leap <version>`, `openSUSE:Tumbleweed` |
| Alpine | `Alpine:v<major>.<minor>` |
| Wolfi / Chainguard images | `Wolfi`, Chainguard also `Chainguard` (rolling: no version) |
| Azure Linux 3 / CBL-Mariner 2 | `Azure Linux:<major>` |

Not covered by OSV (packages are listed, CVEs not checked - the Notes tab
says so): Fedora, Amazon Linux, Photon OS, and derivatives with a version
of their own (Linux Mint, Kali): `ID_LIKE` would turn them into a release
of Ubuntu, Debian or RHEL that does not exist, and OSV answers that with
no CVEs at all. Derivatives with the parent's version (Pop!_OS 22.04,
Raspbian 12, EuroLinux 9) are checked as the parent. Oracle Linux is checked
against the RHEL data (same package versions; its own UEK kernel is
missing). Arch, Gentoo, NixOS and other distributions without rpm, dpkg
or apk are found by the deep search only.

Both the binary and the source package name are queried, e.g. `python3`
and `python3.12`.

### Exploited CVEs (CISA KEV)

The US agency CISA keeps the [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog):
the CVEs that are exploited in the wild - about 1,850 at the end of 2026,
a small share of all CVEs and the ones to patch first. PkgScope loads it in the background (one file of
about 1.5 MB from cisa.gov, once per cache time; nothing is sent, and
without internet an older copy is used) and marks these CVEs:

- host table: `KEV2` in the CVE column - two of the CVEs are exploited;
- CVE tab: a column `KEV` per package (exploited CVEs first, except when
  sorted by package name) and `KEV` next to each such CVE;
- CVE details: "Exploited: YES - in the CISA KEV catalog since ...", with
  ransomware use and the action CISA requires;
- `K` (web view: "Exploited CVEs"): the overview - every exploited CVE of
  all hosts with the date CISA added it, severity, hosts and packages,
  in the CVE list (`F4`, where `kev` in its filter does the same);
  `Ctrl-A`, Enter makes them the CVE filter;
- `kev` in the CVE filter: only the exploited CVEs and their hosts;
- CSV export: column `kev_added`; `--cron` names them in its summary.

An exploited CVE is shown at any severity - "high+" does not hide an
exploited "medium" one. The info page (`i`) shows the catalog version.
Switch it off with `"use_kev": false`, or set another address (an
internal mirror) in `kev_url` - both on the settings page `S`, next to the
OSV and NVD addresses.

### What data leaves the network

Only **ecosystem, package name and version** are sent to OSV or NVD, e.g.
`Rocky Linux:10 / python3.12 / 3.12.5-1.el10`. Host names, IP addresses and
paths are not transmitted. Responses are cached for 24 h in
`cache/vuln/` in the program directory, next to `results/` (setting
`cache_dir`; if the program directory is not writable:
`~/.cache/pkgscope/vuln/`).

A new scan (`R`, `r`, `--cron`) checks only the hosts whose packages
changed: a host with the same packages as at its last check (the same
fingerprint of OS, packages in it and in its containers, and the matching
settings), checked less than 24 h ago, keeps its CVE result as it is - the
progress line counts them ("unchanged, taken over"). After 24 h it is
checked again (new CVEs); `c` checks every host again anyway. 60 hosts
without changes: 1.7 s instead of 4.5 s (mostly saving the result) - on
a slower machine the difference is larger.

After the 24 h only the batch queries (which vulnerabilities affect which
package version - a thousand packages per request) are asked again. The
full vulnerability records are kept and used again as long as OSV reports
the same modification time for them; only new or changed records are
loaded (records not used for 30 days are deleted). A daily check thus
needs a few dozen requests instead of thousands - for three hosts 6 s
instead of 3 minutes. The first check with an empty cache still loads
every record once (three hosts: about 30 s). The check waits on the
network, not on the CPU, so it works on several things at once: 4 hosts at
the same time (`cve_parallel_hosts`), the records of a host spread over 16
requests at the same time (a kernel package alone needs a few hundred), a
record that several hosts need is loaded once, each thread keeps its
connection open, answers come gzip-compressed. The CPU part (reading the
cache, matching the versions) of a full scan runs in worker processes,
2 per core by default (`cve_processes_per_core`, settings page `S`; at most
64 in all): in one Python process all threads share one core. With a
filled cache this halves the time; where the network is the limit it makes
little difference. All processes together send at most about 128 requests
at the same time. Each process needs some memory of its own (roughly
50-100 MB - with 4 cores and 2 per core about 0.5 GB). The info page (`i`)
shows how many run. In
tests OSV did not slow these requests down; an answer "too many requests"
(429) is retried after a pause and shows in the log as "HTTP 429".

## Configuration

```bash
./pkgscope.py --write-config ~/.config/pkgscope/config.json
```

Loaded in this order: `/etc/pkgscope.json`,
`~/.config/pkgscope/config.json` and `--config FILE`. Important keys:

| Key | Meaning |
|---|---|
| `backend` | `salt` (default), `ssh`, `local`, `fake` (also via `--backend`) |
| `salt_cmd` | e.g. `["sudo", "salt"]` (also via `--salt-cmd`) |
| `salt_with_ssh` | with `backend` `salt` and a hosts file: then ssh for the hosts Salt does not reach (default `true`, see "Salt and ssh together") |
| `ssh_hosts_file`, `ssh_cmd`, `ssh_parallel` | hosts CSV (also `--hosts`), ssh command with options, hosts in parallel |
| `script_src` | path of the check script in the Salt file server |
| `timeout`, `batch`, `check_args` | Salt timeout, batch size, arguments for `pkgscope-check.sh` |
| `scan_containers`, `container_exec`, `rootless`, `bin_version`, `image_layers`, `include_remote`, `cmd_timeout`, `find_timeout`, `sort`, `cve_sort` | settings page `S`: containers, deep search, limits, sort orders at start (passed to the script as `--no-containers`, `--no-exec`, `--no-rootless`, `--no-version`, `--no-layers`, `--include-remote`, `--cmd-timeout`, `--find-timeout`) |
| `file_search`, `deep_search`, `search_paths`, `search_paths_extra` | file search on the hosts (settings page `S`): on/off, whole file system, searched directories (`~/x` = x in every home directory), own paths. Passed to the script as `--no-files` / `--deep` / `--paths a:b:c` |
| `results_dir` | where scan results are kept (default: `results/` in the program directory) |
| `cache_dir` | CVE answer cache (empty = `cache/` in the program directory, fallback `~/.cache/pkgscope`) |
| `cve_parallel_hosts` | CVE check: hosts checked at the same time (default 4, 1-16) |
| `cve_processes_per_core` | CVE check of full scans: worker processes per core (default 2; at most 64 in all; settings page `S`, from the next start) |
| `cve_processes` | instead a fixed number of worker processes (1 = none, threads only; default 0 = per core) |
| `auto_cve`, `http_timeout` | CVE check automatically after a scan (default `true`), timeout per CVE query in seconds (default 30) |
| `proxy` | e.g. `http://proxy.example.local:3128` (otherwise `HTTPS_PROXY`) |
| `nvd_api_key` | [NVD API key](https://nvd.nist.gov/developers/request-an-api-key); without a key max. 5 requests per 30 s |
| `use_nvd`, `use_osv` | sources on/off |
| `use_kev`, `kev_url` | mark exploited CVEs from the CISA KEV catalog (default on), its address (settings page `S`; default the catalog on cisa.gov - e.g. an internal mirror) |
| `osv_url`, `nvd_url` | API addresses (settings page `S`), default `https://api.osv.dev/v1` and `https://services.nvd.nist.gov/rest/json/cves/2.0` - e.g. for an internal mirror |
| `min_severity` | initial severity filter: `UNKNOWN` (= all), `LOW`, `MEDIUM`, `HIGH` (default), `CRITICAL` |
| `severity_source` | where the severity (labels, colours, counts, filter) comes from: `cvss` (default; derived from the CVSS score - 9.0+ critical, 7.0+ high, 4.0+ medium - or, without a score, the distribution's rating) or `distro` (the distribution's rating, e.g. Debian urgency, Red Hat impact; without one from the score). Distributions often rate lower than the CVSS score, e.g. Debian `low` for an issue with CVSS 9.8 that is not exploitable in its build |
| `web_token` | fixed access token of the web view (`--web`); empty = a new random one at every start |
| `web_cert`, `web_key` | TLS certificate and key (PEM) of the web view, as `--web-cert` / `--web-key` (default from other machines: a self-signed one made at the first start) |
| `only_vulnerable` | start with "vulnerable only" (key `v`): hide hosts without CVEs and unaffected packages (default `false`) |
| `include_related_packages` | also check packages such as `python3-requests` |
| `ecosystems` | distribution → OSV ecosystem(s); key `rhel:10` takes precedence over `rhel` |
| `cpe` | component → `vendor:product` for the NVD (e.g. `"nginx": "f5:nginx"`) |

## Limitations

- **Coverage:** OSV only contains what the distributions publish.
  CentOS Stream and Oracle Linux are checked approximately via the Red Hat
  data.
- **NVD:** For upstream versions, the NVD mapping via CPE is coarser than
  matching against distro advisories. Without an API key it is also slow.
- **Containers:** only the packages inside running containers are checked.
  Stopped containers are listed in tab 3 with image and status but not
  checked (nothing is read from them and nothing is started; check script
  1.4.0 and later). If a running container has the same image, the hint
  says so - its CVEs apply to the stopped one as well. Images without a
  container are not checked.
- **Software outside packages** (pip venvs, `/opt`, `/usr/local` ...) is
  found by the deep search (tab 4) but not checked for CVEs.
- **No internet:** Without internet or a proxy on the master, the "Notes"
  tab shows an error message. The version overview still works.
