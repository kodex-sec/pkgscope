# PkgScope

[![Release](https://img.shields.io/github/v/release/kodex-sec/pkgscope)](https://github.com/kodex-sec/pkgscope/releases)
![Python 3.6+](https://img.shields.io/badge/python-3.6%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/github/license/kodex-sec/pkgscope)](LICENSE)

**Package inventory and CVE scanner for Linux server fleets.**

PkgScope collects every installed package of your servers - including the
packages inside running Docker and Podman containers - in one scan, keeps
the result, and lets you search it in a console UI: which hosts run
`openssl`, which ones are affected by `CVE-2026-1234`, which packages need an
update and to which version. The versions are matched against the security
advisories of each distribution, so backported fixes are taken into account.

It runs through **Salt** or plain **ssh**; nothing is installed on the
servers, and the servers need no internet access.

![PkgScope --demo: the host table with the exploited CVEs (KEV2) of each host; a search for glibc,libc6 finds the C library on Rocky and Debian, * resets it; K lists the CVEs of all hosts that are exploited in the wild, they become the CVE filter; the details of the exploited kernel CVE CVE-2026-52910; the containers of app01](docs/demo.gif)

Try it without servers: `./pkgscope/pkgscope.py --demo` (see [Quick start](#quick-start)).

## Features

- **Full scan, then search** - one scan collects all packages (rpm, dpkg,
  apk in containers) of all hosts; afterwards searching (`php`, `php*`,
  `*ssl*`, `httpd,apache2`) is instant and needs no new scan. Results are kept on disk and
  loaded at the next start.
- **CVE matching per distribution** via [OSV.dev](https://osv.dev):
  Red Hat, Rocky, Alma, Debian, Ubuntu, SUSE/openSUSE, Alpine, Wolfi/
  Chainguard, Azure Linux - with the update that fixes all CVEs of a package. Optionally
  [NVD](https://nvd.nist.gov) for software that is not a package.
- **Containers** - running Docker/Podman/nerdctl containers, rootless ones
  too, with image and container OS; images without a shell are read via
  `cp`. Stopped containers are listed (not checked, nothing is started).
- **Kubernetes** - the pods of each node (containerd, CRI-O, K3s) via
  `crictl`: their package databases are read on the node, nothing runs in
  the pods; listed as `k8s:<namespace>/<pod>/<container>`.
- **Kernels** - with several kernels installed, the running one is marked
  and CVEs that only affect kernels that are not running are dimmed.
- **CVE filter** - which hosts are affected by a CVE or advisory
  (`CVE-2026-1234`, `RHSA-2026:`, `CVE-2026-*`).
- **Exploited CVEs** - CVEs in the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  catalog (exploited in the wild) are marked `KEV`, listed first and never
  hidden by the severity filter; `K` lists them for all hosts, `kev` in
  the CVE filter shows only them.
- **Deep search** for software that is not a package: files, programs,
  processes, systemd units, container ENV and image layers.
- **Robust** - unreachable hosts keep their last data (marked `STALE`),
  failed CVE queries are shown as `incomplete` and never as clean, scans can
  be cancelled at any time (`Esc`).
- **Exports** - CSV of the packages or of the CVEs.
- **Cron** (`--cron`) - full scan and CVE check without the UI,
  e.g. every night.
- **Web view** (`--web`) - the saved results in the browser, read only:
  the same filters, tabs and exports, for colleagues without a shell.
- **Settings page** (`S`) for the connection, what is scanned, limits,
  display and CVE sources.

## Screenshots

The host table and the CVE tab of a host: the affected packages of the
host and of its containers (with image) and the update that fixes all of
their CVEs - packages with exploited CVEs (`KEV`) first, kernels that are
not running dimmed:

![PkgScope in the console: three hosts with OS, containers, number of packages and CVE counts, two exploited CVEs each (KEV2); the CVE tab of app01 lists the affected packages of the host and of its containers (with image), those with exploited CVEs first, and the update that fixes all of their CVEs - kernels that are not running dimmed](docs/screenshot1.png)

The CVEs of all hosts that are exploited in the wild (`K`, from the CISA
KEV catalog) - patch these first - with the date they were added, the
hosts and packages:

![K: the five exploited CVEs of the three hosts with the date CISA added them, severity, CVSS, the hosts (app01, db01, web01) and the package - kernel, firefox-esr, libxslt, libfreetype6, openssh](docs/screenshot7.png)

Details of a CVE (Enter on a CVE): whether it is exploited, severity and
CVSS vector, the affected packages, the fixed version, the advisories of
the distribution and its description:

![CVE details of CVE-2026-52910, critical, CVSS 9.1: exploited - in the CISA KEV catalog since 2026-12-09 with the required action; the affected kernel packages, the fixed version, advisories and the text of the security update](docs/screenshot2.png)

The packages of a host with their CVEs and the update that fixes them -
older kernels that are not running are dimmed, the running one is marked:

![Host packages tab of app01: 580 packages, 75 affected; kernel, kernel-core and kernel-modules per installed version with CVE count, top severity and the update that fixes all - the two older kernels not running and dimmed, the running one marked](docs/screenshot3.png)

The containers of a host with image, number of packages and CVEs, below
the packages of each container with its OS:

![Containers tab of app01: four running containers with image, package count and CVEs; below the packages of the Alpine container db-1 (container OS alpine 3.24.1), three of them affected, with the update that fixes them](docs/screenshot4.png)

Several package names at once - the same library is called `glibc` on
Rocky and `libc6` on Debian; `glibc,libc6` lists all three hosts, each with
its packages and their CVEs:

![Pkg search glibc,libc6: all three hosts, the Rocky hosts with their glibc packages, the Debian host with libc-bin and libc6; the CVE tab of app01 shows glibc with two high CVEs and the update](docs/screenshot5.png)

The same in the browser (`--web`, read only) - here with the CVEs of the
running kernel expanded; a click on a CVE or package shows its details:

![Web view: the three hosts with their CVE counts, the filter fields and the five tabs; in the CVE tab of app01 the row of the running kernel is expanded into its critical CVEs with the fixed version and the advisory](docs/screenshot6.png)

The screenshots show an anonymized scan: host, container and image names
are made up, packages and CVEs are real.

Supported servers: RHEL, Rocky, Alma, CentOS, Debian, Ubuntu, SLES,
openSUSE (bash, rpm or dpkg). The UI runs on Linux or macOS with Python 3.6
or newer, standard library only.

### Requirements

Memory and disk grow with the number of hosts. Measured with copies of
three real hosts (700 to 1600 packages, up to 4 containers each, with
their CVEs), a third of the package versions changed on each copy:

| Hosts | pkgscope (console) | result file | disk (result + `.prev`) |
|------:|-------------------:|------------:|------------------------:|
| 100   | about 0.3 GB       | 90 MB       | 180 MB                  |
| 200   | about 0.5 GB       | 180 MB      | 360 MB                  |
| 300   | about 0.7 GB       | 270 MB      | 540 MB                  |

Packages and CVE matches that several hosts have alike are kept in memory
once. The more alike the hosts (same distribution, same update state), the
less they need; hosts that have little in common need up to about 2.5
times the figures above. Hosts with many containers or images need more.

On top of that:

- **New full scan**: the shown result and the new one are in memory at
  the same time for a while - plan for up to twice the console figure.
- **Web view** (`--web`): a process of its own that loads the same
  result - as much again.
- **CVE check**: worker processes of about 100 MB each (up to 250 MB
  while the cache is built), 2 per core. pkgscope starts at most as many
  as fit into half of the free memory and ends them when the check is
  done.
- **CVE cache** (`cache/`): grows with the distributions and their
  packages, not with the hosts - about 60 MB for Debian 13, Rocky 9 and
  Rocky 10.

So for 300 hosts: about 2 GB of free memory for the console with a full
scan and the CVE check, about 3 GB with the web view running too; 100
hosts get by with about 1 GB.

## Quick start

**Try it first - no servers needed.** `--demo` opens an anonymized scan of
three hosts (Rocky 9, Rocky 10 with containers, Debian 13) with their real
packages and CVEs; nothing is scanned and your settings stay untouched:

```bash
git clone https://github.com/kodex-sec/pkgscope.git
cd pkgscope
./pkgscope/pkgscope.py --demo              # console UI
./pkgscope/pkgscope.py --demo --web 8765   # or in the browser
```

Search a package with `p` (`openssl`, `glibc,libc6`), press Enter on a host
for its CVEs, `?` for all keys, `q` to quit.

**Your own hosts:**

```bash
./pkgscope/pkgscope.py
```

At the first start PkgScope uses **Salt** if the `salt` command is
available; otherwise it asks how to reach the hosts (ssh, this host only, or
a simulation). The choice is saved and can be changed later on the settings
page (`S`). Then enter a target and press Enter for the full scan, and search
packages with `p`.

**With Salt** (on the Salt master), deploy the check script once:

```bash
cp -r salt/pkgscope /srv/salt/
./pkgscope/pkgscope.py -t 'web*'
```

**With ssh** (no Salt): list the hosts in `hosts.csv` (see
[hosts.csv.example](hosts.csv.example)). The hosts need a key-based ssh
login and root or password-less `sudo`:

```bash
printf 'host\nweb01.example.com\ndb01.example.com\n' > hosts.csv
./pkgscope/pkgscope.py --backend ssh
```

**Salt and ssh together:** with the connection `salt` and a `hosts.csv`,
every scan runs through Salt and, at the same time, through ssh for the
hosts of `hosts.csv` without a minion; minions that do not answer are
tried by ssh afterwards. A machine that is both is scanned once.

**This host only:**

```bash
sudo ./pkgscope/pkgscope.py --backend local
```

**In the browser** - a read-only view of the saved full scan, for example
on the Salt master while scans run in the console:

```bash
./pkgscope/pkgscope.py --web '*:8765'
# prints https://saltmaster.example.com:8765/?token=... - open it on any machine
# (https with a self-signed certificate made at the first start, or your own)
./pkgscope/pkgscope.py --web 8765     # this host only
```

**Every night** - scan and CVE check without the UI:

```bash
15 2 * * *  /opt/pkgscope/pkgscope/pkgscope.py --cron >> /var/log/pkgscope-cron.log 2>&1
```

**Try it without servers** - fake-salt simulates several minions with the
local host's data:

```bash
env FAKE_SALT_MINIONS=web01,web02,db01 ./pkgscope/pkgscope.py --backend fake
```

## How it works

1. PkgScope sends one script, [pkgscope-check.sh](salt/pkgscope/pkgscope-check.sh),
   to the hosts (Salt `cmd.script`, or ssh). It runs as root, reads the
   package lists (`rpm -qa`, `dpkg-query`, and inside containers
   `rpm`/`dpkg`/`apk`) and returns JSON. Nothing is installed or changed on
   the hosts; over ssh the temporary copy of the script is removed again.
2. The UI matches the package versions against OSV.dev (batched, cached)
   and shows the results per host, package, container and CVE.
3. The result is saved in `results/` and loaded at the next start; CVE data
   older than 24 h is matched again without a new scan (unchanged
   vulnerability records are reused, so this takes seconds, not minutes).

The help page (`?`) lists every command that runs on the hosts.

## Security and privacy

- **Data sent to the internet:** only ecosystem, package name and version
  to `api.osv.dev` (and, for the deep search, product and version to
  `services.nvd.nist.gov`) - no host names, IP addresses or other host
  data. The CISA KEV catalog is downloaded from `cisa.gov` (nothing is
  sent). A proxy can be set.
- **On the hosts** the check script runs as root and only reads. The deep
  search (`F6`/`F7`) also calls found programs with `--version` (only root-owned
  binaries outside home and temp directories) and runs `exec` in running
  containers; both can be switched off on the settings page.
- **Stored data:** the results (`results/`, the software inventory of your
  hosts) and the settings (`~/.config/pkgscope/config.json`, may hold an NVD
  API key and a proxy) are written readable by the owner only.
  `results/` and `hosts.csv` are in `.gitignore`.
- **Web view:** listens on `127.0.0.1` only unless `*:PORT` or an address
  is given, needs the token printed at its start, scans nothing and writes
  nothing. Reachable from other machines it always uses https: with your
  certificate (`--web-cert`) or a self-signed one made at the first start.

## Layout

```
pkgscope/                     console UI
  pkgscope.py                 entry point
  ps_backend.py               execution via Salt, ssh or locally
  ps_vulndb.py                CVE matching (OSV.dev, NVD)
  ps_data.py                  data logic: packages, CVEs, kernels, containers
  ps_config.py                configuration
  ps_web.py, ps_web.html      read-only web view (--web)
  ps_cron.py                  scan without the UI (--cron)
salt/pkgscope/                for the Salt file server
  pkgscope-check.sh           check script that runs on the hosts
test/fake-salt                stand-in for the salt CLI (testing without a Salt master)
test/test_*.py                unit tests
demo/demo-scan.json.gz        anonymized scan for --demo
hosts.csv.example             host list for ssh
results/, cache/, log/        scan results, CVE answers and the log (created at runtime, not in git)
```

## Documentation

- [pkgscope/README.md](pkgscope/README.md) - the UI: keys, search, CVE
  matching, settings, configuration, testing with fake-salt
- [salt/pkgscope/README.md](salt/pkgscope/README.md) - the check script:
  what it checks, options, JSON format, running it directly via Salt
- [SECURITY.md](SECURITY.md) - how to report a security problem

## License

PkgScope is released under the [MIT License](LICENSE).
