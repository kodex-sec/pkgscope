# pkgscope-check.sh - the check script of PkgScope

`pkgscope-check.sh` is the part of [PkgScope](../../README.md) that runs on
the hosts. PkgScope sends it via Salt (`cmd.script`) or ssh; it can also be
run on its own. It only reads and returns what it finds as text or JSON:

- **Full scan** (`'*'`): every installed distribution package - rpm/dpkg on
  the host, rpm/dpkg/apk in running containers - with versions.
- **Deep search** for one component (e.g. `php`, `java`, `nginx`, `log4j`):
  packages, files, programs, processes, systemd units, containers, images
  and container definitions.

Supported: RHEL, Rocky, Alma, CentOS, Debian, Ubuntu, SLES, openSUSE; bash 4
and the usual base tools. Docker, Podman and nerdctl are used if present.

> **Interactive UI with CVE matching:** see [pkgscope/README.md](../../pkgscope/README.md).

## Installation

Put the directory into the Salt file server, e.g.:

```bash
cp -r salt/pkgscope /srv/salt/   # from the repository root
```

## Usage

```bash
# Single run, text output
salt 'web01*' cmd.script salt://pkgscope/pkgscope-check.sh args='php' timeout=900 -t 900

# One line per minion only
salt '*' cmd.script salt://pkgscope/pkgscope-check.sh args='php -o summary' -t 900 --out=yaml

# All installed distribution packages (note the quotes around *)
salt 'web01*' cmd.script salt://pkgscope/pkgscope-check.sh args="'*' -o json" -t 900
```

**Patterns** such as `php*` (starts with php), `*php*` (contains php) or
`pyth?n` (one character) search for every package, program, process,
container and image whose whole name matches - `php*` finds `php-fpm`,
`php8.2-cli` and `phpmyadmin`, but not `libapache2-mod-php`; `*php*` finds
that too. Every matching package reports its version. Quote the pattern in
the shell: `pkgscope-check.sh 'php*'`.

**`*` instead of a component** lists every installed distribution package:
rpm/dpkg on the host and rpm/dpkg/apk in running containers (via `exec`,
skipped with `--no-exec` or `--no-containers`). If `exec` is not possible
(no shell in the image) or the container has no rpm/dpkg/apk tool, the
package database (`/var/lib/dpkg/status`, `status.d/` of distroless images,
`/lib/apk/db/installed`, the rpm database) is copied out with
`docker|podman cp` and read on the host instead. Of every running
container the `*_VERSION` variables are returned as well (`"env"` in the
`containers` list, 1.6.0 and later): official images such as `php`, `node`
or `python` build that software from source, so it is in no package
database - `PHP_VERSION=8.2.27` is how the full scan finds it. Containers
without any package database (scratch images, self-built software) get a
note with their main process.

**Kubernetes** (1.7.0 and later; on K3s 1.7.1 - 1.7.0 read the node's
packages for every pod): on a node with `crictl` - containerd,
CRI-O, and K3s (`k3s crictl`, also with K3s's own socket
`/run/k3s/containerd/containerd.sock`) - the running containers are
listed with `crictl ps` and `crictl inspect` (namespace, pod, container,
image, process). Their package database and `*_VERSION` variables are read
on the node through `/proc/<pid>/root` and `/proc/<pid>/environ` of the
container's main process: nothing is executed in the pod, distroless
images work too. Needs root. Location: `k8s:<namespace>/<pod>/<container>`.
The image name comes from the CRI annotation (`io.kubernetes.cri.image-name`,
CRI-O `io.kubernetes.cri-o.ImageName`) - the status often holds only the
image ID - and the software an image declares in its OCI labels
(`org.opencontainers.image.title` / `version`, or `org.label-schema.*`,
read with `crictl inspecti`) is returned like a `*_VERSION` variable:
Elasticsearch, Logstash and Kibana bring theirs without a package
(`LOGSTASH_VERSION=8.17.0`). A container whose process is in the node's own
mount namespace is skipped (its files would be the node's).
The nodes are scanned like any host (Salt or ssh); a managed cluster without
access to its nodes is not covered. Files, processes, units,
images and stopped containers are not checked in this mode. The JSON output
is compact (no `detail`/`version_full`, `source` only if it differs from the
package name) so that a host with thousands of packages stays well below
Salt's `max_event_size` (default 1 MB; a larger return arrives only as
`VALUE_TRIMMED`). A result above about 400 KB - e.g. a host with many
containers - is also gzip-compressed and base64-encoded into one line
`PKGSCOPE-GZ:<data>` (about 6-7 times smaller), unless the output goes to a
terminal. pkgscope decodes it; by hand:
`sed 's/^PKGSCOPE-GZ://' | base64 -d | gunzip`.

For an overview of all minions with CVE matching and CSV export
(key `e`) see [pkgscope](../../pkgscope/README.md).

Set `-t` (Salt wait time) high enough: depending on the system, the file
search can take several minutes.

## What is checked?

| Category | Source |
|---|---|
| `package` | main packages of the component (`python3`, `python3-libs`, `php8.2-cli`, `php81-php-cli` …) incl. version |
| `package_related` | dependent packages with their own version (`python3-requests`, `php-pear` …) |
| `package_residual` | dpkg "rc" = removed, only configuration left |
| `snap`, `flatpak`, `alternatives` | `snap list`, `flatpak list`, `update-alternatives`/`alternatives` |
| `file_bin`, `file_lib`, `file_dir`, `file_link` | `find` where software is installed: /etc /opt /usr /bin /sbin /lib /lib64 /srv/www /var/www /var/opt /app /apps /appl and `bin`, `.local/bin`, `.local/lib` of root and the users (more with `-p`, everything with `--deep`) – binaries incl. version, `.so/.jar/.war/.phar`, directories, symlinks |
| `process`, `process_args` | process list read from `/proc` (1.7.3; no `ps` needed, so also BusyBox and minimal systems; `ps` only without `/proc`) – match on exe/comm/argv0 or (weaker) only in the arguments; incl. container mapping via cgroup. Matches in the arguments of Salt commands and the jobs they run (`salt '*' cmd.run 'ps aux \| grep php'`, `salt-call`, `/tmp/__salt.tmp…`) are skipped (1.7.2, `--proc-ignore`) |
| `process_lib` | `/proc/*/maps` – processes that have matching libraries loaded (e.g. Apache with `libphp.so`) |
| `listen_port` | `ss` – ports of the processes found |
| `unit` | systemd units |
| `container_def` | image references in compose files, Dockerfiles/Containerfiles, Podman Quadlets |
| `container`, `image` | Docker, Podman, nerdctl – name/image matches |
| `container_env`, `image_env` | ENV variables such as `PHP_VERSION=8.2.12` |
| `image_files`, `container_files` | files directly in the overlay layers (also stopped containers and unused images) |
| `container_exec` | `exec` into running containers: binaries + version, packages (rpm/dpkg/apk) |
| `cri_container`, `cri_image` | `crictl` (Kubernetes; deep search: names - the full scan reads the packages of the pods) |

**Rootless:** For every user with `~/.local/share/containers/storage`,
Podman is queried as that user via `runuser`. Rootless Docker is reached via
`/run/user/<uid>/docker.sock`. If the daemon is not running, the layers
under `~/.local/share/docker/overlay2` are searched directly.

## Versions (CVE matching)

Every output starts with a `[versions]` block: per location (host,
container, image) the upstream version, e.g. `3.12.9`, with all sources.

| Source | Version from |
|---|---|
| main packages rpm/dpkg/snap/flatpak | package version (Debian: without epoch and revision) |
| binaries on the host | `--version` |
| running host processes | `--version` of the running binary |
| containers/images | ENV (`PYTHON_VERSION`, `PHP_VERSION` …), `--version` and package list via `exec` |

- **Backports:** Distribution packages often contain backported fixes. For
  CVE matching, also compare the full release, e.g. `3.12.9-1.el10_0`, with
  the vendor advisories (RHSA/RLSA, DSA/DLA, USN, SUSE-SU).
- **`(deleted)` on a process:** The binary was replaced after the process
  started, e.g. by an update without a restart. The process is still running
  the old version and must be restarted.

## Status

- `FOUND` – at least one hard match (package, file, process, container …)
- `HINTS_ONLY` – only weak hints (`process_args`, `container_def`, `alternatives`, `package_residual`)
- `NOT_FOUND`

The JSON output (`-o json`) additionally contains `os_id`,
`os_version_id`, `os_like` and `kernel` (the running kernel, `uname -r`),
a `containers` list (`location`, `id`, `image` and `status` of every
container; stopped containers are only listed, nothing is read from them),
and for package findings a `pkg` object (package manager, name, source
package, EVR and, for containers, their OS). pkgscope uses these fields
for CVE matching.

The last line of the text output (`RESULT host=… status=…`) is easy to
grep. The exit code is always 0 so that Salt does not report errors.

## Options

See `pkgscope-check.sh --help`. Most important:

- `--regex` – custom regex, e.g. for Java: `'(^|[^[:alnum:]])(java|jdk|jre|openjdk)'`
- `--no-exec` – do not run commands inside containers
- `--no-rootless` – skip the rootless containers of the users
- `--proc-ignore LIST` – space-separated patterns (default `'salt salt-* *__salt.tmp* salt://*'`):
  a process whose name is only in its arguments is not reported when a word of its command
  line, or of a parent's, matches - Salt commands and what they run; `''` = report all
- `--paths LIST` – replace the default search paths (`:`-separated, `~/x` = x in every
  home directory); the pkgscope UI sets it from its settings page (`S`)
- `-p PATH` – search an additional directory, e.g. `-p /var/lib/tomcat -p /u01/app`.
  By default data areas (`/var`, `/home`, `/data`, `/srv` except `/srv/www`, `/export`,
  `/u01`) are not searched, because they can hold huge amounts of data; symlinked
  directories are resolved and searched once (`/bin` -> `/usr/bin`). Compose files and
  Quadlets are searched in /etc /opt /srv /var/www /app /apps /usr/local (6 levels) and
  in the home directories of root and the users (4 levels).
- `--deep` – whole file system; NFS/CIFS are skipped without `--include-remote`
- `--max N` – lines per category in the text output (default 50; the rest is cut off with
  "... and N more"). For `'*'` on a host with containers or pods use `--max 100000` or `-o json`
  (the pkgscope UI reads JSON, which has no limit)
- `--progress` – report the current step on stderr as `@@phase <text>` (used by the pkgscope UI over ssh and locally)

## Notes / limitations

- Must run as root (Salt default).
- Binaries found are only called with `--version` if they are owned by root,
  not group/world-writable and not located in /home or /tmp.
- Docker with the containerd image store has no overlay directories; then
  only names, ENV and `exec` are checked (noted in the output).
- The layer scan can show files that were deleted in a later layer.
- The name search is deliberately broad (`php` also matches `phpMyAdmin`,
  `graphviz-php`). Better one match too many than one too few.
