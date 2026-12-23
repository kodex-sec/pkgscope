#!/usr/bin/env bash
# =============================================================================
# pkgscope-check.sh
#
# Checks whether a component (e.g. php, java, nginx, log4j, openssl ...) is
# installed or in use on a Linux system.
#
# Supported: RHEL/Rocky/Alma/CentOS, Debian/Ubuntu, openSUSE/SLES
#
# Checks:
#   - Packages        rpm / dpkg, snap, flatpak, alternatives
#   - Files           binaries, libraries (.so/.jar/...), directories
#   - Processes       running processes, loaded libraries (/proc/*/maps)
#   - Services        systemd units
#   - Containers      Docker (rootful + rootless), Podman (rootful + rootless),
#                     nerdctl, crictl (Kubernetes)
#                     -> container and image names, ENV variables,
#                        files in image layers, exec into running containers
#   - Definitions     docker-compose files, Dockerfiles/Containerfiles,
#                     Podman Quadlets (image references)
#
# Run via Salt:
#   salt '*' cmd.script salt://pkgscope/pkgscope-check.sh \
#        args='php' timeout=900
#
# Locally:
#   sudo ./pkgscope-check.sh php
#   sudo ./pkgscope-check.sh php -o json
#
# Must run as root, otherwise the results are incomplete
# (other users' rootless containers, /proc/*/maps, protected directories).
# =============================================================================

SCRIPT_VERSION="1.7.5"

# ----------------------------------------------------------------------------
# Defaults
# ----------------------------------------------------------------------------
NAME=""
OUTPUT="text"          # text | json | summary
GZIP_ABOVE=400000      # -o json: compress a larger result (see the end)
DEEP=0                 # 1 = search the whole file system
DO_FILES=1
DO_CONTAINERS=1
DO_EXEC=1              # exec into running containers
DO_ROOTLESS=1          # 0 = skip the rootless containers of the users
DO_LAYERS=1            # search image layers on disk
DO_VERSION=1           # call found system binaries with --version
INCLUDE_REMOTE=0       # also search NFS/CIFS/sshfs
MAX_PER_CAT=50         # max. output lines per category (text only)
FIND_TIMEOUT=300       # seconds for the file search
PROGRESS=0
CMD_TIMEOUT=30         # seconds for single commands (docker, podman ...)
CUSTOM_REGEX=""
EXTRA_PATHS=()
# Processes not reported when the name is only in their arguments: a word
# of the command line (or its file name) or of a parent's matches one of
# these patterns - Salt commands and the jobs they run
PROC_IGNORE='salt salt-* *__salt.tmp* salt://*'
# File search (without --deep): where software is installed, no data areas.
# /var, /home, /data, /srv/... are left out on purpose (often huge); add
# such places with -p, e.g. -p /var/lib/tomcat -p /u01/app.
# "~/x" stands for x in the home directory of root and of every user.
# --paths replaces this list (the pkgscope UI sets it from its settings page).
SEARCH_PATHS=(/etc /opt /usr /bin /sbin /lib /lib64
              /srv/www /var/www /var/opt /app /apps /appl
              "~/bin" "~/.local/bin" "~/.local/lib")

usage() {
    cat <<'EOF'
Usage: pkgscope-check.sh <component> [options]
       pkgscope-check.sh '*' [options]

  '*' lists all installed distribution packages (rpm/dpkg on the host,
  rpm/dpkg/apk in running containers) instead of searching for a component.
  Files, processes, units, images and stopped containers are skipped.

Options:
  -o, --output FORMAT     text (default) | json | summary (one line)
  -r, --regex REGEX       custom regex (ERE, case-insensitive) for package,
                          process, container and image names
  -p, --path PATH         additional path for the file search (repeatable);
                          default: /etc /opt /usr /bin /sbin /lib /lib64
                          /srv/www /var/www /var/opt /app /apps /appl and
                          ~/bin ~/.local/bin ~/.local/lib of root and users -
                          not /var, /home, /data (data areas)
      --paths LIST        replace the default search paths, ':'-separated;
                          ~/x = x in the home of root and every user,
                          e.g. --paths '/etc:/opt:/usr:~/.local/bin'
      --proc-ignore LIST  space-separated patterns: processes whose name is
                          only in their arguments are not reported when a word
                          of their command line or of a parent's matches
                          (default: 'salt salt-* *__salt.tmp* salt://*' -
                          Salt commands and the jobs they run); '' = none
      --deep              search the whole file system (/)
      --include-remote    also search NFS/CIFS/sshfs mounts
      --no-files          no file search
      --no-containers     no container checks
      --no-exec           no 'exec' into running containers
      --no-rootless       skip the rootless containers of the users
      --no-layers         do not search image layers on disk
      --no-version        do not call found binaries with --version
      --max N             max. matches per category in text output (50)
      --find-timeout SEC  timeout for the file search (300)
      --cmd-timeout SEC   timeout for single commands (30)
      --progress          report the current step on stderr ("@@phase <text>",
                          used by the pkgscope UI over ssh/local)
  -h, --help              this help
  -V, --version           script version

Examples:
  pkgscope-check.sh php
  pkgscope-check.sh php -o json
  pkgscope-check.sh '*' -o json
  pkgscope-check.sh log4j --deep
  pkgscope-check.sh java --regex '(^|[^[:alnum:]])(java|jdk|jre|openjdk)'
EOF
}

# ----------------------------------------------------------------------------
# Arguments
# ----------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output)      OUTPUT="$2"; shift 2 ;;
        -r|--regex)       CUSTOM_REGEX="$2"; shift 2 ;;
        -p|--path)        EXTRA_PATHS+=("$2"); shift 2 ;;
        --deep)           DEEP=1; shift ;;
        --include-remote) INCLUDE_REMOTE=1; shift ;;
        --no-files)       DO_FILES=0; shift ;;
        --no-containers)  DO_CONTAINERS=0; shift ;;
        --no-exec)        DO_EXEC=0; shift ;;
        --no-rootless)    DO_ROOTLESS=0; shift ;;
        --no-layers)      DO_LAYERS=0; shift ;;
        --no-version)     DO_VERSION=0; shift ;;
        --max)            MAX_PER_CAT="$2"; shift 2 ;;
        --find-timeout)   FIND_TIMEOUT="$2"; shift 2 ;;
        --cmd-timeout)    CMD_TIMEOUT="$2"; shift 2 ;;
        --progress)       PROGRESS=1; shift ;;
        --paths)          IFS=: read -r -a SEARCH_PATHS <<<"$2"; shift 2 ;;
        --proc-ignore)    PROC_IGNORE="$2"; shift 2 ;;
        -h|--help)        usage; exit 0 ;;
        -V|--version)     echo "$SCRIPT_VERSION"; exit 0 ;;
        -*)               echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
        *)
            if [[ -z "$NAME" ]]; then NAME="$1"; shift
            else echo "Only one component allowed: $1" >&2; exit 2; fi ;;
    esac
done

if [[ -z "$NAME" ]]; then
    usage >&2
    exit 2
fi
case "$OUTPUT" in text|json|summary) ;; *) echo "Invalid output format: $OUTPUT" >&2; exit 2 ;; esac
# '*' = all installed distribution packages (see check_packages_all)
ALL_MODE=0
GLOB=0
if [[ "$NAME" == "*" ]]; then
    ALL_MODE=1
elif ! [[ "$NAME" =~ ^[A-Za-z0-9._+*?-]+$ && "$NAME" =~ [A-Za-z0-9] ]]; then
    echo "Invalid component name (allowed: A-Z a-z 0-9 . _ + -, wildcards * ? such as php* or *php*, or '*' alone for all packages): $NAME" >&2
    exit 2
elif [[ "$NAME" == *[*?]* ]]; then
    GLOB=1          # pattern: the whole name must match (php* = starts with php)
fi

cd / || exit 2
export LC_ALL=C
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

# ----------------------------------------------------------------------------
# Regex construction
# ----------------------------------------------------------------------------
# Escape the name for use in a regex (., +)
ESC_NAME=$(printf '%s' "$NAME" | sed 's/[][\.^$*+?(){}|/]/\\&/g')

# Match if the name is at the start or preceded by a non-alphanumeric
# character: php, php8.2-fpm, libapache2-mod-php8.2, mod_php, libphp
MATCH_RE="${CUSTOM_REGEX:-(^|[^[:alnum:]])(lib)?${ESC_NAME}}"

# For find -iregex (full path, the basename must match)
FIND_RE=".*/([^/]*[^[:alnum:]/])?(lib)?${ESC_NAME}[^/]*"

# "Main binary": php, php8.2, php81, php-8 ...
EXACT_BIN_RE="^${ESC_NAME}[0-9._-]*$"

# Base name without a trailing version number: python3 -> python, php8 -> php
# (images are named "python:3.12", ENV variables "PYTHON_VERSION")
BASE_NAME=$(printf '%s' "$NAME" | sed -E 's/[0-9.]+$//')
[[ -z "$BASE_NAME" ]] && BASE_NAME="$NAME"
ESC_BASE=$(printf '%s' "$BASE_NAME" | sed 's/[][\.^$*+?(){}|/]/\\&/g')

# Container/image names: docker.io/library/python:3.12-slim, php:8.2-fpm
IMG_NAME_RE="${CUSTOM_REGEX:-(^|[^[:alnum:]])${ESC_BASE}([^[:alpha:]]|$)}"

# ENV variables in containers: PHP_VERSION, PYTHON_VERSION, PHP_INI_DIR, ...
ENV_RE="(^|_)${ESC_BASE}[0-9]*(_|$)"

# "Main packages" whose version is the version of the component
# (python3, python3.12, python3-libs, libpython3.11, php8.2-cli, php-fpm,
#  php81-php-cli from Remi SCL ...)
# Packages such as python3-requests or php-pear have their own version.
MAIN_PKG_RE="^(lib)?(${ESC_NAME}[0-9]+-)?${ESC_NAME}[0-9.]*([-_](cli|common|libs?|core|base|minimal|stdlib|fpm|cgi|bin|runtime|interpreter|devel|dev|server|daemon|headless|tools|utils))?(:[a-z0-9]+)?$"

# Package names (pre-filter); a pattern must match the whole name
PKG_RE="$MATCH_RE"
GLOB_RE=""
if [[ $GLOB -eq 1 ]]; then
    # glob -> regex: * = any characters of a name, ? = one character
    _esc() { printf '%s' "$NAME" | sed 's/[][\.^$+(){}|/]/\\&/g'; }
    GLOB_RE=$(_esc | sed 's/\*/[[:alnum:]._+-]*/g; s/?/[[:alnum:]._+-]/g')       # names
    _gf=$(_esc | sed 's/\*/[^\/]*/g; s/?/[^\/]/g')                              # file basename
    _ge=$(_esc | sed 's/\*/[[:alnum:]]*/g; s/?/[[:alnum:]]/g')                    # ENV words
    unset -f _esc
    # a "word" of a name/command line: php* matches php-fpm, php8.2, phpmyadmin
    MATCH_RE="${CUSTOM_REGEX:-(^|[^[:alnum:]._+-])${GLOB_RE}([^[:alnum:]._+-]|$)}"
    PKG_RE="^${GLOB_RE}(:[a-z0-9]+)?$"
    MAIN_PKG_RE="$PKG_RE"                    # every matching package reports its version
    FIND_RE=".*/${_gf}"
    EXACT_BIN_RE="^${GLOB_RE}$"
    IMG_NAME_RE="${CUSTOM_REGEX:-(^|[^[:alnum:]._+-])${GLOB_RE}([^[:alnum:]._+-]|$)}"
    ENV_RE="(^|_)${_ge}(_|$)"
    ESC_NAME="$GLOB_RE"; ESC_BASE="$GLOB_RE"  # libraries, compose files, *_VERSION
    unset _gf _ge
fi

# ----------------------------------------------------------------------------
# Helper functions
# ----------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

# case-insensitive regex match
matches() {
    local s="$1" re="${2:-$MATCH_RE}" rc
    shopt -s nocasematch
    [[ "$s" =~ $re ]]; rc=$?
    shopt -u nocasematch
    return $rc
}

# Run a command with a timeout (discard stderr)
run() { timeout "$CMD_TIMEOUT" "$@" </dev/null 2>/dev/null; }
# phase <text>: current step for the UI (only with --progress)
phase() { [[ $PROGRESS -eq 1 ]] && printf '@@phase %s\n' "$*" >&2; return 0; }

F_CAT=(); F_LOC=(); F_DET=(); F_VER=(); F_VFULL=()
NOTES=()
declare -A BIN_VER   # cache: binary path -> raw output of --version

clean() { printf '%s' "$1" | tr '\000-\037' ' ' | sed 's/  */ /g; s/^ //; s/ $//'; }

# add_finding <category> <location> <detail> [version] [version_full] [pkginfo]
#   version      = upstream version, comparable with CVE data (3.12.9)
#   version_full = full version incl. distro release (3.12.9-1.el10_0)
#   pkginfo      = "mgr|name|source|evr|os_id|os_version_id" for CVE
#                  matching against distro advisories (empty os = host OS)
F_PKG=()
add_finding() {
    F_CAT+=("$1")
    F_LOC+=("$(clean "$2")")
    F_DET+=("$(clean "$3")")
    F_VER+=("$(clean "${4:-}")")
    F_VFULL+=("$(clean "${5:-${4:-}}")")
    F_PKG+=("$(clean "${6:-}")")
}

# Like add_finding, but without cleaning (no subshells). Only for package
# manager output, which has no control characters. Used in '*' mode, where a
# host easily has several thousand findings.
add_finding_raw() {
    F_CAT+=("$1"); F_LOC+=("$2"); F_DET+=("$3")
    F_VER+=("${4:-}"); F_VFULL+=("${5:-${4:-}}"); F_PKG+=("${6:-}")
}

# JSON escape without a subshell -> JE
je() {
    JE=${1//\\/\\\\}; JE=${JE//\"/\\\"}
    JE=${JE//$'\t'/\\t}; JE=${JE//$'\n'/\\n}; JE=${JE//$'\r'/}
}

# Source RPM name: python3.12-3.12.16-1.el10.src.rpm -> python3.12
srpm_name() {
    if [[ "$1" =~ ^(.+)-[^-]+-[^-]+\.(src|nosrc)\.rpm$ ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    fi
}

# Extract a version number from arbitrary text:
#   "Python 3.12.9"                 -> 3.12.9
#   "PHP 8.2.7 (cli) (built: ...)"  -> 8.2.7
#   "openjdk version "17.0.9" ..."  -> 17.0.9
#   "3.13.0rc1"                     -> 3.13.0rc1
extract_version() {
    if [[ "$1" =~ ([0-9]+\.[0-9]+(\.[0-9]+)*((a|b|rc|alpha|beta|p|pl)[0-9]+)?) ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    fi
}

# Upstream version from a Debian version: 2:8.2.7-1~deb12u1 -> 8.2.7,
# 3.12.3-1ubuntu0.5 -> 3.12.3, 3.11.2-6+deb12u4 -> 3.11.2
deb_upstream() {
    local v="$1"
    v=${v#*:}                         # epoch
    [[ "$v" == *-* ]] && v=${v%-*}    # Debian revision
    extract_version "$v"
}

# Version of a binary (cached) -> BIN_RAW / BIN_V
bin_version_cached() {
    local f="$1"
    if [[ -z "${BIN_VER[$f]+x}" ]]; then
        BIN_VER[$f]=$(bin_version "$f")
    fi
    BIN_RAW="${BIN_VER[$f]}"
    BIN_V=$(extract_version "$BIN_RAW")
}

note() { NOTES+=("$(clean "$1")"); }

json_escape() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

# Determine the container of a process via its cgroup
proc_container() {
    local pid="$1" cg id
    cg=$(cat "/proc/$pid/cgroup" 2>/dev/null) || return
    if   [[ "$cg" =~ libpod-([0-9a-f]{12}) ]];            then id="podman:${BASH_REMATCH[1]}"
    elif [[ "$cg" =~ docker[-/]([0-9a-f]{12}) ]];         then id="docker:${BASH_REMATCH[1]}"
    elif [[ "$cg" =~ cri-containerd-([0-9a-f]{12}) ]];    then id="containerd:${BASH_REMATCH[1]}"
    elif [[ "$cg" =~ crio-([0-9a-f]{12}) ]];              then id="cri-o:${BASH_REMATCH[1]}"
    elif [[ "$cg" =~ /lxc[./]([^/[:space:]]+) ]];         then id="lxc:${BASH_REMATCH[1]}"
    elif [[ "$cg" =~ /machine\.slice/ ]];                 then id="machine"
    fi
    # rootless Docker: cgroup contains docker-<id> under user.slice -> covered above
    [[ -n "$id" ]] && printf ' container=%s' "$id"
}

# Recognize our own processes (this script, subshells, calling Salt/shell
# processes) so that e.g. "bash /tmp/__salt.tmp.xyz php" is not a match
SELF_CMDLINE=$(tr '\0' ' ' 2>/dev/null < "/proc/$$/cmdline" | sed 's/ $//')
ANCESTORS=" "
_p=$$
while [[ -n "$_p" && "$_p" != "0" && "$_p" != "1" ]]; do
    ANCESTORS+="$_p "
    _p=$(awk '/^PPid:/ {print $2}' "/proc/$_p/status" 2>/dev/null)
done
unset _p
# is_self <pid> [args]: this script and its subshells. args as listed -
# our own short-lived subshells (proc_list's $(...)) are gone when
# checked, their cmdline is empty then. The parents of the script (Salt
# job, ssh session, sudo) are not "self": see is_ancestor.
is_self() {
    local pid="$1" cmd
    [[ "$pid" == "$$" ]] && return 0
    [[ -n "$SELF_CMDLINE" && "${2:-}" == "$SELF_CMDLINE" ]] && return 0
    cmd=$(tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline" | sed 's/ $//')
    [[ -n "$SELF_CMDLINE" && "$cmd" == "$SELF_CMDLINE" ]]
}
# is_ancestor <pid>: a parent of this script - salt-minion, or sshd,
# sshd-session, sh -c and sudo with the ssh backend
is_ancestor() {
    [[ "$ANCESTORS" == *" $1 "* && "$1" != "$$" ]]
}

# is_ignored_proc <pid> <args>: a process on the ignore list (--proc-ignore,
# default: Salt) - "salt '*' cmd.run 'ps aux | grep php'" on the master,
# salt-call, the script of a cmd.script (/tmp/__salt.tmp...) and every
# command a Salt job runs (a parent is salt-minion / salt-call). Used only
# for matches in the arguments: a search for salt itself still finds
# salt-minion by its name.
ignored_words() {
    local -a w pats
    local x pat
    read -ra pats <<<"$PROC_IGNORE"
    [[ ${#pats[@]} -eq 0 ]] && return 1
    read -ra w <<<"$1"                   # no globbing: args can hold '*'
    for x in "${w[@]}"; do
        for pat in "${pats[@]}"; do
            # shellcheck disable=SC2053      # pat is a glob pattern
            [[ "$x" == $pat || "${x##*/}" == $pat ]] && return 0
        done
    done
    return 1
}
is_ignored_proc() {
    local p="$1" n=0
    [[ -z "${PROC_IGNORE// /}" ]] && return 1
    ignored_words "$2" && return 0
    while [[ $n -lt 8 ]]; do              # parents: a Salt job's shell, sudo, timeout ...
        p=$(awk '/^PPid:/ {print $2}' "$PROC_DIR/$p/status" 2>/dev/null)
        [[ -z "$p" || "$p" -le 1 ]] && return 1
        ignored_words "$(tr '\0' ' ' 2>/dev/null < "$PROC_DIR/$p/cmdline")" && return 0
        n=$((n + 1))
    done
    return 1
}

# ----------------------------------------------------------------------------
# System info
# ----------------------------------------------------------------------------
HOST=$(hostname -f 2>/dev/null || hostname)
OS_NAME="unknown"; OS_ID=""; OS_VERSION_ID=""; OS_LIKE=""
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    OS_NAME=$( . /etc/os-release; printf '%s' "${PRETTY_NAME:-$NAME $VERSION_ID}" )
    # shellcheck disable=SC1091
    IFS='|' read -r OS_ID OS_VERSION_ID OS_LIKE < <( . /etc/os-release; printf '%s|%s|%s\n' "$ID" "$VERSION_ID" "$ID_LIKE" )
fi
IS_ROOT=0
[[ $EUID -eq 0 ]] && IS_ROOT=1
[[ $IS_ROOT -eq 0 ]] && note "Script is not running as root - results are incomplete"

# ============================================================================
# 1) Packages
# ============================================================================
check_packages() {
    local name ver rel arch extra status up epoch srpm src srcver evr

    # --- RPM (RHEL, Rocky, Alma, CentOS, openSUSE, SLES) ---
    # main packages -> category "package" with version,
    # dependent packages (python3-requests ...) -> "package_related"
    # (VENDOR last: it can be empty, and with tabs as IFS the fields would shift)
    if have rpm; then
        while IFS=$'\t' read -r name ver rel arch epoch srpm extra; do
            [[ -z "$name" ]] && continue
            matches "$name" "$PKG_RE" || continue
            evr="$ver-$rel"
            [[ "$epoch" =~ ^[0-9]+$ && "$epoch" != 0 ]] && evr="$epoch:$evr"
            src=$(srpm_name "$srpm")
            if matches "$name" "$MAIN_PKG_RE"; then
                add_finding package "rpm:$name" "arch=$arch vendor=$extra" "$ver" "$evr" "rpm|$name|$src|$evr||"
            else
                add_finding package_related "rpm:$name" "version=$evr arch=$arch" "" "" "rpm|$name|$src|$evr||"
            fi
        done < <(run rpm -qa --qf '%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{EPOCH}\t%{SOURCERPM}\t%{VENDOR}\n')
    fi

    # --- DPKG (Debian, Ubuntu) ---
    # Debian/Ubuntu advisories refer to source packages
    # (libpython3.11-minimal -> python3.11)
    if have dpkg-query; then
        while IFS=$'\t' read -r status name ver arch src srcver; do
            [[ -z "$name" ]] && continue
            matches "$name" "$PKG_RE" || continue
            case "$status" in
                rc*) add_finding package_residual "dpkg:$name" "removed, configuration files still present (version=$ver)"
                     continue ;;
            esac
            extra="arch=$arch"
            [[ "$status" != ii* ]] && extra="status=$status $extra"
            [[ -z "$src" ]] && src="$name"
            [[ -z "$srcver" ]] && srcver="$ver"
            if matches "$name" "$MAIN_PKG_RE"; then
                up=$(deb_upstream "$ver")
                add_finding package "dpkg:$name" "$extra source=$src" "$up" "$ver" "dpkg|$name|$src|$srcver||"
            else
                add_finding package_related "dpkg:$name" "version=$ver $extra" "" "" "dpkg|$name|$src|$srcver||"
            fi
        done < <(run dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n')
    fi

    # --- Snap ---
    if have snap; then
        while read -r name ver _rev _track publisher _notes; do
            [[ "$name" == "Name" || -z "$name" ]] && continue
            matches "$name" && add_finding snap "snap:$name" "publisher=$publisher" "$(extract_version "$ver")" "$ver"
        done < <(run snap list)
    fi

    # --- Flatpak (system + user installs) ---
    if have flatpak; then
        while IFS=$'\t' read -r name ver origin inst; do
            [[ -z "$name" ]] && continue
            matches "$name" && add_finding flatpak "flatpak:$name" "origin=$origin installation=$inst" "$(extract_version "$ver")" "$ver"
        done < <(run flatpak list --columns=application,version,origin,installation)
    fi

    # --- alternatives ---
    if have update-alternatives && run update-alternatives --get-selections >/dev/null; then
        while read -r name _mode path; do
            { matches "$name" || matches "${path##*/}"; } && add_finding alternatives "alternatives:$name" "-> $path"
        done < <(run update-alternatives --get-selections)
    elif have alternatives; then
        while read -r name _mode path; do
            [[ -z "$name" ]] && continue
            { matches "$name" || matches "${path##*/}"; } && add_finding alternatives "alternatives:$name" "-> $path"
        done < <(run alternatives --list)
    fi
}

# '*' mode: every installed distribution package on the host. Fast path
# without subshells; the upstream version is derived with parameter expansion.
check_packages_all() {
    local name ver rel arch epoch srpm src evr status srcver up

    if have rpm; then
        while IFS=$'\t' read -r name ver rel arch epoch srpm; do
            [[ -z "$name" || "$name" == gpg-pubkey ]] && continue
            evr="$ver-$rel"
            [[ "$epoch" =~ ^[0-9]+$ && "$epoch" != 0 ]] && evr="$epoch:$evr"
            src=""
            [[ "$srpm" =~ ^(.+)-[^-]+-[^-]+\.(src|nosrc)\.rpm$ ]] && src="${BASH_REMATCH[1]}"
            add_finding_raw package "rpm:$name" "arch=$arch" "$ver" "$evr" "rpm|$name|$src|$evr||"
        done < <(run rpm -qa --qf '%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{EPOCH}\t%{SOURCERPM}\n')
    fi

    if have dpkg-query; then
        while IFS=$'\t' read -r status name ver arch src srcver; do
            [[ -z "$name" ]] && continue
            [[ "$status" == ii* || "$status" == hi* ]] || continue     # installed only
            [[ -z "$src" ]] && src="$name"
            [[ -z "$srcver" ]] && srcver="$ver"
            up=${ver#*:}; up=${up%-*}                                   # drop epoch and revision
            add_finding_raw package "dpkg:$name" "arch=$arch source=$src" "$up" "$ver" "dpkg|$name|$src|$srcver||"
        done < <(run dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n')
    fi
}

# ============================================================================
# 2) Files
# ============================================================================
# Checks whether a binary is "safe" to execute (root-owned, not writable
# by group/other, not in home/tmp)
safe_to_exec() {
    local f="$1" owner perm
    case "$f" in /home/*|/root/*|/tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*) return 1 ;; esac
    read -r owner perm < <(stat -L -c '%u %a' "$f" 2>/dev/null) || return 1
    [[ "$owner" == "0" ]] || return 1
    (( (8#$perm & 8#022) == 0 ))
}

bin_version() {
    local f="$1" v
    v=$(timeout 5 "$f" --version </dev/null 2>&1 | grep -m1 -v '^[[:space:]]*$')
    if [[ -z "$v" ]] || matches "$v" "(usage|unknown|unrecognized|invalid|illegal) "; then
        v=$(timeout 5 "$f" -v </dev/null 2>&1 | grep -m1 -v '^[[:space:]]*$')
        matches "$v" "(usage|unknown|unrecognized|invalid|illegal) " && v=""
    fi
    printf '%s' "${v:0:150}"
}

check_files() {
    local paths=() p
    if [[ $DEEP -eq 1 ]]; then
        paths=(/)
    else
        # Only where software is installed - no data directories (/var, /home,
        # /data, /srv/<data> ... can hold terabytes). More with -p, all with --deep.
        # Symlinks are resolved; a path already covered by another one
        # (/bin -> /usr/bin, /lib64 -> /usr/lib64) is searched only once.
        local r q covered h want=()
        for p in ${SEARCH_PATHS[@]+"${SEARCH_PATHS[@]}"} ${EXTRA_PATHS[@]+"${EXTRA_PATHS[@]}"}; do
            if [[ "$p" == "~/"* ]]; then
                for h in /root /home/*; do want+=("$h/${p#\~/}"); done
            else
                want+=("$p")
            fi
        done
        for p in ${want[@]+"${want[@]}"}; do
            [[ -d "$p" ]] || continue
            r=$(readlink -f "$p" 2>/dev/null) || r="$p"
            [[ -z "$r" ]] && r="$p"
            covered=0
            for q in ${paths[@]+"${paths[@]}"}; do
                [[ "$r" == "$q" || "$r" == "$q"/* ]] && { covered=1; break; }
            done
            [[ $covered -eq 0 ]] && paths+=("$r")
        done
    fi
    [[ ${#paths[@]} -eq 0 ]] && return

    # Directories to skip (container storage is checked separately via the
    # container engines, documentation only adds noise)
    local prune_paths=(
        /proc /sys /dev /run /tmp/.X11-unix /lost+found
        /var/lib/docker /var/lib/containers /var/lib/containerd /var/lib/kubelet
        /var/lib/snapd /snap /var/lib/flatpak /var/cache /var/lib/dnf /var/lib/yum
        /var/lib/apt /var/lib/dpkg /var/lib/rpm /var/lib/zypp /var/log/journal
        /usr/share/doc /usr/share/man /usr/share/info /usr/share/licenses
        /usr/share/locale /usr/share/icons /usr/share/help
        /usr/src /usr/lib/modules /lib/modules
    )
    local prune_globs=(
        '*/.local/share/containers' '*/.local/share/docker' '*/.local/share/flatpak'
        '*/.cache' '*/node_modules' '*/.git' '*/.npm' '*/.Trash*'
    )

    local expr=( -regextype posix-extended )
    expr+=( \( )
    local first=1
    for p in "${prune_paths[@]}" "${prune_globs[@]}"; do
        [[ $first -eq 0 ]] && expr+=( -o )
        expr+=( -path "$p" ); first=0
    done
    if [[ $INCLUDE_REMOTE -eq 0 ]]; then
        local fs
        for fs in nfs nfs4 cifs smb3 smbfs fuse.sshfs fuse.glusterfs glusterfs ceph fuse.s3fs 9p autofs; do
            expr+=( -o -fstype "$fs" )
        done
    fi
    expr+=( -o -fstype proc -o -fstype sysfs \) -prune -o )

    expr+=( -iregex "$FIND_RE" \(
        \( -type d -printf 'd\t%p\t\n' -prune \)
        -o \( -type f -perm /111 -printf 'x\t%p\t\n' \)
        -o \( -type f -iregex '.*\.(so(\.[0-9.]+)?|a|jar|war|ear|phar|whl|gem)$' -printf 'l\t%p\t\n' \)
        -o \( -type l -printf 'L\t%p\t%l\n' \)
    \) )

    local tmp rc type path target detail
    tmp=$(mktemp) || return
    timeout "$FIND_TIMEOUT" find "${paths[@]}" "${expr[@]}" >"$tmp" 2>/dev/null
    rc=$?
    [[ $rc -eq 124 ]] && note "File search aborted after ${FIND_TIMEOUT}s - result incomplete (increase --find-timeout)"

    while IFS=$'\t' read -r type path target; do
        [[ -z "$path" ]] && continue
        case "$type" in
            d) add_finding file_dir "$path" "directory" ;;
            l) add_finding file_lib "$path" "library/archive" ;;
            L) add_finding file_link "$path" "Symlink -> $target" ;;
            x)
                detail="executable"
                BIN_RAW=""; BIN_V=""
                if [[ $DO_VERSION -eq 1 ]] && matches "${path##*/}" "$EXACT_BIN_RE" && safe_to_exec "$path"; then
                    bin_version_cached "$path"
                    [[ -n "$BIN_RAW" ]] && detail="executable, $BIN_RAW"
                fi
                add_finding file_bin "$path" "$detail" "$BIN_V" ;;
        esac
    done < <(sort -u "$tmp")
    rm -f "$tmp"

    # In PATH (in case it is outside the search paths)
    local b
    b=$(command -v "$NAME" 2>/dev/null)
    if [[ -n "$b" ]]; then
        local seen=0 i
        for i in "${!F_LOC[@]}"; do [[ "${F_LOC[$i]}" == "$b" ]] && seen=1 && break; done
        [[ $seen -eq 0 ]] && add_finding file_bin "$b" "in root's PATH"
    fi
}

# ============================================================================
# 3) Processes
# ============================================================================
# proc_list: "pid user args" of every process, read from /proc itself - no
# ps needed (missing in minimal images, BusyBox ps knows no -eo user:32),
# nothing hidden by a ps alias or wrapper. User = effective UID, as in ps;
# kernel threads (empty cmdline) as "[comm]", as in ps. Without /proc
# (not Linux) ps is used.
declare -A UID_NAME
proc_list() {
    local d pid uid key rest args name x
    if [[ ! -r "$PROC_DIR/1/status" && ! -r "$PROC_DIR/self/status" ]]; then
        ps -eo pid=,user:32=,args= 2>/dev/null
        return
    fi
    if [[ ${#UID_NAME[@]} -eq 0 ]]; then
        while IFS=: read -r name x uid rest; do
            [[ -n "$uid" && -z "${UID_NAME[$uid]}" ]] && UID_NAME[$uid]=$name
        done < <(getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null)
        UID_NAME[-]=-
    fi
    for d in "$PROC_DIR"/[0-9]*; do
        pid=${d##*/}
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        uid=""
        while read -r key x uid rest; do
            [[ "$key" == Uid: ]] && break
            uid=""
        done 2>/dev/null < "$d/status"
        [[ -z "$uid" ]] && continue            # gone in the meantime
        args=$(tr '\0' ' ' 2>/dev/null < "$d/cmdline")
        args=${args%"${args##*[! ]}"}            # trailing blanks (padded cmdlines)
        if [[ -z "$args" ]]; then
            read -r name 2>/dev/null < "$d/comm"
            args="[$name]"
        fi
        printf '%s %s %s\n' "$pid" "${UID_NAME[$uid]:-$uid}" "${args//$'\n'/ }"
    done
}

check_processes() {
    local pid user args exe comm argv0 hit ctr pver pfull extra
    while read -r pid user args; do
        [[ -z "$pid" ]] && continue
        is_self "$pid" "$args" && continue
        exe=$(readlink "$PROC_DIR/$pid/exe" 2>/dev/null)
        comm=$(cat "$PROC_DIR/$pid/comm" 2>/dev/null)
        argv0=${args%% *}; argv0=${argv0%:}
        hit=""
        if matches "${exe##*/}" || matches "$comm" || matches "${argv0##*/}"; then
            hit=process
        elif matches "$args"; then
            # pkgscope itself: the salt call on the master (cmd.script
            # .../pkgscope-check.sh <name>), the copy the ssh backend runs
            # (/tmp/pkgscope.XXXXXX) and the console UI - no find
            [[ "$args" == *pkgscope-check* || "$args" == */tmp/pkgscope.* \
               || "$args" == *pkgscope.py* ]] && continue
            # the search word only in the arguments of a parent: the
            # command line that started this check, no find
            is_ancestor "$pid" && continue
            is_ignored_proc "$pid" "$args" && continue
            hit=process_args
        fi
        [[ -z "$hit" ]] && continue

        ctr=$(proc_container "$pid")
        pver=""; pfull=""; extra=""
        if [[ "$exe" == *" (deleted)" ]]; then
            # Binary was replaced/deleted after start (update without restart):
            # the process is still running the OLD version!
            extra=" WARNING: binary replaced/deleted since process start - restart required, the running version is older than the installed one"
        elif [[ "$hit" == process && -z "$ctr" && $DO_VERSION -eq 1 && -n "$exe" ]] \
             && matches "${exe##*/}" "$EXACT_BIN_RE" && safe_to_exec "$exe"; then
            # Host processes only: for container processes exe points to a
            # path inside the container, not on the host
            bin_version_cached "$exe"
            pver="$BIN_V"; pfull="$BIN_RAW"
        fi
        # a parent found by its name is a real find (a search for sshd with
        # the ssh backend: the sshd listener and the sessions this check
        # runs in) - listed, with a note
        is_ancestor "$pid" && extra+=" (this check runs under it)"
        add_finding "$hit" "pid=$pid" "user=$user exe=${exe:-?}$ctr cmd=${args:0:200}$extra" "$pver" "$pfull"
    done < <(proc_list)

    # Processes that have matching libraries loaded (e.g. Apache + libphp.so)
    if [[ -d /proc/1 ]]; then
        local m libs lib_re
        lib_re="/([^ /]+/)*([^/ ]*[^[:alnum:]/ ])?(lib)?${ESC_NAME}[^/ ]*\.so[^ ]*"
        for m in /proc/[0-9]*/maps; do
            pid=${m#/proc/}; pid=${pid%/maps}
            is_self "$pid" && continue
            libs=$(grep -Eio "$lib_re" "$m" 2>/dev/null | sort -u | tr '\n' ' ')
            [[ -z "$libs" ]] && continue
            comm=$(cat "/proc/$pid/comm" 2>/dev/null)
            add_finding process_lib "pid=$pid" "comm=$comm$(proc_container "$pid") libs=${libs:0:300}"
        done
    fi

    # Open ports of the processes found
    if have ss; then
        local i pids=()
        for i in "${!F_CAT[@]}"; do
            [[ "${F_CAT[$i]}" == process ]] && pids+=("${F_LOC[$i]#pid=}")
        done
        if [[ ${#pids[@]} -gt 0 ]]; then
            local line p
            while read -r line; do
                for p in "${pids[@]}"; do
                    if [[ "$line" == *"pid=$p,"* ]]; then
                        add_finding listen_port "pid=$p" "$(awk '{print $1, $5}' <<<"$line")"
                    fi
                done
            done < <(run ss -Htulpn)
        fi
    fi
}

# ============================================================================
# 4) systemd Units
# ============================================================================
check_units() {
    have systemctl || return
    local units=() u
    while read -r u _rest; do
        [[ -z "$u" ]] && continue
        matches "$u" && units+=("$u")
    done < <( { run systemctl list-unit-files --no-legend --no-pager; run systemctl list-units --all --no-legend --no-pager --plain; } | sed 's/^[^[:alnum:]]*//' | sort -u)

    local seen=""
    for u in "${units[@]}"; do
        [[ " $seen " == *" $u "* ]] && continue
        seen="$seen $u"
        local info
        info=$(run systemctl show -p ActiveState -p SubState -p UnitFileState -p FragmentPath "$u" | tr '\n' ' ')
        add_finding unit "$u" "$info"
    done
}

# ============================================================================
# 5) Container definitions (compose, Dockerfile, Quadlets)
# ============================================================================
check_container_defs() {
    local img_re dirs=() d f
    img_re="(image[[:space:]]*[:=]|^[[:space:]]*FROM[[:space:]])[[:space:]]*['\"]?([^[:space:]'\"]*[^[:alnum:][:space:]'\"])?${ESC_BASE}([^[:alpha:]]|$)"

    # compose files and Quadlets: config and application directories; home
    # directories only a few levels deep (they may hold large amounts of data)
    for d in /etc /opt /srv /var/www /app /apps /usr/share/containers/systemd /usr/local "${EXTRA_PATHS[@]}"; do
        [[ -d "$d" ]] && dirs+=("$d")
    done
    local homes=()
    for d in /root /home/*; do
        [[ -d "$d" ]] && homes+=("$d")
    done
    [[ ${#dirs[@]} -eq 0 ]] && return

    local hit
    while IFS= read -r -d '' f; do
        while IFS= read -r hit; do
            add_finding container_def "$f" "$hit"
        done < <(grep -EinI -m5 "$img_re" "$f" 2>/dev/null)
    done < <(
        defs_find "${dirs[@]}" -maxdepth 6
        [[ ${#homes[@]} -gt 0 ]] && defs_find "${homes[@]}" -maxdepth 4)
}

# defs_find <dirs...> -maxdepth N: compose files, Dockerfiles, Quadlets (NUL-separated)
defs_find() {
    local args=()
    while [[ $# -gt 0 && "$1" != -maxdepth ]]; do args+=("$1"); shift; done
    timeout "$FIND_TIMEOUT" find "${args[@]}" "$@" \
                \( -path '*/node_modules' -o -path '*/.git' -o -path '*/.cache' \
                   -o -path '*/.local/share/containers/storage' -o -path '*/.local/share/docker' \) -prune -o \
                -type f \( -iname '*compose*.yml' -o -iname '*compose*.yaml' \
                   -o -iname 'Dockerfile*' -o -iname 'Containerfile*' \
                   -o -name '*.container' -o -name '*.kube' -o -name '*.image' -o -name '*.pod' \) \
                -size -2M -print0 2>/dev/null
}

# ============================================================================
# 6) Container engines
# ============================================================================
declare -A LAYER_CACHE
declare -A IMAGE_DONE
CTR_LOC=(); CTR_ID=(); CTR_IMG=(); CTR_STATUS=()    # containers (JSON "containers"; status as in "ps -a")
CTR_ENV=()                                          # their *_VERSION variables (software built into the image)
declare -A CTR_DONE      # full container IDs already scanned (same container via several engines)

# 'docker' can be the podman-docker wrapper (common on RHEL/Rocky): it would
# list the same containers again, so it is skipped and podman scans them once
DOCKER_IS_PODMAN=0
if have docker && timeout "$CMD_TIMEOUT" docker --version 2>&1 | grep -qi podman; then
    DOCKER_IS_PODMAN=1
fi
declare -A NOTE_DONE

# Search files in a layer directory -> result in LAYER_OUT
# (global variable instead of output so the cache is not lost in a
#  subshell - many images share layers)
LAYER_OUT=""
scan_layer_dir() {
    local dir="$1" sub out=""
    LAYER_OUT=""
    [[ -d "$dir" ]] || return
    if [[ -n "${LAYER_CACHE[$dir]+x}" ]]; then
        LAYER_OUT="${LAYER_CACHE[$dir]}"
        return
    fi
    for sub in usr/local/bin usr/local/sbin usr/bin usr/sbin bin sbin \
               usr/local/lib usr/lib usr/lib64 lib lib64 etc opt; do
        [[ -d "$dir/$sub" ]] || continue
        out+=$(timeout "$CMD_TIMEOUT" find "$dir/$sub" -maxdepth 2 -regextype posix-extended \
                 -iregex "$FIND_RE" \( -type f -o -type l -o -type d \) -printf "/$sub/%P\n" 2>/dev/null)
        out+=$'\n'
    done
    out=$(printf '%s' "$out" | sed '/^$/d' | sort -u | tr '\n' ' ')
    LAYER_CACHE[$dir]="$out"
    LAYER_OUT="$out"
}

# Scan directories from GraphDriver.Data (LowerDir:UpperDir) -> GD_OUT
GD_OUT=""
scan_graphdriver() {
    local gdirs="$1" d all="" arr=()
    GD_OUT=""
    gdirs=${gdirs//<no value>/}
    IFS=':|' read -r -a arr <<<"$gdirs"
    for d in "${arr[@]}"; do
        [[ -z "$d" ]] && continue
        scan_layer_dir "$d"
        all+="$LAYER_OUT "
    done
    GD_OUT=$(printf '%s' "$all" | tr ' ' '\n' | sed '/^$/d' | sort -u | head -n 30 | tr '\n' ' ')
}

note_once() {
    [[ -n "${NOTE_DONE[$1]+x}" ]] && return
    NOTE_DONE[$1]=1
    note "$2"
}

# Matching ENV variables -> ENV_OUT (text), ENV_V (version from *_VERSION)
ENV_OUT=""; ENV_V=""
matching_env() {
    local line
    ENV_OUT=""; ENV_V=""
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if matches "${line%%=*}" "$ENV_RE"; then
            if matches "${line%%=*}" "VERSION"; then
                ENV_OUT+="${line:0:80} "
                # PYTHON_VERSION takes precedence over e.g. PYTHON_PIP_VERSION
                if matches "${line%%=*}" "^${ESC_BASE}[0-9]*_VERSION$"; then
                    ENV_V=$(extract_version "${line#*=}")
                elif [[ -z "$ENV_V" ]]; then
                    ENV_V=$(extract_version "${line#*=}")
                fi
            else
                ENV_OUT+="${line%%=*} "
            fi
        fi
    done <<<"$1"
}

# Script that runs inside the container via exec (POSIX sh, busybox compatible)
# Output:
#   os|<ID>|<VERSION_ID>
#   bin|<path>|<--version output>
#   pkg|<rpm|dpkg|apk>|<name>|<source>|<evr>
# shellcheck disable=SC2016
EXEC_SCRIPT='
n="$1"; r="${2:-}"          # r: regex of a pattern (php*), empty for a plain name
[ -r /etc/os-release ] && ( . /etc/os-release; echo "os|${ID}|${VERSION_ID}" )
lc() { printf "%s" "$1" | tr "[:upper:]" "[:lower:]"; }
nl=$(lc "$n")
for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    [ -e "$f" ] || continue
    b=$(lc "${f##*/}")
    if [ -n "$r" ]; then
      # pattern: the program name must match it as a whole (unquoted = glob)
      case "$b" in $nl)
        v=$( (command -v timeout >/dev/null 2>&1 && timeout 5 "$f" --version || "$f" --version) </dev/null 2>&1 | head -n1)
        echo "bin|$f|$v" ;;
      esac
      continue
    fi
    case "$b" in
      "$nl"|"$nl"[0-9]*|"$nl"-*|"$nl"_*|*-"$nl"|*-"$nl"[0-9-]*|*_"$nl"*|lib"$nl"*)
        v=""
        case "$b" in "$nl"|"$nl"[0-9]*)
          v=$( (command -v timeout >/dev/null 2>&1 && timeout 5 "$f" --version || "$f" --version) </dev/null 2>&1 | head -n1)
        esac
        echo "bin|$f|$v" ;;
    esac
  done
done
{ rpm -qa --qf "pkg|rpm|%{NAME}|%{SOURCERPM}|%{EPOCH}:%{VERSION}-%{RELEASE}\n" 2>/dev/null \
  || dpkg-query -W -f="pkg|dpkg|\${Package}|\${source:Package}|\${Version}\n" 2>/dev/null \
  || apk info -v 2>/dev/null | sed -E "s/^(.+)-([0-9][^-]*-r[0-9]+)$/pkg|apk|\1|\1|\2/"; } \
  | sed "s/|(none):/|/; s/|0:/|/" \
  | if [ -n "$r" ]; then grep -Ei "^pkg[|][a-z]+[|]($r)[|]"; \
    else grep -Ei "^pkg[|][a-z]+[|]([^|]*[^a-z0-9|])?(lib)?$n"; fi | head -n 30
'

# '*' mode: OS and the complete package list of a container
# Output: os|<ID>|<VERSION_ID> and pkg|<rpm|dpkg|apk>|<name>|<source>|<evr>|<dpkg status>
# shellcheck disable=SC2016
EXEC_ALL_SCRIPT='
[ -r /etc/os-release ] && ( . /etc/os-release; echo "os|${ID}|${VERSION_ID}" )
{ rpm -qa --qf "pkg|rpm|%{NAME}|%{SOURCERPM}|%{EPOCH}:%{VERSION}-%{RELEASE}|\n" 2>/dev/null \
  || dpkg-query -W -f="pkg|dpkg|\${Package}|\${source:Package}|\${Version}|\${db:Status-Abbrev}\n" 2>/dev/null \
  || apk info -v 2>/dev/null | sed -E "s/^(.+)-([0-9][^-]*-r[0-9]+)$/pkg|apk|\1|\1|\2|/"; } \
  | sed "s/|(none):/|/; s/|0:/|/"
'

# engine_check <label> <command...>: 0 if the engine answers, otherwise a
# note with the reason (first error line, warnings skipped)
engine_check() {
    local label="$1"; shift
    local err rc
    err=$(timeout "$CMD_TIMEOUT" "$@" ps -q </dev/null 2>&1 >/dev/null); rc=$?
    [[ $rc -eq 0 ]] && return 0
    if [[ $rc -eq 124 ]]; then
        err="timeout after ${CMD_TIMEOUT}s"
    else
        err=$(printf '%s\n' "$err" | grep -viE 'level=warn|^WARN' | grep -v '^[[:space:]]*$' | head -n 1)
        err=${err#Error: }; err=${err:0:200}
        [[ -z "$err" ]] && err="exit code $rc"
    fi
    note "$label: not reachable ($err)"
    return 1
}

# ctr_cat <id> <path> <command...>: a file (or every file of a directory) from
# a container via '<engine> cp' - works without a shell in the image
ctr_cat() {
    local id="$1" path="$2"; shift 2
    timeout "$CMD_TIMEOUT" "$@" cp "$id:$path" - </dev/null 2>/dev/null | tar -xOf - 2>/dev/null
}

# Where ctr_pkgs_read reads from: PKG_SRC=cp (out of the container with
# '<engine> cp': PKG_ID, PKG_CMD) or PKG_SRC=root (a container's file system
# on this host, /proc/<pid>/root: PKG_ROOT)
PKG_SRC=""; PKG_ID=""; PKG_ROOT=""; PKG_CMD=()

# src_cat <path>: a file (or every file of a directory) of the container
src_cat() {
    if [[ $PKG_SRC == root ]]; then
        if [[ -d "$PKG_ROOT$1" ]]; then
            cat "$PKG_ROOT$1"/* 2>/dev/null
        elif [[ -f "$PKG_ROOT$1" ]]; then
            cat "$PKG_ROOT$1" 2>/dev/null
        fi
    else
        ctr_cat "$PKG_ID" "$1" "${PKG_CMD[@]}"
    fi
}

# src_copy_dir <path> <dir>: a directory of the container into <dir>
src_copy_dir() {
    if [[ $PKG_SRC == root ]]; then
        [[ -d "$PKG_ROOT$1" ]] && cp -r "$PKG_ROOT$1" "$2/" 2>/dev/null
    else
        timeout "$CMD_TIMEOUT" "${PKG_CMD[@]}" cp "$PKG_ID:$1" - </dev/null 2>/dev/null | tar -xf - -C "$2" 2>/dev/null
    fi
}

# ctr_pkgs_copy <id> <command...>: like EXEC_ALL_SCRIPT, but reads the package
# database out of the container instead of running rpm/dpkg/apk inside it
# (distroless/scratch images, images without sh, failing exec)
ctr_pkgs_copy() {
    PKG_SRC=cp; PKG_ID="$1"; shift; PKG_CMD=("$@")
    ctr_pkgs_read
}

# ctr_pkgs_root <dir>: the same from a container's file system on this host
# (/proc/<pid>/root of its main process) - nothing runs in the container
ctr_pkgs_root() {
    PKG_SRC=root; PKG_ROOT="$1"
    ctr_pkgs_read
}

ctr_pkgs_read() {
    local f txt tmp
    for f in /usr/lib/os-release /etc/os-release; do
        txt=$(src_cat "$f")
        if [[ -n "$txt" ]]; then
            ( ID=""; VERSION_ID=""
              eval "$(printf '%s\n' "$txt" | grep -E '^(ID|VERSION_ID)=[A-Za-z0-9._"'\''-]*$')"
              echo "os|${ID}|${VERSION_ID}" )
            break
        fi
    done
    # dpkg (status.d: distroless, one file per package, no Status field)
    for f in /var/lib/dpkg/status /var/lib/dpkg/status.d; do
        src_cat "$f" | awk '
            function flush() {
                if (p != "" && v != "") { if (s == "") s = p; printf "pkg|dpkg|%s|%s|%s|%s\n", p, s, v, st }
                p = v = s = st = ""
            }
            /^Package:/ { flush(); p = $2; next }
            /^Version:/ { v = $2; next }
            /^Source:/  { s = $2; next }
            /^Status:/  { st = ($4 == "installed") ? (($2 == "hold") ? "hi" : "ii") : "xx"; next }
            END { flush() }'
    done
    # apk (source = origin package)
    for f in /lib/apk/db/installed /usr/lib/apk/db/installed; do
        src_cat "$f" | awk '
            function flush() {
                if (p != "" && v != "") printf "pkg|apk|%s|%s|%s|\n", p, (o != "" ? o : p), v
                p = v = o = ""
            }
            /^P:/ { p = substr($0, 3); next }
            /^V:/ { v = substr($0, 3); next }
            /^o:/ { o = substr($0, 3); next }
            /^$/  { flush() }
            END   { flush() }'
    done
    # rpm: copy the database and query it with the rpm of the host
    if have rpm; then
        tmp=$(mktemp -d 2>/dev/null) || return 0
        for f in /usr/lib/sysimage/rpm /var/lib/rpm; do
            src_copy_dir "$f" "$tmp"
            if [[ -d "$tmp/rpm" ]] && ls "$tmp/rpm" | grep -qiE '^(rpmdb\.sqlite|Packages(\.db)?)$'; then
                rpm -qa --dbpath "$tmp/rpm" \
                    --qf "pkg|rpm|%{NAME}|%{SOURCERPM}|%{EPOCH}:%{VERSION}-%{RELEASE}|\n" 2>/dev/null \
                    | grep -v '^pkg|rpm|gpg-pubkey|' | sed "s/|(none):/|/; s/|0:/|/"
                break
            fi
            rm -rf "${tmp:?}/rpm"
        done
        rm -rf "${tmp:?}"
    fi
}

# ctr_what_runs <id> <command...>: main process and *_VERSION variables of a
# container, as a hint when no package list is available
ctr_what_runs() {
    local id="$1"; shift
    local cmd vers
    cmd=$(timeout "$CMD_TIMEOUT" "$@" inspect --format '{{.Path}} {{join .Args " "}}' "$id" </dev/null 2>/dev/null | head -n 1)
    vers=$(timeout "$CMD_TIMEOUT" "$@" inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" </dev/null 2>/dev/null \
        | grep -E '^[A-Z][A-Z0-9_]*_VERSION=' | head -n 5 | tr '\n' ' ')
    cmd=${cmd%% }; vers=${vers% }
    printf 'main process: %s%s' "${cmd:0:120}" "${vers:+; $vers}"
}

# ctr_env_versions <id> <command...>: the *_VERSION variables of a container
# (PHP_VERSION=8.2.12 NODE_VERSION=20.11.1) - software that official images
# build from source (php, node, python ...): it is in no package database
ctr_env_versions() {
    local id="$1"; shift
    timeout "$CMD_TIMEOUT" "$@" inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" </dev/null 2>/dev/null \
        | grep -E '^[A-Z][A-Z0-9_]*_VERSION=[^ ]+$' | head -n 8 | tr '\n' ' ' | sed 's/ $//'
}

# ctr_add_pkgs <location> <id> <image> <lines>: the os|/pkg| lines of a
# container's package database -> findings; sets CTR_N (packages), CTR_OS,
# CTR_OSVER
ctr_add_pkgs() {
    local loc="$1" id="$2" image="$3" kind f1 f2 f3 f4 f5 psrc pup
    CTR_N=0; CTR_OS=""; CTR_OSVER=""
    while IFS='|' read -r kind f1 f2 f3 f4 f5; do
        case "$kind" in
            os)  CTR_OS="$f1"; CTR_OSVER="$f2" ;;
            pkg)
                # f1=mgr f2=name f3=source f4=evr f5=dpkg status
                [[ "$f1" == dpkg && -n "$f5" && "$f5" != ii* && "$f5" != hi* ]] && continue
                psrc="$f3"
                if [[ "$f1" == rpm ]]; then
                    psrc=""
                    [[ "$f3" =~ ^(.+)-[^-]+-[^-]+\.(src|nosrc)\.rpm$ ]] && psrc="${BASH_REMATCH[1]}"
                fi
                [[ -z "$psrc" && "$f1" != rpm ]] && psrc="$f2"
                pup=${f4#*:}; pup=${pup%-*}
                add_finding_raw container_exec "$loc" \
                    "id=${id:0:12} image=$image os=$CTR_OS:$CTR_OSVER package: $f2" \
                    "$pup" "$f4" "$f1|$f2|$psrc|$f4|$CTR_OS|$CTR_OSVER"
                CTR_N=$((CTR_N + 1)) ;;
        esac
    done <<<"$4"
}

# '*' mode: package lists of all running containers of one engine
engine_scan_all() {
    local label="$1"; shift
    local id image names out rc how c_os c_osver n

    engine_check "$label" "$@" || return
    # the list is read on fd 3: engine commands in the loop (podman exec ...)
    # can read stdin and would otherwise swallow the remaining containers
    while IFS=$'\t' read -r -u 3 id image names; do
        [[ -z "$id" ]] && continue
        [[ -n "${CTR_DONE[$id]+x}" ]] && continue      # already scanned via another engine
        CTR_DONE[$id]=1
        CTR_LOC+=("$label:$names"); CTR_ID+=("${id:0:12}"); CTR_IMG+=("$image"); CTR_STATUS+=("Up")
        CTR_ENV+=("$(ctr_env_versions "$id" "$@")")
        phase "container $label:$names"
        out=$(timeout "$CMD_TIMEOUT" "$@" exec "$id" sh -c "$EXEC_ALL_SCRIPT" </dev/null 2>/dev/null); rc=$?
        how="exec"
        if ! grep -q '^pkg|' <<<"$out"; then
            # no shell / no rpm, dpkg or apk binary: read the package database instead
            out=$(ctr_pkgs_copy "$id" "$@")
            how="copy"
        fi
        ctr_add_pkgs "$label:$names" "$id" "$image" "$out"
        c_os="$CTR_OS"; c_osver="$CTR_OSVER"; n=$CTR_N
        if [[ $n -eq 0 ]]; then
            if [[ $rc -ne 0 && -z "$c_os" ]]; then
                note "$label:$names: no package list - exec failed (rc=$rc, no shell in the image?) and no package database found; $(ctr_what_runs "$id" "$@")"
            else
                note "$label:$names: no package list - no rpm/dpkg/apk database in the container (OS: ${c_os:-unknown}${c_osver:+ $c_osver}; distroless/scratch image or self-built software?); $(ctr_what_runs "$id" "$@")"
            fi
        elif [[ $how == copy ]]; then
            note "$label:$names: no package tool usable inside the container - package database read via 'cp' from the container ($n packages)"
        fi
    done 3< <(run "$@" ps --no-trunc --format '{{.ID}}\t{{.Image}}\t{{.Names}}')

    # stopped containers: only listed (name, image, status) - nothing is read
    # from them and nothing is started, so their packages are not checked
    local status
    while IFS=$'\t' read -r -u 3 id image names status; do
        [[ -z "$id" || -n "${CTR_DONE[$id]+x}" ]] && continue
        CTR_DONE[$id]=1
        CTR_LOC+=("$label:$names"); CTR_ID+=("${id:0:12}"); CTR_IMG+=("$image"); CTR_STATUS+=("$status"); CTR_ENV+=("")
    done 3< <(run "$@" ps -a --no-trunc --format '{{.ID}}\t{{.Image}}\t{{.Names}}\t{{.Status}}')
}

# Kubernetes (containerd, CRI-O, also K3s): the CRI tool, or nothing
PROC_DIR="${PKGSCOPE_PROC_DIR:-/proc}"      # (tests point it elsewhere)
CRI=()
cri_find() {
    [[ ${#CRI[@]} -gt 0 ]] && return 0
    if have crictl; then
        CRI=(crictl)
    elif have k3s; then
        CRI=(k3s crictl)                     # K3s brings its own crictl
    else
        return 1
    fi
    # without /etc/crictl.yaml crictl guesses the socket: K3s has its own
    if ! run "${CRI[@]}" ps -q >/dev/null && [[ -S /run/k3s/containerd/containerd.sock ]]; then
        CRI=("${CRI[@]}" --runtime-endpoint unix:///run/k3s/containerd/containerd.sock)
    fi
    return 0
}

# json_str <json> <key>: the first string value of "key" (crictl inspect)
json_str() {
    grep -o "\"$2\": *\"[^\"]*\"" <<<"$1" | head -n 1 | sed 's/^[^:]*: *"//; s/"$//'
}

# cri_pid <id> <inspect json>: the main process of a container. Not the first
# "pid" of the JSON: K3s sorts the keys, and info.config...namespace_options
# has a "pid" (1 = the container's own PID namespace) before info.pid
cri_pid() {
    local p
    p=$(run "${CRI[@]}" inspect -o go-template --template '{{.info.pid}}' "$1" | tr -dc '0-9')
    [[ -z "$p" ]] && p=$(grep -oE '^    "pid": *[0-9]+' <<<"$2" | head -n 1 | grep -oE '[0-9]+$')
    printf '%s' "$p"
}

# cri_image <inspect json>: the image name (status.image is often just its ID)
cri_image() {
    local v
    for k in io.kubernetes.cri.image-name io.kubernetes.cri-o.ImageName userSpecifiedImage; do
        v=$(json_str "$1" "$k"); [[ -n "$v" ]] && { printf '%s' "$v"; return; }
    done
    v=$(grep -o '"image": *"[^"]*"' <<<"$1" | sed 's/^[^:]*: *"//; s/"$//' | grep -v '^sha256:' | head -n 1)
    [[ -z "$v" ]] && v=$(json_str "$1" imageRef | sed 's/@sha256:.*//')
    printf '%s' "${v:-$(json_str "$1" image)}"
}

# cri_image_software <image>: the software an image says it contains (OCI
# labels: logstash 8.17.0) as NAME_VERSION=... - Elastic, Kibana and other
# images bring theirs without a package
cri_image_software() {
    local js title ver
    js=$(run "${CRI[@]}" inspecti "$1")
    title=$(json_str "$js" org.opencontainers.image.title)
    [[ -z "$title" ]] && title=$(json_str "$js" org.label-schema.name)
    ver=$(json_str "$js" org.opencontainers.image.version)
    [[ -z "$ver" ]] && ver=$(json_str "$js" org.label-schema.version)
    [[ -n "$title" && -n "$ver" && "$ver" != *" "* ]] || return 0
    title=$(printf '%s' "$title" | tr '[:lower:]' '[:upper:]' | tr -c 'A-Z0-9\n' '_' | sed 's/__*/_/g; s/^_//; s/_$//')
    [[ -n "$title" ]] && printf '%s_VERSION=%s' "$title" "$ver"
}

# '*' mode: the running Kubernetes containers of this node. Their package
# database is read through /proc/<pid>/root - nothing runs in the container
# (distroless images too). Location: k8s:<namespace>/<pod>/<container>
cri_scan_all() {
    cri_find || return
    local ids id js pid ns pod name image loc root out err
    # stdout only: crictl warns on stderr also when it works (default endpoints)
    ids=$(timeout "$CMD_TIMEOUT" "${CRI[@]}" ps -q </dev/null 2>/dev/null); err=$?
    if [[ $err -ne 0 ]]; then
        err=$(timeout "$CMD_TIMEOUT" "${CRI[@]}" ps -q </dev/null 2>&1 >/dev/null \
              | grep -viE 'level=warn|^WARN' | grep -v '^[[:space:]]*$' | head -n 1)
        note "Kubernetes (${CRI[*]:0:2}): not reachable (${err:0:200})"
        return
    fi
    ids=$(grep -E '^[0-9a-f]{12,64}$' <<<"$ids")
    if [[ $IS_ROOT -ne 1 ]]; then
        [[ -n "$ids" ]] && note "Kubernetes: containers not checked (not root - /proc/<pid>/root is readable by root only)"
        return
    fi
    local host_mnt imgsw env
    host_mnt=$(readlink "$PROC_DIR/1/ns/mnt" 2>/dev/null)
    for id in $ids; do
        [[ -n "${CTR_DONE[$id]+x}" ]] && continue
        CTR_DONE[$id]=1
        js=$(run "${CRI[@]}" inspect "$id")
        pid=$(cri_pid "$id" "$js")
        ns=$(json_str "$js" io.kubernetes.pod.namespace)
        pod=$(json_str "$js" io.kubernetes.pod.name)
        name=$(json_str "$js" io.kubernetes.container.name)
        image=$(cri_image "$js")
        loc="k8s:${ns:-?}/${pod:-?}/${name:-${id:0:12}}"
        root="$PROC_DIR/$pid/root"
        imgsw=$(cri_image_software "$image")
        env=$(tr '\000' '\n' <"$PROC_DIR/$pid/environ" 2>/dev/null \
              | grep -E '^[A-Z][A-Z0-9_]*_VERSION=[^ ]+$' | head -n 8 | tr '\n' ' ' | sed 's/ $//')
        [[ -n "$imgsw" && " $env " != *" ${imgsw%%=*}="* ]] && env="${env:+$env }$imgsw"
        CTR_LOC+=("$loc"); CTR_ID+=("${id:0:12}"); CTR_IMG+=("$image"); CTR_STATUS+=("Up"); CTR_ENV+=("$env")
        phase "container $loc"
        if [[ -z "$pid" || "$pid" -le 1 || ! -d "$root" ]]; then
            note "$loc: main process not found (pid ${pid:-?}) - packages not checked"
            continue
        fi
        # never the host: a process in the host's mount namespace has its files
        if [[ -n "$host_mnt" && "$(readlink "$PROC_DIR/$pid/ns/mnt" 2>/dev/null)" == "$host_mnt" ]]; then
            note "$loc: process $pid is not in a container of its own - packages not checked"
            continue
        fi
        out=$(ctr_pkgs_root "$root")
        ctr_add_pkgs "$loc" "$id" "$image" "$out"
        [[ $CTR_N -eq 0 ]] && note "$loc: no package list - no rpm/dpkg/apk database in the container (OS: ${CTR_OS:-unknown}${CTR_OSVER:+ $CTR_OSVER}; distroless/scratch image or self-built software?)"
    done
}

# engine_scan <label> <command...>
engine_scan() {
    if [[ $ALL_MODE -eq 1 ]]; then
        engine_scan_all "$@"
        return
    fi
    local label="$1"; shift
    local id image names status running env gd files

    engine_check "$label" "$@" || return

    # --- Container ---
    while IFS=$'\t' read -r -u 3 id image names status; do      # fd 3: see engine_scan_all
        [[ -z "$id" ]] && continue
        [[ -n "${CTR_DONE[$id]+x}" ]] && continue      # already scanned via another engine
        CTR_DONE[$id]=1
        CTR_LOC+=("$label:$names"); CTR_ID+=("${id:0:12}"); CTR_IMG+=("$image"); CTR_STATUS+=("$status"); CTR_ENV+=("")
        phase "container $label:$names"
        local sid=${id:0:12}

        if matches "$image" "$IMG_NAME_RE" || matches "$names" "$IMG_NAME_RE"; then
            add_finding container "$label:$names" "id=$sid image=$image status=$status (name/image matches)"
        fi

        env=$(run "$@" inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id")
        matching_env "$env"
        [[ -n "$ENV_OUT" ]] && add_finding container_env "$label:$names" "id=$sid image=$image env: $ENV_OUT" "$ENV_V"

        if [[ $DO_LAYERS -eq 1 ]]; then
            # UpperDir only (runtime changes), image layers are checked separately
            gd=$(run "$@" inspect --format '{{.GraphDriver.Data.UpperDir}}' "$id")
            scan_graphdriver "$gd"; files="$GD_OUT"
            [[ -n "$files" ]] && add_finding container_files "$label:$names" "id=$sid image=$image (added at runtime): $files"
        fi

        running=$(run "$@" inspect --format '{{.State.Running}}' "$id")
        if [[ $DO_EXEC -eq 1 && "$running" == "true" ]]; then
            local out kind f1 f2 f3 f4 c_os="" c_osver="" psrc pup
            out=$(timeout "$CMD_TIMEOUT" "$@" exec "$id" sh -c "$EXEC_SCRIPT" sh "$NAME" "$GLOB_RE" </dev/null 2>/dev/null)
            while IFS='|' read -r kind f1 f2 f3 f4; do
                case "$kind" in
                    os)
                        c_os="$f1"; c_osver="$f2" ;;
                    bin)
                        add_finding container_exec "$label:$names" "id=$sid image=$image $f1 ${f2:+($f2)}" \
                            "$(extract_version "$f2")" "$f2" ;;
                    pkg)
                        # f1=mgr f2=name f3=source f4=evr
                        psrc="$f3"
                        [[ "$f1" == rpm ]] && psrc=$(srpm_name "$f3")
                        case "$f1" in
                            dpkg) pup=$(deb_upstream "$f4") ;;
                            *)    pup=${f4#*:}; pup=$(extract_version "${pup%-*}") ;;
                        esac
                        if matches "$f2" "$MAIN_PKG_RE"; then
                            add_finding container_exec "$label:$names" "id=$sid image=$image os=$c_os:$c_osver package: $f2" \
                                "$pup" "$f4" "$f1|$f2|$psrc|$f4|$c_os|$c_osver"
                        else
                            add_finding container_exec "$label:$names" "id=$sid image=$image os=$c_os:$c_osver package: $f2 $f4" \
                                "" "" "$f1|$f2|$psrc|$f4|$c_os|$c_osver"
                        fi ;;
                esac
            done <<<"$out"
        fi
    done 3< <(run "$@" ps -a --no-trunc --format '{{.ID}}\t{{.Image}}\t{{.Names}}\t{{.Status}}')

    # --- Images ---
    phase "images ($label)"
    local repo
    while IFS=$'\t' read -r -u 3 id repo; do
        [[ -z "$id" ]] && continue
        local key="$label:$id"
        [[ -n "${IMAGE_DONE[$key]+x}" ]] && continue
        IMAGE_DONE[$key]=1
        local sid=${id#sha256:}; sid=${sid:0:12}

        matches "$repo" "$IMG_NAME_RE" && add_finding image "$label:$repo" "id=$sid (name matches)"

        env=$(run "$@" image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id")
        matching_env "$env"
        [[ -n "$ENV_OUT" ]] && add_finding image_env "$label:$repo" "id=$sid env: $ENV_OUT" "$ENV_V"

        if [[ $DO_LAYERS -eq 1 ]]; then
            gd=$(run "$@" image inspect --format '{{.GraphDriver.Data.LowerDir}}|{{.GraphDriver.Data.UpperDir}}' "$id")
            if [[ -z "${gd//[|:]/}" || "$gd" == "<no value>|<no value>" ]]; then
                note_once "nolayer:$label" "$label: layer scan not possible (storage driver without overlay directories, e.g. containerd snapshotter) - only name/ENV/exec checked"
            else
                scan_graphdriver "$gd"; files="$GD_OUT"
                [[ -n "$files" ]] && add_finding image_files "$label:$repo" "id=$sid $files"
            fi
        fi
    done 3< <(run "$@" images --no-trunc --format '{{.ID}}\t{{.Repository}}:{{.Tag}}')
}

check_containers() {
    # --- rootful ---
    if have docker && [[ $DOCKER_IS_PODMAN -eq 1 ]]; then
        note "docker is the podman-docker wrapper - containers are scanned once, as podman"
    elif have docker; then
        engine_scan "docker" docker
    fi
    if have podman; then
        engine_scan "podman" podman
    fi
    if have nerdctl; then
        engine_scan "nerdctl" nerdctl
    fi

    # --- Kubernetes (containerd, CRI-O, K3s) ---
    if [[ $ALL_MODE -eq 1 ]]; then
        cri_scan_all                         # packages of the running containers
    elif cri_find; then
        local line                           # deep search: names only
        while read -r line; do
            matches "$line" && add_finding cri_container "crictl" "${line:0:250}"
        done < <(run "${CRI[@]}" ps -a | tail -n +2)
        while read -r line; do
            matches "$line" && add_finding cri_image "crictl" "${line:0:250}"
        done < <(run "${CRI[@]}" images | tail -n +2)
    fi

    # --- rootless (Docker + Podman) per user ---
    if [[ $DO_ROOTLESS -eq 0 ]]; then
        note "Rootless containers of the users not checked (switched off)"
        return
    fi
    if [[ $IS_ROOT -ne 1 ]]; then
        note "Rootless containers of other users not checked (not root)"
        return
    fi

    local user uid home _x
    while IFS=: read -r user _x uid _x _x home _x; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        [[ "$uid" -eq 0 || -z "$home" || ! -d "$home" ]] && continue

        # rootless Podman
        if have podman && { [[ -d "$home/.local/share/containers/storage" ]] || [[ -f "$home/.config/containers/storage.conf" ]]; }; then
            local xdg="/run/user/$uid" cj="$home/.local/share/containers/storage/overlay-containers/containers.json"
            # '*' mode only looks at running containers: skip users without any container
            if [[ $ALL_MODE -eq 1 && ! -f "$home/.config/containers/storage.conf" ]] \
               && { [[ ! -s "$cj" ]] || ! grep -q '"id"' "$cj" 2>/dev/null; }; then
                :
            elif have runuser; then
                if [[ -d "$xdg" ]]; then
                    engine_scan "podman-rootless($user)" runuser -u "$user" -- env HOME="$home" XDG_RUNTIME_DIR="$xdg" podman
                else
                    engine_scan "podman-rootless($user)" runuser -u "$user" -- env HOME="$home" podman
                fi
            elif have su; then
                note "runuser missing - rootless Podman of $user not checked"
            fi
        fi

        # rootless Docker (not with the podman-docker wrapper: rootless podman is scanned above)
        if have docker && [[ $DOCKER_IS_PODMAN -eq 0 ]]; then
            local sock=""
            [[ -S "/run/user/$uid/docker.sock" ]] && sock="/run/user/$uid/docker.sock"
            if [[ -n "$sock" ]]; then
                engine_scan "docker-rootless($user)" env DOCKER_HOST="unix://$sock" docker
            elif [[ -d "$home/.local/share/docker" && $ALL_MODE -eq 0 ]]; then
                note "docker-rootless($user): data in $home/.local/share/docker, but the daemon is not running - file system checked only"
                # Without a daemon: search the layer directories directly
                local ov="$home/.local/share/docker/overlay2" files
                if [[ -d "$ov" && $DO_LAYERS -eq 1 ]]; then
                    local layer
                    for layer in "$ov"/*/diff; do
                        scan_layer_dir "$layer"; files="$LAYER_OUT"
                        [[ -n "$files" ]] && add_finding image_files "docker-rootless($user):offline" "$layer: $files"
                    done
                fi
            fi
        fi
    done < <(getent passwd 2>/dev/null || cat /etc/passwd)
}

# ============================================================================
# Output
# ============================================================================
# Categories that count as "installed/in use"; all others are hints
STRONG_CATS=" package package_related snap flatpak file_bin file_lib file_dir process process_lib unit container container_env container_files container_exec image image_env image_files cri_container cri_image listen_port "

compute_status() {
    local i strong=0 weak=0
    for i in "${!F_CAT[@]}"; do
        if [[ "$STRONG_CATS" == *" ${F_CAT[$i]} "* ]]; then strong=1; else weak=1; fi
    done
    if   [[ $strong -eq 1 ]]; then echo "FOUND"
    elif [[ $weak -eq 1 ]];   then echo "HINTS_ONLY"
    else                           echo "NOT_FOUND"
    fi
}

category_counts() {
    local i out="" c
    declare -A cnt
    for i in "${!F_CAT[@]}"; do cnt[${F_CAT[$i]}]=$(( ${cnt[${F_CAT[$i]}]:-0} + 1 )); done
    for c in $(printf '%s\n' "${!cnt[@]}" | sort); do out+="$c=${cnt[$c]} "; done
    printf '%s' "${out% }"
}

# Where a finding is located: host | container:<engine:name> | image:<engine:repo>
finding_scope() {
    local i="$1"
    case "${F_CAT[$i]}" in
        container*|cri_container) printf 'container:%s' "${F_LOC[$i]}" ;;
        image*|cri_image)         printf 'image:%s' "${F_LOC[$i]}" ;;
        *)
            if [[ "${F_DET[$i]}" =~ container=([^[:space:]]+) ]]; then
                printf 'container:%s' "${BASH_REMATCH[1]}"
            else
                printf 'host'
            fi ;;
    esac
}

# Summarize versions: one line per (scope, version) with all sources
# -> arrays V_VER, V_SCOPE, V_SRC (sorted by scope, then version)
V_VER=(); V_SCOPE=(); V_SRC=(); HAS_DISTRO_PKG=0
build_versions() {
    local i scope key src
    declare -A vsrc
    for i in "${!F_CAT[@]}"; do
        [[ -z "${F_VER[$i]}" ]] && continue
        scope=$(finding_scope "$i")
        key="$scope"$'\t'"${F_VER[$i]}"
        src="${F_LOC[$i]}"
        case "${F_CAT[$i]}" in
            container_env|image_env) src="ENV" ;;
            container_exec)
                if [[ -n "${F_PKG[$i]}" ]]; then
                    src="${F_PKG[$i]#*|}"; src="exec:${F_PKG[$i]%%|*}:${src%%|*}"
                else
                    src="${F_DET[$i]#* image=* }"; src="exec:${src%% *}"
                fi ;;
        esac
        [[ "${F_LOC[$i]}" == rpm:* || "${F_LOC[$i]}" == dpkg:* ]] && HAS_DISTRO_PKG=1
        [[ -n "${F_VFULL[$i]}" && "${F_VFULL[$i]}" != "${F_VER[$i]}" && "${F_CAT[$i]}" != file_bin && "${F_CAT[$i]}" != process && "${F_CAT[$i]}" != container_exec ]] \
            && src+=" (${F_VFULL[$i]})"
        vsrc[$key]+="${vsrc[$key]:+, }$src"
    done
    local line
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        V_SCOPE+=("${line%%$'\t'*}")
        V_VER+=("${line#*$'\t'}")
        V_SRC+=("${vsrc[$line]}")
    done < <(printf '%s\n' "${!vsrc[@]}" | sort -t$'\t' -k1,1 -k2,2V)
}

versions_short() {
    local i out=""
    for i in "${!V_VER[@]}"; do out+="${V_VER[$i]}(${V_SCOPE[$i]}),"; done
    printf '%s' "${out%,}"
}

output_text() {
    local status="$1" cats c i n
    echo "=============================================================="
    echo " Component check: '$NAME'"
    echo " Host:   $HOST"
    echo " OS:     $OS_NAME"
    echo " Time:   $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "=============================================================="
    echo
    echo "[versions]  (upstream version for CVE matching)"
    if [[ $ALL_MODE -eq 1 ]]; then
        echo "  ('*' mode: the version of each package is listed below)"
    elif [[ ${#V_VER[@]} -eq 0 ]]; then
        echo "  no version found"
    else
        local wv=7 ws=5
        for i in "${!V_VER[@]}"; do
            (( ${#V_VER[$i]} > wv )) && wv=${#V_VER[$i]}
            (( ${#V_SCOPE[$i]} > ws )) && ws=${#V_SCOPE[$i]}
        done
        printf "  %-${wv}s  %-${ws}s  %s\n" "VERSION" "WHERE" "SOURCES"
        for i in "${!V_VER[@]}"; do
            printf "  %-${wv}s  %-${ws}s  %s\n" "${V_VER[$i]}" "${V_SCOPE[$i]}" "${V_SRC[$i]}"
        done
    fi
    if [[ $HAS_DISTRO_PKG -eq 1 ]]; then
        echo "  Note: distribution packages often contain backported security fixes."
        echo "  For CVE matching, also compare the package release in parentheses with"
        echo "  the vendor advisories (RHSA/RLSA, DSA/DLA, USN, SUSE-SU)."
    fi
    cats=$(printf '%s\n' "${F_CAT[@]}" | awk '!seen[$0]++')
    for c in $cats; do
        echo
        echo "[$c]"
        n=0
        for i in "${!F_CAT[@]}"; do
            [[ "${F_CAT[$i]}" == "$c" ]] || continue
            n=$((n + 1))
            if [[ $n -le $MAX_PER_CAT ]]; then
                local vtxt=""
                [[ -n "${F_VFULL[$i]}" && "${F_DET[$i]}" != *"${F_VFULL[$i]}"* ]] && vtxt="version=${F_VFULL[$i]} "
                printf '  %s  %s%s\n' "${F_LOC[$i]}" "$vtxt" "${F_DET[$i]}"
            fi
        done
        [[ $n -gt $MAX_PER_CAT ]] && echo "  ... and $((n - MAX_PER_CAT)) more (increase --max or use -o json)"
    done
    if [[ ${#NOTES[@]} -gt 0 ]]; then
        echo
        echo "[notes]"
        for i in "${NOTES[@]}"; do echo "  - $i"; done
    fi
    echo
    echo "--------------------------------------------------------------"
    output_summary "$status"
}

output_summary() {
    printf 'RESULT host=%s component=%s status=%s versions=%s findings=%d %s\n' \
        "$HOST" "$NAME" "$1" "$(versions_short)" "${#F_CAT[@]}" "$(category_counts)"
}

output_json() {
    local status="$1" i sep=""
    printf '{"host":"%s","os":"%s","os_id":"%s","os_version_id":"%s","os_like":"%s","kernel":"%s","component":"%s","status":"%s","timestamp":"%s","script_version":"%s","root":%s,' \
        "$(json_escape "$HOST")" "$(json_escape "$OS_NAME")" \
        "$(json_escape "$OS_ID")" "$(json_escape "$OS_VERSION_ID")" "$(json_escape "$OS_LIKE")" \
        "$(json_escape "$(uname -r 2>/dev/null)")" \
        "$(json_escape "$NAME")" "$status" \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$SCRIPT_VERSION" "$([[ $IS_ROOT -eq 1 ]] && echo true || echo false)"
    printf '"counts":{'
    local kv k v
    for kv in $(category_counts); do
        k=${kv%%=*}; v=${kv#*=}
        printf '%s"%s":%s' "$sep" "$k" "$v"; sep=","
    done
    printf '},"versions":['
    sep=""
    for i in "${!V_VER[@]}"; do
        printf '%s{"version":"%s","scope":"%s","sources":"%s"}' "$sep" \
            "$(json_escape "${V_VER[$i]}")" "$(json_escape "${V_SCOPE[$i]}")" "$(json_escape "${V_SRC[$i]}")"
        sep=","
    done
    printf '],"distro_packages":%s' "$([[ $HAS_DISTRO_PKG -eq 1 ]] && echo true || echo false)"
    printf ',"findings":['
    sep=""
    # No subshells in these loops ('*' mode produces thousands of findings)
    local pmgr pname psrc pevr pos posver pjson jc jl jd jv jf
    if [[ $ALL_MODE -eq 1 ]]; then
        # Compact findings: the Salt return of a host with thousands of
        # packages must stay below the master's max_event_size (default 1 MB).
        # No detail/version_full; source only if it differs from the name.
        for i in "${!F_CAT[@]}"; do
            IFS='|' read -r pmgr pname psrc pevr pos posver <<<"${F_PKG[$i]}"
            pjson=""
            if [[ -n "$psrc" && "$psrc" != "$pname" ]]; then je "$psrc"; pjson+=",\"source\":\"$JE\""; fi
            if [[ -n "$pos" ]]; then
                je "$pos"; pjson+=",\"os_id\":\"$JE\""
                je "$posver"; pjson+=",\"os_version_id\":\"$JE\""
            fi
            je "${F_LOC[$i]}"; jl=$JE; je "${F_VER[$i]}"; jv=$JE
            je "$pmgr"; pmgr=$JE; je "$pname"; pname=$JE; je "$pevr"; pevr=$JE
            printf '%s{"category":"%s","location":"%s","version":"%s","pkg":{"mgr":"%s","name":"%s","evr":"%s"%s}}' \
                "$sep" "${F_CAT[$i]}" "$jl" "$jv" "$pmgr" "$pname" "$pevr" "$pjson"
            sep=","
        done
    else
    for i in "${!F_CAT[@]}"; do
        pjson=""
        if [[ -n "${F_PKG[$i]}" ]]; then
            IFS='|' read -r pmgr pname psrc pevr pos posver <<<"${F_PKG[$i]}"
            je "$pmgr"; pmgr=$JE; je "$pname"; pname=$JE; je "$psrc"; psrc=$JE
            je "$pevr"; pevr=$JE; je "$pos"; pos=$JE; je "$posver"; posver=$JE
            printf -v pjson ',"pkg":{"mgr":"%s","name":"%s","source":"%s","evr":"%s","os_id":"%s","os_version_id":"%s"}' \
                "$pmgr" "$pname" "$psrc" "$pevr" "$pos" "$posver"
        fi
        je "${F_CAT[$i]}"; jc=$JE; je "${F_LOC[$i]}"; jl=$JE; je "${F_DET[$i]}"; jd=$JE
        je "${F_VER[$i]}"; jv=$JE; je "${F_VFULL[$i]}"; jf=$JE
        printf '%s{"category":"%s","location":"%s","detail":"%s","version":"%s","version_full":"%s"%s}' \
            "$sep" "$jc" "$jl" "$jd" "$jv" "$jf" "$pjson"
        sep=","
    done
    fi
    printf '],"containers":['
    sep=""
    for i in "${!CTR_LOC[@]}"; do
        je "${CTR_LOC[$i]}"; jl=$JE; je "${CTR_IMG[$i]}"; jd=$JE; je "${CTR_STATUS[$i]}"; jv=$JE
        je "${CTR_ENV[$i]:-}"; jx=$JE
        printf '%s{"location":"%s","id":"%s","image":"%s","status":"%s","env":"%s"}' "$sep" "$jl" "${CTR_ID[$i]}" "$jd" "$jv" "$jx"
        sep=","
    done
    printf '],"notes":['
    sep=""
    for i in "${NOTES[@]}"; do
        printf '%s"%s"' "$sep" "$(json_escape "$i")"; sep=","
    done
    printf ']}\n'
}

# ============================================================================
# Main
# ============================================================================
if [[ $ALL_MODE -eq 1 ]]; then
    note "Mode '*': only distribution packages are checked (host and running containers); files, processes, units, images and stopped containers are skipped"
    phase "host packages"
    check_packages_all
    phase "containers"
    [[ $DO_CONTAINERS -eq 1 && $DO_EXEC -eq 1 ]] && check_containers
else
    phase "packages"
    check_packages
    phase "file search"
    [[ $DO_FILES -eq 1 ]] && check_files
    phase "processes"
    check_processes
    phase "systemd units"
    check_units
    phase "container definitions"
    check_container_defs
    phase "containers"
    [[ $DO_CONTAINERS -eq 1 ]] && check_containers
fi
phase "writing result"

STATUS=$(compute_status)
if [[ $ALL_MODE -eq 1 ]]; then
    # one version per package is in the findings; a [versions] summary of
    # thousands of packages would only duplicate them
    [[ ${#F_CAT[@]} -gt 0 ]] && HAS_DISTRO_PKG=1
else
    build_versions
fi
case "$OUTPUT" in
    json)
        # A large result (many containers with thousands of packages) would
        # exceed Salt's max_event_size (default 1 MB) and arrive as
        # VALUE_TRIMMED: then it is sent gzip-compressed and base64-encoded
        # in one line 'PKGSCOPE-GZ:<data>' (about a tenth of the size).
        # Decode by hand: sed 's/^PKGSCOPE-GZ://' | base64 -d | gunzip
        # Not on a terminal, and only when gzip and base64 exist.
        if [[ -t 1 ]] || ! command -v gzip >/dev/null 2>&1 || ! command -v base64 >/dev/null 2>&1; then
            output_json "$STATUS"
        else
            JSON_OUT=$(output_json "$STATUS")
            if [[ ${#JSON_OUT} -gt $GZIP_ABOVE ]]; then
                printf 'PKGSCOPE-GZ:'
                printf '%s\n' "$JSON_OUT" | gzip -9 | base64 | tr -d '\n'
                printf '\n'
            else
                printf '%s\n' "$JSON_OUT"
            fi
        fi ;;
    summary) output_summary "$STATUS" ;;
    *)       output_text "$STATUS" ;;
esac
exit 0
