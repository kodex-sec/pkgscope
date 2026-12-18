"""Configuration for pkgscope.

Precedence: defaults < /etc/pkgscope.json < ~/.config/pkgscope/config.json
            < --config FILE < command line
The files of the former name (compscan) are still read: /etc/compscan.json
and ~/.config/compscan/config.json as long as the new one does not exist.
"""
import copy
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

# Default file search on the hosts: where software is installed, no data
# areas (/var, /home, /data ... can be huge). "~/x" = x in every home.
DEFAULT_SEARCH_PATHS = ["/etc", "/opt", "/usr", "/bin", "/sbin", "/lib", "/lib64",
                        "/srv/www", "/var/www", "/var/opt", "/app", "/apps", "/appl",
                        "~/bin", "~/.local/bin", "~/.local/lib"]

DEFAULTS = {
    # --- Execution ----------------------------------------------------------
    "backend": "salt",                      # salt | ssh | local | fake - chosen at the first start
                                            # (Salt found: salt, else a question), then settings page S
    "ssh_hosts_file": "",                   # hosts CSV for backend ssh (default: ~/.config/pkgscope/hosts.csv, <repo>/hosts.csv)
    "ssh_cmd": ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"],
    "ssh_parallel": 10,                     # hosts checked at the same time
    "cve_parallel_hosts": 4,                # CVE check: hosts checked at the same time (1-16)
    "use_kev": True,                        # mark CVEs of the CISA KEV catalog (exploited in the wild)
    "kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "cve_processes_per_core": 2,            # CVE check of full scans: worker processes per core (max. 64 in all)
    "cve_processes": 0,                     # instead a fixed number of worker processes (1 = none); 0 = per core
    "salt_with_ssh": True,                  # backend salt + hosts file: ssh for the hosts Salt does not reach
    "salt_cmd": ["salt"],                   # e.g. ["sudo", "salt"] or test/fake-salt
    "script_src": "salt://pkgscope/pkgscope-check.sh",
    "local_script": os.path.join(os.path.dirname(HERE), "salt", "pkgscope",
                                 "pkgscope-check.sh"),
    "default_target": "*",
    "timeout": 900,                         # seconds (salt -t and cmd.script timeout)
    "batch": "",                            # e.g. "20" or "10%"
    "check_args": "",                       # extra arguments for pkgscope-check.sh

    # --- CVE matching -------------------------------------------------------
    "auto_cve": True,                       # start CVE matching automatically for each returning minion
    "min_severity": "HIGH",                 # initial severity filter: UNKNOWN (= all), LOW, MEDIUM, HIGH, CRITICAL
    "severity_source": "cvss",              # severity from: cvss (score) or distro (the distribution's rating)
    "only_vulnerable": False,               # True = start with "vulnerable only" (key v): hosts
                                            # without CVEs and unaffected packages hidden
    "include_related_packages": False,      # also check python3-requests and similar
    "use_osv": True,
    "use_nvd": True,                        # upstream versions (containers, /usr/local) via NVD
    "osv_url": "https://api.osv.dev/v1",
    "nvd_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "nvd_api_key": "",                      # optional, raises the NVD rate limit considerably
    "http_timeout": 30,
    "proxy": "",                            # empty = HTTPS_PROXY from the environment
    # --- Containers and deep search on the hosts (settings page 'S') -------
    "scan_containers": True,                # docker/podman/nerdctl (False = --no-containers)
    "container_exec": True,                 # look into running containers (False = --no-exec)
    "rootless": True,                       # rootless containers of the users (False = --no-rootless)
    # deep search: processes whose name is only in their arguments are not
    # reported when a word of their command line or of a parent's matches
    # (space-separated patterns; default: Salt commands and the jobs they run)
    "process_ignore": "salt salt-* *__salt.tmp* salt://*",
    "bin_version": True,                    # deep search: call found programs with --version
    "image_layers": True,                   # deep search: search image layers on disk
    "include_remote": False,                # deep search: also search NFS/CIFS/sshfs mounts (--include-remote)
    "cmd_timeout": 30,                      # seconds per command on the host (docker, rpm ...)
    "find_timeout": 300,                    # seconds for the file search (deep search)
    "sort": "Target",                       # sort order at start: Target, OS, Containers, Packages, CVEs
    "cve_sort": "CVSS",                     # order of the CVE tab: CVSS (highest first), Package, CVEs, Severity
    "message_seconds": 5,                   # how long messages stay above the key list

    # --- File search on the hosts (settings page 'S') ----------------------
    "file_search": True,                    # False = pkgscope-check.sh --no-files
    "deep_search": False,                   # True = whole file system (/), slow
    "search_paths": list(DEFAULT_SEARCH_PATHS),   # searched directories; "~/x" = x in
                                            # the home of root and every user
    "search_paths_extra": [],               # own paths added on the settings page

    "cache_dir": "",                        # OSV/NVD answers (expire after cache_ttl_hours);
                                            # empty = cache/ in the program directory
                                            # (fallback: ~/.cache/pkgscope if not writable)
    "log_dir": "",                          # log file pkgscope.log (scans, CVE checks, memory);
                                            # empty = log/ in the program directory
                                            # (fallback: ~/.cache/pkgscope/log if not writable)
    "log_debug": False,                     # also every OSV/NVD request
    "results_dir": "",                      # scan results; empty = results/ in the program
                                            # directory (fallback: <cache_dir>/results if not writable).
                                            # They are kept until the next scan of the same
                                            # component + target overwrites them.
    "cache_ttl_hours": 24,

    # --- Distribution -> OSV ecosystem(s) -----------------------------------
    # Key: os-release ID, optionally with the major version ("rhel:10" takes
    # precedence over "rhel"). Unknown IDs fall back to ID_LIKE.
    # Placeholders: {major} {minor} {version} {sp} (SUSE: " SP5" or "")
    #               {minor_range} -> major.0, major.1 ... major.minor (one entry each)
    #               {ubuntu}      -> "Ubuntu:22.04:LTS" or "Ubuntu:23.10"
    # All entries are queried, matches are merged per CVE.
    #
    # Rocky/Alma rebuild RHEL packages with identical versions; the Red Hat
    # advisories (RHSA) are more complete in OSV and are therefore queried as
    # well. Red Hat uses binary package names (python3), Rocky source names
    # (python3.12) - pkgscope queries both.
    "ecosystems": {
        "rhel":                ["Red Hat:enterprise_linux:{major}::baseos",
                                "Red Hat:enterprise_linux:{major}::appstream",
                                "Red Hat:enterprise_linux:{major}::crb"],
        "rhel:10":             ["Red Hat:enterprise_linux:{minor_range}"],
        "rocky":               ["Rocky Linux:{major}",
                                "Red Hat:enterprise_linux:{major}::baseos",
                                "Red Hat:enterprise_linux:{major}::appstream",
                                "Red Hat:enterprise_linux:{major}::crb"],
        "rocky:10":            ["Rocky Linux:{major}", "Red Hat:enterprise_linux:{minor_range}"],
        "almalinux":           ["AlmaLinux:{major}",
                                "Red Hat:enterprise_linux:{major}::baseos",
                                "Red Hat:enterprise_linux:{major}::appstream",
                                "Red Hat:enterprise_linux:{major}::crb"],
        "almalinux:10":        ["AlmaLinux:{major}", "Red Hat:enterprise_linux:{minor_range}"],
        "centos":              ["Red Hat:enterprise_linux:{major}::baseos",
                                "Red Hat:enterprise_linux:{major}::appstream"],
        "ol":                  ["Red Hat:enterprise_linux:{major}::baseos",
                                "Red Hat:enterprise_linux:{major}::appstream"],
        "debian":              ["Debian:{major}"],
        "ubuntu":              ["{ubuntu}"],
        # SLES: packages live in modules (Basesystem, Web and Scripting, ...)
        "sles":                ["SUSE:Linux Enterprise Server {major}{sp}",
                                "SUSE:Linux Enterprise Module for Basesystem {major}{sp}",
                                "SUSE:Linux Enterprise Module for Server Applications {major}{sp}",
                                "SUSE:Linux Enterprise Module for Web and Scripting {major}{sp}",
                                "SUSE:Linux Enterprise Module for Python 3 {major}{sp}",
                                "SUSE:Linux Enterprise Module for Development Tools {major}{sp}",
                                "SUSE:Linux Enterprise Module for Legacy {major}{sp}"],
        "sles_sap":            ["SUSE:Linux Enterprise Server for SAP Applications {major}{sp}",
                                "SUSE:Linux Enterprise Module for Basesystem {major}{sp}",
                                "SUSE:Linux Enterprise Module for Server Applications {major}{sp}",
                                "SUSE:Linux Enterprise Module for Web and Scripting {major}{sp}",
                                "SUSE:Linux Enterprise Module for Python 3 {major}{sp}"],
        "sled":                ["SUSE:Linux Enterprise Desktop {major}{sp}",
                                "SUSE:Linux Enterprise Module for Basesystem {major}{sp}"],
        "opensuse-leap":       ["openSUSE:Leap {version}"],
        "opensuse-tumbleweed": ["openSUSE:Tumbleweed"],
        "alpine":              ["Alpine:v{major}.{minor}"],
        # Wolfi: rolling (VERSION_ID is a date), one ecosystem; Chainguard
        # images are built from Wolfi packages
        "wolfi":               ["Wolfi"],
        "chainguard":          ["Chainguard", "Wolfi"],
        # Azure Linux 3 (AKS nodes, ID azurelinux); CBL-Mariner 2 is its
        # former name (ID mariner) - OSV has both as "Azure Linux:<major>"
        "azurelinux":          ["Azure Linux:{major}"],
        "mariner":             ["Azure Linux:{major}"],
    },

    # --- Component -> CPE (vendor:product) for NVD -------------------------
    "cpe": {
        "python": "python:python", "php": "php:php", "openssl": "openssl:openssl",
        "nginx": "f5:nginx", "httpd": "apache:http_server", "apache2": "apache:http_server",
        "apache": "apache:http_server", "tomcat": "apache:tomcat", "log4j": "apache:log4j",
        "node": "nodejs:node.js", "nodejs": "nodejs:node.js", "openjdk": "oracle:openjdk",
        "java": "oracle:openjdk", "postgresql": "postgresql:postgresql",
        "postgres": "postgresql:postgresql", "mysql": "oracle:mysql",
        "mariadb": "mariadb:mariadb", "redis": "redis:redis", "curl": "haxx:curl",
        "libcurl": "haxx:curl", "openssh": "openbsd:openssh", "sshd": "openbsd:openssh",
        "sudo": "sudo_project:sudo", "bash": "gnu:bash", "glibc": "gnu:glibc",
        "perl": "perl:perl", "ruby": "ruby-lang:ruby", "git": "git-scm:git",
        "samba": "samba:samba", "bind": "isc:bind", "haproxy": "haproxy:haproxy",
        "squid": "squid-cache:squid", "vim": "vim:vim", "zlib": "zlib:zlib",
        "xz": "tukaani:xz", "go": "golang:go", "golang": "golang:go",
        "podman": "podman_project:podman", "elasticsearch": "elastic:elasticsearch",
        "mongodb": "mongodb:mongodb", "grafana": "grafana:grafana",
        "jenkins": "jenkins:jenkins", "wordpress": "wordpress:wordpress",
        "kubernetes": "kubernetes:kubernetes", "rsync": "samba:rsync",
        "openldap": "openldap:openldap", "postfix": "postfix:postfix",
        "exim": "exim:exim", "dovecot": "dovecot:dovecot", "memcached": "memcached:memcached",
    },
}

USER_CONFIG = os.path.expanduser("~/.config/pkgscope/config.json")
LEGACY_USER_CONFIG = os.path.expanduser("~/.config/compscan/config.json")   # former name


def user_config_file():
    """User config to read: the new one, else the one of the former name."""
    if not os.path.isfile(USER_CONFIG) and os.path.isfile(LEGACY_USER_CONFIG):
        return LEGACY_USER_CONFIG
    return USER_CONFIG


def user_settings():
    """Content of the user config file ({} if there is none)."""
    try:
        with open(user_config_file()) as fh:
            return json.load(fh)
    except (OSError, IOError, ValueError):
        return {}


def save_user(updates):
    """Merge 'updates' into the user config file (~/.config/pkgscope/config.json)
    and return its path."""
    data = user_settings()          # also takes over the file of the former name
    data.update(updates)
    d = os.path.dirname(USER_CONFIG)
    if not os.path.isdir(d):
        os.makedirs(d, 0o700)
    tmp = USER_CONFIG + ".tmp"
    # private: may hold the NVD API key and the proxy
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.rename(tmp, USER_CONFIG)
    return USER_CONFIG


CONFIG_FILES = [
    "/etc/compscan.json",       # former name
    "/etc/pkgscope.json",
]


def _merge(base, extra):
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def load(path=None):
    cfg = copy.deepcopy(DEFAULTS)
    files = list(CONFIG_FILES) + [user_config_file()]
    if path:
        files.append(path)
    loaded = []
    for f in files:
        if f and os.path.isfile(f):
            with open(f) as fh:
                _merge(cfg, json.load(fh))
            loaded.append(f)
    # cache_dir / results_dir stay as configured ("" = default, "~" unexpanded):
    # cache_path() and ps_backend.results_dirs() resolve them
    cfg["_loaded_from"] = loaded
    return cfg


REPO = os.path.dirname(HERE)          # program directory (results/, cache/)
HOME_CACHE = os.path.expanduser("~/.cache/pkgscope")


def _writable(d):
    """d exists and is writable, or can be created."""
    while d and not os.path.isdir(d):
        d = os.path.dirname(d)
    return bool(d) and os.access(d, os.W_OK)


def cache_path(cfg):
    """Directory of the CVE answer cache: cache_dir, else cache/ in the
    program directory, else (not writable) ~/.cache/pkgscope."""
    if cfg.get("cache_dir"):
        return os.path.expanduser(cfg["cache_dir"])
    d = os.path.join(REPO, "cache")
    return d if _writable(d) else HOME_CACHE


def short_path(path):
    """Path for display: the home directory as '~' (no user name on screen)."""
    home = os.path.expanduser("~")
    if path and home and home != "/" and (path == home or path.startswith(home + os.sep)):
        return "~" + path[len(home):]
    return path


def write_example(path):
    """Writes the defaults as a template."""
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    with open(path, "w") as fh:
        json.dump(DEFAULTS, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
