# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report them privately via GitHub: on the repository page open
**Security → Report a vulnerability**. Only the maintainer can see the
report.

Helpful in a report:

- what is affected (the console UI `pkgscope/`, the check script
  `salt/pkgscope/pkgscope-check.sh`, the CVE matching)
- the version (`pkgscope.py --version`, `SCRIPT_VERSION` in the check
  script) and how pkgscope was run (Salt, ssh, local)
- steps to reproduce, and what an attacker could achieve

You will get an answer as soon as possible. Once a fix is available, the
report is published as a GitHub security advisory, crediting you unless you
prefer otherwise.

## Supported versions

Only the latest version on the `main` branch receives fixes.

## Scope

In scope, for example:

- the check script, which runs **as root** on the scanned hosts: command
  injection, unsafe handling of file names, container names or package
  data, anything that changes a host although the script should only read
- the console UI: injection through scan results or CVE data, result and
  cache files readable by other users, credentials (NVD API key, proxy)
  leaking into logs, results or network requests
- data sent to OSV.dev or the NVD beyond ecosystem, package name and
  version

Out of scope:

- wrong or missing CVE data from OSV.dev or the NVD - please report it to
  the respective source (or to the distribution's security team)
- vulnerabilities in the scanned hosts or containers themselves
