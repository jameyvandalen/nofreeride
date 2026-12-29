# Security Policy

## Supported versions

Only the latest published version of `nofreeride` gets security fixes.

## Reporting a vulnerability

Please don't open a public issue. Report it privately through
[GitHub private vulnerability reporting](https://github.com/jameyvandalen/nofreeride/security/advisories/new).

Include the version, the steps to reproduce it, and what an attacker could do.
Please remove any real keys or private code first. This is a solo-maintained
project, so please allow a few days for a reply.

## What counts as a vulnerability

- Scanning a project runs code from that project
- `nofreeride` changes files or makes network requests during a scan
- Output exposes the value of a secret key
- A problem in the published npm package or its release process

Missed bugs and false alarms are not vulnerabilities in `nofreeride`.
Please report those as a [normal issue](https://github.com/jameyvandalen/nofreeride/issues).

If you find a vulnerability in someone else's app, report it to that app's
maintainers, not here.
