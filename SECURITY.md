# Security policy

kiwi-modules holds the modules that kiwi-server installs on the machines of a
network: which containers run, with which settings and which firewall rules.
If you find a security problem in it, please tell us privately first, so that a
fix is out before others learn about the problem.

## Report a vulnerability

- **On GitHub:** open a private report at
  <https://github.com/derlocke-ng/kiwi-modules/security/advisories/new>
  (the repository's **Security** tab, **Report a vulnerability**). Only the
  maintainers see it.
- **By e-mail:** `SECURITY-CONTACT-PLACEHOLDER` (**placeholder**: the owner
  fills in an address, or deletes this line, before this policy is merged).

Please do not open a public issue, pull request or discussion about a
vulnerability.

Tell us what is affected (the kiwi-modules version, the module and its
settings), how to reproduce it or what an attacker can do with it, and whether
you know that it is already being exploited.

A problem in kiwi-server itself, or one where you are not sure which repository
it belongs to, can be reported in
[kiwi-server](https://github.com/derlocke-ng/kiwi-server/security/advisories/new).
If it belongs to the other repository, we move it there. A problem in an
application that a module runs (Nextcloud, Pi-hole, Immich …) belongs to that
application's own project; tell us too if the module's settings make it worse.

## What happens then

| Step | When |
|---|---|
| We confirm that we have your report. | within 3 working days |
| We tell you whether we see a vulnerability, and how severe it is. | within 10 working days |
| A fix for a critical or high severity is released. | within 30 days |
| A fix for a medium or low severity is released. | within 90 days |
| A vulnerability that is already being exploited is looked at. | within 24 hours after we learn of it |

We keep you informed while we work on it. If we cannot keep a time, we tell
you why and when instead. Please keep the problem private until the fix is
released, and at most 90 days after your report.

Where the EU Cyber Resilience Act (Regulation 2024/2847) requires it, we report
a vulnerability that is being exploited through ENISA's single reporting
platform, in the times the act sets.

## Supported versions

Security fixes go into the newest release only. A fix comes as a new release;
older releases do not get one.

| Version | Security fixes |
|---|---|
| The newest release ([Releases](https://github.com/derlocke-ng/kiwi-modules/releases/latest)) | yes |
| Every older release | no: update to the newest release |

kiwi-server carries a release of kiwi-modules. A fix here reaches the machines
with the next kiwi-server release that carries it; update kiwi-server to get
it.

Security fixes are made for as long as the project is maintained. If that
ends, this file says so at least 12 months before the last fix.

## How fixes are announced

- The release notes (`CHANGELOG.md` and the GitHub release) list the fix under
  a **Security** entry. The kiwi-server release that carries it says so too.
- A GitHub security advisory of this repository says which versions are
  affected and which release fixes the problem. It gets a CVE number when the
  problem warrants one. With your consent, it names you.

## SBOM and scans

Each release has a software bill of materials (SBOM) attached: CycloneDX JSON
files made by Syft, one of this repository's tree
(`kiwi-modules-<version>.cdx.json`) and one of each of its own images in
`images/` (`<image>-<tag>.cdx.json`). Trivy, a vulnerability scanner, checks
those images once a week; its findings are in the repository's **Security**
tab. The workflows are `.github/workflows/sbom.yml` and
`.github/workflows/image-scan.yml`.
