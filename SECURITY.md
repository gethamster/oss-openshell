# Security Policy

This repository is Hamster's fork of [OpenShell](https://github.com/ai-openshell/openshell).
Hamster maintains it and handles security reports for it.

## Reporting a vulnerability

Report vulnerabilities in this fork through
[GitHub's private reporting form](https://github.com/gethamster/oss-openshell/security/advisories/new)
(**Report a vulnerability** on the repository's Security tab), or by email to
**max@tryhamster.com**. Only you and the
Hamster maintainers can see the report. Do not disclose vulnerabilities in
public issues, discussions or pull requests.

If the problem is also in upstream OpenShell, report it to upstream as well,
through [their security policy](https://github.com/ai-openshell/openshell/security/policy),
and tell us that you did. We do not handle reports for upstream releases.

You can prepare the report with the
[advisory template](.agents/skills/create-security-advisory/assets/advisory-template.md).
Include:

- The affected commit, release or image digest.
- What the problem is, its impact, and what an attacker needs to exploit it.
- Reproduction steps and what you observed, or the code path that shows it.
- The relevant deployment and policy configuration, with secrets and personal
  information removed.

AI tools may help you investigate and write the report, but a person must check
it and be able to explain the attack. Raw scanner output or agent transcripts
on their own are not enough.

## What to expect

We acknowledge the report, assess it, and agree a disclosure date with you.
Please keep the details confidential until then. We aim to publish a GitHub
security advisory together with a fix or a mitigation.

## Supported versions

Security fixes land on `main` and ship in the next release of this fork. Older
releases do not receive backports.
