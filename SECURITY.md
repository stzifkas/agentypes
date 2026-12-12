# Security policy

agentypes is a security tool, so a weakness in it can give users false confidence. Reports are welcome and taken seriously.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |
| < 0.1 | no |

## Reporting

Please report privately through GitHub's **Report a vulnerability** button (Security tab, private vulnerability reporting). Do not open a public issue.

Include what you expected the guarantee to be (see [docs/threat-model.md](docs/threat-model.md)), code that breaks it, and the checker and versions used. You will get an acknowledgement within 7 days and a fix or a documented limitation as soon as practical; fixes ship as patch releases with a GitHub security advisory.

## In scope

* Code that type-checks and lints clean but breaks a guarantee in the threat model.
* Forging, altering, replaying or extending an approval token without the key.
* An adapter that builds a tool without the approval gate its `@tool_spec` requires.

## Out of scope

* Prompt injection succeeding against a model: fencing is documented as risk reduction, not prevention.
* Bypasses through `cast`, `# type: ignore`, `Any`, `# noqa`, `unsafe_text()` or private attributes, which the threat model lists as escape hatches.
