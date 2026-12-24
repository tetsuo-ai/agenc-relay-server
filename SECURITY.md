# Security Policy

## Project status

AgenC Relay is pre-release software. Reports against `main` are welcome.

## Report privately

Do not open a public issue or pull request for a suspected vulnerability.
Email **security@agenc.tech** with:

- the affected commit, crate, or command;
- the expected and observed behavior;
- a minimal reproduction or malformed input when safe;
- the likely confidentiality, integrity, privacy, or availability impact; and
- any suggested mitigation.

Do not include live credentials, private keys, user content, network
addresses, or third-party secrets. The maintainers will acknowledge a
good-faith report, establish a private coordination channel, and agree on
disclosure timing before publication.

## High-value report areas

Reports are especially useful when they concern parser totality, unchecked
allocation, panic or denial of service, identity or authorization confusion,
cryptographic-profile integration, downgrade behavior, federation replay or
equivocation, persistence rollback, secret exposure, or metadata leakage.

Other bugs and feature requests belong in the issue tracker.
