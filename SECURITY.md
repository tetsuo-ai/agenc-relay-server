# Security Policy

## Status

AgenC Relay is pre-release software. Nobody from outside has reviewed its security yet: neither the
relay nor the protocol for [encrypted conversations](docs/encrypted-conversations.md), which was
made for this project on top of MLS. Do not rely on it where a mistake would put people in danger.

[Who has to trust whom](docs/architecture.md#2-who-has-to-trust-whom) says what the relay protects,
what it does not, and which cryptography is meant to withstand a quantum computer.

## Report a vulnerability

Do not open a public issue or pull request. Write to **security@agenc.tech** with

- the commit, and the crate or command,
- what happens, and what should happen,
- the shortest way to show it, or the input, if that is safe,
- what somebody could do with it, and
- an idea for the repair, if you have one.

Leave out real passwords, private keys, messages of people, and addresses. The maintainers confirm
that they have the report, talk to you in private, and agree with you on when it becomes public.

Reports about `main` are welcome. Most useful are faults in reading what others send, memory or work
without a limit, crashes from outside, mistaken identities or permissions, wrong use of
cryptography, a weaker connection than asked for, requests that count twice between relays, an old
database that passes for the current one, and secrets or private facts that come out.

Other faults and wishes belong into the public issues.
