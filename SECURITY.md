# Security Policy

Maintainer: **Daniel G. Cosenza from FNX Labs**.

## Scope

This repository generates and deploys the public GitHub Pages catalog at
<https://catalog.fnxlabs.net.ar/> summarizing the container images published under
`github.com/dgcosenza/*-docker`. It contains no runtime secrets, credentials, or
infrastructure-specific data.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories at
<https://github.com/dgcosenza/dgcosenza.github.io/security/advisories/new>.
For vulnerabilities affecting an individual container image, report them on that
image's `*-docker` repository.

## Continuous Fuzzing

Catalog generation parses untrusted external data, including repository
`versions.json` documents, GitHub and registry API payloads, GHCR HTML, OCI
image configuration, README badge text, and CI job logs. Those parsers are
fuzzed with Atheris under ClusterFuzzLite:

- Pull requests run `.github/workflows/cflite-pr.yml` in code-change mode.
- `.github/workflows/cflite-batch.yml` runs a longer daily batch on `main`.
- Harnesses live in `fuzz/` and fail closed on unexpected exceptions.

Fuzzing is isolated from the GitHub Pages deploy workflow and does not change
publish behavior. Crash reproducers should be reported privately using the
advisory link above.

## Disclosure & Response Timeline

- **Initial acknowledgment:** within 72 hours of receiving a private report.
- **Triage & remediation:** confirmed issues are patched promptly and published
  via automated CI workflows once verified.
- **Coordinated disclosure:** please allow reasonable time for remediation
  before public disclosure so users can update safely.
