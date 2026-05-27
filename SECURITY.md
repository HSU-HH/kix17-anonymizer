# Security policy

## Supported versions

This is a single-branch project; only the `main` branch is supported. Fixes
are released as new tags from `main`.

## Reporting a vulnerability

If you believe you have found a security issue in `kix17-anonymizer`,
**please do not open a public GitHub issue.** Instead, open a private security
advisory via the GitHub *Security* tab on this repository, or e-mail the
maintainers listed in the repository metadata.

Please include:

- A clear description of the issue and its impact.
- Steps to reproduce, ideally with a minimal synthetic input.
- Any suggested mitigations.

We aim to acknowledge reports within five working days.

## Scope

In scope:

- Bypasses of the deterministic redactor that allow personal data, secrets or
  internal identifiers to leak into the JSONL output.
- Credential or salt leakage through the dump, handoff or audit artefacts.
- Code-injection or shell-injection issues in the Bash drivers.

Out of scope:

- The completeness of the LLM-based pass. The LLM is best-effort; review
  `risk_flags` and `llm_review_flags` before publishing data.
- Vulnerabilities in MariaDB/MySQL, the Azure OpenAI API or the host OS.
