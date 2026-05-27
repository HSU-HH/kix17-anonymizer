# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial public release of the KIX17 ticket anonymization toolkit.
- `kix17_prefilter_dump.sh` – discovery and queue-filtered `mysqldump`.
- `anonymize_dump.py` – deterministic redaction with optional Azure OpenAI /
  Foundry pass; configurable TicketHook prefix, source name and stopword list.
- `harden_anonymized_jsonl.py` – re-apply the deterministic redactor to an
  existing JSONL file (no LLM cost).
- `prepare_handoff.sh` – package only cleared JSONL + audit + checksums for
  copy/sync.
- `examples/` with a MySQL options template, stopword list and Azure env
  template.
