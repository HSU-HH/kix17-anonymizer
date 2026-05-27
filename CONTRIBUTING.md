# Contributing

Thanks for considering a contribution to `kix17-anonymizer`. This is a small,
focused utility – issues and PRs that keep it simple are very welcome.

## Ground rules

- The Python scripts must remain **standard-library only**. No third-party
  runtime dependencies; this keeps the toolkit deployable on locked-down
  database hosts.
- **Never commit fixtures that originate from real ticket data**, even
  anonymized. Synthetic samples are fine; please document how they were
  generated.
- **Never commit credentials.** `.cnf`, `.env`, salt files and JSONL output are
  ignored by `.gitignore`; please keep it that way.
- Bash scripts target `bash >= 4` with `set -euo pipefail`. Use `shellcheck`
  before submitting.

## Development setup

```bash
git clone https://github.com/<org>/kix17-anonymizer.git
cd kix17-anonymizer
python3 -m py_compile anonymize_dump.py harden_anonymized_jsonl.py
bash -n kix17_prefilter_dump.sh prepare_handoff.sh
```

A real end-to-end test needs a populated KIX17 schema; for unit-style changes
to the redactor, a minimal synthetic dump directory is sufficient.

## Pull requests

- Keep PRs focused; mix unrelated changes into separate PRs.
- Update `README.md` and any affected help text when you add or change a flag.
- Add an entry to `CHANGELOG.md` under the *Unreleased* heading.

## Issue reporting

Please include:

- KIX17 version and the relevant table layouts (`describe/` output from the
  discovery step is ideal).
- Exact command you ran, plus the stderr output.
- A redacted excerpt of the failing input where applicable.

For sensitive findings, see [`SECURITY.md`](./SECURITY.md).
