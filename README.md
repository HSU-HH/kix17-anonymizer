# kix17-anonymizer

Toolkit for producing a queue-filtered, anonymized JSONL export from a
[KIX17](https://www.kixdesk.com/) (OTRS-based) MariaDB/MySQL database, suitable
as a corpus for retrieval-augmented generation (RAG) experiments or for safer
sharing of historical helpdesk tickets.

The pipeline consists of four steps:

1. **Discovery** – inspect schema, tables and queue counts.
2. **Filtered dump** – `mysqldump` only the rows that belong to selected queues
   and time windows (no full 15 GB dump required).
3. **Anonymization** – deterministic local redaction (regex + login/name lookup
   from the dumped `users` / `customer_user` tables) and an optional
   Azure OpenAI / Foundry pass that scrubs remaining personal or
   security-sensitive content from the already redacted text.
4. **Handoff** – package only the cleared JSONL plus audit data for copy/sync;
   raw SQL, salt, LLM cache and credentials are explicitly excluded.

> ⚠️ **Scope** – this is a *KIX17* tool (OTRS schema with `ticket`, `article`,
> `users`, `customer_user`, `customer_company`, `queue`, `dynamic_field*` and
> `ticket_history` tables). KIX18 has a different data model and is not
> supported.

## Layout

| File                          | Purpose                                                            |
|-------------------------------|--------------------------------------------------------------------|
| `discover_schema.sql`         | Standalone SQL discovery queries.                                  |
| `kix17_prefilter_dump.sh`     | Bash driver for discovery and queue-filtered `mysqldump`.          |
| `anonymize_dump.py`           | Reads a dump directory and writes anonymized JSONL + audit JSON.   |
| `harden_anonymized_jsonl.py`  | Re-applies the deterministic redactor to an existing JSONL file.   |
| `prepare_handoff.sh`          | Packages cleared JSONL + audit + checksums for copy/sync.          |
| `examples/`                   | Sample MySQL options file, stopword list and Azure env template.   |

## Requirements

- Bash ≥ 4, GNU coreutils, `mysql` and `mysqldump` clients (MariaDB or MySQL).
- Python ≥ 3.8. The Python scripts only use the standard library.
- A read-only database user that can `SELECT` on the KIX17 schema.

## Quick start

```bash
# 1. Create a local MySQL options file with read-only credentials.
cp examples/readonly.cnf.example readonly.cnf
chmod 600 readonly.cnf
$EDITOR readonly.cnf

# 2. Discovery
./kix17_prefilter_dump.sh discover \
  --database kix17 \
  --output-dir ./out/discovery \
  --defaults-extra-file ./readonly.cnf

# 3. Small sample dump (e.g. 100 newest tickets from queues starting with "Support")
./kix17_prefilter_dump.sh dump \
  --database kix17 \
  --output-dir ./out/sample-100 \
  --queue-name-like 'Support%' \
  --limit 100 \
  --defaults-extra-file ./readonly.cnf

# 4. Deterministic-only anonymization (no LLM)
python3 ./anonymize_dump.py \
  --dump-dir ./out/sample-100 \
  --output-jsonl ./out/sample-100/anonymized_tickets.jsonl \
  --audit-json   ./out/sample-100/anonymization_audit.json

# 5. Optional: hardening pass on an existing JSONL
python3 ./harden_anonymized_jsonl.py \
  --input-jsonl  ./out/sample-100/anonymized_tickets.jsonl \
  --output-jsonl ./out/sample-100/anonymized_tickets.hardened.jsonl \
  --audit-json   ./out/sample-100/anonymization_audit.hardened.json

# 6. Handoff bundle (no raw dump, no salt, no secrets)
./prepare_handoff.sh \
  --run-name sample-100 \
  --input-jsonl ./out/sample-100/anonymized_tickets.hardened.jsonl \
  --audit-json  ./out/sample-100/anonymization_audit.hardened.json \
  --output-root ./handoff \
  --readme-source ./README.md
```

### Optional Azure OpenAI / Foundry pass

After the deterministic pass you can route the already-redacted text through a
chat-completions endpoint to catch residual semantic risks (names without
greeting prefix, addresses paraphrased in free text, etc.):

```bash
# Azure OpenAI (classic) endpoint
export AZURE_OPENAI_ENDPOINT='https://<resource>.openai.azure.com'

# or Foundry / AZD endpoint in /openai/v1/ format
export AZURE_EXISTING_AIPROJECT_ENDPOINT='https://<resource>.openai.azure.com/openai/v1/'

export AZURE_OPENAI_API_KEY='...'
export AZURE_OPENAI_DEPLOYMENT='<your-deployment-name>'
export AZURE_OPENAI_API_VERSION='2025-01-01-preview'

python3 ./anonymize_dump.py \
  --dump-dir ./out/sample-100 \
  --output-jsonl ./out/sample-100/anonymized_tickets.llm.jsonl \
  --audit-json   ./out/sample-100/anonymization_audit.llm.json \
  --llm-mode online \
  --llm-workers 4 \
  --resume \
  --llm-fail-open

unset AZURE_OPENAI_API_KEY
```

`--resume` skips records that are already present in the output JSONL (keyed by
`source_ticket_hash`), so long runs can be restarted safely. Use
`--llm-fail-open` to keep the regex output and flag the record on LLM errors
instead of aborting the whole run. Entra-ID tokens may be passed via
`AZURE_OPENAI_AUTH_TOKEN` instead of `AZURE_OPENAI_API_KEY`.

Set `--llm-workers` between 1 and 8 depending on the throughput allowed by your
deployment.

## Configuration for your installation

A few values are KIX-installation-specific:

| Option                            | Purpose                                                                       |
|-----------------------------------|-------------------------------------------------------------------------------|
| `--ticket-hook` / `KIX_TICKET_HOOK` | KIX/OTRS *TicketHook* prefix, e.g. `Ticket`, `INC`, `UniBwH`. Default: empty (match bare numbers). |
| `--source-name` / `KIX_ANON_SOURCE_NAME` | Written to the JSONL `source` field and used as `document_id` prefix. Default: `kix17_ticket_dump`. |
| `--stopwords-file`                | UTF-8 text file (one term per line, `#` for comments). Terms are excluded from name/login redaction so common organisation words (city names, "Rechenzentrum", etc.) do not get over-redacted. |
| `--redact-organizations`          | Additionally redact `customer_company` fields. Off by default.                 |

A sample stopword list is provided in `examples/stopwords.example.txt`.

## Output schema

Each line of the output JSONL is one ticket document:

```json
{
  "document_id": "kix17_ticket_dump_b3533ad1c1128065",
  "source": "kix17_ticket_dump",
  "source_ticket_hash": "sha256:...",
  "created_at": "2026-04-20 09:30:16",
  "changed_at": "2026-04-20 09:37:45",
  "article_count": 2,
  "title": "Anonymized title",
  "text":  "Anonymized ticket transcript with articles...",
  "redaction_counts": {"EMAIL": 4, "URL": 1},
  "risk_flags": [],
  "llm_review_flags": [],
  "safety_review_required": false,
  "manual_review_recommended": false
}
```

For RAG ingestion, embed `text` and keep `document_id`, `title`, `created_at`,
`article_count`, `risk_flags` and `llm_review_flags` as metadata. Do not
expose `source_ticket_hash` to end users.

## Security & privacy notes

- **Use a read-only database user.** The dump tool only issues `SELECT` and
  `SHOW`-style statements, but file-level least privilege is still recommended.
- **Run on the KIX test system or in an isolated restore environment**, never
  in front of a production instance.
- **Never commit credentials.** Use a `*.cnf` options file with `chmod 600`,
  or `--user`/`--host` with secret-managed values, or a TLS connection via
  `--defaults-extra-file`.
- **Salt files are secret.** `anonymization_salt.txt` is written into the
  output directory with `0600` permissions. It allows linking
  `source_ticket_hash` back to ticket IDs and must not leave the host.
- **Attachments are not exported by default.** Add `--include-attachments` to
  the dump step only after a separate data-protection review – attachments
  often contain IDs, screenshots, signatures or logs.
- **Review `risk_flags` and `llm_review_flags`** before publishing the
  anonymized corpus. `prepare_handoff.sh` automatically separates clear and
  review-required records.

## Contributing

See [`CONTRIBUTING.md`](./CONTRIBUTING.md). Security issues: please follow
[`SECURITY.md`](./SECURITY.md).

## License

[MIT](./LICENSE).
