#!/usr/bin/env bash
set -euo pipefail

RUN_NAME=""
INPUT_JSONL=""
AUDIT_JSON=""
OUTPUT_ROOT="./handoff"
README_SOURCE=""
FORCE=0

usage() {
  cat <<'EOF'
Usage:
  prepare_handoff.sh --run-name NAME --input-jsonl FILE --audit-json FILE [options]

Options:
  --output-root DIR       Root for copy/sync handoff folders. Default: ./handoff
  --readme-source FILE    Optional project README copied to docs/.
  --force                 Replace an existing handoff run directory.

The created directory contains only:
  data/anonymized_tickets.jsonl
  data/anonymized_tickets.clean.jsonl
  review/review_required.jsonl
  review/manual_review_recommended.jsonl
  review/review_index.tsv
  review/handoff_counts.json
  audit/anonymization_audit.json
  checksums/SHA256SUMS
  MANIFEST.txt
  README_HANDOFF.md

Raw SQL dumps, salts, API keys, caches and temporary files are never copied.
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

log() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

shell_quote() {
  local value="$1"
  printf "'%s'" "${value//\'/\'\\\'\'}"
}

parse_args() {
  [[ $# -gt 0 ]] || { usage; exit 1; }
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --run-name)
        RUN_NAME="${2:-}"; shift 2 ;;
      --input-jsonl)
        INPUT_JSONL="${2:-}"; shift 2 ;;
      --audit-json)
        AUDIT_JSON="${2:-}"; shift 2 ;;
      --output-root)
        OUTPUT_ROOT="${2:-}"; shift 2 ;;
      --readme-source)
        README_SOURCE="${2:-}"; shift 2 ;;
      --force)
        FORCE=1; shift ;;
      -h|--help)
        usage; exit 0 ;;
      *)
        die "Unknown option: $1" ;;
    esac
  done

  [[ -n "$RUN_NAME" ]] || die "--run-name is required."
  [[ "$RUN_NAME" =~ ^[A-Za-z0-9._-]+$ ]] || die "--run-name may only contain letters, numbers, dot, underscore and dash."
  [[ -n "$INPUT_JSONL" ]] || die "--input-jsonl is required."
  [[ -n "$AUDIT_JSON" ]] || die "--audit-json is required."
  [[ -f "$INPUT_JSONL" ]] || die "input JSONL not found: $INPUT_JSONL"
  [[ -f "$AUDIT_JSON" ]] || die "audit JSON not found: $AUDIT_JSON"
  [[ "$INPUT_JSONL" == *.jsonl ]] || die "--input-jsonl must point to a .jsonl file."
  [[ "$AUDIT_JSON" == *.json ]] || die "--audit-json must point to a .json file."
  if [[ -n "$README_SOURCE" ]]; then
    [[ -f "$README_SOURCE" ]] || die "README source not found: $README_SOURCE"
  fi
}

file_size() {
  wc -c < "$1" | tr -d ' '
}

create_review_splits() {
  local target_dir="$1"
  python3 - "$target_dir" <<'PY'
import json
import os
import sys

target_dir = sys.argv[1]
source = os.path.join(target_dir, "data", "anonymized_tickets.jsonl")
clean_path = os.path.join(target_dir, "data", "anonymized_tickets.clean.jsonl")
required_path = os.path.join(target_dir, "review", "review_required.jsonl")
manual_path = os.path.join(target_dir, "review", "manual_review_recommended.jsonl")
index_path = os.path.join(target_dir, "review", "review_index.tsv")
counts_path = os.path.join(target_dir, "review", "handoff_counts.json")

counts = {
    "total": 0,
    "clean": 0,
    "review_required": 0,
    "manual_review_recommended_only": 0,
}

def flag_text(value):
    if not value:
        return ""
    return ",".join(str(item) for item in value)

with open(source, encoding="utf-8") as src, \
        open(clean_path, "w", encoding="utf-8") as clean, \
        open(required_path, "w", encoding="utf-8") as required, \
        open(manual_path, "w", encoding="utf-8") as manual, \
        open(index_path, "w", encoding="utf-8") as index:
    index.write("document_id\tcategory\trisk_flags\tllm_review_flags\tcreated_at\tarticle_count\n")
    for line in src:
        record = json.loads(line)
        counts["total"] += 1
        risk_flags = record.get("risk_flags") or []
        review_flags = record.get("llm_review_flags") or []
        safety_required = bool(record.get("safety_review_required") or risk_flags)
        manual_recommended = bool(record.get("manual_review_recommended") or risk_flags or review_flags)
        if safety_required:
            category = "review_required"
            counts["review_required"] += 1
            required.write(json.dumps(record, ensure_ascii=False) + "\n")
        elif manual_recommended:
            category = "manual_review_recommended"
            counts["manual_review_recommended_only"] += 1
            manual.write(json.dumps(record, ensure_ascii=False) + "\n")
        else:
            category = "clean"
            counts["clean"] += 1
            clean.write(json.dumps(record, ensure_ascii=False) + "\n")
        index.write(
            "%s\t%s\t%s\t%s\t%s\t%s\n" % (
                record.get("document_id", ""),
                category,
                flag_text(risk_flags),
                flag_text(review_flags),
                record.get("created_at", ""),
                record.get("article_count", ""),
            )
        )

with open(counts_path, "w", encoding="utf-8") as handle:
    json.dump(counts, handle, ensure_ascii=False, indent=2, sort_keys=True)
    handle.write("\n")
PY
}

write_handoff_readme() {
  local target="$1"
  cat > "$target" <<EOF
# KIX17 Ticket Handoff: $RUN_NAME

Dieses Verzeichnis ist fuer Copy/Paste oder Sync bestimmt und enthaelt nur
anonymisierte Arbeitsdaten.

Enthalten:

- \`data/anonymized_tickets.jsonl\`: alle anonymisierten Ticket-Dokumente.
- \`data/anonymized_tickets.clean.jsonl\`: nur Tickets ohne harte Rest-Risiken
  und ohne LLM-Review-Hinweise.
- \`review/review_required.jsonl\`: anonymisierte Tickets mit harten
  Rest-Risikoflags; vor Weitergabe pruefen oder ausschliessen.
- \`review/manual_review_recommended.jsonl\`: Tickets ohne harte Rest-Risiken,
  aber mit LLM-Review-Hinweisen.
- \`review/review_index.tsv\`: kompakter Index mit Dokument-ID und Flags.
- \`review/handoff_counts.json\`: Zaehler fuer clean/review/manual-review.
- \`audit/anonymization_audit.json\`: Audit-Metadaten, Redaktionszaehler und
  Rest-Risikoflags.
- \`checksums/SHA256SUMS\`: SHA-256-Pruefsummen.
- \`MANIFEST.txt\`: Erzeugungszeit, Quellartefakte und Dateigroessen.

Nicht enthalten:

- SQL-Rohdump oder Tabellenexporte.
- \`anonymization_salt.txt\`.
- LLM-Cache-Dateien.
- API-Keys, MySQL-Credentials oder sonstige Secrets.

Tickets mit \`safety_review_required=true\` oder nicht-leeren \`risk_flags\`
sollten vor externer Weitergabe fachlich/datenschutzseitig geprueft werden.
Wenn nur unmittelbar verwendbare Daten weitergegeben werden sollen, nutze
\`data/anonymized_tickets.clean.jsonl\`.
EOF
}

main() {
  parse_args "$@"

  local target_dir="$OUTPUT_ROOT/$RUN_NAME"
  if [[ -e "$target_dir" ]]; then
    [[ "$FORCE" == "1" ]] || die "handoff directory already exists: $target_dir (use --force to replace)"
    case "$(readlink -f "$target_dir")" in
      "$(readlink -f "$OUTPUT_ROOT")"/*) rm -rf -- "$target_dir" ;;
      *) die "refusing to remove unexpected path: $target_dir" ;;
    esac
  fi

  mkdir -p "$target_dir/data" "$target_dir/audit" "$target_dir/checksums" "$target_dir/docs" "$target_dir/review"
  cp -- "$INPUT_JSONL" "$target_dir/data/anonymized_tickets.jsonl"
  cp -- "$AUDIT_JSON" "$target_dir/audit/anonymization_audit.json"
  if [[ -n "$README_SOURCE" ]]; then
    cp -- "$README_SOURCE" "$target_dir/docs/toolkit_README.md"
  fi

  create_review_splits "$target_dir"
  write_handoff_readme "$target_dir/README_HANDOFF.md"

  {
    echo "run_name=$RUN_NAME"
    echo "created_at=$(date -Iseconds)"
    echo "created_by=$(id -un 2>/dev/null || whoami)"
    echo "host=$(hostname)"
    echo "source_jsonl=$(readlink -f "$INPUT_JSONL")"
    echo "source_audit=$(readlink -f "$AUDIT_JSON")"
    echo "target_dir=$(readlink -f "$target_dir")"
    echo "jsonl_bytes=$(file_size "$target_dir/data/anonymized_tickets.jsonl")"
    echo "clean_jsonl_bytes=$(file_size "$target_dir/data/anonymized_tickets.clean.jsonl")"
    echo "audit_bytes=$(file_size "$target_dir/audit/anonymization_audit.json")"
    echo "handoff_counts=$(tr -d '\n' < "$target_dir/review/handoff_counts.json")"
    echo "copy_command=scp -r $(shell_quote "$(readlink -f "$target_dir")") <target-host-or-path>/"
    echo "sync_command=rsync -av --delete $(shell_quote "$(readlink -f "$target_dir")/") <target-host-or-path>/"
  } > "$target_dir/MANIFEST.txt"

  (
    cd "$target_dir"
    {
      find data audit review docs -type f -print | sort
      printf '%s\n' README_HANDOFF.md MANIFEST.txt
    } > checksums/.filelist
    xargs sha256sum < checksums/.filelist > checksums/SHA256SUMS
    rm -f checksums/.filelist
  )

  log "Handoff ready: $target_dir"
  log "Review: $target_dir/README_HANDOFF.md"
}

main "$@"
