#!/usr/bin/env python3
"""Apply the deterministic safety redactor to an existing anonymized JSONL file."""

import argparse
import collections
import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from anonymize_dump import (
    Redactor,
    combine_counts,
    detect_residual_risks,
    load_stopwords,
    set_runtime_stopwords,
)


JsonDict = Dict[str, object]
SEMANTIC_RISK_FLAGS = {
    "address_possible",
    "account_id_possible",
    "person_name_possible",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Harden an existing anonymized KIX JSONL file.")
    parser.add_argument("--input-jsonl", required=True, type=Path)
    parser.add_argument("--output-jsonl", required=True, type=Path)
    parser.add_argument("--audit-json", required=True, type=Path)
    parser.add_argument(
        "--ticket-hook",
        default=os.environ.get("KIX_TICKET_HOOK", ""),
        help="KIX/OTRS TicketHook prefix; same semantics as in anonymize_dump.py.",
    )
    parser.add_argument(
        "--stopwords-file",
        type=Path,
        default=None,
        help="Optional UTF-8 text file with one stopword per line.",
    )
    return parser.parse_args(argv)


def process(args: argparse.Namespace) -> JsonDict:
    if args.ticket_hook is not None:
        os.environ["KIX_TICKET_HOOK"] = args.ticket_hook
    set_runtime_stopwords(load_stopwords(args.stopwords_file))
    # Re-import so the Redactor picks up the configured ticket-hook regex.
    from anonymize_dump import Redactor as ConfiguredRedactor  # noqa: PLC0415
    redactor = ConfiguredRedactor(collections.defaultdict(set))
    args.output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    args.audit_json.parent.mkdir(parents=True, exist_ok=True)

    audit: JsonDict = {
        "input_jsonl": str(args.input_jsonl),
        "output_jsonl": str(args.output_jsonl),
        "records_seen": 0,
        "records_written": 0,
        "redaction_counts": {},
        "residual_risk_counts": {},
        "llm_review_flag_counts": {},
        "safety_review_required_count": 0,
        "manual_review_recommended_count": 0,
    }

    with args.input_jsonl.open("r", encoding="utf-8") as source, args.output_jsonl.open("w", encoding="utf-8") as target:
        for line in source:
            record = json.loads(line)
            audit["records_seen"] = int(audit["records_seen"]) + 1

            total_counts = record.get("redaction_counts") or {}
            title, title_counts = redactor.redact(str(record.get("title") or ""))
            text, text_counts = redactor.redact(str(record.get("text") or ""))
            total_counts = combine_counts(total_counts, title_counts)  # type: ignore[arg-type]
            total_counts = combine_counts(total_counts, text_counts)

            old_risk_flags = set(str(flag) for flag in (record.get("risk_flags") or []))
            detected_risk_flags = set(detect_residual_risks(text))
            risk_flags = sorted((old_risk_flags & SEMANTIC_RISK_FLAGS) | detected_risk_flags)
            llm_review_flags = sorted(set(str(flag) for flag in (record.get("llm_review_flags") or [])))

            record["title"] = title
            record["text"] = text
            record["redaction_counts"] = total_counts
            record["risk_flags"] = risk_flags
            record["safety_review_required"] = bool(risk_flags)
            record["manual_review_recommended"] = bool(risk_flags or llm_review_flags)

            target.write(json.dumps(record, ensure_ascii=False) + "\n")
            audit["records_written"] = int(audit["records_written"]) + 1
            audit["redaction_counts"] = combine_counts(audit["redaction_counts"], total_counts)  # type: ignore[arg-type]
            risk_counter = collections.Counter(audit["residual_risk_counts"])  # type: ignore[arg-type]
            risk_counter.update(risk_flags)
            audit["residual_risk_counts"] = dict(risk_counter)
            review_counter = collections.Counter(audit["llm_review_flag_counts"])  # type: ignore[arg-type]
            review_counter.update(llm_review_flags)
            audit["llm_review_flag_counts"] = dict(review_counter)
            if record["safety_review_required"]:
                audit["safety_review_required_count"] = int(audit["safety_review_required_count"]) + 1
            if record["manual_review_recommended"]:
                audit["manual_review_recommended_count"] = int(audit["manual_review_recommended_count"]) + 1

    args.audit_json.write_text(json.dumps(audit, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return audit


def main(argv: Optional[Sequence[str]] = None) -> None:
    audit = process(parse_args(argv))
    print(
        "Hardened {records_written}/{records_seen} records. Residual risks: {residual_risk_counts}".format(**audit)
    )


if __name__ == "__main__":
    main()
