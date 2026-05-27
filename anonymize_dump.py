#!/usr/bin/env python3
"""
Anonymize a filtered KIX17 mysqldump into JSONL records for RAG experiments.

The script performs a deterministic local redaction pass first. An optional
Azure OpenAI/Foundry chat-completions pass can then inspect the already
redacted text and remove remaining personal or security-sensitive details.
"""

import argparse
import collections
import concurrent.futures
import getpass
import hashlib
import json
import os
import random
import re
import secrets
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple


JsonDict = Dict[str, object]
Row = Dict[str, object]


TABLES_NEEDED = (
    "ticket",
    "article",
    "users",
    "customer_user",
    "customer_company",
)

TEXT_COLUMNS = (
    "title",
    "a_subject",
    "a_from",
    "a_to",
    "a_cc",
    "a_reply_to",
    "a_body",
)

def _ticket_hook_prefix() -> str:
    """Return the configured KIX TicketHook prefix (e.g. 'Ticket', 'UniBwH').

    Set via --ticket-hook on the CLI or the KIX_TICKET_HOOK environment variable.
    When empty the redactor matches bare KIX ticket numbers only.
    """
    return os.environ.get("KIX_TICKET_HOOK", "").strip()


def _ticket_id_regex(prefix: str) -> "re.Pattern[str]":
    if prefix:
        prefix_escaped = re.escape(prefix)
        return re.compile(rf"(?:\[?{prefix_escaped}#)?\b20\d{{12,18}}\b\]?", re.IGNORECASE)
    return re.compile(r"\b20\d{12,18}\b")


def _build_risk_patterns(ticket_hook: str):
    return (
        (
            "birth_date_possible",
            re.compile(
                r"(?i)\b(?:geburtsdatum|geb\.?[- ]?datum|geb\.?|geboren(?:\s+am)?|date\s+of\s+birth|dob)\b"
                r".{0,40}\b(?:\d{1,2}[./-]\d{1,2}[./-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2})\b"
            ),
        ),
        ("email_possible", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
        ("ip_or_hostname_possible", re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")),
        ("url_possible", re.compile(r"\b(?:https?|ftp)://[^\s<>()\"']+", re.IGNORECASE)),
        ("account_id_possible", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")),
        (
            "phone_possible",
            re.compile(
                r"(?i)\b(?:telefon(?:nummer)?|tel\.?\s*(?:nr\.?)?|handy(?:nummer)?|mobil(?:nummer)?|rufnummer|phone|mobile)\b"
                r".{0,30}(?:\+|00)?\d[\d\s()/.-]{5,}\d"
            ),
        ),
        (
            "secret_possible",
            re.compile(
                r"(?i)\b(?:passwort|password|kennwort|secret|token|api[_-]?key)\b\s*[:=]\s*[^\s,;]+|"
                r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b"
            ),
        ),
        ("ticket_id_possible", _ticket_id_regex(ticket_hook)),
    )


RISK_PATTERNS = _build_risk_patterns(_ticket_hook_prefix())

ALLOWED_LLM_RISK_FLAGS = {
    "person_name_possible",
    "birth_date_possible",
    "email_possible",
    "phone_possible",
    "address_possible",
    "account_id_possible",
    "ticket_id_possible",
    "ip_or_hostname_possible",
    "url_possible",
    "secret_possible",
    "free_text_uncertain",
}

LLM_PROMPT_VERSION = "kix-anon-risk-v4"


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def as_text(value: object) -> str:
    if value is None:
        return ""
    return str(value)


def norm_ws(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Anonymize a filtered KIX17 dump directory into JSONL.",
    )
    parser.add_argument(
        "--dump-dir",
        required=True,
        type=Path,
        help="Directory produced by kix17_prefilter_dump.sh.",
    )
    parser.add_argument(
        "--output-jsonl",
        required=True,
        type=Path,
        help="Target JSONL file for anonymized ticket documents.",
    )
    parser.add_argument(
        "--audit-json",
        type=Path,
        help="Target audit JSON. Default: output-jsonl with .audit.json suffix.",
    )
    parser.add_argument(
        "--salt-file",
        type=Path,
        help="Salt file for deterministic source hashes. Default: output directory anonymization_salt.txt.",
    )
    parser.add_argument(
        "--limit-tickets",
        type=int,
        default=0,
        help="Limit number of tickets processed after sorting by create_time/id. Default: all.",
    )
    parser.add_argument(
        "--llm-mode",
        choices=("off", "online"),
        default="off",
        help="Optional Foundry/Azure OpenAI anonymization pass. Default: off.",
    )
    parser.add_argument(
        "--llm-cache",
        type=Path,
        help="JSONL cache for LLM chunk responses. Default: output-jsonl with .llm-cache.jsonl suffix.",
    )
    parser.add_argument(
        "--llm-chunk-chars",
        type=int,
        default=12000,
        help="Maximum characters per LLM request chunk. Default: 12000.",
    )
    parser.add_argument(
        "--llm-fail-open",
        action="store_true",
        help="On LLM failure, keep regex output and flag the record instead of exiting.",
    )
    parser.add_argument(
        "--llm-workers",
        type=int,
        default=1,
        help="Parallel LLM worker requests for --llm-mode online. Default: 1.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Append to an existing output JSONL and skip tickets already present by source_ticket_hash.",
    )
    parser.add_argument(
        "--redact-organizations",
        action="store_true",
        help="Also redact organization/company names found in customer_company.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=0,
        help="Optional deterministic shuffle seed before --limit-tickets. Default: no shuffle.",
    )
    parser.add_argument(
        "--progress-every",
        type=int,
        default=25,
        help="Write progress to stderr every N processed tickets. Use 0 to disable. Default: 25.",
    )
    parser.add_argument(
        "--ticket-hook",
        default=os.environ.get("KIX_TICKET_HOOK", ""),
        help=(
            "KIX/OTRS TicketHook prefix used in ticket references "
            "(e.g. 'Ticket', 'INC', 'UniBwH'). Default: empty (match bare ticket "
            "numbers only). Can also be set via KIX_TICKET_HOOK."
        ),
    )
    parser.add_argument(
        "--source-name",
        default=os.environ.get("KIX_ANON_SOURCE_NAME", "kix17_ticket_dump"),
        help=(
            "Value written to the 'source' field of each JSONL record and used as "
            "the document_id prefix. Default: kix17_ticket_dump."
        ),
    )
    parser.add_argument(
        "--stopwords-file",
        type=Path,
        default=None,
        help=(
            "Optional UTF-8 text file with one stopword per line. Lines beginning "
            "with '#' are ignored. Stopwords are excluded from name/login term "
            "redaction to avoid over-redacting common organisation terms."
        ),
    )
    return parser.parse_args(argv)


def parse_schema_columns(schema_path: Path) -> Dict[str, List[str]]:
    columns: Dict[str, List[str]] = {}
    current: Optional[str] = None
    if not schema_path.exists():
        return columns

    for line in schema_path.read_text(encoding="utf-8", errors="replace").splitlines():
        create_match = re.match(r"CREATE TABLE `([^`]+)` \(", line)
        if create_match:
            current = create_match.group(1)
            columns[current] = []
            continue
        if current is None:
            continue
        if line.startswith(")") or line.startswith("/*!"):
            current = None
            continue
        column_match = re.match(r"\s*`([^`]+)`\s+", line)
        if column_match:
            columns[current].append(column_match.group(1))
    return columns


def dump_files_for_table(dump_dir: Path, table: str) -> List[Path]:
    data_dir = dump_dir / "data"
    if not data_dir.exists():
        fail(f"data directory not found below dump-dir: {data_dir}")
    return sorted(data_dir.glob(f"*_{table}.sql"))


def iter_insert_statements(path: Path) -> Iterator[str]:
    buffer: List[str] = []
    in_insert = False
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not in_insert:
                if line.startswith("INSERT INTO "):
                    in_insert = True
                    buffer = [line]
                    if line.rstrip().endswith(";"):
                        yield "".join(buffer)
                        in_insert = False
                continue

            buffer.append(line)
            if line.rstrip().endswith(";"):
                yield "".join(buffer)
                in_insert = False


def parse_identifier_list(text: str) -> List[str]:
    return re.findall(r"`([^`]+)`", text)


def find_values_keyword(sql: str, start: int) -> int:
    match = re.search(r"\bVALUES\b", sql[start:], flags=re.IGNORECASE)
    if not match:
        raise ValueError("INSERT statement has no VALUES keyword")
    return start + match.start()


def parse_insert(sql: str, schema_columns: Dict[str, List[str]]) -> Tuple[str, List[str], str]:
    match = re.match(r"INSERT INTO\s+`([^`]+)`\s*", sql, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        raise ValueError("not an INSERT INTO statement")
    table = match.group(1)
    pos = match.end()
    columns: List[str]

    if pos < len(sql) and sql[pos] == "(":
        depth = 0
        end = pos
        while end < len(sql):
            if sql[end] == "(":
                depth += 1
            elif sql[end] == ")":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        columns = parse_identifier_list(sql[pos : end + 1])
        pos = end + 1
    else:
        columns = schema_columns.get(table, [])

    if not columns:
        raise ValueError(f"no column list available for table {table}")

    values_pos = find_values_keyword(sql, pos)
    values_text = sql[values_pos + len("VALUES") :].strip()
    if values_text.endswith(";"):
        values_text = values_text[:-1]
    return table, columns, values_text


def parse_sql_string(text: str, index: int) -> Tuple[str, int]:
    assert text[index] == "'"
    index += 1
    chars: List[str] = []
    escapes = {
        "0": "\0",
        "b": "\b",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "Z": "\x1a",
        "\\": "\\",
        "'": "'",
        '"': '"',
    }
    while index < len(text):
        char = text[index]
        if char == "'":
            if index + 1 < len(text) and text[index + 1] == "'":
                chars.append("'")
                index += 2
                continue
            return "".join(chars), index + 1
        if char == "\\":
            index += 1
            if index >= len(text):
                chars.append("\\")
                break
            chars.append(escapes.get(text[index], text[index]))
            index += 1
            continue
        chars.append(char)
        index += 1
    raise ValueError("unterminated SQL string")


def convert_sql_token(token: str) -> object:
    token = token.strip()
    if token.upper() == "NULL":
        return None
    if token.startswith("0x") or token.startswith("0X"):
        try:
            return bytes.fromhex(token[2:]).decode("utf-8", errors="replace")
        except ValueError:
            return token
    if re.fullmatch(r"-?\d+", token):
        try:
            return int(token)
        except ValueError:
            return token
    if re.fullmatch(r"-?\d+\.\d+", token):
        try:
            return float(token)
        except ValueError:
            return token
    return token


def parse_sql_values(values_text: str) -> Iterator[List[object]]:
    index = 0
    length = len(values_text)
    while index < length:
        while index < length and values_text[index] in " \r\n\t,":
            index += 1
        if index >= length:
            break
        if values_text[index] != "(":
            raise ValueError(f"expected '(' at values offset {index}")
        index += 1
        row: List[object] = []
        while index < length:
            while index < length and values_text[index] in " \r\n\t":
                index += 1
            if index >= length:
                raise ValueError("unexpected end of VALUES row")
            if values_text[index] == "'":
                value, index = parse_sql_string(values_text, index)
            else:
                start = index
                while index < length and values_text[index] not in ",)":
                    index += 1
                value = convert_sql_token(values_text[start:index])
            row.append(value)
            while index < length and values_text[index] in " \r\n\t":
                index += 1
            if index < length and values_text[index] == ",":
                index += 1
                continue
            if index < length and values_text[index] == ")":
                index += 1
                break
            raise ValueError(f"expected ',' or ')' at values offset {index}")
        yield row


def load_table(dump_dir: Path, table: str, schema_columns: Dict[str, List[str]]) -> List[Row]:
    rows: List[Row] = []
    for file_path in dump_files_for_table(dump_dir, table):
        for statement in iter_insert_statements(file_path):
            parsed_table, columns, values_text = parse_insert(statement, schema_columns)
            if parsed_table != table:
                continue
            for values in parse_sql_values(values_text):
                padded = values + [None] * max(0, len(columns) - len(values))
                rows.append(dict(zip(columns, padded[: len(columns)])))
    return rows


def get_row_id(row: Row) -> Optional[int]:
    value = row.get("id")
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def load_tables(dump_dir: Path, schema_columns: Dict[str, List[str]]) -> Dict[str, List[Row]]:
    tables: Dict[str, List[Row]] = {}
    for table in TABLES_NEEDED:
        tables[table] = load_table(dump_dir, table, schema_columns)
    return tables


def load_or_create_salt(path: Path) -> str:
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_hex(32)
    path.write_text(salt + "\n", encoding="utf-8")
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return salt


def source_hash(salt: str, table: str, source_id: object) -> str:
    digest = hashlib.sha256(f"{salt}:{table}:{source_id}".encode("utf-8")).hexdigest()
    return digest


DEFAULT_STOPWORDS = frozenset({
    "admin",
    "herr",
    "frau",
    "kix",
    "mail",
    "service",
    "support",
})

_RUNTIME_STOPWORDS: set = set(DEFAULT_STOPWORDS)


def load_stopwords(path: Optional[Path]) -> set:
    """Combine the built-in stopwords with optional user-supplied ones."""
    words: set = set(DEFAULT_STOPWORDS)
    if path is None:
        return words
    if not path.exists():
        fail(f"--stopwords-file does not exist: {path}")
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        words.add(line.lower())
    return words


def set_runtime_stopwords(words: Iterable[str]) -> None:
    global _RUNTIME_STOPWORDS
    _RUNTIME_STOPWORDS = {word.lower() for word in words}


def redaction_term_ok(term: str) -> bool:
    term = term.strip()
    if len(term) < 3:
        return False
    if term.lower() in _RUNTIME_STOPWORDS:
        return False
    if re.fullmatch(r"\d+", term):
        return len(term) >= 6
    return True


def add_term(terms: Dict[str, set], label: str, value: object) -> None:
    text = norm_ws(as_text(value))
    if redaction_term_ok(text):
        terms[label].add(text)


def add_name_terms(terms: Dict[str, set], first_name: object, last_name: object) -> None:
    first = norm_ws(as_text(first_name))
    last = norm_ws(as_text(last_name))
    add_term(terms, "NAME", first)
    add_term(terms, "NAME", last)
    if redaction_term_ok(first) and redaction_term_ok(last):
        terms["NAME"].add(f"{first} {last}")
        terms["NAME"].add(f"{last}, {first}")


def build_redaction_terms(tables: Dict[str, List[Row]], redact_organizations: bool) -> Dict[str, set]:
    terms: Dict[str, set] = collections.defaultdict(set)

    for ticket in tables.get("ticket", []):
        add_term(terms, "USER_ID", ticket.get("customer_user_id"))
        add_term(terms, "CUSTOMER_ID", ticket.get("customer_id"))

    for user in tables.get("users", []):
        add_term(terms, "USER_ID", user.get("login"))
        add_name_terms(terms, user.get("first_name"), user.get("last_name"))

    for customer in tables.get("customer_user", []):
        for column in ("login", "customer_id"):
            add_term(terms, "USER_ID", customer.get(column))
        for column in ("email", "email_address"):
            add_term(terms, "EMAIL", customer.get(column))
        add_name_terms(terms, customer.get("first_name"), customer.get("last_name"))
        for column in ("phone", "mobile", "fax"):
            add_term(terms, "PHONE", customer.get(column))
        for column in ("street", "zip"):
            add_term(terms, "ADDRESS", customer.get(column))

    if redact_organizations:
        for company in tables.get("customer_company", []):
            for column in ("customer_id", "name", "street", "zip", "url"):
                add_term(terms, "ORG", company.get(column))

    return terms


class Redactor:
    def __init__(self, terms: Dict[str, set]):
        self.patterns = [
            (
                "BIRTH_DATE",
                re.compile(
                    r"(?i)\b(?:geburtsdatum|geb\.?[- ]?datum|geb\.?|geboren(?:\s+am)?|date\s+of\s+birth|dob)\b"
                    r"\s*[:=,-]?\s*(?:am\s*)?"
                    r"(?:\d{1,2}[./-]\d{1,2}[./-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2})\b"
                ),
                "[BIRTH_DATE]",
            ),
            (
                "BIRTH_DATE",
                re.compile(
                    r"\b(?:\d{1,2}[./-]\d{1,2}[./-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2})\b"
                    r"(?=.{0,40}\b(?:geb\.?|geboren|geburtsdatum|date\s+of\s+birth|dob)\b)",
                    re.IGNORECASE,
                ),
                "[BIRTH_DATE]",
            ),
            (
                "PHONE",
                re.compile(
                    r"(?i)\b(?:telefon(?:nummer)?|tel\.?\s*(?:nr\.?)?|handy(?:nummer)?|mobil(?:nummer)?|rufnummer|phone|mobile)\b"
                    r"\s*[:=,-]?\s*(?:\+|00)?\d[\d\s()/.-]{5,}\d"
                ),
                "[PHONE]",
            ),
            (
                "PHONE",
                re.compile(
                    r"(?i)\b(?:telefon(?:nummer)?|tel\.?\s*(?:nr\.?)?|handy(?:nummer)?|mobil(?:nummer)?|rufnummer|phone|mobile)\b"
                    r"\s*(?:ist|lautet|waere|wäre)?\s*(?:die|der|das)?\s*[:=,-]?\s*(?:\+|00)?\d[\d\s()/.-]{5,}\d"
                ),
                "[PHONE]",
            ),
            (
                "PHONE",
                re.compile(r"(?i)(?:\[PHONE\]|tel:\[PHONE\])[\s,;:/.\-]*(?:\+|00)?\d[\d\s()/.\-]{3,}\d"),
                "[PHONE]",
            ),
            (
                "PHONE",
                re.compile(r"(?i)(?:\[PHONE\]|PHONE\])[^\n]{0,30}(?:\+|00)?\d[\d\s()/.\-]{3,}\d"),
                "[PHONE]",
            ),
            (
                "TAX_ID",
                re.compile(r"(?i)\b(?:st\.?\s*nr\.?|steuernummer|steuer-id|ust-id|ustid)\b\s*[:=,-]?\s*[A-Z]{0,2}\d[\d\s/.-]{5,}\b"),
                "[TAX_ID]",
            ),
            (
                "ACCOUNT_ID",
                re.compile(
                    r"(?i)\b(?:kennung|benutzerkennung|nutzerkennung|login|benutzername|username|user-id|userid|matrikelnummer|personalnummer)\b"
                    r"\s*[:=,-]?\s*[A-Za-z0-9][A-Za-z0-9._-]{2,}\b"
                ),
                "[ACCOUNT_ID]",
            ),
            (
                "ACCOUNT_ID",
                re.compile(
                    r"(?i)\b(?:account|konto|rz-account|ilias-zugang)\b"
                    r"\s*[:=,-]\s*[A-Za-z0-9][A-Za-z0-9._-]{2,}\b"
                ),
                "[ACCOUNT_ID]",
            ),
            (
                "COST_CENTER",
                re.compile(r"(?i)\b(?:kostenstelle|cost\s*center)\b\s*[:=,-]?\s*[A-Za-z0-9][A-Za-z0-9._/-]{2,}\b"),
                "[COST_CENTER]",
            ),
            (
                "SECRET",
                re.compile(
                    r"(?i)\b(password|passwort|kennwort|secret|token|api[_-]?key)\b\s*[:=]\s*[^\s,;]+"
                ),
                lambda_match("[SECRET]"),
            ),
            (
                "URL",
                re.compile(r"\b(?:https?|ftp)://[^\s<>()\"']+", re.IGNORECASE),
                "[URL]",
            ),
            (
                "EMAIL",
                re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
                "[EMAIL]",
            ),
            (
                "IBAN",
                re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b"),
                "[IBAN]",
            ),
            (
                "IPV4",
                re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"),
                "[IPV4]",
            ),
            (
                "IPV6",
                re.compile(
                    r"\b(?:(?:[A-F0-9]{1,4}:){3,7}[A-F0-9]{1,4}|(?:[A-F0-9]{1,4}:){1,7}:|:(?::[A-F0-9]{1,4}){1,7})\b",
                    re.IGNORECASE,
                ),
                "[IPV6]",
            ),
            (
                "MAC",
                re.compile(r"\b[0-9A-F]{2}(?::[0-9A-F]{2}){5}\b", re.IGNORECASE),
                "[MAC]",
            ),
            (
                "TICKET_REF",
                _ticket_id_regex(_ticket_hook_prefix()),
                "[TICKET_REF]",
            ),
            (
                "PHONE",
                re.compile(
                    r"(?<![\w.])(?:(?:\+|00)49[\s()/.\-]*(?:\d[\s()/.\-]*){6,}\d|0\d{2,5}[\s()/.\-]*(?:\d[\s()/.\-]*){5,}\d)(?![\w.])"
                ),
                "[PHONE]",
            ),
            (
                "LONG_TOKEN",
                re.compile(r"\b[A-Za-z0-9][A-Za-z0-9_\-/=]{31,}\b"),
                "[TOKEN]",
            ),
            (
                "PERSON_PHRASE",
                re.compile(
                    r"\b(?:Herrn?|Frau|Dr\.|Prof\.|Professor(?:in)?)\s+(?:[A-Z][\w.\-]{2,}\s+){0,3}[A-Z][\w.\-]{2,}"
                ),
                "[PERSON]",
            ),
        ]

        for label, values in sorted(terms.items()):
            for term in sorted(values, key=len, reverse=True):
                pattern = self._term_pattern(term)
                if pattern is not None:
                    self.patterns.append((label, pattern, f"[{label}]"))

    @staticmethod
    def _term_pattern(term: str):
        escaped = re.escape(term)
        if not escaped:
            return None
        return re.compile(rf"(?<![\w@.\-]){escaped}(?![\w@.\-])", re.IGNORECASE)

    def redact(self, text: str) -> Tuple[str, Dict[str, int]]:
        counts: Dict[str, int] = collections.Counter()
        output = text
        for label, pattern, replacement in self.patterns:
            output, replacements = pattern.subn(replacement, output)
            if replacements:
                counts[label] += replacements
        return output, dict(counts)


def lambda_match(value: str):
    def replace(_):
        return value

    return replace


def article_sort_key(article: Row) -> Tuple[str, int]:
    created = as_text(article.get("create_time") or article.get("incoming_time"))
    article_id = get_row_id(article) or 0
    return created, article_id


def build_ticket_document(ticket: Row, articles: List[Row]) -> str:
    parts: List[str] = []
    title = as_text(ticket.get("title")).strip()
    if title:
        parts.append(f"Titel: {title}")
    created = as_text(ticket.get("create_time")).strip()
    if created:
        parts.append(f"Erstellt: {created}")

    for index, article in enumerate(sorted(articles, key=article_sort_key), start=1):
        section: List[str] = [f"Artikel {index}"]
        created = as_text(article.get("create_time") or article.get("incoming_time")).strip()
        if created:
            section.append(f"Zeit: {created}")
        for label, column in (
            ("Von", "a_from"),
            ("An", "a_to"),
            ("Cc", "a_cc"),
            ("Betreff", "a_subject"),
        ):
            value = as_text(article.get(column)).strip()
            if value:
                section.append(f"{label}: {value}")
        body = as_text(article.get("a_body")).strip()
        if body:
            section.append(body)
        if len(section) > 1:
            parts.append("\n".join(section))

    return "\n\n".join(parts).strip()


def group_articles_by_ticket(articles: List[Row]) -> Dict[int, List[Row]]:
    grouped: Dict[int, List[Row]] = collections.defaultdict(list)
    for article in articles:
        try:
            ticket_id = int(str(article.get("ticket_id")))
        except (TypeError, ValueError):
            continue
        grouped[ticket_id].append(article)
    return grouped


def split_for_llm(text: str, chunk_chars: int) -> List[str]:
    if len(text) <= chunk_chars:
        return [text]
    chunks: List[str] = []
    current: List[str] = []
    current_len = 0
    for paragraph in text.split("\n\n"):
        addition = len(paragraph) + 2
        if current and current_len + addition > chunk_chars:
            chunks.append("\n\n".join(current))
            current = [paragraph]
            current_len = addition
        else:
            current.append(paragraph)
            current_len += addition
    if current:
        chunks.append("\n\n".join(current))
    final_chunks: List[str] = []
    for chunk in chunks:
        if len(chunk) <= chunk_chars:
            final_chunks.append(chunk)
            continue
        for start in range(0, len(chunk), chunk_chars):
            final_chunks.append(chunk[start : start + chunk_chars])
    return final_chunks


class LlmCache:
    def __init__(self, path: Path):
        self.path = path
        self.entries: Dict[str, JsonDict] = {}
        self.lock = threading.Lock()
        if path.exists():
            with path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    key = item.get("key")
                    if isinstance(key, str):
                        self.entries[key] = item
        path.parent.mkdir(parents=True, exist_ok=True)

    def get(self, key: str) -> Optional[JsonDict]:
        with self.lock:
            return self.entries.get(key)

    def put(self, key: str, value: JsonDict) -> None:
        item = {"key": key, **value}
        with self.lock:
            if key in self.entries:
                return
            self.entries[key] = item
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(item, ensure_ascii=False) + "\n")


def normalize_llm_risk_flags(flags: object) -> List[str]:
    if not isinstance(flags, list):
        return []
    return [
        str(flag)
        for flag in flags
        if str(flag) in ALLOWED_LLM_RISK_FLAGS
    ]


class AzureOpenAIAnonymizer:
    def __init__(self, cache: LlmCache, chunk_chars: int):
        self.endpoint = (
            os.environ.get("AZURE_OPENAI_ENDPOINT")
            or os.environ.get("AZURE_EXISTING_AIPROJECT_ENDPOINT")
            or ""
        ).rstrip("/")
        self.api_key = os.environ.get("AZURE_OPENAI_API_KEY", "")
        self.auth_token = os.environ.get("AZURE_OPENAI_AUTH_TOKEN", "")
        self.deployment = (
            os.environ.get("AZURE_OPENAI_DEPLOYMENT")
            or os.environ.get("AZURE_OPENAI_MODEL")
            or self._infer_deployment_from_resource_id()
        )
        self.api_version = os.environ.get("AZURE_OPENAI_API_VERSION", "2025-01-01-preview")
        self.cache = cache
        self.chunk_chars = chunk_chars
        self.use_v1_api = self.endpoint.endswith("/openai/v1")
        missing = []
        if not self.endpoint:
            missing.append("AZURE_OPENAI_ENDPOINT or AZURE_EXISTING_AIPROJECT_ENDPOINT")
        if not self.api_key and not self.auth_token:
            missing.append("AZURE_OPENAI_API_KEY or AZURE_OPENAI_AUTH_TOKEN")
        if not self.deployment:
            missing.append("AZURE_OPENAI_DEPLOYMENT")
        if missing:
            fail("Missing environment variables for --llm-mode online: " + ", ".join(missing))

    @staticmethod
    def _infer_deployment_from_resource_id() -> str:
        resource_id = os.environ.get("AZURE_EXISTING_AIPROJECT_RESOURCE_ID", "").strip("/")
        if "/projects/" not in resource_id:
            return ""
        return resource_id.rsplit("/", 1)[-1]

    def anonymize(self, text: str) -> Tuple[str, List[str]]:
        risk_flags: List[str] = []
        output_chunks: List[str] = []
        for chunk in split_for_llm(text, self.chunk_chars):
            chunk_hash = hashlib.sha256(
                f"{LLM_PROMPT_VERSION}\0{chunk}".encode("utf-8")
            ).hexdigest()
            cached = self.cache.get(chunk_hash)
            if cached:
                output_chunks.append(as_text(cached.get("text")))
                risk_flags.extend(normalize_llm_risk_flags(cached.get("risk_flags")))
                continue
            response = self._call(chunk)
            output_chunks.append(as_text(response.get("text")))
            flags = response.get("risk_flags") or []
            if isinstance(flags, list):
                risk_flags.extend(str(flag) for flag in flags)
            self.cache.put(chunk_hash, response)
            time.sleep(0.1)
        return "\n\n".join(output_chunks), sorted(set(risk_flags))

    def _call(self, text: str) -> JsonDict:
        payload = self._build_payload(text, strict_json=True)
        try:
            return self._post(payload)
        except RuntimeError as exc:
            message = str(exc).lower()
            if "response_format" not in message and "temperature" not in message:
                raise
            fallback_payload = self._build_payload(text, strict_json=False)
            return self._post(fallback_payload)

    def _build_payload(self, text: str, strict_json: bool) -> JsonDict:
        payload: JsonDict = {
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Du anonymisierst deutsch- und englischsprachige IT-Helpdesk-Tickets "
                        "fuer RAG-Training. Entferne alle verbleibenden personenbezogenen Daten, "
                        "Kontaktinformationen, Zugangsdaten, eindeutige Kennungen, exakte interne "
                        "Systemnamen, IPs, URLs und IDs. Erhalte den technischen Sinn. Gib nur JSON "
                        "mit den Schluesseln text und risk_flags zurueck. risk_flags beschreibt nur "
                        "verbleibende Anonymisierungsrisiken, keine fachliche Ticketklassifikation. "
                        "Platzhalter wie [EMAIL], [URL], [PERSON], [TICKET_REF], [IPV4], [PHONE], "
                        "[CUSTOMER_ID], [USER_ID] und [SECRET] gelten als bereits anonymisiert und "
                        "duerfen nicht als Risiko markiert werden. "
                        "Nutze ausschliesslich diese Werte: person_name_possible, email_possible, "
                        "phone_possible, address_possible, account_id_possible, ticket_id_possible, "
                        "ip_or_hostname_possible, url_possible, secret_possible, free_text_uncertain. "
                        "Wenn kein Rest-Risiko sichtbar ist, gib risk_flags als leere Liste zurueck."
                    ),
                },
                {
                    "role": "user",
                    "content": text,
                },
            ],
        }

        if self.use_v1_api:
            payload["model"] = self.deployment
        else:
            payload["temperature"] = 0

        if strict_json:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def _post(self, payload: JsonDict) -> JsonDict:
        if self.use_v1_api:
            url = f"{self.endpoint}/chat/completions"
        else:
            url = (
                f"{self.endpoint}/openai/deployments/{self.deployment}"
                f"/chat/completions?api-version={self.api_version}"
            )
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["api-key"] = self.api_key
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        request = urllib.request.Request(
            url,
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Azure OpenAI HTTP {exc.code}: {detail[:500]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Azure OpenAI request failed: {exc}") from exc

        content = body["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        if "text" not in parsed:
            raise RuntimeError("LLM response JSON did not contain text")
        if "risk_flags" not in parsed:
            parsed["risk_flags"] = []
        parsed["risk_flags"] = normalize_llm_risk_flags(parsed.get("risk_flags"))
        return parsed


def detect_residual_risks(text: str) -> List[str]:
    flags = []
    for label, pattern in RISK_PATTERNS:
        if pattern.search(text):
            flags.append(label)
    return flags


def high_confidence_llm_risks(text: str, llm_flags: Sequence[str]) -> List[str]:
    local_flags = set(detect_residual_risks(text))
    semantic_flags = {
        "person_name_possible",
        "address_possible",
        "account_id_possible",
    }
    kept: List[str] = []
    for flag in llm_flags:
        if flag in semantic_flags:
            kept.append(flag)
        elif flag in local_flags:
            kept.append(flag)
    return sorted(set(kept))


def combine_counts(left: Dict[str, int], right: Dict[str, int]) -> Dict[str, int]:
    counter = collections.Counter(left)
    counter.update(right)
    return dict(counter)


def sanitize_error_message(exc: Exception) -> str:
    message = str(exc)
    api_key = os.environ.get("AZURE_OPENAI_API_KEY", "")
    auth_token = os.environ.get("AZURE_OPENAI_AUTH_TOKEN", "")
    for secret_value in (api_key, auth_token):
        if secret_value:
            message = message.replace(secret_value, "[REDACTED_SECRET]")
    return message[:1200]


def read_existing_output(path: Path) -> Tuple[set, JsonDict]:
    seen = set()
    summary: JsonDict = {
        "tickets_written": 0,
        "redaction_counts": {},
        "residual_risk_counts": {},
        "llm_review_flag_counts": {},
        "safety_review_required_count": 0,
        "manual_review_recommended_count": 0,
    }
    if not path.exists():
        return seen, summary
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            source_ticket_hash = record.get("source_ticket_hash")
            if isinstance(source_ticket_hash, str) and source_ticket_hash:
                seen.add(source_ticket_hash)
            summary["tickets_written"] = int(summary["tickets_written"]) + 1
            summary["redaction_counts"] = combine_counts(
                summary["redaction_counts"], record.get("redaction_counts") or {}  # type: ignore[arg-type]
            )
            risk_counter = collections.Counter(summary["residual_risk_counts"])  # type: ignore[arg-type]
            risk_counter.update(record.get("risk_flags") or [])
            summary["residual_risk_counts"] = dict(risk_counter)
            review_counter = collections.Counter(summary["llm_review_flag_counts"])  # type: ignore[arg-type]
            review_counter.update(record.get("llm_review_flags") or [])
            summary["llm_review_flag_counts"] = dict(review_counter)
            if record.get("safety_review_required"):
                summary["safety_review_required_count"] = int(summary["safety_review_required_count"]) + 1
            if record.get("manual_review_recommended"):
                summary["manual_review_recommended_count"] = int(summary["manual_review_recommended_count"]) + 1
    return seen, summary


def format_duration(seconds: float) -> str:
    seconds_int = max(0, int(seconds))
    hours, remainder = divmod(seconds_int, 3600)
    minutes, seconds_int = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds_int:02d}"


def emit_progress(
    processed: int,
    total: int,
    start_time: float,
    audit: JsonDict,
    progress_every: int,
    force: bool = False,
) -> None:
    if progress_every <= 0 or total <= 0:
        return
    if not force and processed % progress_every != 0:
        return

    elapsed = max(0.001, time.time() - start_time)
    rate = processed / elapsed if processed else 0.0
    remaining = (total - processed) / rate if rate > 0 else 0.0
    percent = (processed / total) * 100
    message = (
        "[progress] {processed}/{total} ({percent:.1f}%) "
        "written={written} llm_failures={llm_failures} "
        "safety_review={safety_review} manual_review={manual_review} "
        "elapsed={elapsed} eta={eta}"
    ).format(
        processed=processed,
        total=total,
        percent=percent,
        written=audit.get("tickets_written", 0),
        llm_failures=audit.get("llm_failures", 0),
        safety_review=audit.get("safety_review_required_count", 0),
        manual_review=audit.get("manual_review_recommended_count", 0),
        elapsed=format_duration(elapsed),
        eta=format_duration(remaining),
    )
    print(message, file=sys.stderr, flush=True)


def process(args: argparse.Namespace) -> JsonDict:
    dump_dir = args.dump_dir
    if not dump_dir.exists():
        fail(f"dump-dir does not exist: {dump_dir}")
    if args.progress_every < 0:
        fail("--progress-every must be 0 or a positive integer.")
    if args.llm_workers < 1:
        fail("--llm-workers must be a positive integer.")

    output_jsonl: Path = args.output_jsonl
    audit_json: Path = args.audit_json or output_jsonl.with_suffix(".audit.json")
    salt_file: Path = args.salt_file or (output_jsonl.parent / "anonymization_salt.txt")
    llm_cache_path: Path = args.llm_cache or output_jsonl.with_suffix(".llm-cache.jsonl")

    output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    audit_json.parent.mkdir(parents=True, exist_ok=True)

    schema_columns = parse_schema_columns(dump_dir / "00_schema.sql")
    tables = load_tables(dump_dir, schema_columns)
    set_runtime_stopwords(load_stopwords(args.stopwords_file))
    if args.ticket_hook is not None:
        os.environ["KIX_TICKET_HOOK"] = args.ticket_hook
        global RISK_PATTERNS
        RISK_PATTERNS = _build_risk_patterns(args.ticket_hook)
    terms = build_redaction_terms(tables, args.redact_organizations)
    redactor = Redactor(terms)
    salt = load_or_create_salt(salt_file)

    llm: Optional[AzureOpenAIAnonymizer] = None
    if args.llm_mode == "online":
        llm = AzureOpenAIAnonymizer(LlmCache(llm_cache_path), args.llm_chunk_chars)

    tickets = list(tables.get("ticket", []))
    if args.seed:
        random.Random(args.seed).shuffle(tickets)
    else:
        tickets.sort(key=lambda row: (as_text(row.get("create_time")), get_row_id(row) or 0))
    if args.limit_tickets:
        tickets = tickets[: args.limit_tickets]

    articles_by_ticket = group_articles_by_ticket(tables.get("article", []))
    existing_seen = set()
    existing_summary: JsonDict = {}
    if args.resume:
        existing_seen, existing_summary = read_existing_output(output_jsonl)

    work_items = []
    skipped_existing = 0
    for ticket_number, ticket in enumerate(tickets, start=1):
        ticket_id = get_row_id(ticket)
        if ticket_id is None:
            continue
        source_ticket_hash = f"sha256:{source_hash(salt, 'ticket', ticket_id)}"
        if source_ticket_hash in existing_seen:
            skipped_existing += 1
            continue
        work_items.append((ticket_number, ticket))

    audit: JsonDict = {
        "dump_dir": str(dump_dir),
        "created_by": getpass.getuser(),
        "created_at_unix": int(time.time()),
        "llm_mode": args.llm_mode,
        "llm_workers": args.llm_workers if llm is not None else 0,
        "resume": bool(args.resume),
        "tickets_skipped_existing": skipped_existing,
        "tickets_seen": len(tables.get("ticket", [])),
        "tickets_written": 0,
        "articles_seen": len(tables.get("article", [])),
        "redaction_counts": {},
        "residual_risk_counts": {},
        "llm_review_flag_counts": {},
        "safety_review_required_count": 0,
        "manual_review_recommended_count": 0,
        "llm_failures": 0,
        "llm_failure_examples": [],
    }
    if args.resume and existing_summary:
        for key in (
            "tickets_written",
            "redaction_counts",
            "residual_risk_counts",
            "llm_review_flag_counts",
            "safety_review_required_count",
            "manual_review_recommended_count",
        ):
            audit[key] = existing_summary.get(key, audit.get(key))

    def process_ticket(ticket_number: int, ticket: Row) -> JsonDict:
        ticket_id = get_row_id(ticket)
        if ticket_id is None:
            raise RuntimeError("ticket without numeric id reached worker")

        raw_document = build_ticket_document(ticket, articles_by_ticket.get(ticket_id, []))
        redacted_text, counts = redactor.redact(raw_document)
        redacted_title, title_counts = redactor.redact(as_text(ticket.get("title")))
        counts = combine_counts(counts, title_counts)
        llm_review_flags: List[str] = []
        risk_flags = detect_residual_risks(redacted_text)
        llm_failure = ""

        if llm is not None:
            try:
                redacted_text, llm_flags = llm.anonymize(redacted_text)
                final_redacted_text, final_counts = redactor.redact(redacted_text)
                redacted_text = final_redacted_text
                counts = combine_counts(counts, final_counts)
                llm_review_flags = sorted(set(llm_flags))
                risk_flags = sorted(
                    set(
                        detect_residual_risks(redacted_text)
                        + high_confidence_llm_risks(redacted_text, llm_review_flags)
                    )
                )
            except Exception as exc:  # noqa: BLE001 - fail policy is configurable.
                if not args.llm_fail_open:
                    raise
                llm_failure = sanitize_error_message(exc)
                risk_flags = sorted(set(risk_flags + [f"llm_failure:{type(exc).__name__}"]))

        hashed = source_hash(salt, "ticket", ticket_id)
        record: JsonDict = {
            "document_id": f"{args.source_name}_{hashed[:16]}",
            "source": args.source_name,
            "source_ticket_hash": f"sha256:{hashed}",
            "created_at": as_text(ticket.get("create_time")),
            "changed_at": as_text(ticket.get("change_time")),
            "article_count": len(articles_by_ticket.get(ticket_id, [])),
            "title": redacted_title,
            "text": redacted_text,
            "redaction_counts": counts,
            "risk_flags": risk_flags,
            "llm_review_flags": llm_review_flags,
            "safety_review_required": bool(risk_flags),
            "manual_review_recommended": bool(risk_flags or llm_review_flags),
        }
        return {
            "ticket_number": ticket_number,
            "record": record,
            "counts": counts,
            "risk_flags": risk_flags,
            "llm_review_flags": llm_review_flags,
            "llm_failure": llm_failure,
        }

    def apply_result(result: JsonDict, output) -> None:
        record = result["record"]
        output.write(json.dumps(record, ensure_ascii=False) + "\n")
        output.flush()
        audit["tickets_written"] = int(audit["tickets_written"]) + 1
        if record["safety_review_required"]:
            audit["safety_review_required_count"] = int(audit["safety_review_required_count"]) + 1
        if record["manual_review_recommended"]:
            audit["manual_review_recommended_count"] = int(audit["manual_review_recommended_count"]) + 1
        llm_failure = result.get("llm_failure") or ""
        if llm_failure:
            audit["llm_failures"] = int(audit["llm_failures"]) + 1
            examples = audit["llm_failure_examples"]
            if isinstance(examples, list) and len(examples) < 5:
                examples.append(llm_failure)
        audit["redaction_counts"] = combine_counts(
            audit["redaction_counts"], result["counts"]  # type: ignore[arg-type]
        )
        risk_counter = collections.Counter(audit["residual_risk_counts"])  # type: ignore[arg-type]
        risk_counter.update(result["risk_flags"])
        audit["residual_risk_counts"] = dict(risk_counter)
        review_counter = collections.Counter(audit["llm_review_flag_counts"])  # type: ignore[arg-type]
        review_counter.update(result["llm_review_flags"])
        audit["llm_review_flag_counts"] = dict(review_counter)

    progress_start = time.time()
    total_tickets = len(work_items)
    emit_progress(0, total_tickets, progress_start, audit, args.progress_every, force=True)

    output_mode = "a" if args.resume else "w"
    with output_jsonl.open(output_mode, encoding="utf-8") as output:
        if llm is not None and args.llm_workers > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.llm_workers) as executor:
                futures = [
                    executor.submit(process_ticket, ticket_number, ticket)
                    for ticket_number, ticket in work_items
                ]
                completed = 0
                for future in concurrent.futures.as_completed(futures):
                    result = future.result()
                    apply_result(result, output)
                    completed += 1
                    emit_progress(completed, total_tickets, progress_start, audit, args.progress_every)
        else:
            for completed, (ticket_number, ticket) in enumerate(work_items, start=1):
                result = process_ticket(ticket_number, ticket)
                apply_result(result, output)
                emit_progress(completed, total_tickets, progress_start, audit, args.progress_every)

    if args.progress_every > 0 and total_tickets > 0 and total_tickets % args.progress_every != 0:
        emit_progress(total_tickets, total_tickets, progress_start, audit, args.progress_every, force=True)

    audit_json.write_text(json.dumps(audit, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return audit


def main(argv: Optional[Sequence[str]] = None) -> None:
    args = parse_args(argv)
    audit = process(args)
    print(
        "Wrote {tickets_written} anonymized tickets from {tickets_seen} scoped tickets. "
        "LLM mode: {llm_mode}. Residual risk flags: {residual_risk_counts}".format(**audit)
    )


if __name__ == "__main__":
    main()
