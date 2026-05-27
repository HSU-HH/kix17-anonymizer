#!/usr/bin/env bash
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"

MYSQL_BIN="${MYSQL_BIN:-mysql}"
MYSQLDUMP_BIN="${MYSQLDUMP_BIN:-mysqldump}"

COMMAND=""
DB_NAME=""
OUTPUT_DIR=""
QUEUE_IDS=""
QUEUE_NAME_LIKE=""
DEFAULTS_FILE=""
DB_HOST=""
DB_PORT=""
DB_USER=""
DB_SOCKET=""
INCLUDE_ATTACHMENTS=0
DATE_FROM=""
DATE_TO=""
YEAR_FILTER=""
MONTH_FILTER=""
RECENT_MONTHS=""
LIMIT_TICKETS=""
DATE_COLUMN="create_time"
TICKET_WHERE=""
TICKET_SCOPE_WHERE=""

usage() {
  cat <<'EOF'
Usage:
  kix17_prefilter_dump.sh discover --database DB --output-dir DIR [connection options]
  kix17_prefilter_dump.sh dump --database DB --output-dir DIR --queue-ids 1,2,3 [filters] [connection options]
  kix17_prefilter_dump.sh dump --database DB --output-dir DIR --queue-name-like 'Support%' [filters] [connection options]

Connection options:
  --defaults-extra-file FILE   MySQL option file with credentials; recommended.
  --host HOST                  Database host.
  --port PORT                  Database port.
  --user USER                  Database user.
  --socket PATH                Local MySQL/MariaDB socket.

Dump options:
  --include-attachments        Include attachment tables. Default is off for RAG v1.
  --queue-name-like PATTERN    Resolve queue IDs by SQL LIKE pattern, e.g. 'Support%'.
  --year YYYY                  Restrict tickets to one calendar year.
  --month YYYY-MM              Restrict tickets to one calendar month.
  --from YYYY-MM-DD            Inclusive lower ticket date bound.
  --to YYYY-MM-DD              Exclusive upper ticket date bound.
  --recent-months N            Restrict tickets to the last N months from NOW().
  --limit N                    Keep only the newest N scoped tickets.
  --date-column COLUMN         Ticket date column to filter/order by. Default: create_time.

Environment:
  MYSQL_BIN                    mysql client path. Default: mysql.
  MYSQLDUMP_BIN                mysqldump path. Default: mysqldump.

Examples:
  ./kix17_prefilter_dump.sh discover --database kix17 --output-dir ./out/discovery --defaults-extra-file ./readonly.cnf
  ./kix17_prefilter_dump.sh dump --database kix17 --output-dir ./out/sample-dump --queue-ids 4,8,15 --defaults-extra-file ./readonly.cnf
  ./kix17_prefilter_dump.sh dump --database kix17 --output-dir ./out/sample-100 --queue-name-like 'Support%' --limit 100 --defaults-extra-file ./readonly.cnf
  ./kix17_prefilter_dump.sh dump --database kix17 --output-dir ./out/recent-3m --queue-name-like 'Support%' --recent-months 3 --defaults-extra-file ./readonly.cnf
  ./kix17_prefilter_dump.sh dump --database kix17 --output-dir ./out/2025-04 --queue-name-like 'Support%' --month 2025-04 --defaults-extra-file ./readonly.cnf
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

log() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

shell_quote_list() {
  local value="$1"
  [[ "$value" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "--queue-ids must be a comma-separated list of numeric queue IDs."
  printf '%s' "$value"
}

sql_quote() {
  local value="$1"
  value="${value//\'/\'\'}"
  printf "'%s'" "$value"
}

validate_positive_int() {
  local option="$1"
  local value="$2"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || die "$option must be a positive integer."
}

validate_date() {
  local option="$1"
  local value="$2"
  [[ "$value" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "$option must use YYYY-MM-DD."
}

validate_month() {
  local value="$1"
  [[ "$value" =~ ^[0-9]{4}-[0-9]{2}$ ]] || die "--month must use YYYY-MM."
  date -d "$value-01" '+%Y-%m' >/dev/null 2>&1 || die "--month is not a valid month."
}

parse_args() {
  [[ $# -gt 0 ]] || { usage; exit 1; }
  COMMAND="$1"
  shift

  case "$COMMAND" in
    discover|dump) ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown command: $COMMAND" ;;
  esac

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --database)
        DB_NAME="${2:-}"; shift 2 ;;
      --output-dir)
        OUTPUT_DIR="${2:-}"; shift 2 ;;
      --queue-ids)
        QUEUE_IDS="${2:-}"; shift 2 ;;
      --queue-name-like)
        QUEUE_NAME_LIKE="${2:-}"; shift 2 ;;
      --defaults-extra-file)
        DEFAULTS_FILE="${2:-}"; shift 2 ;;
      --host)
        DB_HOST="${2:-}"; shift 2 ;;
      --port)
        DB_PORT="${2:-}"; shift 2 ;;
      --user)
        DB_USER="${2:-}"; shift 2 ;;
      --socket)
        DB_SOCKET="${2:-}"; shift 2 ;;
      --include-attachments)
        INCLUDE_ATTACHMENTS=1; shift ;;
      --year)
        YEAR_FILTER="${2:-}"; shift 2 ;;
      --month)
        MONTH_FILTER="${2:-}"; shift 2 ;;
      --from)
        DATE_FROM="${2:-}"; shift 2 ;;
      --to)
        DATE_TO="${2:-}"; shift 2 ;;
      --recent-months)
        RECENT_MONTHS="${2:-}"; shift 2 ;;
      --limit)
        LIMIT_TICKETS="${2:-}"; shift 2 ;;
      --date-column)
        DATE_COLUMN="${2:-}"; shift 2 ;;
      -h|--help)
        usage; exit 0 ;;
      *)
        die "Unknown option: $1" ;;
    esac
  done

  [[ -n "$DB_NAME" ]] || die "--database is required."
  [[ -n "$OUTPUT_DIR" ]] || die "--output-dir is required."
  if [[ "$COMMAND" == "dump" ]]; then
    [[ -n "$QUEUE_IDS" || -n "$QUEUE_NAME_LIKE" ]] || die "--queue-ids or --queue-name-like is required for dump."
    [[ -z "$QUEUE_IDS" || -z "$QUEUE_NAME_LIKE" ]] || die "Use either --queue-ids or --queue-name-like, not both."
    [[ -z "$QUEUE_IDS" ]] || QUEUE_IDS="$(shell_quote_list "$QUEUE_IDS")"
    [[ "$DATE_COLUMN" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "--date-column must be a simple column name."
    [[ -z "$YEAR_FILTER" || "$YEAR_FILTER" =~ ^[0-9]{4}$ ]] || die "--year must use YYYY."
    [[ -z "$MONTH_FILTER" ]] || validate_month "$MONTH_FILTER"
    [[ -z "$DATE_FROM" ]] || validate_date "--from" "$DATE_FROM"
    [[ -z "$DATE_TO" ]] || validate_date "--to" "$DATE_TO"
    [[ -z "$RECENT_MONTHS" ]] || validate_positive_int "--recent-months" "$RECENT_MONTHS"
    [[ -z "$LIMIT_TICKETS" ]] || validate_positive_int "--limit" "$LIMIT_TICKETS"

    local date_modes=0
    [[ -n "$YEAR_FILTER" ]] && ((date_modes += 1))
    [[ -n "$MONTH_FILTER" ]] && ((date_modes += 1))
    [[ -n "$RECENT_MONTHS" ]] && ((date_modes += 1))
    [[ -n "$DATE_FROM" || -n "$DATE_TO" ]] && ((date_modes += 1))
    [[ "$date_modes" -le 1 ]] || die "Use only one date filter mode: --year, --month, --recent-months, or --from/--to."
  fi
}

mysql_args() {
  local args=()
  if [[ -n "$DEFAULTS_FILE" ]]; then
    [[ -f "$DEFAULTS_FILE" ]] || die "defaults file not found: $DEFAULTS_FILE"
    args+=(--defaults-extra-file="$DEFAULTS_FILE")
  fi
  [[ -n "$DB_HOST" ]] && args+=(--host="$DB_HOST")
  [[ -n "$DB_PORT" ]] && args+=(--port="$DB_PORT")
  [[ -n "$DB_USER" ]] && args+=(--user="$DB_USER")
  [[ -n "$DB_SOCKET" ]] && args+=(--socket="$DB_SOCKET")
  if [[ ${#args[@]} -gt 0 ]]; then
    printf '%s\0' "${args[@]}"
  fi
}

read_mysql_args() {
  MYSQL_ARGS=()
  while IFS= read -r -d '' item; do
    MYSQL_ARGS+=("$item")
  done < <(mysql_args)
}

mysql_query() {
  local query="$1"
  "$MYSQL_BIN" "${MYSQL_ARGS[@]}" --batch --raw --skip-column-names "$DB_NAME" -e "$query"
}

mysql_run() {
  local query="$1"
  "$MYSQL_BIN" "${MYSQL_ARGS[@]}" "$DB_NAME" -e "$query"
}

table_exists() {
  local table="$1"
  local count
  count="$(mysql_query "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = '$table';")"
  [[ "$count" == "1" ]]
}

column_exists() {
  local table="$1"
  local column="$2"
  local count
  count="$(mysql_query "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = '$table' AND column_name = '$column';")"
  [[ "$count" == "1" ]]
}

candidate_tables_sql() {
  cat <<'SQL'
SELECT DISTINCT table_name
FROM information_schema.columns
WHERE table_schema = DATABASE()
  AND (
    table_name REGEXP 'ticket|article|queue|customer|user|dynamic|link|time|history|service|sla'
    OR column_name IN ('ticket_id', 'article_id', 'queue_id', 'customer_id', 'customer_user_id')
  )
ORDER BY table_name;
SQL
}

run_discover() {
  mkdir -p "$OUTPUT_DIR/describe" "$OUTPUT_DIR/create-table"

  log "Writing database version and active schema."
  mysql_run "SELECT VERSION() AS db_version; SELECT DATABASE() AS active_database;" > "$OUTPUT_DIR/00_database.txt"

  log "Writing table list."
  mysql_run "SHOW TABLES;" > "$OUTPUT_DIR/01_tables.txt"

  log "Writing candidate table list."
  mysql_run "$(candidate_tables_sql)" > "$OUTPUT_DIR/02_candidate_tables.txt"

  log "Writing queue counts for scope selection."
  mysql_run "SELECT q.id, q.name, COUNT(t.id) AS tickets FROM queue q LEFT JOIN ticket t ON t.queue_id = q.id GROUP BY q.id, q.name ORDER BY tickets DESC, q.name;" > "$OUTPUT_DIR/03_queue_counts.txt"

  log "Writing DESCRIBE and SHOW CREATE TABLE output for candidates."
  while IFS=$'\t' read -r table_name; do
    [[ -n "$table_name" ]] || continue
    mysql_run "DESCRIBE \`$table_name\`;" > "$OUTPUT_DIR/describe/${table_name}.txt"
    mysql_run "SHOW CREATE TABLE \`$table_name\`\\G" > "$OUTPUT_DIR/create-table/${table_name}.sql"
  done < <(mysql_query "$(candidate_tables_sql)")

  log "Discovery complete: $OUTPUT_DIR"
}

ticket_subquery() {
  printf 'SELECT id FROM ticket WHERE %s' "$TICKET_WHERE"
}

article_subquery() {
  printf 'SELECT id FROM article WHERE ticket_id IN (%s)' "$(ticket_subquery)"
}

dump_schema() {
  local -a tables=("$@")
  [[ ${#tables[@]} -gt 0 ]] || return 0
  log "Writing schema for selected tables."
  "$MYSQLDUMP_BIN" "${MYSQL_ARGS[@]}" \
    --single-transaction \
    --skip-lock-tables \
    --skip-triggers \
    --no-data \
    "$DB_NAME" "${tables[@]}" > "$OUTPUT_DIR/00_schema.sql"
}

dump_table_where() {
  local seq="$1"
  local table="$2"
  local where_clause="$3"
  local outfile="$OUTPUT_DIR/data/${seq}_${table}.sql"

  if ! table_exists "$table"; then
    log "Skipping missing table: $table"
    return 1
  fi

  log "Dumping filtered table: $table"
  "$MYSQLDUMP_BIN" "${MYSQL_ARGS[@]}" \
    --single-transaction \
    --quick \
    --skip-lock-tables \
    --skip-add-locks \
    --skip-triggers \
    --complete-insert \
    --hex-blob \
    --no-create-info \
    "$DB_NAME" "$table" \
    --where="$where_clause" > "$outfile"
  return 0
}

dump_table_full() {
  local seq="$1"
  local table="$2"
  local outfile="$OUTPUT_DIR/data/${seq}_${table}.sql"

  if ! table_exists "$table"; then
    log "Skipping missing table: $table"
    return 1
  fi

  log "Dumping lookup/config table: $table"
  "$MYSQLDUMP_BIN" "${MYSQL_ARGS[@]}" \
    --single-transaction \
    --quick \
    --skip-lock-tables \
    --skip-add-locks \
    --skip-triggers \
    --complete-insert \
    --hex-blob \
    --no-create-info \
    "$DB_NAME" "$table" > "$outfile"
  return 0
}

append_table() {
  local table="$1"
  SELECTED_TABLES+=("$table")
}

add_if_exists() {
  local table="$1"
  if table_exists "$table"; then
    append_table "$table"
    return 0
  fi
  return 1
}

resolve_queue_ids() {
  if [[ -n "$QUEUE_IDS" ]]; then
    return 0
  fi

  local pattern_sql
  local resolved
  pattern_sql="$(sql_quote "$QUEUE_NAME_LIKE")"
  resolved="$(mysql_query "SELECT GROUP_CONCAT(id ORDER BY name SEPARATOR ',') FROM queue WHERE name LIKE $pattern_sql;")"
  [[ -n "$resolved" && "$resolved" != "NULL" ]] || die "No queues matched --queue-name-like $QUEUE_NAME_LIKE."
  QUEUE_IDS="$(shell_quote_list "$resolved")"
}

date_filter_condition() {
  local from=""
  local to=""

  if [[ -n "$YEAR_FILTER" ]]; then
    from="${YEAR_FILTER}-01-01"
    to="$((YEAR_FILTER + 1))-01-01"
  elif [[ -n "$MONTH_FILTER" ]]; then
    from="${MONTH_FILTER}-01"
    to="$(date -d "$from +1 month" '+%Y-%m-%d')"
  elif [[ -n "$RECENT_MONTHS" ]]; then
    local cutoff
    cutoff="$(mysql_query "SELECT DATE_FORMAT(DATE_SUB(NOW(), INTERVAL $RECENT_MONTHS MONTH), '%Y-%m-%d %H:%i:%s');")"
    printf '`%s` >= %s' "$DATE_COLUMN" "$(sql_quote "$cutoff")"
    return 0
  else
    from="$DATE_FROM"
    to="$DATE_TO"
  fi

  local clauses=()
  [[ -n "$from" ]] && clauses+=("`$DATE_COLUMN` >= '$from 00:00:00'")
  [[ -n "$to" ]] && clauses+=("`$DATE_COLUMN` < '$to 00:00:00'")
  local IFS=' AND '
  printf '%s' "${clauses[*]}"
}

build_ticket_scope() {
  local date_condition
  TICKET_SCOPE_WHERE="queue_id IN ($QUEUE_IDS)"
  date_condition="$(date_filter_condition)"
  if [[ -n "$date_condition" ]]; then
    TICKET_SCOPE_WHERE="$TICKET_SCOPE_WHERE AND $date_condition"
  fi

  if [[ -n "$LIMIT_TICKETS" ]]; then
    local ids
    ids="$(mysql_query "SELECT id FROM ticket WHERE $TICKET_SCOPE_WHERE ORDER BY \`$DATE_COLUMN\` DESC, id DESC LIMIT $LIMIT_TICKETS;" | paste -sd, -)"
    [[ -n "$ids" ]] || die "The selected scope returned no tickets."
    TICKET_WHERE="id IN ($ids)"
  else
    TICKET_WHERE="$TICKET_SCOPE_WHERE"
  fi
}

dump_generic_ticket_table() {
  local seq="$1"
  local table="$2"
  if table_exists "$table" && column_exists "$table" "ticket_id"; then
    append_table "$table"
    dump_table_where "$seq" "$table" "ticket_id IN ($(ticket_subquery))" || true
  fi
}

dump_generic_article_table() {
  local seq="$1"
  local table="$2"
  if table_exists "$table" && column_exists "$table" "article_id"; then
    append_table "$table"
    dump_table_where "$seq" "$table" "article_id IN ($(article_subquery))" || true
  fi
}

dump_users_if_present() {
  local seq="$1"
  local table="users"
  table_exists "$table" || return 0
  column_exists "$table" "id" || return 0

  local ticket_user_ids=()
  for col in owner_id responsible_user_id create_by change_by; do
    if column_exists ticket "$col"; then
      ticket_user_ids+=("SELECT $col FROM ticket WHERE $TICKET_WHERE AND $col IS NOT NULL")
    fi
  done
  if table_exists article; then
    for col in create_by change_by; do
      if column_exists article "$col"; then
        ticket_user_ids+=("SELECT $col FROM article WHERE ticket_id IN ($(ticket_subquery)) AND $col IS NOT NULL")
      fi
    done
  fi
  if table_exists ticket_history; then
    for col in create_by change_by owner_id; do
      if column_exists ticket_history "$col"; then
        ticket_user_ids+=("SELECT $col FROM ticket_history WHERE ticket_id IN ($(ticket_subquery)) AND $col IS NOT NULL")
      fi
    done
  fi

  [[ ${#ticket_user_ids[@]} -gt 0 ]] || return 0
  append_table "$table"
  local union_query
  union_query="$(IFS=$'\n'; echo "${ticket_user_ids[*]}")"
  union_query="${union_query//$'\n'/ UNION }"
  dump_table_where "$seq" "$table" "id IN ($union_query)" || true
}

dump_customer_tables_if_present() {
  if table_exists customer_user && column_exists customer_user login && column_exists ticket customer_user_id; then
    append_table "customer_user"
    dump_table_where "30" "customer_user" "login IN (SELECT customer_user_id FROM ticket WHERE $TICKET_WHERE AND customer_user_id IS NOT NULL)" || true
  fi

  if table_exists customer_company && column_exists customer_company customer_id && column_exists ticket customer_id; then
    append_table "customer_company"
    dump_table_where "31" "customer_company" "customer_id IN (SELECT customer_id FROM ticket WHERE $TICKET_WHERE AND customer_id IS NOT NULL)" || true
  fi
}

dump_dynamic_field_values_if_present() {
  table_exists dynamic_field_value || return 0
  column_exists dynamic_field_value object_id || return 0
  column_exists dynamic_field_value field_id || return 0
  table_exists dynamic_field || return 0
  column_exists dynamic_field object_type || return 0

  local where_clause
  where_clause="(
    field_id IN (SELECT id FROM dynamic_field WHERE object_type = 'Ticket')
    AND object_id IN ($(ticket_subquery))
  )"

  if table_exists article && column_exists article ticket_id; then
    where_clause="$where_clause OR (
      field_id IN (SELECT id FROM dynamic_field WHERE object_type = 'Article')
      AND object_id IN ($(article_subquery))
    )"
  fi

  append_table "dynamic_field_value"
  dump_table_where "40" "dynamic_field_value" "$where_clause" || true
}

run_dump() {
  mkdir -p "$OUTPUT_DIR/data" "$OUTPUT_DIR/logs"
  SELECTED_TABLES=()

  log "Validating required tables and selected queue IDs."
  table_exists ticket || die "Required table missing: ticket"
  table_exists queue || die "Required table missing: queue"
  column_exists ticket queue_id || die "Required column missing: ticket.queue_id"
  column_exists ticket "$DATE_COLUMN" || die "Required date column missing: ticket.$DATE_COLUMN"

  resolve_queue_ids
  build_ticket_scope

  local queue_count
  queue_count="$(mysql_query "SELECT COUNT(*) FROM queue WHERE id IN ($QUEUE_IDS);")"
  [[ "$queue_count" != "0" ]] || die "None of the queue IDs exist: $QUEUE_IDS"

  {
    echo "queue_name_like=$QUEUE_NAME_LIKE"
    echo "queue_ids=$QUEUE_IDS"
    echo "date_column=$DATE_COLUMN"
    echo "year=$YEAR_FILTER"
    echo "month=$MONTH_FILTER"
    echo "from=$DATE_FROM"
    echo "to=$DATE_TO"
    echo "recent_months=$RECENT_MONTHS"
    echo "limit=$LIMIT_TICKETS"
    echo "ticket_scope_where=$TICKET_SCOPE_WHERE"
  } > "$OUTPUT_DIR/logs/scope_filter.txt"

  mysql_run "SELECT q.id, q.name, COUNT(t.id) AS scoped_tickets FROM queue q LEFT JOIN ticket t ON t.queue_id = q.id AND t.id IN ($(ticket_subquery)) WHERE q.id IN ($QUEUE_IDS) GROUP BY q.id, q.name ORDER BY q.name;" > "$OUTPUT_DIR/logs/selected_queues.txt"
  mysql_run "SELECT COUNT(*) AS scoped_tickets, MIN(\`$DATE_COLUMN\`) AS min_ticket_date, MAX(\`$DATE_COLUMN\`) AS max_ticket_date FROM ticket WHERE $TICKET_WHERE;" > "$OUTPUT_DIR/logs/scoped_ticket_count.txt"

  append_table "ticket"
  append_table "queue"

  dump_table_where "10" "ticket" "$TICKET_WHERE" || true
  dump_table_where "11" "queue" "id IN ($QUEUE_IDS)" || true

  for table in \
    article_sender_type \
    article_type \
    link_relation \
    link_state \
    link_type \
    service \
    service_sla \
    sla \
    system_address \
    ticket_history_type \
    ticket_lock_type \
    ticket_priority \
    ticket_state \
    ticket_state_type \
    ticket_type \
    valid; do
    if add_if_exists "$table"; then
      dump_table_full "12" "$table" || true
    fi
  done

  if table_exists article && column_exists article ticket_id; then
    append_table "article"
    dump_table_where "20" "article" "ticket_id IN ($(ticket_subquery))" || true
  fi

  for table in article_plain article_data_mime article_data_mime_plain article_flag kix_article_flag article_search_index; do
    if table_exists "$table"; then
      if column_exists "$table" article_id; then
        dump_generic_article_table "21" "$table"
      elif column_exists "$table" ticket_id; then
        dump_generic_ticket_table "21" "$table"
      else
        log "Skipping $table because no ticket_id/article_id column was found."
      fi
    fi
  done

  if [[ "$INCLUDE_ATTACHMENTS" == "1" ]]; then
    for table in article_attachment article_data_mime_attachment; do
      if table_exists "$table"; then
        if column_exists "$table" article_id; then
          dump_generic_article_table "22" "$table"
        elif column_exists "$table" ticket_id; then
          dump_generic_ticket_table "22" "$table"
        fi
      fi
    done
  else
    log "Attachment tables are intentionally skipped. Use --include-attachments to include them."
  fi

  for table in ticket_history time_accounting ticket_watcher ticket_flag kix_ticket_notes kix_ticket_checklist ticket_index ticket_lock_index ticket_loop_protection; do
    dump_generic_ticket_table "23" "$table"
  done

  if add_if_exists dynamic_field; then
    dump_table_full "24" "dynamic_field" || true
  fi
  dump_dynamic_field_values_if_present
  dump_users_if_present "50"
  dump_customer_tables_if_present

  mapfile -t CANDIDATES < <(mysql_query "$(candidate_tables_sql)")
  printf '%s\n' "${SELECTED_TABLES[@]}" | sort -u > "$OUTPUT_DIR/logs/dumped_tables.txt"
  printf '%s\n' "${CANDIDATES[@]}" | sort -u > "$OUTPUT_DIR/logs/candidate_tables.txt"
  comm -23 "$OUTPUT_DIR/logs/candidate_tables.txt" "$OUTPUT_DIR/logs/dumped_tables.txt" > "$OUTPUT_DIR/logs/not_dumped_candidate_tables.txt" || true

  mapfile -t UNIQUE_SELECTED < <(printf '%s\n' "${SELECTED_TABLES[@]}" | sort -u)
  dump_schema "${UNIQUE_SELECTED[@]}"

  log "Dump complete: $OUTPUT_DIR"
  log "Review $OUTPUT_DIR/logs/not_dumped_candidate_tables.txt before using the dump for anonymization."
}

main() {
  parse_args "$@"
  read_mysql_args

  command -v "$MYSQL_BIN" >/dev/null 2>&1 || die "mysql client not found: $MYSQL_BIN"
  command -v "$MYSQLDUMP_BIN" >/dev/null 2>&1 || die "mysqldump not found: $MYSQLDUMP_BIN"

  case "$COMMAND" in
    discover) run_discover ;;
    dump) run_dump ;;
  esac
}

main "$@"
