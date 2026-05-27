-- KIX17 ticket dump discovery queries for MariaDB/MySQL.
-- Run this first against the KIX17 database with a read-only user.
-- The output is used to confirm relevant tables before creating a filtered dump.

SELECT VERSION() AS db_version;
SELECT DATABASE() AS active_database;

SHOW TABLES;

SELECT DISTINCT table_name
FROM information_schema.columns
WHERE table_schema = DATABASE()
  AND (
    table_name REGEXP 'ticket|article|queue|customer|user|dynamic|link|time|history|service|sla'
    OR column_name IN ('ticket_id', 'article_id', 'queue_id', 'customer_id', 'customer_user_id')
  )
ORDER BY table_name;

SELECT q.id, q.name, COUNT(t.id) AS tickets
FROM queue q
LEFT JOIN ticket t ON t.queue_id = q.id
GROUP BY q.id, q.name
ORDER BY tickets DESC, q.name;

-- Generate per-table inspection statements for the candidate list.
-- Execute the generated statements or use kix17_prefilter_dump.sh discover.
SELECT CONCAT('DESCRIBE `', table_name, '`;') AS describe_statement
FROM (
  SELECT DISTINCT table_name
  FROM information_schema.columns
  WHERE table_schema = DATABASE()
    AND (
      table_name REGEXP 'ticket|article|queue|customer|user|dynamic|link|time|history|service|sla'
      OR column_name IN ('ticket_id', 'article_id', 'queue_id', 'customer_id', 'customer_user_id')
    )
) AS candidates
ORDER BY table_name;

SELECT CONCAT('SHOW CREATE TABLE `', table_name, '`\\G') AS create_statement
FROM (
  SELECT DISTINCT table_name
  FROM information_schema.columns
  WHERE table_schema = DATABASE()
    AND (
      table_name REGEXP 'ticket|article|queue|customer|user|dynamic|link|time|history|service|sla'
      OR column_name IN ('ticket_id', 'article_id', 'queue_id', 'customer_id', 'customer_user_id')
    )
) AS candidates
ORDER BY table_name;
