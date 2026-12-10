-- Adds the running storage total used by the optional MAX_TOTAL_STORAGE cap.
--
-- Databases created from the current schema.pgsql already have this; apply it to older databases,
-- once, as the role that owns the `files` table:
--
--     psql -f upgrades/001-storage-usage.pgsql bchatfiles
--
-- and, if the file server connects as a different role, let it read the total (it needs no more
-- than that: the triggers below run as the owner):
--
--     GRANT SELECT ON storage_usage TO "www-data";
--
-- It is purely additive: one table, two functions and four triggers on `files`; nothing existing
-- is changed, and nothing reads the table unless MAX_TOTAL_STORAGE is set.  It is idempotent, and
-- re-running it recounts the stored files, which is also how to repair the total should it ever be
-- wrong (it should not be: it is maintained by the database in the same transaction as every
-- insert, delete and update of `files`, so it cannot drift under concurrent uploads, expiry
-- deletes or de-duplicating re-uploads).
--
-- It is safe to apply to a live server: it blocks uploads and expiry deletes (not downloads) for
-- as long as it takes to count the files, which is quick as file bodies are not read.
--
-- To undo it: DROP TABLE storage_usage;  DROP FUNCTION storage_usage_track() CASCADE;
-- DROP FUNCTION storage_usage_reset() CASCADE;  (and unset MAX_TOTAL_STORAGE first).
--
-- Keep the definitions below in sync with schema.pgsql (tests/test_storage.py checks that they
-- match).

BEGIN;

-- Block writes to `files` while taking the initial count, so that no upload slips in between the
-- count and the triggers being created.
LOCK TABLE files IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE IF NOT EXISTS storage_usage (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id), /* single-row table */
    files BIGINT NOT NULL DEFAULT 0,
    bytes BIGINT NOT NULL DEFAULT 0
);
DELETE FROM storage_usage;
INSERT INTO storage_usage (files, bytes) SELECT COUNT(*), COALESCE(SUM(length(data)), 0) FROM files;

-- SECURITY DEFINER so that the file server's role needs no write access to storage_usage, only
-- SELECT; the search_path is pinned (to the one in effect now) as SECURITY DEFINER functions must.
CREATE OR REPLACE FUNCTION storage_usage_track() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE storage_usage SET files = files + n.c, bytes = bytes + n.b
        FROM (SELECT COUNT(*) AS c, COALESCE(SUM(length(data)), 0) AS b FROM new_rows) n;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE storage_usage SET files = files - o.c, bytes = bytes - o.b
        FROM (SELECT COUNT(*) AS c, COALESCE(SUM(length(data)), 0) AS b FROM old_rows) o;
    ELSE
        UPDATE storage_usage SET bytes = bytes + n.b - o.b
        FROM (SELECT COALESCE(SUM(length(data)), 0) AS b FROM new_rows) n,
             (SELECT COALESCE(SUM(length(data)), 0) AS b FROM old_rows) o;
    END IF;
    RETURN NULL;
END;$$;

CREATE OR REPLACE FUNCTION storage_usage_reset() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
BEGIN
    UPDATE storage_usage SET files = 0, bytes = 0;
    RETURN NULL;
END;$$;

-- Statement-level with transition tables: one counter update per statement (e.g. per expiry
-- batch), not per row.  length() of a bytea is read from its TOAST pointer, so file bodies are not
-- read back.  This also covers the `ON CONFLICT DO UPDATE` of a de-duplicated upload, which fires
-- the UPDATE trigger (no change in size) rather than the INSERT one.
-- The counter row is locked last, at the end of the statement and just before the autocommit, so
-- writers wait for each other only that briefly, and cannot deadlock on it.
DROP TRIGGER IF EXISTS files_storage_usage_insert ON files;
CREATE TRIGGER files_storage_usage_insert AFTER INSERT ON files
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_track();

DROP TRIGGER IF EXISTS files_storage_usage_delete ON files;
CREATE TRIGGER files_storage_usage_delete AFTER DELETE ON files
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_track();

DROP TRIGGER IF EXISTS files_storage_usage_update ON files;
CREATE TRIGGER files_storage_usage_update AFTER UPDATE ON files
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_track();

DROP TRIGGER IF EXISTS files_storage_usage_truncate ON files;
CREATE TRIGGER files_storage_usage_truncate AFTER TRUNCATE ON files
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_reset();

COMMIT;
