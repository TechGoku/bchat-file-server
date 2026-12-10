BEGIN;

/* NB: ids are base64url, i.e. plain ASCII with no linguistic meaning, so the "C" collation is used
 * to get memcmp comparisons in the primary key index instead of locale-aware ones.  Existing
 * databases are not affected by this; changing it there requires an ALTER TABLE plus a REINDEX. */
CREATE TABLE files (
    id VARCHAR(44) COLLATE "C" PRIMARY KEY CHECK(id ~ '^[a-zA-Z0-9_-]+$'),
    data BYTEA NOT NULL,
    uploaded TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    expiry TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW() + '30 days'
);

/* Disable default compression of data because we expect to always be given encrypted (and therefore
 * uncompressable) data: */
ALTER TABLE files ALTER COLUMN data SET STORAGE EXTERNAL;

CREATE INDEX files_expiry ON files(expiry);

CREATE TABLE release_versions (
    project varchar(50) PRIMARY KEY,
    version varchar(25) NOT NULL,
    updated TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- Running total of stored file data, maintained by triggers so that the optional storage cap
-- (MAX_TOTAL_STORAGE) is a single-row read rather than a SUM() over every file.  Keep in sync
-- with upgrades/001-storage-usage.pgsql (tests/test_storage.py checks that they match).
CREATE TABLE storage_usage (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id), /* single-row table */
    files BIGINT NOT NULL DEFAULT 0,
    bytes BIGINT NOT NULL DEFAULT 0
);
INSERT INTO storage_usage DEFAULT VALUES;

-- SECURITY DEFINER so that the file server's role needs no write access to storage_usage, only
-- SELECT; the search_path is pinned (to the one in effect now) as SECURITY DEFINER functions must.
CREATE FUNCTION storage_usage_track() RETURNS TRIGGER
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

CREATE FUNCTION storage_usage_reset() RETURNS TRIGGER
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
CREATE TRIGGER files_storage_usage_insert AFTER INSERT ON files
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_track();

CREATE TRIGGER files_storage_usage_delete AFTER DELETE ON files
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_track();

CREATE TRIGGER files_storage_usage_update AFTER UPDATE ON files
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_track();

CREATE TRIGGER files_storage_usage_truncate AFTER TRUNCATE ON files
FOR EACH STATEMENT EXECUTE FUNCTION storage_usage_reset();

-- Abritrary version values at the (approx) time this was written; this don't really matter as
-- they'll get updated within a first few seconds of initial startup.
INSERT INTO release_versions (project, version, updated) VALUES ('Beldex-Coin/bchat-desktop', 'v1.0.0', '2022-08-10Z');
INSERT INTO release_versions (project, version, updated) VALUES ('Beldex-Coin/bchat-android', '1.0.0', '2022-08-10Z');
INSERT INTO release_versions (project, version, updated) VALUES ('Beldex-Coin/bchat-ios', '1.0.0', '2022-08-10Z');

COMMIT;

-- vim:ft=sql
