import json
import os
import secrets
import threading

import psycopg
import pytest

from fileserver import cleanup, config, routes

ROOT = os.path.join(os.path.dirname(__file__), "..")


def upload(client, body):
    return client.post("/file", data=body, content_type="application/octet-stream")


def usage(db):
    with db.cursor() as cur:
        cur.execute("SELECT files, bytes FROM storage_usage")
        return cur.fetchone()


def actual(db):
    with db.cursor() as cur:
        cur.execute("SELECT COUNT(*), COALESCE(SUM(length(data)), 0) FROM files")
        return cur.fetchone()


def expire_all(db):
    with db.cursor() as cur:
        cur.execute("UPDATE files SET expiry = NOW() - '1 second'::interval")
        cleanup.delete_expired(cur)


def test_defaults_are_unlimited():
    assert config.MAX_TOTAL_STORAGE == 0
    assert config.UPLOADS_PER_MINUTE == 0
    assert config.UPLOAD_BYTES_PER_MINUTE == 0


def test_default_upload_does_not_look_at_storage_usage(client, monkeypatch):
    def fail(size):
        raise AssertionError("the storage total must only be read when a cap is configured")

    monkeypatch.setattr(routes, "over_storage_cap", fail)
    assert upload(client, secrets.token_bytes(100)).status_code == 200


def test_total_tracks_every_kind_of_write(db):
    assert usage(db) == (0, 0)

    with db.cursor() as cur:
        cur.execute(
            """
            INSERT INTO files (id, data) VALUES ('a', '\\x0102030405'::bytea), ('b', '\\x01'::bytea)
            """
        )
        assert usage(db) == (2, 6) == actual(db)

        # Updates that don't touch the body (a de-duplicating re-upload) don't change the total:
        cur.execute("UPDATE files SET expiry = NOW() + '1 day'::interval")
        assert usage(db) == (2, 6) == actual(db)

        # ... updates that do, do:
        cur.execute("UPDATE files SET data = '\\x0102030405060708090a'::bytea WHERE id = 'b'")
        assert usage(db) == (2, 15) == actual(db)

        cur.execute("DELETE FROM files WHERE id = 'a'")
        assert usage(db) == (1, 10) == actual(db)

        # A statement that changes nothing:
        cur.execute("DELETE FROM files WHERE id = 'nonexistent'")
        assert usage(db) == (1, 10) == actual(db)

        cur.execute("TRUNCATE files")
        assert usage(db) == (0, 0) == actual(db)


def test_total_ignores_failed_and_rolled_back_writes(db):
    with db.cursor() as cur:
        cur.execute("INSERT INTO files (id, data) VALUES ('a', '\\x010203'::bytea)")
        with pytest.raises(psycopg.errors.UniqueViolation):
            cur.execute("INSERT INTO files (id, data) VALUES ('b', '\\x01'::bytea), ('a', '\\x02')")
    assert usage(db) == (1, 3) == actual(db)

    with db.transaction(force_rollback=True), db.cursor() as cur:
        cur.execute("INSERT INTO files (id, data) VALUES ('c', '\\x0102'::bytea)")
        cur.execute("DELETE FROM files WHERE id = 'a'")
        assert usage(db) == (1, 2)
    assert usage(db) == (1, 3) == actual(db)


def test_total_through_uploads_expiry_and_dedupe(client, db, monkeypatch):
    bodies = [secrets.token_bytes(n) for n in (10, 2000, 30000)]
    for body in bodies:
        assert upload(client, body).status_code == 200
    assert usage(db) == (3, 32010) == actual(db)

    expire_all(db)
    assert usage(db) == (0, 0) == actual(db)

    # Content-addressed ids de-duplicate: a body uploaded again is not stored (or counted) twice.
    monkeypatch.setattr(config, "BACKWARDS_COMPAT_IDS", False)
    for body in bodies + bodies:
        assert upload(client, body).status_code == 200
    assert usage(db) == (3, 32010) == actual(db)


def test_total_exact_under_concurrent_writers(db, request):
    """Racing uploads, de-duplicating re-uploads and expiry deletes leave an exact total."""
    conninfo = request.config.getoption("--pgsql")
    errors = []
    stop = threading.Event()

    def connect():
        return psycopg.connect(conninfo, autocommit=True, options="-c search_path=sfs_tests")

    def uploader(n):
        try:
            with connect() as c:
                for i in range(60):
                    # Ids shared between threads, so that upserts conflict (the dedupe path) and
                    # the same row is concurrently upserted, expired and deleted.
                    id = "f{}".format((i * 7 + n) % 20)
                    c.execute(
                        """
                        INSERT INTO files (id, data, expiry) VALUES (%s, %b, NOW() + '1 hour')
                        ON CONFLICT (id) DO UPDATE SET uploaded = NOW(), expiry = EXCLUDED.expiry
                        """,
                        (id, bytes(1 + (i * 13 + n) % 97)),
                    )
                    if i % 5 == 0:
                        c.execute(
                            "UPDATE files SET expiry = NOW() - '1 second'::interval WHERE id = %s",
                            ("f{}".format((i + n) % 20),),
                        )
                    if i % 9 == 0:
                        c.execute("DELETE FROM files WHERE id = %s", ("f{}".format((i * 3) % 20),))
        except Exception as e:  # pragma: no cover
            errors.append(e)

    def expirer():
        try:
            with connect() as c:
                while not stop.is_set():
                    cleanup.delete_expired(c.cursor())
        except Exception as e:  # pragma: no cover
            errors.append(e)

    cleaner = threading.Thread(target=expirer)
    threads = [threading.Thread(target=uploader, args=(n,)) for n in range(8)]
    cleaner.start()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    stop.set()
    cleaner.join()

    assert not errors
    assert usage(db) == actual(db)
    assert actual(db)[0] > 0


@pytest.fixture
def small_cap(monkeypatch):
    monkeypatch.setattr(config, "MAX_TOTAL_STORAGE", 1000)


def test_cap_refuses_uploads_over_the_cap(client, db, small_cap):
    assert upload(client, bytes(600)).status_code == 200

    r = upload(client, bytes(401))
    assert r.status_code == 507
    assert json.loads(r.data) == {"status_code": 507}
    assert usage(db) == (1, 600)

    # Exactly reaching the cap is fine:
    assert upload(client, bytes(400)).status_code == 200
    assert usage(db) == (2, 1000)
    assert upload(client, bytes(1)).status_code == 507

    # The legacy endpoint (used by the BChat apps) refuses too, with the same body:
    r = client.post("/files", json={"file": "AAAA"})
    assert r.status_code == 507
    assert json.loads(r.data) == {"status_code": 507}

    # Downloads are unaffected:
    assert client.get("/files/nosuchfile").status_code == 404


def test_cap_frees_up_as_files_expire(client, db, small_cap):
    assert upload(client, bytes(900)).status_code == 200
    assert upload(client, bytes(900)).status_code == 507

    expire_all(db)
    assert upload(client, bytes(900)).status_code == 200


def schema_signature(db):
    """What the storage_usage triggers, functions and table look like in the catalogs."""
    with db.cursor() as cur:
        cur.execute(
            """
            SELECT 'trigger', pg_get_triggerdef(oid) FROM pg_trigger
            WHERE tgrelid = 'files'::regclass AND NOT tgisinternal
            UNION ALL
            SELECT 'function', pg_get_functiondef(oid) FROM pg_proc
            WHERE pronamespace = current_schema()::regnamespace
            UNION ALL
            SELECT 'column', column_name || ' ' || data_type || ' ' || is_nullable
                || ' ' || COALESCE(column_default, '')
            FROM information_schema.columns
            WHERE table_schema = current_schema() AND table_name = 'storage_usage'
            UNION ALL
            SELECT 'constraint', pg_get_constraintdef(oid) FROM pg_constraint
            WHERE conrelid = to_regclass('storage_usage')
            ORDER BY 1, 2
            """
        )
        return cur.fetchall()


def run_upgrade(db):
    with open(os.path.join(ROOT, "upgrades", "001-storage-usage.pgsql")) as f:
        sql = f.read()
    # The script manages its own transaction, which needs a connection outside one.
    assert db.autocommit and db.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
    db.execute(sql)


def test_upgrade_script_matches_schema_and_is_idempotent(db):
    fresh = schema_signature(db)
    assert len(fresh) > 6

    # Turn the database back into one from before storage_usage existed, with files in it:
    db.execute("DROP TABLE storage_usage")
    db.execute("DROP FUNCTION storage_usage_track() CASCADE")
    db.execute("DROP FUNCTION storage_usage_reset() CASCADE")
    assert schema_signature(db) == []
    db.execute("INSERT INTO files (id, data) VALUES ('a', '\\x0102'::bytea), ('b', '\\x010203')")

    run_upgrade(db)
    assert schema_signature(db) == fresh
    assert usage(db) == (2, 5)

    # Running it again is harmless, and recounts rather than adding to the total:
    run_upgrade(db)
    assert schema_signature(db) == fresh
    assert usage(db) == (2, 5)

    # ... which is also the repair for a total that has gone wrong:
    db.execute("UPDATE storage_usage SET bytes = 12345, files = 99")
    run_upgrade(db)
    assert usage(db) == (2, 5)

    db.execute("INSERT INTO files (id, data) VALUES ('c', '\\x01'::bytea)")
    assert usage(db) == (3, 6)


def test_file_server_role_needs_no_write_access_to_the_total(db):
    """The README's least-privilege grants work: the triggers run with the owner's rights."""
    role = "sfs_test_app"
    try:
        db.execute("DROP ROLE IF EXISTS {}".format(role))
        db.execute("CREATE ROLE {} NOLOGIN".format(role))
    except psycopg.errors.InsufficientPrivilege:
        pytest.skip("the test database user cannot create roles")

    try:
        db.execute("GRANT USAGE ON SCHEMA sfs_tests TO {}".format(role))
        db.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON files TO {}".format(role))
        db.execute("GRANT SELECT ON storage_usage TO {}".format(role))

        db.execute("SET ROLE {}".format(role))
        try:
            db.execute("INSERT INTO files (id, data) VALUES ('a', '\\x010203'::bytea)")
            db.execute("UPDATE files SET expiry = NOW()")
            assert usage(db) == (1, 3)
            db.execute("DELETE FROM files")
            assert usage(db) == (0, 0)
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("UPDATE storage_usage SET bytes = 0")
        finally:
            db.execute("RESET ROLE")
    finally:
        db.execute("DROP OWNED BY {}".format(role))
        db.execute("DROP ROLE {}".format(role))
