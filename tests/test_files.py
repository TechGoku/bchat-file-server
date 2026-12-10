import json
import secrets

from fileserver import config, utils


def upload(client, body):
    r = client.post("/file", data=body, content_type="application/octet-stream")
    assert r.status_code == 200
    return json.loads(r.data)["id"]


def test_upload_download_roundtrip(client):
    for size in (1, 1024, 100_000):
        body = secrets.token_bytes(size)
        id = upload(client, body)

        r = client.get("/file/{}".format(id))
        assert r.status_code == 200
        assert r.data == body
        assert r.headers["Content-Type"] == "application/octet-stream"
        assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_upload_max_size(client):
    body = secrets.token_bytes(config.MAX_FILE_SIZE)
    id = upload(client, body)
    assert client.get("/file/{}".format(id)).data == body


def test_upload_size_limits(client):
    assert client.post("/file", data=b"").status_code == 413
    too_big = bytes(config.MAX_FILE_SIZE + 1)
    assert client.post("/file", data=too_big).status_code == 413


def test_file_info(client):
    body = secrets.token_bytes(4321)
    id = upload(client, body)

    r = client.get("/file/{}/info".format(id))
    assert r.status_code == 200
    info = json.loads(r.data)
    assert info["size"] == 4321
    assert info["expires"] > info["uploaded"]


def test_missing_file(client):
    for path in ("/file/nosuchfile", "/files/nosuchfile", "/file/nosuchfile/info"):
        r = client.get(path)
        assert r.status_code == 404
        # Errors must be json, not werkzeug's HTML error page: onion requests relay bodies verbatim.
        assert json.loads(r.data) == {"status_code": 404}


def test_etag_not_modified(client):
    body = secrets.token_bytes(2048)
    id = upload(client, body)

    r = client.get("/file/{}".format(id))
    etag = r.headers["ETag"]
    assert etag == '"{}"'.format(id)
    assert "immutable" in r.headers["Cache-Control"]

    r = client.get("/file/{}".format(id), headers={"If-None-Match": etag})
    assert r.status_code == 304
    assert r.data == b""


def test_legacy_upload_download(client):
    body = secrets.token_bytes(1000)

    r = client.post("/files", json={"file": utils.encode_base64(body)})
    assert r.status_code == 200
    result = json.loads(r.data)
    assert result["status_code"] == 200

    id = result["result"]
    if config.BACKWARDS_COMPAT_IDS:
        assert isinstance(id, int)

    r = client.get("/files/{}".format(id))
    assert r.status_code == 200
    assert utils.decode_base64(json.loads(r.data)["result"]) == body

    # The same file is also retrievable through the non-legacy endpoint:
    assert client.get("/file/{}".format(id)).data == body


def test_legacy_upload_bad_input(client):
    for bad in ({"file": 12345}, {"file": {"a": 1}}, {"file": "not base64!!"}, {"nope": "x"}, []):
        r = client.post("/files", json=bad)
        assert r.status_code == 400
        assert json.loads(r.data) == {"status_code": 400}


def test_dedupe_or_unique_ids(client):
    body = secrets.token_bytes(500)
    first, second = upload(client, body), upload(client, body)

    if config.BACKWARDS_COMPAT_IDS:
        # Random ids: identical content gets stored twice under different ids.
        assert first != second
    else:
        # Content-addressed ids: the second upload de-duplicates onto the first.
        assert first == second
    assert client.get("/file/{}".format(second)).data == body


def test_expiry_cleanup(client, db):
    from fileserver.cleanup import delete_expired

    body = secrets.token_bytes(100)
    id = upload(client, body)

    with db.cursor() as cur:
        cur.execute("UPDATE files SET expiry = NOW() - '1 second'::interval WHERE id = %s", (id,))
        delete_expired(cur)

    assert client.get("/file/{}".format(id)).status_code == 404


def test_bchat_version_bad_platform(client):
    assert client.get("/bchat_version?platform=windows").status_code == 404
    assert client.get("/bchat_version").status_code == 404


def test_onion_endpoints_registered(app_rules):
    # A rename that drops or duplicates one of these is otherwise silent, and a 404 on an onion
    # endpoint is invisible from the client's side.
    assert app_rules.count("/beldex/v3/lsrpc") == 1
    assert app_rules.count("/beldex/v4/lsrpc") == 1


def test_etag_wildcard_does_not_mask_missing_files(client):
    # `If-None-Match: *` matches any etag; it must not turn a missing file into a 304.
    r = client.get("/file/nosuchfile", headers={"If-None-Match": "*"})
    assert r.status_code == 404

    body = secrets.token_bytes(64)
    id = upload(client, body)
    r = client.get("/file/{}".format(id), headers={"If-None-Match": 'W/"{}"'.format(id)})
    assert r.status_code == 304
    r = client.get("/file/{}".format(id), headers={"If-None-Match": '"someotherid"'})
    assert r.status_code == 200 and r.data == body


def test_method_not_allowed_is_json(client):
    r = client.put("/file/abc")
    assert r.status_code == 405
    assert json.loads(r.data) == {"status_code": 405}


def test_expiry_cleanup_batches(client, db):
    from fileserver import cleanup

    with db.cursor() as cur:
        cur.execute(
            """
            INSERT INTO files (id, data, expiry)
            SELECT 'x' || g, '\\x00'::bytea, NOW() - '1 minute'::interval
            FROM generate_series(1, %s) g
            """,
            (cleanup.EXPIRY_DELETE_BATCH * 2 + 5,),
        )
        keep = upload(client, b"keep me")
        assert cleanup.delete_expired(cur) == cleanup.EXPIRY_DELETE_BATCH * 2 + 5
        cur.execute("SELECT COUNT(*) FROM files")
        assert cur.fetchone()[0] == 1
    assert client.get("/file/{}".format(keep)).data == b"keep me"
