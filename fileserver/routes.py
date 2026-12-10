from . import config
from .web import app
from . import db
from . import http, ratelimit, utils

import flask
from flask import request
import secrets
from base64 import urlsafe_b64encode
from hashlib import blake2b
import json
import psycopg

if config.BACKWARDS_COMPAT_IDS:
    assert all(x in (0, 1) for x in config.BACKWARDS_COMPAT_IDS_FIXED_BITS)
    BACKWARDS_COMPAT_MSB = sum(
        y << x for x, y in enumerate(reversed(config.BACKWARDS_COMPAT_IDS_FIXED_BITS))
    )
    BACKWARDS_COMPAT_RANDOM_BITS = 53 - len(config.BACKWARDS_COMPAT_IDS_FIXED_BITS)


def json_resp(data, status=200):
    """Takes data and optionally an HTTP status, returns it as a json response."""
    return flask.Response(json.dumps(data), status=status, mimetype="application/json")


def error_resp(code):
    """
    Simple JSON error response to send back, embedded as `status_code` and also as the HTTP response
    code.
    """
    return json_resp({"status_code": code}, code)


def loggable_id(id):
    """
    Sanitizes a client-supplied file id for logging: ids are unvalidated path components, so they
    can be arbitrarily long and can contain newlines that would otherwise forge log entries.
    """
    return str(id)[:64].replace('\n', '').replace('\r', '')


def over_storage_cap(size):
    """
    Returns True if storing `size` more bytes would take the total stored over MAX_TOTAL_STORAGE.
    This reads the running total kept by triggers in storage_usage: a single-row lookup, not a
    SUM() over the files table.
    """
    with db.psql.cursor() as cur:
        cur.execute("SELECT bytes FROM storage_usage")
        return cur.fetchone()[0] + size > config.MAX_TOTAL_STORAGE


def generate_file_id(data):
    """
    Generate a file ID by blake2b hashing the file body, then using a 33-byte digest encoded into 44
    base64 chars.  (Ideally would be 32, but that would result in base64 padding, so increased to 33
    to fit perfectly).
    """
    return urlsafe_b64encode(
        blake2b(data, digest_size=33, salt=b"bchatfilesvr\0\0").digest()
    ).decode()


@app.post("/file")
def submit_file(*, body=None, deprecated=False):
    if body is None:
        body = request.data

    if not 0 < len(body) <= config.MAX_FILE_SIZE:
        app.logger.warning(
            "Rejecting upload of size %d ∉ (0, %d]", len(body), config.MAX_FILE_SIZE
        )
        return error_resp(http.PAYLOAD_TOO_LARGE)

    if not ratelimit.allow_upload(len(body)):
        app.logger.warning("Rejecting upload of size %d: upload rate limit exceeded", len(body))
        return error_resp(http.TOO_MANY_REQUESTS)

    id = None
    try:
        if config.MAX_TOTAL_STORAGE and over_storage_cap(len(body)):
            app.logger.warning("Rejecting upload of size %d: storage cap reached", len(body))
            return error_resp(http.INSUFFICIENT_STORAGE)

        if config.BACKWARDS_COMPAT_IDS:
            done = False
            for attempt in range(25):

                id = BACKWARDS_COMPAT_MSB << BACKWARDS_COMPAT_RANDOM_BITS | secrets.randbits(
                    BACKWARDS_COMPAT_RANDOM_BITS
                )
                try:
                    with db.psql.cursor() as cur:
                        # `id` is a varchar column, so it always has to be bound as text; the
                        # response below converts it back to an integer for legacy clients.  This
                        # relies on the connection being in autocommit mode (see db.py): a
                        # constraint failure inside a transaction would abort it and every
                        # subsequent attempt would fail too.
                        cur.execute(
                            "INSERT INTO files (id, data, expiry) VALUES (%s, %b, NOW() + %s)",
                            (str(id), body, config.FILE_EXPIRY),
                        )
                except psycopg.errors.UniqueViolation:
                    continue
                done = True
                break

            if not done:
                app.logger.error(
                    "Tried 25 random IDs and got all constraint failures, something getting wrong!"
                )
                return error_resp(http.INSUFFICIENT_STORAGE)

        else:
            id = generate_file_id(body)
            with db.psql.cursor() as cur:
                # De-duplication is handled by the conflict clause: an identical body yields an
                # identical id, and we just refresh its expiry.  Doing this in one statement avoids
                # writing the row twice (which, under MVCC, means storing the body twice).
                cur.execute(
                    """
                    INSERT INTO files (id, data, expiry) VALUES (%s, %b, NOW() + %s)
                    ON CONFLICT (id) DO UPDATE SET uploaded = NOW(), expiry = EXCLUDED.expiry
                    """,
                    (id, body, config.FILE_EXPIRY),
                )

    except Exception as e:
        app.logger.error("Failed to insert file: %s", e)
        return error_resp(http.INTERNAL_SERVER_ERROR)

    # Legacy clients require an integer id; new ids are always strings.
    response = {"result": id, "status_code": 200} if deprecated else {"id": str(id)}
    return json_resp(response)


@app.post("/files")
def submit_file_old():
    input = request.get_json(silent=True)
    if not isinstance(input, dict) or not isinstance(input.get("file"), str):
        app.logger.warning("Invalid request: did not find json with a string 'file' property")
        return error_resp(http.BAD_REQUEST)

    b64 = input["file"]
    if not 0 < len(b64) <= config.MAX_FILE_SIZE_B64:
        app.logger.warning(
            "Rejecting upload of b64-encoded size %d ∉ (0, %d]", len(b64), config.MAX_FILE_SIZE_B64
        )
        return error_resp(http.PAYLOAD_TOO_LARGE)

    try:
        body = utils.decode_base64(b64)
    except Exception:
        app.logger.warning("Invalid request: 'file' property is not valid base64")
        return error_resp(http.BAD_REQUEST)

    return submit_file(body=body, deprecated=True)


@app.get("/file/<id>")
def get_file(id):
    # File bodies are immutable, so a matching ETag can be answered without touching the database.
    # (Not for `If-None-Match: *`, which matches any etag and would answer 304 for missing files.)
    inm = request.if_none_match
    if inm and not inm.star_tag and inm.contains_weak(id):
        return cacheable(flask.Response(status=304), id)

    with db.psql.cursor() as cur:
        cur.execute("SELECT data FROM files WHERE id = %s", (id,), binary=True)
        row = cur.fetchone()
        if row is None:
            app.logger.info("File '%s' does not exist", loggable_id(id))
            return error_resp(http.NOT_FOUND)

        # Copy out of the result buffer: with binary=True this can be a memoryview onto memory that
        # is released when the cursor closes, i.e. before the response body is serialized.
        data = bytes(row[0])

    response = flask.make_response(data)
    response.headers.set("Content-Type", "application/octet-stream")
    response.headers.set("Content-Disposition", "attachment")
    return cacheable(response, id)


def cacheable(response, id):
    """Adds the immutable-content cache headers used by the file download endpoints."""
    response.headers.set("ETag", '"{}"'.format(id))
    response.headers.set(
        "Cache-Control", "public, max-age={}, immutable".format(config.FILE_CACHE_SECONDS)
    )
    return response


@app.get("/files/<id>")
def get_file_old(id):
    with db.psql.cursor() as cur:
        cur.execute("SELECT data FROM files WHERE id = %s", (id,), binary=True)
        row = cur.fetchone()
        if row is None:
            app.logger.info("File '%s' does not exist", loggable_id(id))
            return error_resp(http.NOT_FOUND)

        data = bytes(row[0])

    return json_resp({"status_code": 200, "result": utils.encode_base64(data)})


@app.get("/file/<id>/info")
def get_file_info(id):
    with db.psql.cursor() as cur:
        cur.execute("SELECT length(data), uploaded, expiry FROM files WHERE id = %s", (id,))
        row = cur.fetchone()
        if row is None:
            app.logger.info("File '%s' does not exist", loggable_id(id))
            return error_resp(http.NOT_FOUND)

        return json_resp(
            {"size": row[0], "uploaded": row[1].timestamp(), "expires": row[2].timestamp()}
        )


@app.get("/bchat_version")
def get_bchat_version():
    platform = request.args.get("platform")

    if platform not in ("desktop", "android", "ios"):
        # NB: 404 rather than 400 because that is what doc/api.yaml documents for this endpoint.
        app.logger.warning("Invalid bchat platform '%s'", loggable_id(platform))
        return error_resp(http.NOT_FOUND)
    project = "Beldex-Coin/bchat-" + platform

    with db.psql.cursor() as cur:
        # When versions come from Github, refuse to serve one we haven't confirmed in 24 hours.  When
        # the hoster maintains release_versions by hand (RELEASE_VERSION_CHECK = False), serve what is
        # there.
        cur.execute(
            """
            SELECT version, updated FROM release_versions
            WHERE project = %s
            """
            + (" AND updated >= NOW() + '24 hours ago'" if config.RELEASE_VERSION_CHECK else ""),
            (project,),
        )
        row = cur.fetchone()
        if row is None:
            app.logger.warning("%s version is more than 24 hours stale!", project)
            return error_resp(http.BAD_GATEWAY)
        return json_resp({"status_code": 200, "updated": row[1].timestamp(), "result": row[0]})
