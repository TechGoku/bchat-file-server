from .web import app
from . import db
from .timer import timer
from .stats import log_stats

from datetime import datetime
import requests

last_stats_printed = None

# Number of expired rows to delete per statement.  Deleting them all in one statement would, after
# any extended outage, hold locks and generate WAL for the entire backlog in a single transaction.
EXPIRY_DELETE_BATCH = 1000

# Bounds on the version string we accept from Github; release_versions.version is a varchar(25).
MAX_VERSION_LENGTH = 25


def delete_expired(cur):
    """Deletes expired files in batches; returns the number of rows deleted."""
    deleted = 0
    while True:
        # `ctid = ANY(ARRAY(...))` is planned as a TID scan.  The equivalent `ctid IN (SELECT ...)`
        # is planned as a hash join against a sequential scan of the whole files table, i.e. every
        # batch would read the entire table.
        cur.execute(
            """
            DELETE FROM files WHERE ctid = ANY(ARRAY(
                SELECT ctid FROM files WHERE expiry <= NOW() LIMIT %s
            ))
            """,
            (EXPIRY_DELETE_BATCH,),
        )
        deleted += cur.rowcount
        if cur.rowcount < EXPIRY_DELETE_BATCH:
            return deleted


def update_release_version(cur, project, old_v):
    """
    Fetches the latest release version of `project` from Github and stores it.  Any failure is
    logged and swallowed: this runs from a timer, and an exception here would skip everything after
    it.
    """
    try:
        r = requests.get(
            "https://api.github.com/repos/{}/releases/latest".format(project),
            timeout=5,
            allow_redirects=False,
            headers={"User-Agent": "bchat-file-server"},
        )
        r.raise_for_status()
        v = r.json()["tag_name"]
    except Exception as e:
        app.logger.warning("Failed to retrieve %s release version from Github: %s", project, e)
        # Touch `updated` anyway so that a Github outage doesn't make us retry on every tick; the
        # /bchat_version endpoint keeps serving the old value for up to 24 hours regardless.
        cur.execute("UPDATE release_versions SET updated = NOW() WHERE project = %s", (project,))
        return

    if not isinstance(v, str) or not 0 < len(v) <= MAX_VERSION_LENGTH:
        app.logger.warning("Ignoring unusable version %r for %s", v, project)
        return

    if v != old_v:
        app.logger.info("%s latest release version changed from %s to %s", project, old_v, v)
    cur.execute(
        "UPDATE release_versions SET updated = NOW(), version = %s WHERE project = %s",
        (v, project),
    )


@timer(60, target="worker1")
def periodic(signum):
    with app.app_context(), db.psql.cursor() as cur:
        app.logger.debug("Cleaning up expired files")
        deleted = delete_expired(cur)
        if deleted:
            app.logger.info("Deleted %d expired files", deleted)

        # NB: we do this infrequently (once every 30 minutes, per project) because Github rate
        # limits if you make more than 60 requests in an hour.
        # Limit to 1 because, if there are more than 1 outdated, it doesn't hurt anything to delay
        # the next one (and avoids triggering github rate limiting).
        cur.execute(
            """
            SELECT project, version FROM release_versions
            WHERE updated < NOW() + '30 minutes ago' LIMIT 1
            """
        )
        row = cur.fetchone()
        if row:
            update_release_version(cur, *row)

        now = datetime.now()
        global last_stats_printed
        if last_stats_printed is None or (now - last_stats_printed).total_seconds() >= 3600:
            log_stats(cur)
            last_stats_printed = now
