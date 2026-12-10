from .web import app
from . import config, db
from .timer import timer
from .stats import log_stats

from datetime import datetime
import time
import requests

last_stats_printed = None

# Number of expired rows to delete per statement.  Deleting them all in one statement would, after
# any extended outage, hold locks and generate WAL for the entire backlog in a single transaction.
EXPIRY_DELETE_BATCH = 1000

# Bounds on the version string we accept from Github; release_versions.version is a varchar(25).
MAX_VERSION_LENGTH = 25

# After a failed Github lookup, don't retry that project for this long (seconds).  Kept in memory
# rather than by bumping release_versions.updated, which would make /bchat_version report a stale
# version as fresh.
VERSION_RETRY_BACKOFF = 1800

# project => unix time before which we don't retry a failed lookup
version_retry_after = {}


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
    headers = {"User-Agent": "bchat-file-server", "Accept": "application/vnd.github+json"}
    if config.GITHUB_TOKEN:
        headers["Authorization"] = "Bearer {}".format(config.GITHUB_TOKEN)
    try:
        r = requests.get(
            "https://api.github.com/repos/{}/releases/latest".format(project),
            timeout=5,
            allow_redirects=False,
            headers=headers,
        )
        r.raise_for_status()
        v = r.json()["tag_name"]
        if not isinstance(v, str) or not 0 < len(v) <= MAX_VERSION_LENGTH:
            raise ValueError("unusable version {!r}".format(v))
    except Exception as e:
        app.logger.warning("Failed to retrieve %s release version from Github: %s", project, e)
        # Leave `updated` alone: if Github stays unreachable for 24 hours, /bchat_version reports
        # the version as stale (as it always has) instead of passing it off as current.
        version_retry_after[project] = time.time() + VERSION_RETRY_BACKOFF
        return

    version_retry_after.pop(project, None)

    if v != old_v:
        app.logger.info("%s latest release version changed from %s to %s", project, old_v, v)
    cur.execute(
        "UPDATE release_versions SET updated = NOW(), version = %s WHERE project = %s",
        (v, project),
    )


def refresh_one_release_version(cur):
    """
    Refreshes at most one release version that is more than 30 minutes old, skipping projects whose
    last lookup failed recently.  One per tick, because Github rate limits unauthenticated clients
    to 60 requests an hour.
    """
    cur.execute(
        """
        SELECT project, version FROM release_versions
        WHERE updated < NOW() + '30 minutes ago' ORDER BY updated
        """
    )
    now = time.time()
    for project, old_v in cur.fetchall():
        if version_retry_after.get(project, 0) <= now:
            update_release_version(cur, project, old_v)
            return


@timer(60, target="worker1")
def periodic(signum):
    with app.app_context(), db.psql.cursor() as cur:
        app.logger.debug("Cleaning up expired files")
        deleted = delete_expired(cur)
        if deleted:
            app.logger.info("Deleted %d expired files", deleted)

        if config.RELEASE_VERSION_CHECK:
            refresh_one_release_version(cur)

        now = datetime.now()
        global last_stats_printed
        if last_stats_printed is None or (now - last_stats_printed).total_seconds() >= 3600:
            log_stats(cur)
            last_stats_printed = now
