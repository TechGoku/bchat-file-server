# Configuration options
#

import logging


# This sucks: current versions of Bchat are entirely inflexible as to the data received: they
# *must* get back an integer value for the id, and shove the integer into a double which means we
# can only (perfectly) represent integers from [0, 2^53].
BACKWARDS_COMPAT_IDS = True


# Use this bit suffix in generated backwards compatible integer IDs.  This is intended to avoid
# synchronization conflicts when setting up multi-master database synchronization.  The bits added
# here (which must be an array of 0 or 1s) will be hard-coded into the most significant bits of the
# value, then the remaining 53-bit determined randomly.  E.g. 1 reserved bit is enough for 2
# servers, 2 is enough for 4, etc.  Each server in a cluster should have a different bit pattern
# with exactly the same number of fixed bits.  Should be empty for a single server file server.
BACKWARDS_COMPAT_IDS_FIXED_BITS = []

# Maximum file size we will accept, in bytes.  This should generally be the same as Bchat's value,
# and has to be small enough that it can fit, post-base64 encoding + onion wrapping, into the 10MB
# size limit of storage server messages.
MAX_FILE_SIZE = 6_000_000

# Same as above, but for a base64-encoded string
MAX_FILE_SIZE_B64 = 8_000_000

# Hard limit on the size of any single HTTP request body, in bytes.  Bodies larger than this are
# rejected with a 413 without being read into memory.  This has to be comfortably larger than
# MAX_FILE_SIZE_B64 because an onion-wrapped upload carries the (base64-encoded, for v3) file
# inside an encrypted envelope.  Keep nginx's `client_max_body_size` in sync with this value.
MAX_REQUEST_SIZE = 12_000_000

# How long file bodies may be cached by clients and intermediate caches, in seconds.  File bodies
# are immutable (the id addresses the content), so this can safely be long.
FILE_CACHE_SECONDS = 604_800

# File expiry, in a postgresql-compatible duration relative to `now()`.  Be aware if using `days` or
# larger units that postgresql days and months are variable: a day could be 23-25 hours (if it
# crosses a DST change), and a month could be 28-31 days ± 1 hour.  If you need a precise interval,
# use a precise unit.
FILE_EXPIRY = '3 weeks'


# Whether to look up the latest BChat app release versions (served by /bchat_version) from the
# Github API.  This is the only outbound connection the file server makes.  Set to False to make no
# outbound calls; /bchat_version then serves whatever is in the release_versions table, which the
# hoster updates by hand, e.g.:
#   UPDATE release_versions SET version = '1.2.3', updated = NOW()
#     WHERE project = 'Beldex-Coin/bchat-android';
RELEASE_VERSION_CHECK = True

# Optional Github API token for the release version lookups (raises Github's rate limit).
GITHUB_TOKEN = None


# postgresql connect options
pgsql_connect_opts = {"dbname": "bchatfiles"}

# Maximum number of postgresql connections held by *each* worker process.  The total number of
# connections the file server can open is this value multiplied by the number of uwsgi worker
# processes, and has to stay comfortably below postgresql's `max_connections` (100 by default).
pgsql_pool_max_size = 8

# The default log level
log_level = logging.INFO
