from . import config
from .postfork import postfork
from .web import app

from flask import g
from psycopg_pool import ConnectionPool
from werkzeug.local import LocalProxy


@postfork
def pg_connect():
    global psql_pool

    # Test suite sets this to handle the connection itself:
    if 'defer' in config.pgsql_connect_opts:
        return

    # Copy rather than mutate: import.py passes this same dict to psycopg.connect() as kwargs.
    opts = dict(config.pgsql_connect_opts)
    conninfo = opts.pop('conninfo', '')
    pool_opts = {}
    # Without a check, every pooled connection goes stale after a postgresql restart and each one
    # burns a request before being discarded.  `check` only exists in psycopg_pool >= 3.2; the
    # python3-psycopg-pool package in Ubuntu 24.04 is 3.1, where passing it fails at startup.
    if hasattr(ConnectionPool, 'check_connection'):
        pool_opts['check'] = ConnectionPool.check_connection
    psql_pool = ConnectionPool(
        conninfo,
        min_size=2,
        max_size=config.pgsql_pool_max_size,
        # Fail the request rather than blocking the worker indefinitely when the pool is exhausted:
        timeout=10,
        max_idle=300,
        max_lifetime=3600,
        # The default is changing to False; spelled out so that it can't change under us.
        open=True,
        kwargs={**opts, "autocommit": True},
        **pool_opts,
    )
    psql_pool.wait()


def get_psql_conn():
    if "psql" not in g:
        g.psql = psql_pool.getconn()

    return g.psql


@app.teardown_appcontext
def release_psql_conn(exception):
    psql = g.pop("psql", None)

    if psql is not None:
        psql_pool.putconn(psql)


psql = LocalProxy(get_psql_conn)
