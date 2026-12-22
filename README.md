# BChat File Server

This is the BChat file server, which hosts encrypted avatars and attachments for the BChat network.
It is effectively a "dumb" store of data: it stores, retrieves and expires blobs, and cannot read
them.  BChat apps reach it through onion requests (`/beldex/v3/lsrpc` and `/beldex/v4/lsrpc`); the
HTTP API is described in [doc/api.yaml](doc/api.yaml).

It is a small Flask application that runs under uwsgi, behind nginx, and keeps its files as `BYTEA`
values in a PostgreSQL database.  It is pure Python (3.12 or newer), with nothing to compile apart
from uwsgi itself.

This README sets up a production server with systemd.  To run it in containers instead, see
[Docker](#docker).

## Where things live

| What                  | Where                                              |
|-----------------------|----------------------------------------------------|
| Code and virtualenv   | `/opt/bchat-fileserver` (owned by root)            |
| Configuration         | `/opt/bchat-fileserver/fileserver/config.py`       |
| uwsgi settings        | `/opt/bchat-fileserver/sfs.ini`                    |
| **Server private key**| `/var/lib/bchat-fileserver/key_x25519`             |
| uwsgi socket          | `/run/bchat-fileserver/sfs.sock`                   |
| systemd unit          | `/etc/systemd/system/bchat-fileserver.service`     |
| Logs                  | `journalctl -u bchat-fileserver`                   |
| Database              | PostgreSQL database `bchatfiles`                   |

The service runs as its own system user, `bchat-fileserver`, which owns nothing except
`/var/lib/bchat-fileserver`.  It cannot modify its own code, and the database role it uses cannot
alter or drop the tables.

Commands below that start with `sudo` are run as an administrator.

## Step 1: Install the code

You need a server with Python 3.12 or newer (Ubuntu 24.04 and Debian 13 both qualify), PostgreSQL
(the tests run against 16), nginx, and the tools to build uwsgi:

```bash
sudo apt install git build-essential python3-dev python3-venv postgresql nginx
```

Create the service user, then fetch the code and install its dependencies into a virtualenv:

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin bchat-fileserver
sudo git clone https://github.com/Beldex-Coin/file-server /opt/bchat-fileserver
cd /opt/bchat-fileserver
sudo ./install.sh
```

`install.sh` creates `/opt/bchat-fileserver/venv`, installs `requirements-prod.txt` into it (the
runtime dependencies plus uwsgi), and creates `fileserver/config.py` from the sample if there is
none.  Do all of this as root, so that the code and the virtualenv stay root-owned and the service
cannot rewrite them.

The onion request decryption lives in the separate
[bchat-onionreq](https://github.com/TechGoku/bchat-onionreq) package (pure Python, shared with the
social group server).  `requirements.txt` pins it to the commit of a release and fetches it as an
archive from `github.com`, so installing needs outbound HTTPS access to GitHub as well as to PyPI;
the protocol it implements is specified in its `docs/PROTOCOL.md`.

If your default `python3` is older than 3.12, name another interpreter:
`sudo PYTHON=python3.13 ./install.sh`.

## Step 2: PostgreSQL

The file server stores every file in the database, so the database can get *large*: put it on a
filesystem with plenty of free space.  The default retention is 3 weeks (`FILE_EXPIRY`).

The file server connects over the local unix socket, as a PostgreSQL role with the same name as its
system user (`bchat-fileserver`), using peer authentication, so no password is needed anywhere.  It
is given the minimum it needs: it can read and write the file data, and nothing else.  In particular
it is **not** a superuser (a PostgreSQL superuser can run arbitrary commands on the host) and it does
not own the tables.  A separate, login-less role, `bchat_owner`, owns the database and its tables.

Create the roles and the database, load the schema as the owner, then grant the file server its
access (`postgres` is the administrative PostgreSQL account; this is the only time it is used):

```bash
sudo -u postgres psql -v ON_ERROR_STOP=1 <<'EOF'
CREATE ROLE "bchat-fileserver" LOGIN;
CREATE ROLE bchat_owner NOLOGIN;
CREATE DATABASE bchatfiles OWNER bchat_owner;
EOF

sudo -u postgres psql -v ON_ERROR_STOP=1 -d bchatfiles <<'EOF'
SET ROLE bchat_owner;
\i /opt/bchat-fileserver/schema.pgsql
RESET ROLE;

GRANT CONNECT ON DATABASE bchatfiles TO "bchat-fileserver";
GRANT USAGE ON SCHEMA public TO "bchat-fileserver";
GRANT SELECT, INSERT, UPDATE, DELETE ON files TO "bchat-fileserver";
GRANT SELECT, UPDATE ON release_versions TO "bchat-fileserver";
GRANT SELECT ON storage_usage TO "bchat-fileserver";
EOF
```

Check that the file server's account can reach the data (it should print `0`):

```bash
sudo -u bchat-fileserver psql bchatfiles -Atc 'SELECT count(*) FROM files'
```

(`sudo -u postgres` and peer authentication are how Debian and Ubuntu are set up out of the box.  If
PostgreSQL runs on another machine, or does not use peer authentication, create the same roles
there and say how to connect in `pgsql_connect_opts`, see [Step 3](#step-3-configuration).)

### Database upgrades

`schema.pgsql` is always the current structure of a new database.  A database created from an
older version of it is brought up to date with the numbered files in [upgrades/](upgrades/), which
are applied once each, in order, as the owner role.  Each file's header says what it changes, how
to apply it, and whether it is safe to re-run.  There is one at the moment, which adds the running
storage total used by the `MAX_TOTAL_STORAGE` cap (below) to databases created before that existed;
databases created from the current `schema.pgsql` already have it:

```bash
sudo -u postgres psql -v ON_ERROR_STOP=1 -d bchatfiles <<'EOF'
SET ROLE bchat_owner;
\i /opt/bchat-fileserver/upgrades/001-storage-usage.pgsql
RESET ROLE;
GRANT SELECT ON storage_usage TO "bchat-fileserver";
EOF
```

## Step 3: Configuration

The configuration is a Python module, `fileserver/config.py`, that starts with
`from .config_base import *` and overrides what it needs.  `fileserver/config_base.py` holds every
setting, with its default and an explanation; `config.py` is created by `install.sh` from
`fileserver/config.py.sample`, is ignored by git, and so survives upgrades, and only lists your
changes.  The server reads it once, at start-up: after editing it, restart the service.

With the database set up as above, the sample already works as it is (it connects to the database
`bchatfiles` over the local socket).  The settings you are most likely to touch:

| Setting                    | Default       | Meaning |
|----------------------------|---------------|---------|
| `pgsql_connect_opts`       | `{"dbname": "bchatfiles"}` | How to reach PostgreSQL: [psycopg connection parameters](https://www.psycopg.org/psycopg3/docs/api/connections.html#psycopg.Connection.connect), either as keywords (`host`, `user`, `password`, `sslmode`, ...) or as `{"conninfo": "postgresql://..."}`. |
| `pgsql_pool_max_size`      | `8`           | Database connections held by *each* uwsgi worker.  This times `processes` in `sfs.ini` has to stay well below PostgreSQL's `max_connections` (100 by default). |
| `FILE_EXPIRY`              | `'3 weeks'`   | How long a file is kept, as a PostgreSQL interval. |
| `MAX_FILE_SIZE`            | `6_000_000`   | Largest file accepted, in bytes (larger gets a 413).  Matches the BChat apps' limit. |
| `MAX_TOTAL_STORAGE`        | `0` (no cap)  | Cap on the total size of the stored files, in bytes.  An upload that would exceed it is refused with `507 Insufficient Storage` until expiry frees some space.  Uploads are anonymous, so without a cap anybody can fill the disk.  Needs the `storage_usage` table (new databases have it; see the database upgrades above).  The check is not atomic with the insert, so concurrent uploads can overshoot by a few files. |
| `UPLOADS_PER_MINUTE`       | `0` (no limit) | Limit on the number of uploads per minute, for the whole server.  Over-limit uploads get `429 Too Many Requests`. |
| `UPLOAD_BYTES_PER_MINUTE`  | `0` (no limit) | The same, for the total number of bytes uploaded per minute.  A maximum-size file is always admitted when the allowance is full, even if this is set below `MAX_FILE_SIZE`. |
| `RELEASE_VERSION_CHECK`    | `True`        | Whether to look up the latest BChat app releases on Github, to answer `/bchat_version`.  See below. |
| `GITHUB_TOKEN`             | `None`        | Optional Github API token for those lookups (raises Github's rate limit). |
| `log_level`                | `logging.INFO`| Verbosity of the log (this needs `import logging` in `config.py`). |

The two rate limits are shared out evenly between the uwsgi workers, each of which enforces its own
share, so they are approximate; bursts of up to a minute's worth are allowed.  They count uploads
only, never downloads.

Leave `BACKWARDS_COMPAT_IDS` alone: BChat apps require file ids that are integers.  The size limits
go together: `MAX_FILE_SIZE_B64` (a file as base64, so a third larger) and `MAX_REQUEST_SIZE` (the
largest request body, onion envelope included) have to stay comfortably above `MAX_FILE_SIZE`, and
nginx's `client_max_body_size` (Step 6) above `MAX_REQUEST_SIZE`; the defaults are consistent.

For example, to cap the storage at 500 GB and to allow at most 600 uploads a minute, add to
`/opt/bchat-fileserver/fileserver/config.py`:

```python
MAX_TOTAL_STORAGE = 500_000_000_000
UPLOADS_PER_MINUTE = 600
```

If `config.py` holds a secret (a database password, a `GITHUB_TOKEN`) make it readable by the
service only:

```bash
sudo chown root:bchat-fileserver /opt/bchat-fileserver/fileserver/config.py
sudo chmod 640 /opt/bchat-fileserver/fileserver/config.py
```

### The release version lookup

`/bchat_version?platform=desktop|android|ios` tells the apps the latest released version.  By
default the server asks the Github API about the three BChat repositories, at most one every minute
and each only once its stored version is 30 minutes old (also after a failed lookup).  This is the
only connection the file server makes to the outside world.

* With `RELEASE_VERSION_CHECK = True`, a version that has not been confirmed within 24 hours is
  reported as stale, with a `502`.  On a new installation the database holds placeholder versions
  from 2022, so `/bchat_version` answers `502` until the first lookups have succeeded, a few
  minutes after start-up.  Without outbound HTTPS access to `api.github.com` it will always do so.
* With `RELEASE_VERSION_CHECK = False` there are no outbound requests, and `/bchat_version` serves
  whatever is in the `release_versions` table (placeholders, to begin with), which you maintain by
  hand:

  ```bash
  sudo -u postgres psql bchatfiles -c "UPDATE release_versions SET version = '1.2.3', updated = NOW() WHERE project = 'Beldex-Coin/bchat-android'"
  ```

  The other projects are `Beldex-Coin/bchat-desktop` and `Beldex-Coin/bchat-ios`.

## Step 4: The server key

The file server has a long-term X25519 key pair, and BChat apps encrypt every request to its
**public key, which is built into the apps**.  The private key is in a 32-byte file called
`key_x25519`, at `/var/lib/bchat-fileserver/key_x25519` (the systemd unit sets `BCHAT_FILESERVER_KEY`
to that path; started without that variable, the server looks for `key_x25519` in the directory it
runs in).  It must be owned by the service user, with mode `600`: the server logs an error at
start-up if the file is readable by anyone else.

> **Back this file up, somewhere other than this server, and keep the backup secret.**  If it is
> lost the server gets a new identity that no existing app knows, and all the apps stop working with
> it until they are updated.  Anyone who obtains it can decrypt the onion requests sent to the
> server and impersonate it (the file contents themselves are encrypted separately, by the apps).

**Replacing an existing server:** copy the existing server's `key_x25519` into place *before* the
first start, so the apps keep working:

```bash
sudo install -d -m 700 -o bchat-fileserver -g bchat-fileserver /var/lib/bchat-fileserver
sudo install -m 600 -o bchat-fileserver -g bchat-fileserver /path/to/old/key_x25519 /var/lib/bchat-fileserver/key_x25519
```

**A brand-new server identity:** do nothing.  If there is no key at all, the server generates one at
its first start and logs a warning ("Generated a new server private key ... back this file up!").

Either way, the server logs its public key at every start (`File server pubkey: ...`), and you can
compare it with the one your apps use, before you start the service, with:

```bash
sudo /opt/bchat-fileserver/venv/bin/python -c 'import nacl.public, sys; print(nacl.public.PrivateKey(open(sys.argv[1], "rb").read()).public_key.encode().hex())' /var/lib/bchat-fileserver/key_x25519
```

As a safeguard, the server will not start, and will not generate a new key, if the key is missing at
its configured path but there is a `key_x25519` in its working directory, `/opt/bchat-fileserver`
(where old installations kept it): it tells you to copy that one into place.

## Step 5: Start the service

The service is two files from [contrib/](contrib/): the uwsgi settings, which you may tune (the number
of `processes`, the memory limits), and the systemd unit, which runs uwsgi as the `bchat-fileserver`
user from the virtualenv, creates `/run/bchat-fileserver` for the socket and `/var/lib/bchat-fileserver`
for the key, and locks the service down (`ProtectSystem=strict`, `NoNewPrivileges`, ...):

```bash
sudo cp /opt/bchat-fileserver/contrib/sfs.ini.example /opt/bchat-fileserver/sfs.ini
sudo cp /opt/bchat-fileserver/contrib/bchat-fileserver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bchat-fileserver
```

Check that it is running: `systemctl status bchat-fileserver`, and in the log
(`journalctl -u bchat-fileserver -f`) look for `File server pubkey: ...` and `WSGI app 0 ... ready`.
The `uwsgi` timers in the file server (deleting expired files every minute, the release version
lookup, an hourly log line with the number of files stored) run in the uwsgi worker processes, so
they only work under uwsgi, as here.

## Step 6: nginx

nginx accepts the requests and passes them to uwsgi on its unix socket.  The socket is only
accessible to its owner group, so add nginx's user to that group (`www-data` on Debian and Ubuntu;
check the `user` line of `/etc/nginx/nginx.conf`):

```bash
sudo usermod -aG bchat-fileserver www-data
```

Then add the location from [contrib/nginx.conf.example](contrib/nginx.conf.example) to the `server`
block of your site, e.g. `/etc/nginx/sites-enabled/default` (or `include` the file there), which
looks like this:

```nginx
server {
    listen 80;
    server_name files.example.com;

    location / {
        uwsgi_pass unix:///run/bchat-fileserver/sfs.sock;
        include uwsgi_params;

        # Keep in sync with MAX_REQUEST_SIZE in fileserver/config_base.py
        client_max_body_size     12m;
        client_body_buffer_size  1m;

        # The tuning directives for uwsgi_pass are uwsgi_*, not proxy_*: proxy_* applies to
        # proxy_pass only and is silently ignored here, which leaves the response buffers at their
        # 4k defaults and makes nginx spool every file download to a temporary file on disk.
        uwsgi_buffering          off;
        uwsgi_buffer_size        64k;
        uwsgi_buffers            16 64k;
        uwsgi_max_temp_file_size 0;

        uwsgi_connect_timeout    10s;
        uwsgi_send_timeout       60s;
        uwsgi_read_timeout       60s;
    }
}
```

nginx has to be *restarted*, not just reloaded, for the new group membership to take effect:

```bash
sudo nginx -t && sudo systemctl restart nginx
```

Check the whole chain, from nginx to the database; it should print `{"status_code": 404}`, which is
the correct answer for a file that does not exist:

```bash
curl -s http://localhost/file/does-not-exist/info
```

HTTPS is optional.  If you want it (e.g. with certbot), set it up in nginx and use the same
`location` in the HTTPS `server` block.  This works but is *not* required for BChat and adds no
security, since requests are always onion-encrypted; the extra layer only makes requests marginally
slower.

## Upgrading

```bash
cd /opt/bchat-fileserver
sudo git pull --ff-only
sudo ./install.sh                   # brings the virtualenv up to date
sudo systemctl restart bchat-fileserver
```

In addition:

* If `upgrades/` has a file you have not applied yet, apply it first (see
  [Database upgrades](#database-upgrades)).
* `fileserver/config.py` only contains your changes, so it carries over; look at
  `git log -p -- fileserver/config_base.py` for new or changed settings.
* If `contrib/sfs.ini.example` or `contrib/bchat-fileserver.service` changed
  (`git diff --stat ORIG_HEAD HEAD -- contrib`) copy them again as in Step 5 (`sudo systemctl daemon-reload`
  after changing the unit), and likewise `contrib/nginx.conf.example` in Step 6.
* Never touch `/var/lib/bchat-fileserver/key_x25519` when upgrading.

## Docker

As an alternative to Steps 1 to 6 the file server and its PostgreSQL database can run as containers,
with the [Dockerfile](Dockerfile) and [docker-compose.yml](docker-compose.yml) in this directory.  You need
Docker Engine with the Compose plugin (`docker compose`).

The setup is the same as above, in containers: the `db` service runs `postgres:16` with its data on
a named volume, and loads `schema.pgsql` the first time it starts, creating the same two roles (the
login-less `bchat_owner` that owns the tables, and `bchat_fileserver`, which has only the grants
listed in Step 2 and a password).  The `app` service runs the file server under uwsgi as an
unprivileged user, with a read-only root filesystem, no capabilities and no published port other than
`127.0.0.1:8080`, plain HTTP, for a reverse proxy.  The server key and `config.py` live on a second
named volume, `fileserver-data`, mounted at `/data`.  Both services restart automatically.

```bash
cp .env.example .env
```

Set `POSTGRES_PASSWORD` (the PostgreSQL superuser, used only for administration) and
`BCHAT_DB_PASSWORD` (what the file server connects with) in `.env`, for example to the output of
`openssl rand -hex 24`.  The passwords are used when the database is first created; compose refuses to
start while either is empty.

**If this replaces an existing server**, put its `key_x25519` on the volume *before* the first start
(see [Step 4](#step-4-the-server-key): the same warnings apply).  This creates the volume, then
writes the key into it with the right owner and permissions:

```bash
docker compose run --rm --no-deps -T --entrypoint sh app -c 'umask 077 && cat > /data/key_x25519' < /path/to/old/key_x25519
```

Then build and start everything:

```bash
docker compose up -d --build
docker compose ps                     # both services should become "healthy"
curl -s http://127.0.0.1:8080/file/does-not-exist/info      # {"status_code": 404}
docker compose logs app               # includes "File server pubkey: ..."
```

With no key on the volume, the server generates one at its first start.  **Back it up** (the same
warning as in Step 4), for example with:

```bash
(umask 077; docker compose run --rm --no-deps -T --entrypoint cat app /data/key_x25519 > key_x25519.backup)
```

Keep that copy off this machine.  The database is the volume `pgdata`; `docker compose exec -T db
pg_dump -U postgres -Fc bchatfiles > bchatfiles.dump` makes a backup of it.

**Configuration** is `/data/config.py`, which the first start creates from the sample (see
[Step 3](#step-3-configuration) for the settings).  Leave `pgsql_connect_opts` as it is: the
database host, user and password reach the server through the compose file.  To change a setting,
copy the file out, edit it, put it back and restart:

```bash
docker compose run --rm --no-deps -T --entrypoint cat app /data/config.py > config.py
$EDITOR config.py
docker compose run --rm --no-deps -T --entrypoint sh app -c 'cat > /data/config.py' < config.py
docker compose restart app
```

**A reverse proxy** goes in front of port 8080, as in Step 6 (nginx on the host, say), but with
`proxy_pass` in place of `uwsgi_pass`:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    client_max_body_size 12m;       # keep in sync with MAX_REQUEST_SIZE
    proxy_buffering off;            # stream file downloads instead of spooling them to disk
}
```

**Upgrading:** `git pull --ff-only && docker compose up -d --build`.  The schema is only loaded when
the database is created, so apply the files in `upgrades/` (see
[Database upgrades](#database-upgrades)) yourself, for example:

```bash
{ echo 'SET ROLE bchat_owner;'; cat upgrades/001-storage-usage.pgsql; echo 'RESET ROLE;'
  echo 'GRANT SELECT ON storage_usage TO bchat_fileserver;'; } \
    | docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d bchatfiles
```

To change the file server's database password after the fact, change it in the database
(`ALTER ROLE bchat_fileserver PASSWORD '...'`, with `docker compose exec db psql -U postgres bchatfiles`)
and in `.env`, then `docker compose up -d`.

## Development

Install the test tools into a virtualenv, and run the tests against a PostgreSQL database that you
can create schemas in.  The tests create, use and finally drop a schema called `sfs_tests` in it
and touch nothing else:

```bash
./install.sh --dev
venv/bin/python -m pytest --pgsql "postgresql://USER:PASSWORD@localhost/DATABASE"
```

(`--pgsql` takes any libpq connection string, e.g. `"dbname=test user=joe"`.)  Code is formatted
with [black](https://black.readthedocs.io/) (settings in `pyproject.toml`) and checked with flake8:

```bash
venv/bin/black --check .
venv/bin/flake8
```

Outside uwsgi (for example `venv/bin/python -c 'import fileserver.web'`) the server works, but the
periodic cleanup and the version lookup do not run.

## Credits

Copyright (c) 2021 The Oxen Project
