# syntax=docker/dockerfile:1
#
# The file server as a container: uwsgi serving the app over plain HTTP on port 8080.  It needs a
# PostgreSQL database, which docker-compose.yml sets up; see the README ("Docker").
#
#   docker build -t bchat-fileserver .
#
# The server's private key and its configuration live on the /data volume, so that they survive
# rebuilding the image:  /data/key_x25519  and  /data/config.py.

ARG PYTHON_VERSION=3.12

# Build stage: uwsgi is compiled, which needs a C compiler that the final image does not get.
FROM python:${PYTHON_VERSION}-slim AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

# requirements-prod.txt includes requirements.txt, plus uwsgi.
COPY requirements.txt requirements-prod.txt /src/
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r /src/requirements-prod.txt


FROM python:${PYTHON_VERSION}-slim

# BCHAT_FILESERVER_KEY is where the server keeps its private key (see fileserver/crypto.py).
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BCHAT_FILESERVER_KEY=/data/key_x25519

# An unprivileged user, that owns nothing but /data.  The code stays root-owned.
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin bchat \
    && mkdir /data \
    && chown bchat:bchat /data \
    && chmod 700 /data

COPY --from=build /opt/venv /opt/venv

WORKDIR /opt/bchat-fileserver
COPY fileserver fileserver
COPY contrib/docker/sfs.ini contrib/docker/entrypoint.sh contrib/docker/healthcheck.py ./
# The configuration is a python module, fileserver/config.py; it lives on the volume.  The
# entrypoint creates /data/config.py from the sample the first time.
RUN ln -s /data/config.py fileserver/config.py

VOLUME /data
USER bchat
EXPOSE 8080

# Asks the app for a file that does not exist: that touches the database, so it fails when either
# is down.
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD ["python", "/opt/bchat-fileserver/healthcheck.py"]

ENTRYPOINT ["/bin/sh", "/opt/bchat-fileserver/entrypoint.sh"]
CMD ["uwsgi", "--ini", "/opt/bchat-fileserver/sfs.ini"]
