#!/bin/sh
# Container entrypoint: makes sure there is a configuration file on the data volume, then runs the
# command.  (fileserver/config.py in the image is a symlink to /data/config.py.)
set -eu

if [ ! -e /data/config.py ]; then
    cp /opt/bchat-fileserver/fileserver/config.py.sample /data/config.py
    echo "Created /data/config.py from the sample configuration."
fi

exec "$@"
