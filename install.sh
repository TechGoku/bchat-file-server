#!/usr/bin/env bash
#
# Creates the file server's Python virtualenv and installs its dependencies into it.
#
#   ./install.sh          a deployment: the dependencies plus uwsgi (which is compiled, so this
#                         needs a C compiler and the Python headers: on Debian/Ubuntu,
#                         `apt install build-essential python3-dev python3-venv`)
#   ./install.sh --dev    development and tests: the dependencies plus pytest etc., no uwsgi
#
# Environment:
#   PYTHON  the interpreter to use; must be Python 3.12 or newer (default: python3)
#   VENV    where to create the virtualenv (default: ./venv next to this script)
#
# Safe to run again, e.g. after pulling an update: it brings the virtualenv up to date.

set -euo pipefail

cd "$(dirname "$0")"

PYTHON=${PYTHON:-python3}
VENV=${VENV:-venv}

case "${1:-}" in
    "") requirements=requirements-prod.txt ;;
    --dev) requirements=requirements-dev.txt ;;
    *)
        echo "Usage: $0 [--dev]" >&2
        exit 2
        ;;
esac

if [ -z "$(command -v "$PYTHON")" ]; then
    echo "error: $PYTHON not found; install Python 3.12 or newer, or set PYTHON=/path/to/python" >&2
    exit 1
fi

if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
    echo "error: Python 3.12 or newer is required; $PYTHON is $("$PYTHON" --version 2>&1)" >&2
    exit 1
fi

if [ ! -x "$VENV/bin/pip" ]; then
    if ! "$PYTHON" -m venv "$VENV"; then
        echo "error: could not create a virtualenv; on Debian/Ubuntu: apt install python3-venv" >&2
        exit 1
    fi
fi

if [ "$requirements" = requirements-prod.txt ]; then
    if [ -z "$(command -v gcc)" ] || ! "$VENV/bin/python" -c '
import os, sys, sysconfig
sys.exit(not os.path.exists(os.path.join(sysconfig.get_paths()["include"], "Python.h")))'; then
        echo "error: building uwsgi needs a C compiler and the Python headers; on Debian/Ubuntu:" >&2
        echo "       apt install build-essential python3-dev" >&2
        exit 1
    fi
fi

"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install -r "$requirements"

if [ ! -e fileserver/config.py ]; then
    cp fileserver/config.py.sample fileserver/config.py
    echo "Created fileserver/config.py from the sample: edit it to point at your database."
fi

echo
echo "Installed into $VENV ($("$VENV/bin/python" --version)), from $requirements."
