#!/usr/bin/env python3
"""
Container health check (see the Dockerfile): exits 0 if the file server answers requests and can
reach its database, 1 otherwise.

It asks for the info of a file that does not exist.  That is a primary key lookup, so it is cheap,
and the right answer is a 404: anything else (a 500 when the database is down, no answer at all
when uwsgi is wedged) means unhealthy.
"""

import sys
import urllib.error
import urllib.request

url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080/file/healthcheck/info"

try:
    urllib.request.urlopen(url, timeout=8)
except urllib.error.HTTPError as e:
    sys.exit(0 if e.code == 404 else 1)
except Exception:
    sys.exit(1)
