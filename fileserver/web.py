#!/usr/bin/env python3

import flask
import json

from . import config
from . import http

app = flask.Flask(__name__)

# Reject oversized bodies before they are read into memory.  Without this the size checks in
# routes.py only run *after* the whole body has been buffered.
app.config["MAX_CONTENT_LENGTH"] = config.MAX_REQUEST_SIZE

# The interactive debugger must never be reachable: it exposes tracebacks, local variables, and a
# remote console.
app.config["DEBUG"] = False
app.config["PROPAGATE_EXCEPTIONS"] = False

# Monkey-patch app.get/post/etc. for Flask <2 compatibility
if not hasattr(flask.Flask, 'post'):

    def _add_flask_method(name):
        def meth(self, rule: str, **options):
            return self.route(rule, methods=[name.upper()], **options)

        setattr(flask.Flask, name, meth)

    for method in ('get', 'post', 'put', 'delete', 'patch'):
        _add_flask_method(method)


@app.errorhandler(Exception)
def json_error_handler(e):
    """
    Returns errors in the documented `{"status_code": xxx}` json shape instead of werkzeug's default
    HTML error pages.  Onion requests relay response bodies verbatim, so an HTML error page would be
    passed straight through to the client.
    """
    from werkzeug.exceptions import HTTPException

    # Redirects and other non-error HTTPExceptions (e.g. routing's RequestRedirect) carry headers
    # such as Location that a json body would drop.
    if isinstance(e, HTTPException) and e.code is not None and e.code < 400:
        return e

    code = e.code if isinstance(e, HTTPException) else http.INTERNAL_SERVER_ERROR
    if code >= 500:
        app.logger.exception("Unhandled error serving %s", flask.request.path)

    return flask.Response(
        json.dumps({"status_code": code}), status=code, mimetype="application/json"
    )


@app.after_request
def security_headers(response):
    """
    File bodies are opaque bytes supplied by clients and are served from this server's origin, so
    make sure nothing tries to interpret them as markup.

    Not applied to onion subrequests: v4 onion replies serialize the subrequest's headers into the
    reply metadata, so adding these there would change what v4 clients receive (and add bytes to
    every reply) without protecting anything -- the outer HTTP response still gets them.
    """
    if flask.request.environ.get('fileserver.subrequest'):
        return response
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Content-Security-Policy", "default-src 'none'; sandbox")
    return response


from . import logging  # noqa: F401, E402
from . import routes  # noqa: F401, E402
from . import cleanup  # noqa: F401, E402
from . import db  # noqa: F401, E402
from . import onion_req  # noqa: F401, E402
