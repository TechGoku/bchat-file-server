from .web import app
from . import http

from flask import request
from io import BytesIO
import traceback
from typing import Optional, Union

# Set in the environ of every subrequest, so that code can tell an onion-wrapped request apart from a
# top-level HTTP request.
SUBREQUEST_ENVIRON_KEY = 'fileserver.subrequest'
# WSGI environ keys carried over from the outer request into a subrequest; everything else (in
# particular the outer request's HTTP_* headers) is dropped.
INHERITED_ENVIRON = frozenset(
    (
        'wsgi.version',
        'wsgi.url_scheme',
        'wsgi.errors',
        'wsgi.multithread',
        'wsgi.multiprocess',
        'wsgi.run_once',
        'SERVER_NAME',
        'SERVER_PORT',
        'SERVER_PROTOCOL',
        'REMOTE_ADDR',
    )
)


def make_subrequest(
    method: str,
    path: str,
    *,
    headers={},
    content_type: Optional[str] = None,
    body: Optional[Union[bytes, memoryview]] = None,
    json: Optional[Union[dict, list]] = None,
):
    """
    Makes a subrequest from the given parameters, returns the response object and a dict of
    lower-case response headers keys to header values.

    Parameters:
    method - the HTTP method, e.g. GET or POST
    path - the request path (optionally including a query string)
    headers - dict of HTTP headers for the request
    content_type - the content-type of the request (for POST/PUT methods)
    body - the bytes content of the body of a POST/PUT method.  If specified then content_type will
    default to 'application/octet-stream'.
    json - a json value to dump as the body of the request.  If specified then content_type will
    default to 'applicaton/json'.
    """

    http_headers = {'HTTP_{}'.format(h.upper().replace('-', '_')): v for h, v in headers.items()}

    if content_type is None:
        if 'HTTP_CONTENT_TYPE' in http_headers:
            content_type = http_headers['HTTP_CONTENT_TYPE']
        elif body is not None:
            content_type = 'application/octet-stream'
        elif json is not None:
            content_type = 'application/json'
        else:
            content_type = ''

    for x in ('HTTP_CONTENT_TYPE', 'HTTP_CONTENT_LENGTH'):
        if x in http_headers:
            del http_headers[x]

    if body is None:
        if json is not None:
            from json import dumps

            body = dumps(json, separators=(',', ':')).encode()
        else:
            body = b''

    body_input = BytesIO(body)
    content_length = len(body)

    if '?' in path:
        path, query_string = path.split('?', 1)
    else:
        query_string = ''

    # Set up the wsgi environ variables for the subrequest (see PEP 0333).  Only the server-level
    # keys are inherited from the outer request: copying it wholesale would carry every HTTP_*
    # header of the (public) outer request into the subrequest, where it could be mistaken for a
    # header the onion requestor supplied.
    subreq_env = {
        **{k: v for k, v in request.environ.items() if k in INHERITED_ENVIRON},
        "REQUEST_METHOD": method.upper(),
        "PATH_INFO": path,
        "QUERY_STRING": query_string,
        "CONTENT_TYPE": content_type,
        # PEP 3333 requires environ values to be native strings.
        "CONTENT_LENGTH": str(content_length),
        **http_headers,
        'wsgi.input': body_input,
        'flask._preserve_context': False,
        SUBREQUEST_ENVIRON_KEY: True,
    }

    try:
        app.logger.debug(f"Initiating sub-request for {method} {path}")
        with app.request_context(subreq_env):
            response = app.full_dispatch_request()
        if response.status_code != http.OK:
            app.logger.warning(
                f"Sub-request for {method} {path} returned status {response.status_code}"
            )
        return response, {
            k.lower(): v
            for k, v in response.get_wsgi_headers(subreq_env)
            if k.lower() != 'content-length'
        }

    except Exception:
        app.logger.warning(f"Sub-request for {method} {path} failed: {traceback.format_exc()}")
        raise
