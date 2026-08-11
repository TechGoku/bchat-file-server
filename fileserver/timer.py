import logging

try:
    import uwsgi  # noqa: F401
except ModuleNotFoundError:
    logging.error(
        """
WARNING:

Failed to load uwsgidecorators; we probably aren't running under uwsgi.

File cleanup and bchat version updating will not be enabled!
"""
    )

    class timer:
        """Do-nothing stub"""

        def __init__(self, secs, **kwargs):
            pass

        def __call__(self, f):
            # Return the function unchanged: the timer won't fire, but the function stays callable
            # (which matters for testing and for anything that calls it directly).
            return f


else:
    import uwsgidecorators

    timer = uwsgidecorators.timer
