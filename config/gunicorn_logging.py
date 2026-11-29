"""Keep request data out of Gunicorn 26.2.2's own error messages."""
from ssl import SSLError
import sys

from gunicorn.glogging import Logger
from gunicorn.http.errors import ParseException


class RequestTargetSafeLogger(Logger):
    def exception(self, msg, *args, **kwargs):
        # These pinned Gunicorn calls pass the request URI as their final argument.
        if msg == "Error handling request %s %s":
            args = (args[0], "[request]")
        elif msg == "Error handling request %s":
            args = ("[request]",)
        super().exception(msg, *args, **kwargs)

    def warning(self, msg, *args, **kwargs):
        error = sys.exc_info()[1]
        if (isinstance(error, (ParseException, SSLError)) and isinstance(msg, str)
                and msg.startswith("Invalid request from ip=")):
            # ParseException text can contain the rejected line or header.
            super().warning("Invalid request [request] exception=%s", type(error).__name__, **kwargs)
        else:
            super().warning(msg, *args, **kwargs)
