#!/usr/bin/env python3
"""Telemetry server URL policy (gitlab#366).

The uploader attaches the API key as a bearer token to every request, so the
server URL must be https. Plain http is tolerated only for a loopback host
(local development against a server on the same machine). Credentials, query
strings and fragments in the URL are refused; a trailing slash is dropped so
path joining stays predictable.
"""

import re
from urllib.parse import urlsplit

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_HOST_RE = re.compile(r"^[a-z0-9._-]+$|^[0-9a-f:.]+$")  # ASCII host names and IP literals


def validate_server_url(url) -> str:
    """Return the normalised telemetry server URL or raise ValueError.

    Args:
        url: The configured server URL.

    Returns:
        ``scheme://host[:port][/path]`` without a trailing slash.

    Raises:
        ValueError: Not a string, not https (except loopback http), has
            credentials, a query or a fragment, or an unparseable host. The
            message never echoes the URL (it may carry credentials).
    """
    generic = (
        "telemetry server URL must be https://host[:port][/path] "
        "(plain http is accepted for localhost only; no credentials, query or fragment)"
    )
    if not isinstance(url, str) or not url.strip():
        raise ValueError(generic)
    try:
        parts = urlsplit(url.strip())
        hostname = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        raise ValueError(generic) from None
    scheme = (parts.scheme or "").lower()
    if not hostname or not _HOST_RE.match(hostname):
        raise ValueError(generic)
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError(generic)
    if scheme != "https" and not (scheme == "http" and hostname in _LOOPBACK_HOSTS):
        raise ValueError(generic)
    netloc = parts.netloc
    path = parts.path.rstrip("/")
    return f"{scheme}://{netloc}{path}"
