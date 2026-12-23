#!/usr/bin/env python3
"""
Keyserver Plugin - Fetch and upload public keys from/to remote keyserver.

This plugin provides secure, opt-in key distribution via a remote keyserver.

SECURITY GUARANTEES:
- Plugin NEVER receives private keys or passwords
- Plugin ONLY receives identifier strings for search
- Plugin ONLY returns PublicKeyBundle (public keys)
- All bundles verified before caching or returning
- API token required for uploads (Bearer token authentication)
- Download/search is public (no authentication)

Features:
- Fetch public keys by fingerprint/name/email
- Upload own identity to keyserver (requires API token)
- Revoke keys (requires API token)
- SQLite cache with TTL
- HTTPS-only communication
"""

import base64
import hashlib
import logging
import re
import socket
import ssl
import threading
import time
from typing import List, Optional, Set
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import HTTPError as _Urllib3HTTPError
from urllib3.exceptions import ReadTimeoutError as _Urllib3ReadTimeoutError
from urllib3.exceptions import SSLError as _Urllib3SSLError

from ...modules.crypt_utils import eprint, sanitize_for_display
from ...modules.key_bundle import PublicKeyBundle, create_pop_signature, identifier_kind
from ...modules.plugin_system.plugin_base import (
    BasePlugin,
    PluginCapability,
    PluginResult,
    PluginSecurityContext,
    PluginType,
)
from .cache import KeyserverCache
from .config import ConfigError, KeyserverConfig, normalise_cert_fingerprint

logger = logging.getLogger(__name__)


# gitlab#354: upper bound for any server response body this plugin PARSES.
# A key bundle is a few KiB; the largest legitimate body is a search result
# of _MAX_SEARCH_CANDIDATES bundles, far below 1 MiB. gitlab#381: the cap
# bounds the TRANSFER as well -- the plugin's session (_BoundedSession) asks
# for a streamed response and reads at most this many bytes of it, so a
# hostile server cannot make the client receive a multi-gigabyte body. The
# checks below still run on what was read, before any decoding or parsing.
_MAX_RESPONSE_BYTES = 1024 * 1024
_RESPONSE_CHUNK_BYTES = 64 * 1024
# gitlab#381 review: the read timeout restarts with every byte, so a body is
# also given a total time. Without a configured read timeout this is the budget.
_DEFAULT_BODY_SECONDS = 60.0

# gitlab#354 review: a token the server hands us is written verbatim into a
# credential file; bound it and require a string.
_MAX_TOKEN_CHARS = 8192
# PoP challenge nonce: 32 random bytes as hex (key_bundle.create_pop_signature)
_NONCE_RE = re.compile(r"[0-9a-fA-F]{64}")  # used with fullmatch
_CHALLENGE_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")  # used with fullmatch

# gitlab#354: a registration_id is interpolated into a URL path; the server
# issues opaque tokens, so anything outside this alphabet is crafted.
_REGISTRATION_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")  # used with fullmatch


def _declared_length(response) -> Optional[int]:
    """The response's Content-Length header as an int, or None if absent/junk."""
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    try:
        raw = headers.get("Content-Length")
    except Exception:  # not a mapping
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("ascii", "replace")
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    # len cap: int() of a few thousand digits raises ValueError under
    # CPython's int_max_str_digits; urllib3 passes the header through
    # isdigit() is True for non-ASCII digit characters int() rejects
    if not raw.isascii() or not raw.isdigit() or len(raw) > 19:
        return None
    return int(raw)


def _materialised_length(response) -> Optional[int]:
    """Length of the already-downloaded body (bytes), or None if unknown.

    The plugin's session has already read the (bounded) body into
    ``response.content``; measuring it costs nothing and, unlike ``.text``,
    does not run charset detection over it.
    """
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        return len(content)
    return None


def _check_body_size(response) -> None:
    """Refuse a response body above ``_MAX_RESPONSE_BYTES`` (gitlab#354).

    Checked BEFORE ``.text`` / ``.json()`` are touched: ``.text`` decodes
    (and, without a declared charset, charset-detects) the whole body and
    ``.json()`` parses it -- a hostile server must not get either for free.

    Raises:
        NetworkError: If the declared or materialised length is too large.
    """
    # declared length first: it needs no body at all
    for probe in (_declared_length, _materialised_length):
        length = probe(response)
        if length is not None and length > _MAX_RESPONSE_BYTES:
            raise NetworkError(
                f"Keyserver response too large ({length} bytes; limit {_MAX_RESPONSE_BYTES})"
            )


class _ResponseTooLarge(requests.exceptions.RequestException):
    """A server response body exceeded ``_MAX_RESPONSE_BYTES`` in transfer."""


class _ResponseRefused(requests.exceptions.RequestException):
    """A server response this client does not read (encoding, time budget)."""


def _body_budget_seconds(timeout) -> float:
    """Total time a response body may take, from the request's timeout.

    Args:
        timeout: The ``timeout`` of the request: a number, a
            ``(connect, read)`` pair, or ``None``.

    Returns:
        The read timeout when one is configured, else the default budget.
    """
    read = timeout[1] if isinstance(timeout, tuple) and len(timeout) == 2 else timeout
    if isinstance(read, (int, float)) and not isinstance(read, bool) and 0 < read < float("inf"):
        return float(read)
    return _DEFAULT_BODY_SECONDS


def _body_chunks(response):
    """Yield the raw body in pieces, each after at most one network read.

    ``iter_content`` waits until a whole chunk has arrived, so a server that
    sends a byte at a time would hold the caller for hours between two looks
    at the clock. ``read1`` returns what one read delivered. Transport errors
    are raised the way ``requests`` raises them.
    """
    raw = getattr(response, "raw", None)
    read1 = getattr(raw, "read1", None)
    if read1 is None:
        yield from response.iter_content(_RESPONSE_CHUNK_BYTES)
        return
    while True:
        try:
            chunk = read1(_RESPONSE_CHUNK_BYTES, decode_content=False)
        except NotImplementedError:
            yield from response.iter_content(_RESPONSE_CHUNK_BYTES)
            return
        except (_Urllib3ReadTimeoutError, socket.timeout) as error:
            # reported as a timeout, like one that hits before the headers
            raise requests.exceptions.ReadTimeout(error) from error
        except (_Urllib3HTTPError, OSError) as error:
            raise requests.exceptions.ConnectionError(error) from error
        if not chunk:
            return
        yield chunk


def _request_budget_seconds(timeout) -> float:
    """Total time one request may take from connect to the last body byte.

    The socket timeouts restart with every byte received, so a server that
    sends a byte at a time - in the status line, in headers, in an endless
    row of interim responses or in chunked trailers, none of which count as
    body - could hold a request open for hours. The watchdog below ends the
    request after this budget: the connect timeout, plus the read timeout
    once for the headers and once for the body.

    Args:
        timeout: The ``timeout`` of the request: a number, a
            ``(connect, read)`` pair, or ``None``.

    Returns:
        The budget in seconds.
    """
    connect = timeout[0] if isinstance(timeout, tuple) and len(timeout) == 2 else timeout
    if not (
        isinstance(connect, (int, float))
        and not isinstance(connect, bool)
        and 0 < connect < float("inf")
    ):
        connect = _DEFAULT_BODY_SECONDS
    return float(connect) + 2 * _body_budget_seconds(timeout)


class _RequestWatch:
    """Ends one request when its time budget is spent (gitlab#381 review).

    The connections of the request register their sockets here; when the
    timer fires, every registered socket is shut down, which makes the read
    the request is blocked in return at once. The request then fails and
    :meth:`_BoundedSession.send` reports it as a timeout.
    """

    _local = threading.local()

    def __init__(self, budget_seconds: float) -> None:
        self.expired = False
        # Set when the request is over: a timer that fires at that moment
        # must not shut down a socket that has gone back to the pool and
        # may already serve a later request.
        self._finished = False
        self._lock = threading.Lock()
        self._sockets: list = []
        # Second handles of connections that are still being set up (see
        # note_connecting); closed, never shut down, when the request ends.
        self._handles: list = []
        self._timer = threading.Timer(budget_seconds, self._expire)
        self._timer.daemon = True
        self._previous = None

    def __enter__(self) -> "_RequestWatch":
        self._previous = getattr(self._local, "watch", None)
        self._local.watch = self
        self._timer.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self.finish()
        self._local.watch = self._previous

    def finish(self) -> bool:
        """Disarm the watch; from here on no socket is shut down.

        Called as soon as the body has been read, so a timer that fires
        afterwards cannot touch a connection that is back in the pool
        (gitlab#405). May be called more than once.

        Returns:
            True when the timer had fired before the watch was disarmed: the
            connections of this request were shut down then, whether or not
            the request noticed.
        """
        self._timer.cancel()
        with self._lock:
            self._finished = True
            self._sockets.clear()
            handles, self._handles = self._handles, []
            expired = self.expired
        for handle in handles:
            try:
                handle.close()
            except Exception:  # nosec B110 - closing a duplicate handle
                pass
        return expired

    @classmethod
    def note(cls, sock) -> None:
        """Register a socket of the request running in this thread, if one is watched."""
        watch = getattr(cls._local, "watch", None)
        if watch is None or sock is None:
            return
        with watch._lock:
            if watch._finished:
                return
            if watch.expired:
                cls._shut(sock)
            elif not any(known is sock for known in watch._sockets):
                watch._sockets.append(sock)

    @classmethod
    def note_connecting(cls, sock) -> None:
        """Register a connection that is about to be wrapped (TLS, proxy).

        Wrapping a socket for TLS detaches the object it was given, so
        shutting that object down later does nothing, and the wrapped socket
        is not reachable before the handshake is over. A second handle of the
        same connection, taken here, still reaches it: shutting it down ends
        a handshake that outlasts the budget (gitlab#405).
        """
        watch = getattr(cls._local, "watch", None)
        if watch is None or sock is None:
            return
        try:
            handle = sock.dup()
        except Exception:  # nosec B110 - not a real socket; note() covers it
            return
        with watch._lock:
            if not watch._finished:
                if watch.expired:
                    cls._shut(handle)
                else:
                    watch._handles.append(handle)
                    return
        try:
            handle.close()
        except Exception:  # nosec B110 - closing a duplicate handle
            pass

    @staticmethod
    def _shut(sock) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except Exception:  # nosec B110 - already closed, or not a socket
            pass

    def _expire(self) -> None:
        # Everything under the lock (shutdown does not block): __exit__
        # either sees the sockets shut, or marks the request finished first
        # and nothing is shut at all.
        with self._lock:
            if self._finished:
                return
            self.expired = True
            sockets, self._sockets = self._sockets, []
            for sock in sockets + self._handles:
                self._shut(sock)


def _watched_pool_class(base_pool: type) -> type:
    """A subclass of ``base_pool`` whose connections report their sockets.

    Built on whatever pool class the manager already uses (plain, pinned,
    SOCKS), so nothing about how connections are made or verified changes.
    """
    base_conn = base_pool.ConnectionCls

    class WatchedConnection(base_conn):  # type: ignore[misc,valid-type]
        def _new_conn(self):  # type: ignore[no-untyped-def]
            sock = super()._new_conn()
            # Covers the TCP phase and, through a second handle of the same
            # connection, whatever is negotiated over it before connect()
            # returns (TLS handshake, proxy tunnel): wrapping detaches this
            # object, so shutting it down then has no effect.
            _RequestWatch.note(sock)
            _RequestWatch.note_connecting(sock)
            return sock

        def connect(self):  # type: ignore[no-untyped-def]
            try:
                return super().connect()
            finally:
                _RequestWatch.note(getattr(self, "sock", None))

        def send(self, data, *args, **kwargs):  # type: ignore[no-untyped-def]
            # also reached for a connection re-used from the pool
            result = super().send(data, *args, **kwargs)
            _RequestWatch.note(getattr(self, "sock", None))
            return result

    class WatchedConnectionPool(base_pool):  # type: ignore[misc,valid-type]
        ConnectionCls = WatchedConnection
        _oe_watched = True

    return WatchedConnectionPool


def _watch_manager(manager: object) -> None:
    """Make the pools of a urllib3 manager use watched connections (best effort).

    ``pool_classes_by_scheme`` is a urllib3 internal. Where it is missing the
    watchdog still covers the body through the response's own connection.
    """
    existing = getattr(manager, "pool_classes_by_scheme", None)
    if not isinstance(existing, dict):
        return
    updated = {}
    changed = False
    for scheme, pool_class in existing.items():
        if getattr(pool_class, "_oe_watched", False) or not hasattr(pool_class, "ConnectionCls"):
            updated[scheme] = pool_class
            continue
        updated[scheme] = _watched_pool_class(pool_class)
        changed = True
    if changed:
        # Rebind (never mutate): the manager shares the module-level dict.
        manager.pool_classes_by_scheme = updated  # type: ignore[attr-defined]


def _watch_adapter(adapter: object) -> None:
    """Install watched connections on an adapter's managers, once."""
    if getattr(adapter, "_oe_watched", False):
        return
    _watch_manager(getattr(adapter, "poolmanager", None))
    for manager in list(getattr(adapter, "proxy_manager", {}).values()):
        _watch_manager(manager)
    original = getattr(adapter, "proxy_manager_for", None)
    if callable(original):

        def proxy_manager_for(proxy, **proxy_kwargs):  # type: ignore[no-untyped-def]
            manager = original(proxy, **proxy_kwargs)
            _watch_manager(manager)
            return manager

        adapter.proxy_manager_for = proxy_manager_for  # type: ignore[attr-defined]
    try:
        adapter._oe_watched = True  # type: ignore[attr-defined]
    except Exception:  # nosec B110 - an adapter that takes no attributes
        pass


def _response_socket(response):  # type: ignore[no-untyped-def]
    """The socket a streamed response is read from, or None."""
    raw = getattr(response, "raw", None)
    for name in ("connection", "_connection"):
        connection = getattr(raw, name, None)
        sock = getattr(connection, "sock", None)
        if isinstance(sock, socket.socket):
            return sock
    return None


def _read_bounded_body(response, budget_seconds: float = _DEFAULT_BODY_SECONDS) -> None:
    """Read a streamed response body, refusing more than the cap (gitlab#381).

    The body is stored where ``response.content`` finds it, so every caller
    keeps working unchanged. A body with a content encoding is refused
    unread: the session asks for ``identity``, and bounding a compressed body
    by its expanded size would depend on the urllib3 version in use. The whole
    body must arrive within ``budget_seconds`` (checked after every network
    read; a single read is still limited by the read timeout).

    Args:
        response: A ``requests.Response`` obtained with ``stream=True``.
        budget_seconds: Total time the body may take.

    Raises:
        _ResponseTooLarge: The declared or the received size is above the cap.
        _ResponseRefused: Content encoding in use, or the time budget is spent.
    """
    declared = _declared_length(response)
    if declared is not None and declared > _MAX_RESPONSE_BYTES:
        response.close()
        raise _ResponseTooLarge(
            f"Keyserver response too large ({declared} bytes; limit {_MAX_RESPONSE_BYTES})"
        )
    encoding = ""
    try:
        encoding = response.headers.get("Content-Encoding") or ""
    except Exception:  # not a mapping
        encoding = ""
    if isinstance(encoding, bytes):
        encoding = encoding.decode("ascii", "replace")
    if str(encoding).strip().lower() not in ("", "identity"):
        response.close()
        raise _ResponseRefused("Keyserver response uses a content encoding; refused unread")
    deadline = time.monotonic() + budget_seconds
    chunks = []
    received = 0
    try:
        for chunk in _body_chunks(response):
            received += len(chunk)
            if received > _MAX_RESPONSE_BYTES:
                raise _ResponseTooLarge(
                    f"Keyserver response too large (more than {_MAX_RESPONSE_BYTES} bytes)"
                )
            chunks.append(chunk)
            if time.monotonic() > deadline:
                raise _ResponseRefused("Keyserver response took too long to arrive")
    except BaseException:
        response.close()  # drop the connection; the rest of the body is never read
        raise
    # the two attributes requests itself sets once a body has been read
    response._content = b"".join(chunks)
    response._content_consumed = True


class _BoundedSession(requests.Session):
    """A session whose responses are never larger than the cap (gitlab#381).

    Every request is sent with ``stream=True`` and ``Accept-Encoding:
    identity``, and its body is read through :func:`_read_bounded_body` before
    the response is handed back. Redirects are never followed, and
    ``requests`` is kept from even looking for one: its redirect machinery
    reads a redirect response's whole body, without a limit, before it applies
    ``max_redirects`` -- also when the caller asked for no redirects. With no
    redirect target reported that code never runs, and the redirect check is
    made on the bounded response instead (gitlab#323).
    """

    def get_redirect_target(self, resp):  # type: ignore[no-untyped-def]
        """Report no redirect target, so ``requests`` never drains the body."""
        return None

    def _drop_pooled_connections(self, request) -> None:  # type: ignore[no-untyped-def]
        """Close the idle connections of the adapter serving ``request``.

        After the watchdog fired, a connection it shut down may sit in the
        pool; the adapter opens new ones on demand.
        """
        try:
            self.get_adapter(request.url).close()
        except Exception:  # nosec B110 - nothing pooled for an unknown scheme
            pass

    def send(self, request, **kwargs):  # type: ignore[no-untyped-def]
        follow = kwargs.pop("allow_redirects", True)
        kwargs["stream"] = True
        request.headers["Accept-Encoding"] = "identity"
        timeout = kwargs.get("timeout")
        try:
            _watch_adapter(self.get_adapter(request.url))
        except Exception:  # nosec B110 - an unknown scheme is reported by send below
            pass
        response = None
        with _RequestWatch(_request_budget_seconds(timeout)) as watch:
            try:
                response = super().send(request, allow_redirects=False, **kwargs)
                _RequestWatch.note(_response_socket(response))
                _read_bounded_body(response, _body_budget_seconds(timeout))
            except BaseException as error:
                if response is not None:
                    response.close()
                if watch.finish():
                    self._drop_pooled_connections(request)
                    if isinstance(error, Exception):
                        # whatever the shut-down socket made the transport raise
                        raise requests.exceptions.ReadTimeout(
                            "Keyserver request exceeded its time budget"
                        ) from None
                raise
            if watch.finish():
                # The timer fired between the last read and here. The
                # connection may already be back in the pool, shut down:
                # nothing of that pool serves a later request.
                response.close()
                self._drop_pooled_connections(request)
                raise requests.exceptions.ReadTimeout("Keyserver request exceeded its time budget")
        if follow and response.is_redirect:
            raise requests.exceptions.TooManyRedirects("Exceeded 0 redirects.", response=response)
        return response


def _bounded_json(response):
    """``response.json()`` guarded by the body-size cap (gitlab#354).

    Every place that parses server JSON goes through here.
    """
    _check_body_size(response)
    return response.json()


_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,%d}" % _MAX_TOKEN_CHARS)  # fullmatch

# gitlab#381 review: a client id the server hands us is shown to the user and
# written to a credential file. The server issues 32 hex characters and accepts
# at most 255 on login; nothing outside this alphabet is a client id.
_CLIENT_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,255}")  # fullmatch


def _server_client_id(data: dict, required: bool = True) -> Optional[str]:
    """The ``client_id`` field of server JSON, validated.

    Args:
        data: The decoded response object.
        required: Whether a missing field is an error.

    Returns:
        The client id, or None when it is absent and not required.

    Raises:
        NetworkError: The field is malformed, or missing although required.
    """
    client_id = data.get("client_id")
    if client_id is None and not required:
        return None
    if not isinstance(client_id, str) or not _CLIENT_ID_RE.fullmatch(client_id):
        raise NetworkError("Keyserver returned an invalid client_id")
    return client_id


def _server_token(data: dict, key: str) -> Optional[str]:
    """A token field from server JSON: None if absent/empty, else a bounded str.

    The shape covers both formats the server issues (JWT, token_urlsafe);
    whitespace or control characters would poison the stored credential and
    the Authorization header (review).

    Raises:
        NetworkError: If the field is present but not a usable token.
    """
    token = data.get(key)
    if token is None or token == "":
        return None
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise NetworkError(f"Keyserver returned an invalid {key}")
    return token


def _safe_body(response) -> str:
    """Sanitize + truncate a server response body for an error message.

    The body is remote attacker input, unbounded and free-form; it must
    never reach the terminal raw (gitlab#172), and a multi-megabyte error
    page must not become a multi-megabyte exception message. gitlab#354:
    the snippet is cut from the raw bytes -- ``.text`` would first decode
    (and charset-detect) the entire body -- and an oversized body is not
    read at all.
    """
    for probe in (_declared_length, _materialised_length):
        length = probe(response)
        if length is not None and length > _MAX_RESPONSE_BYTES:
            return f"[{length}-byte body not shown]"
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        snippet = bytes(content[:200]).decode("utf-8", "replace")
    else:
        text = getattr(response, "text", "")
        snippet = text[:200] if isinstance(text, str) else ""
    return sanitize_for_display(snippet)


def _path_fingerprint(fingerprint) -> str:
    """Validate + percent-encode a fingerprint for a URL path segment.

    gitlab#354: the value is interpolated into the request path, so it must
    be a full hex fingerprint as this plugin defines it (``identifier_kind``,
    gitlab#323) and is encoded with nothing left unescaped -- a crafted value
    cannot redirect the request to another endpoint.

    Raises:
        ValueError: If the value is not a full fingerprint.
    """
    if not isinstance(fingerprint, str) or identifier_kind(fingerprint) != "fingerprint":
        raise ValueError("fingerprint must be a full colon-separated hex fingerprint")
    # safe=":" keeps the wire format byte-identical for the server's path
    # parameter; the regex above admits nothing else that quote() would touch
    return quote(fingerprint.lower(), safe=":")


_MAX_SEARCH_CANDIDATES = 64


def _make_pinned_pool_class(pins: frozenset, base_pool: type) -> type:
    """Build a subclass of ``base_pool`` whose connections enforce ``pins``.

    gitlab#323: the former adapter overrode ``HTTPAdapter.cert_verify`` and
    read ``conn.sock`` -- but requests calls ``cert_verify`` with the
    connection POOL before any connection exists, so with pinning configured
    every request died with AttributeError. The pin now lives in the urllib3
    connection: right after the TLS handshake (after CA and hostname
    verification), the peer certificate of THAT connection is hashed and the
    connection is torn down unless the hash is pinned. ``base_pool`` is the
    pool class the manager would have used anyway (plain HTTPS, or the SOCKS
    variant when a SOCKS proxy is configured), so proxying is preserved.
    """
    base_conn = base_pool.ConnectionCls

    class PinnedHTTPSConnection(base_conn):  # type: ignore[misc,valid-type]
        def connect(self) -> None:  # type: ignore[override]
            super().connect()
            if not getattr(self, "is_verified", False):
                # The pin is ADDITIONAL to CA/hostname verification; a pool
                # created with cert_reqs=CERT_NONE must not be pinned-only.
                self.close()
                raise _Urllib3SSLError("Certificate pinning requires CA/hostname verification")
            sock = self.sock
            try:
                cert_der = sock.getpeercert(binary_form=True) if sock is not None else None
            except Exception:  # pragma: no cover - defensive
                cert_der = None
            if not cert_der:
                self.close()
                raise _Urllib3SSLError("Certificate pinning failed: no peer certificate")
            fingerprint = hashlib.sha256(cert_der).hexdigest()
            if fingerprint not in pins:
                self.close()
                raise _Urllib3SSLError(
                    f"Certificate pinning failed: fingerprint {fingerprint} is not pinned"
                )
            logger.debug("Certificate pinning validated: %s", fingerprint)

    class PinnedHTTPSConnectionPool(base_pool):  # type: ignore[misc,valid-type]
        ConnectionCls = PinnedHTTPSConnection

    return PinnedHTTPSConnectionPool


class CertPinningAdapter(HTTPAdapter):
    """
    HTTPAdapter that validates server certificate fingerprints.

    Implements certificate pinning by comparing the SHA-256 fingerprint of the
    peer certificate of every HTTPS connection against the expected set. The
    check is ADDITIONAL to CA and hostname verification, never a replacement.
    """

    def __init__(self, expected_fingerprints: list, *args, **kwargs) -> None:
        """
        Initialize adapter with expected certificate fingerprints.

        Args:
            expected_fingerprints: Non-empty list of SHA-256 fingerprints
                (hex strings, colons optional, case-insensitive).

        Raises:
            ValueError: If no fingerprint is given or one is malformed. An
                adapter without pins would either refuse everything or pin
                nothing; neither is what "pinning enabled" means.
        """
        try:
            pins = frozenset(normalise_cert_fingerprint(fp) for fp in (expected_fingerprints or []))
        except ConfigError as exc:
            raise ValueError(str(exc)) from None
        if not pins:
            raise ValueError("certificate pinning requires at least one fingerprint")
        self.expected_fingerprints = sorted(pins)
        self._pins = pins
        super().__init__(*args, **kwargs)

    def _pin(self, manager: object) -> None:
        """Install the pinned HTTPS pool class on ``manager`` -- fail closed.

        The pinned class subclasses whatever HTTPS pool class the manager
        already uses (plain, or SOCKS when a SOCKS proxy is in play), and
        the ``http`` entry is left alone. ``pool_classes_by_scheme`` is a
        urllib3 internal: if it is missing, pinning cannot be guaranteed and
        the adapter refuses rather than running unpinned.
        """
        existing = getattr(manager, "pool_classes_by_scheme", None)
        if not isinstance(existing, dict) or "https" not in existing:
            raise ConfigError(
                "certificate pinning is not supported with the installed urllib3 "
                "(no pool_classes_by_scheme)"
            )
        base = existing["https"]
        if getattr(base, "_oe_pins", None) == self._pins:
            return  # already pinned (requests re-uses cached proxy managers)
        pinned = _make_pinned_pool_class(self._pins, base)
        pinned._oe_pins = self._pins
        # Rebind (never mutate): the manager shares the module-level dict.
        updated = dict(existing)
        updated["https"] = pinned
        manager.pool_classes_by_scheme = updated  # type: ignore[attr-defined]
        if manager.pool_classes_by_scheme.get("https") is not pinned:  # type: ignore[attr-defined]
            raise ConfigError("certificate pinning could not be installed")

    def init_poolmanager(self, *args, **kwargs) -> None:
        """Initialize pool manager with pinned HTTPS connections."""
        kwargs["cert_reqs"] = ssl.CERT_REQUIRED
        super().init_poolmanager(*args, **kwargs)
        self._pin(self.poolmanager)

    def proxy_manager_for(self, proxy, **proxy_kwargs):  # type: ignore[no-untyped-def]
        """Pinned HTTPS connections through a proxy as well."""
        manager = super().proxy_manager_for(proxy, **proxy_kwargs)
        self._pin(manager)
        return manager


class KeyserverError(Exception):
    """Base exception for keyserver operations"""

    pass


class NetworkError(KeyserverError):
    """Raised when network request fails"""

    pass


class AuthenticationError(KeyserverError):
    """Raised when API token authentication fails"""

    pass


class PasswordRequiredError(AuthenticationError):
    """Raised when server requires password setup (403 password_required)."""

    pass


class KeyserverPlugin(BasePlugin):
    """
    Main keyserver plugin implementation.

    This plugin:
    1. Fetches public keys from remote keyserver
    2. Caches keys locally with TTL
    3. Uploads keys to keyserver (requires API token)
    4. Verifies all bundles before use

    SECURITY:
    - Only receives identifier strings
    - Only returns PublicKeyBundle (public keys)
    - Never accesses private keys or passwords
    - All bundles verified before returning
    """

    def __init__(self, config: Optional[KeyserverConfig] = None):
        """
        Initialize keyserver plugin.

        Args:
            config: Optional configuration object
        """
        # Initialize base plugin
        super().__init__(
            plugin_id="openssl_encrypt_keyserver",
            name="OpenSSL Encrypt Keyserver",
            version="1.0.0",
        )

        # Configuration
        if config is None:
            config = KeyserverConfig.from_file()
        # gitlab#354 review: a config mutated after construction (http://
        # server, relative cache path) must not reach the request loops
        config.validate()
        self.config = config

        # Cache
        self.cache = KeyserverCache(
            cache_path=self.config.cache_path,
            max_entries=self.config.cache_max_entries,
            ttl_seconds=self.config.cache_ttl_seconds,
        )

        # Create requests session with certificate pinning if enabled
        self.session = _BoundedSession()
        # gitlab#323: never follow redirects. A 307/308 from a configured
        # keyserver would re-POST the login body (client_id, password) to an
        # attacker-chosen URL, outside the pinned adapter and the HTTPS-only
        # guarantee; API endpoints never legitimately redirect.
        self.session.max_redirects = 0
        if self.config.enable_cert_pinning:
            # gitlab#323: "pinning on" with no pins must not silently run
            # unpinned (the former short-circuit only logged at DEBUG).
            if not self.config.cert_fingerprints:
                raise ConfigError(
                    "enable_cert_pinning is set but cert_fingerprints is empty; add the "
                    "server's SHA-256 certificate fingerprint or disable pinning"
                )
            adapter = CertPinningAdapter(self.config.cert_fingerprints)
            self.session.mount("https://", adapter)
            logger.info(
                f"Certificate pinning enabled with {len(self.config.cert_fingerprints)} fingerprints"
            )
        else:
            logger.debug("Certificate pinning not enabled")

        logger.info(f"Initialized keyserver plugin (enabled={self.config.enabled})")

    def get_required_capabilities(self) -> Set[PluginCapability]:
        """
        Return required capabilities for this plugin.

        Returns:
            Set of PluginCapability
        """
        return {
            PluginCapability.NETWORK_ACCESS,  # Fetch from/upload to keyserver
            PluginCapability.ACCESS_CONFIG,  # Read plugin configuration
            PluginCapability.WRITE_LOGS,  # Logging
        }

    def get_plugin_type(self) -> PluginType:
        """
        Return plugin type.

        Returns:
            PluginType.KEYSERVER
        """
        return PluginType.KEYSERVER

    def get_description(self) -> str:
        """
        Return human-readable description of plugin functionality.

        Returns:
            Plugin description string
        """
        return (
            "Keyserver plugin for fetching and uploading public keys. "
            "Supports caching, API token authentication, and key verification."
        )

    def execute(self, context: PluginSecurityContext) -> PluginResult:
        """
        Execute keyserver plugin based on context.

        For keyserver plugins, the main operations (fetch, upload, revoke)
        are called directly rather than through execute(). This method exists
        to satisfy the BasePlugin interface.

        Returns:
            PluginResult indicating plugin is active
        """
        return PluginResult.success_result("Keyserver plugin active")

    def _refresh_tokens(
        self, server_url: Optional[str] = None, expected_client_id: Optional[str] = None
    ) -> Optional[dict]:
        """Exchange the stored refresh token for new tokens.

        Calls POST /api/v1/keys/refresh with the refresh token. On success the
        server's response is returned; the new access (and refresh) tokens are
        saved only when ``expected_client_id`` is None or matches the account
        the server names -- a login attempt for account B must never renew and
        rotate account A's session on disk as a side effect.

        Args:
            server_url: Only contact this server (gitlab#374 review F2: a
                refresh token must not be offered to every configured server
                when the caller selected one). None = every configured server.
            expected_client_id: The account the caller is logging in as; the
                refreshed tokens are persisted only if the server confirms it.

        Returns:
            The decoded response dict, or None if the refresh failed everywhere.
        """
        refresh_token = self.config.load_refresh_token()
        if not refresh_token:
            logger.debug("No refresh token available")
            return None

        servers = [server_url] if server_url else list(self.config.servers)
        for server in servers:
            refresh_url = f"{server}/api/v1/keys/refresh"
            try:
                response = self.session.post(
                    refresh_url,
                    json={"refresh_token": refresh_token},
                    timeout=(
                        self.config.connect_timeout_seconds,
                        self.config.read_timeout_seconds,
                    ),
                )

                if response.status_code == 200:
                    data = _bounded_json(response)
                    if not isinstance(data, dict):
                        logger.warning("Token refresh on %s returned a non-object body", server)
                        continue
                    new_access = _server_token(data, "access_token") or _server_token(data, "token")
                    new_refresh = _server_token(data, "refresh_token")
                    if not new_access:
                        return None
                    if (
                        expected_client_id is not None
                        and data.get("client_id") != expected_client_id
                    ):
                        # another account's (or an unidentified) session: do not
                        # touch what is on disk; the caller decides what to do
                        return data

                    self.config.save_api_token(new_access)
                    logger.info("Access token refreshed successfully")
                    if new_refresh:
                        self.config.save_refresh_token(new_refresh)
                        logger.info("Refresh token updated")

                    return data
                else:
                    logger.warning(
                        f"Token refresh failed on {server}: status {response.status_code}"
                    )

            except (requests.exceptions.RequestException, NetworkError) as e:
                logger.warning(f"Token refresh request failed on {server}: {e}")
                continue

        logger.error("Token refresh failed on all servers")
        return None

    def _refresh_access_token(self, server_url: Optional[str] = None) -> Optional[str]:
        """Refresh the access token using the stored refresh token.

        Args:
            server_url: Only contact this server (the one that answered 401);
                None = every configured server (gitlab#374 review round 4).

        Returns:
            New access token string, or None if refresh failed
        """
        data = self._refresh_tokens(server_url=server_url)
        if not data:
            return None
        return data.get("access_token") or data.get("token")

    def _authenticated_request(self, method: str, url: str, **kwargs) -> requests.Response:
        """
        Make an authenticated HTTP request with automatic token refresh.

        If the request returns 401, attempts to refresh the access token
        and retries the request once.

        Args:
            method: HTTP method ("get", "post", "put", "delete")
            url: Request URL
            **kwargs: Additional arguments passed to requests (json, headers, etc.)

        Returns:
            requests.Response

        Raises:
            AuthenticationError: If authentication fails after refresh attempt
            NetworkError: If network request fails
        """
        api_token = self.config.load_api_token()
        if not api_token:
            raise AuthenticationError(
                "JWT token not set. Use 'openssl-encrypt keyserver register' to register and obtain token."
            )

        # Set auth header
        headers = kwargs.pop("headers", {})
        headers["Authorization"] = f"Bearer {api_token}"
        kwargs["headers"] = headers

        if "timeout" not in kwargs:
            kwargs["timeout"] = (
                self.config.connect_timeout_seconds,
                self.config.read_timeout_seconds,
            )

        try:
            response = getattr(self.session, method)(url, **kwargs)
        except requests.exceptions.Timeout:
            raise NetworkError("Request timeout")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection failed: {e}")
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed: {e}")

        # If 401, try refreshing the token and retry once
        if response.status_code == 401:
            logger.info("Access token expired, attempting refresh...")

            # the refresh token goes only to the server that issued the 401
            # (review round 4 F2), and only if it is a configured server
            def _origin(u: str) -> str:
                parts = urlsplit(u)
                return f"{parts.scheme}://{parts.netloc}".lower()

            target = next((s for s in self.config.servers if _origin(s) == _origin(url)), None)
            new_token = self._refresh_access_token(server_url=target) if target else None

            if new_token:
                kwargs["headers"]["Authorization"] = f"Bearer {new_token}"
                try:
                    response = getattr(self.session, method)(url, **kwargs)
                except requests.exceptions.Timeout:
                    raise NetworkError("Request timeout")
                except requests.exceptions.ConnectionError as e:
                    raise NetworkError(f"Connection failed: {e}")
                except requests.exceptions.RequestException as e:
                    raise NetworkError(f"Request failed: {e}")

            if response.status_code == 401:
                raise AuthenticationError(
                    "Authentication failed. Token refresh unsuccessful. "
                    "Please login again with 'openssl-encrypt keyserver login <client_id>'."
                )

        return response

    def fetch_key(self, identifier: str) -> Optional[PublicKeyBundle]:
        """
        Fetch public key bundle by identifier.

        SECURITY: Receives ONLY identifier string (fingerprint/name/email).
        Returns ONLY PublicKeyBundle (public keys). Never receives or returns
        private keys.

        Resolution order:
        1. Check cache (fast)
        2. Fetch from keyservers (slow)
        3. Verify signature before returning

        Args:
            identifier: Fingerprint, name, or email to search for

        Returns:
            PublicKeyBundle if found and verified, None otherwise

        Note:
            - Returns None if plugin disabled
            - Returns None if key not found
            - Returns None if signature verification fails
        """
        if not self.config.enabled:
            logger.debug("Keyserver plugin disabled, returning None")
            return None

        # Priority 1: Check cache (exact match, gitlab#323)
        cached_bundle = self.cache.get(identifier)
        if cached_bundle and cached_bundle.matches_identifier(identifier):
            logger.debug(f"Found '{identifier}' in cache")
            return cached_bundle

        # Priority 2: Fetch from keyservers
        logger.debug(f"Cache miss for '{identifier}', fetching from keyservers")

        for server in self.config.servers:
            try:
                bundle = self._fetch_from_server(server, identifier)

                if bundle:
                    # CRITICAL: Verify signature before caching or returning
                    try:
                        verified = bundle.verify_signature()
                    except Exception as e:
                        logger.error(f"Signature verification failed: {e}")
                        verified = False

                    if verified and not bundle.matches_identifier(identifier):
                        # gitlab#323: a validly self-signed bundle for ANOTHER
                        # identity must never be returned (or cached) for this
                        # identifier.
                        logger.warning(
                            "Keyserver %s returned a bundle for '%s' that does not name the "
                            "requested identifier; refused",
                            server,
                            sanitize_for_display(bundle.name),
                        )
                        continue
                    if verified:
                        # Cache for future use (best-effort)
                        try:
                            self.cache.put(bundle)
                        except Exception as e:
                            logger.warning(f"Failed to cache bundle: {e}")
                        logger.info(f"Fetched and verified bundle for '{identifier}' from {server}")
                        return bundle
                    else:
                        logger.warning(f"Signature verification failed for bundle from {server}")

            except NetworkError as e:
                logger.warning(f"Failed to fetch from {server}: {e}")
                continue
            except Exception as e:
                logger.error(f"Unexpected error fetching from {server}: {e}")
                continue

        logger.info(f"Key not found for '{identifier}' on any keyserver")
        return None

    def _fetch_from_server(self, server_url: str, identifier: str) -> Optional[PublicKeyBundle]:
        """
        Fetch bundle from specific keyserver.

        gitlab#323: the result is bound to ``identifier`` -- the fingerprint
        endpoint must return THAT fingerprint, and from a search response the
        first bundle that names the identifier (exact name, case-insensitive
        email, full fingerprint) is chosen; a prefix or a look-alike is never
        accepted.

        Args:
            server_url: Keyserver base URL (e.g., "https://keys.example.com")
            identifier: Full fingerprint, name, or email to search for

        Returns:
            PublicKeyBundle if found (self-signature unverified), None otherwise

        Raises:
            NetworkError: If network request fails
        """
        is_fingerprint = identifier_kind(identifier) == "fingerprint"
        timeout = (self.config.connect_timeout_seconds, self.config.read_timeout_seconds)

        def _candidates(data) -> list:
            if not isinstance(data, dict):
                return []
            if isinstance(data.get("keys"), list):
                keys = [k for k in data["keys"] if isinstance(k, dict)]
            elif isinstance(data.get("key"), dict):
                keys = [data["key"]]
            else:
                return []
            # The server controls the list length: bound the work it can cause.
            return keys[:_MAX_SEARCH_CANDIDATES]

        def _first_match(data) -> Optional[PublicKeyBundle]:
            malformed = 0
            for key_dict in _candidates(data):
                try:
                    bundle = PublicKeyBundle.from_dict(key_dict, verify=False)
                except Exception as e:
                    malformed += 1
                    if malformed == 1:
                        logger.warning("Ignoring malformed bundle from %s: %s", server_url, e)
                    continue
                if bundle.matches_identifier(identifier):
                    return bundle
                logger.debug(
                    "Skipping bundle '%s' from %s: does not name the requested identifier",
                    sanitize_for_display(bundle.name),
                    server_url,
                )
            return None

        try:
            # allow_redirects=False: a redirect to http:// would leave the pinned
            # https adapter entirely.
            if is_fingerprint:
                # gitlab#354: validated + percent-encoded path segment
                url = f"{server_url}/api/v1/keys/{_path_fingerprint(identifier)}"
                response = self.session.get(url, timeout=timeout, allow_redirects=False)
            else:
                response = self.session.get(
                    f"{server_url}/api/v1/keys/search",
                    params={"q": identifier},
                    timeout=timeout,
                    allow_redirects=False,
                )
            if response.status_code == 200:
                return _first_match(_bounded_json(response))
            if response.status_code == 404:
                return None
            raise NetworkError(
                f"Keyserver returned status {response.status_code}: {_safe_body(response)}"
            )
        except requests.exceptions.Timeout:
            raise NetworkError("Request timeout")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection failed: {e}")
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed: {e}")
        except NetworkError:
            raise
        except Exception as e:
            raise NetworkError(f"Unexpected error: {e}")

    def search_keys(self, query: str) -> List[PublicKeyBundle]:
        """
        Search for public key bundles by email, name, or fingerprint (the server
        decides how it matches a partial query; results are self-signature verified).

        Queries all configured servers and returns all verified, deduplicated results.
        Does NOT cache results (use fetch_key for cached single-key retrieval).

        Args:
            query: Search string (email, name, or fingerprint)

        Returns:
            List of verified PublicKeyBundle objects. Empty list if plugin disabled,
            on 404, on network error, or if response is missing `keys` field.
        """
        if not self.config.enabled:
            logger.debug("Keyserver plugin disabled, returning []")
            return []

        seen: dict = {}  # fingerprint -> bundle (deduplication)

        for server in self.config.servers:
            search_url = f"{server}/api/v1/keys/search"
            params = {"q": query}

            try:
                response = self.session.get(
                    search_url,
                    params=params,
                    timeout=(
                        self.config.connect_timeout_seconds,
                        self.config.read_timeout_seconds,
                    ),
                    allow_redirects=False,
                )

                if response.status_code == 404:
                    continue

                if response.status_code != 200:
                    logger.warning(
                        f"search_keys: server {server} returned status {response.status_code}"
                    )
                    continue

                data = _bounded_json(response)
                if not isinstance(data, dict):
                    continue
                key_list = data.get("keys")
                if not key_list:
                    continue

                if not isinstance(key_list, list):
                    continue
                for key_dict in key_list[:_MAX_SEARCH_CANDIDATES]:
                    try:
                        bundle = PublicKeyBundle.from_dict(key_dict, verify=False)
                        # The engine raises on failure (handled below); a False
                        # return from a substitute implementation is refused too.
                        if not bundle.verify_signature():
                            logger.warning(
                                f"search_keys: signature verification failed for bundle from {server}"
                            )
                            continue
                        # Deduplicate by fingerprint
                        if bundle.fingerprint not in seen:
                            seen[bundle.fingerprint] = bundle
                    except Exception as e:
                        logger.error(f"search_keys: error processing bundle from {server}: {e}")

            except requests.exceptions.Timeout:
                logger.warning(f"search_keys: timeout on {server}")
                continue
            except requests.exceptions.ConnectionError as e:
                logger.warning(f"search_keys: connection error on {server}: {e}")
                continue
            except requests.exceptions.RequestException as e:
                logger.warning(f"search_keys: request error on {server}: {e}")
                continue
            except NetworkError as e:
                logger.warning(f"search_keys: refused response from {server}: {e}")
                continue
            except Exception as e:
                logger.error(f"search_keys: unexpected error on {server}: {e}")
                continue

        return list(seen.values())

    def _validate_server_url(self, server_url: str) -> None:
        """Reject a keyserver URL that is not HTTPS or not a configured server
        (gitlab#241, scan F15, CWE-319).

        login/register/register_with_email send credentials or the
        credential-yielding client_id; an ``http://`` URL leaks them in cleartext
        to an on-path attacker (and bypasses the cert pinning, which is only
        mounted for the https prefix), and an arbitrary https host that is not a
        configured server would receive them too. These three entry points --
        the only ones that accept a caller-supplied ``server_url`` -- go through
        this check. The remaining request paths (upload/revoke/refresh, key
        fetch/search) draw their URL from ``self.config.servers``, which
        ``KeyserverConfig.__post_init__`` already forces to be https-only, so
        they cannot target http:// or an unconfigured host.
        """
        if not isinstance(server_url, str) or not server_url.startswith("https://"):
            raise ValueError(f"Invalid keyserver URL: {server_url!r}. Only HTTPS URLs are allowed.")
        configured = {str(s).rstrip("/") for s in (self.config.servers or [])}
        if server_url.rstrip("/") not in configured:
            raise ValueError(
                f"Refusing to use unconfigured keyserver URL: {server_url!r}. "
                f"Add it to the configured servers first."
            )

    def login(
        self,
        client_id: str,
        password: Optional[str] = None,
        server_url: Optional[str] = None,
        remember_password: bool = False,
    ) -> dict:
        """
        Login with client_id and password to obtain JWT access and refresh tokens.

        Use this when you have a client_id (e.g., from the registration
        welcome email) but need JWT tokens for authenticated operations.

        gitlab#374: with no password given, a stored refresh token is tried
        FIRST (no credential leaves the machine); a stored password is only
        the fallback. The password is persisted only with
        ``remember_password=True`` -- never silently.
        If the server returns 403 "password_required", raises PasswordRequiredError
        so the caller can prompt the user and retry with a password.

        Args:
            client_id: The client identifier from registration
            password: Account password. If None, tries the refresh token, then the
                stored password (if any).
            remember_password: Persist the password (0600 file) for later logins.
            server_url: Optional specific server URL. If None, uses first configured server.

        Returns:
            dict with keys: client_id, access_token, refresh_token, expires_at,
            token_type -- the server's login response, or (when the stored refresh
            token for this client_id was used) the same keys plus ``refreshed=True``
            (``refresh_token``/``expires_at`` may be None on that path).

        Raises:
            AuthenticationError: If credentials are invalid
            PasswordRequiredError: If server requires password setup (403)
            NetworkError: If network request fails
            ValueError: If plugin disabled or no servers configured
        """
        if not self.config.enabled:
            raise ValueError("Keyserver plugin disabled")

        if server_url is None:
            if not self.config.servers:
                raise ValueError("No keyservers configured")
            server_url = self.config.servers[0]

        self._validate_server_url(server_url)
        # gitlab#374: prefer the refresh token over replaying a stored password --
        # but only when the token belongs to the account the caller named
        # (review F1: a refresh for account A must not be reported as a login
        # of account B) and only against the selected server (review F2).
        if password is None and self.config.load_refresh_token():
            data = self._refresh_tokens(server_url=server_url, expected_client_id=client_id)
            if data and data.get("client_id") == client_id:
                logger.info("Logged in to keyserver via refresh token")
                return {
                    "client_id": data["client_id"],
                    "access_token": data.get("access_token") or data.get("token"),
                    "refresh_token": data.get("refresh_token"),
                    "expires_at": data.get("expires_at"),
                    "token_type": data.get("token_type", "Bearer"),
                    "refreshed": True,
                }
            if data and "client_id" not in data:
                logger.debug("Refresh response does not identify the account; using credentials")
            elif data:
                logger.warning(
                    "Stored refresh token belongs to another account; logging in with credentials"
                )
        login_url = f"{server_url}/api/v1/keys/login"

        # Build request body
        body: dict = {"client_id": client_id}
        effective_password = password or self.config.load_password()
        if effective_password:
            body["password"] = effective_password

        try:
            response = self.session.post(
                login_url,
                json=body,
                timeout=(
                    self.config.connect_timeout_seconds,
                    self.config.read_timeout_seconds,
                ),
            )

            if response.status_code == 200:
                data = _bounded_json(response)
                if not isinstance(data, dict):
                    raise AuthenticationError("Login response is not a JSON object")
                # Save access token
                access_token = _server_token(data, "access_token") or _server_token(data, "token")
                refresh_token = _server_token(data, "refresh_token")  # before any save
                if not access_token:
                    # a 200 without a token is not a login (review round 5)
                    raise AuthenticationError("Login response carried no access token")
                self.config.save_api_token(access_token)
                # Save refresh token
                if refresh_token:
                    self.config.save_refresh_token(refresh_token)
                # gitlab#374: persist the password only on explicit request
                if effective_password and remember_password:
                    self.config.save_password(effective_password)
                # Do NOT log client_id: the login body is
                # {"client_id": ...} with the password optional, so it
                # alone yields access and refresh tokens. A credential
                # in a log is outside the debug_secret() chokepoint.
                logger.info("Logged in to keyserver")
                # gitlab#377: only the refresh-token path above sets
                # ``refreshed``; a server field must not masquerade as it (the
                # CLI skips the forget-password step on a refreshed login).
                data.pop("refreshed", None)
                return data
            elif response.status_code == 403:
                # Server requires password setup (legacy client)
                try:
                    data = _bounded_json(response)
                    if isinstance(data, dict) and data.get("status") == "password_required":
                        # gitlab#354 review: the request carried the password, so
                        # no server text is echoed at all (a hostile server must
                        # not own the login terminal, gitlab#172); the genuine
                        # server's message is this constant anyway.
                        raise PasswordRequiredError("Password setup required.")
                except (ValueError, KeyError, NetworkError):
                    pass
                # gitlab#354 review: the request carried the password; a server
                # that echoes its input must not get it onto the terminal
                raise AuthenticationError("Login forbidden (status 403)")
            elif response.status_code == 401:
                raise AuthenticationError("Invalid credentials")
            else:
                raise NetworkError(f"Login failed with status {response.status_code}")

        except requests.exceptions.Timeout:
            raise NetworkError("Request timeout")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection failed: {e}")
        except (AuthenticationError, PasswordRequiredError, NetworkError):
            raise
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed: {e}")

    def register(self, server_url: Optional[str] = None) -> dict:
        """
        Register with keyserver and obtain JWT token.

        This creates a new client registration on the keyserver and returns
        a JWT token that can be used for authenticated operations (upload/revoke).

        Args:
            server_url: Optional specific server URL. If None, uses first configured server.

        Returns:
            dict with keys: client_id, token, expires_at, token_type

        Raises:
            NetworkError: If network request fails
            ValueError: If no servers configured
        """
        if not self.config.enabled:
            raise ValueError("Keyserver plugin disabled")

        # Determine which server to register with
        if server_url is None:
            if not self.config.servers:
                raise ValueError("No keyservers configured")
            server_url = self.config.servers[0]

        self._validate_server_url(server_url)
        register_url = f"{server_url}/api/v1/keys/register"

        try:
            # HTTP POST (no authentication required for registration)
            response = self.session.post(
                register_url,
                timeout=(
                    self.config.connect_timeout_seconds,
                    self.config.read_timeout_seconds,
                ),
            )

            if response.status_code == 200:
                data = _bounded_json(response)
                if not isinstance(data, dict):
                    raise AuthenticationError("Registration response is not a JSON object")
                # Save JWT access token
                access_token = _server_token(data, "access_token") or _server_token(data, "token")
                if not access_token:
                    # a 200 without a token is not a registration (review)
                    raise AuthenticationError("Registration response carried no access token")
                refresh_token = _server_token(data, "refresh_token")  # before any save
                _server_client_id(data)  # shown and stored by the caller
                self.config.save_api_token(access_token)
                # Save refresh token if provided
                if refresh_token:
                    self.config.save_refresh_token(refresh_token)
                logger.info("Registered with keyserver")
                return data
            else:
                raise NetworkError(
                    f"Registration failed with status {response.status_code}: {_safe_body(response)}"
                )

        except requests.exceptions.Timeout:
            raise NetworkError("Request timeout")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection failed: {e}")
        except (AuthenticationError, NetworkError):
            raise
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed: {e}")

    def register_with_email(
        self, email: str, server_url: Optional[str] = None, poll_interval: int = 5
    ) -> dict:
        """
        Register with keyserver using email confirmation and polling.

        Flow:
        1. POST email to server → get registration_id
        2. Poll status endpoint every poll_interval seconds
        3. When confirmed, save JWT token and return result

        Args:
            email: Email address to register with
            server_url: Optional specific server URL
            poll_interval: Seconds between polls (default: 5)

        Returns:
            dict with: status, client_id, access_token, refresh_token, etc.

        Raises:
            NetworkError: On network failure, timeout, or server error
            ValueError: If plugin disabled or no servers configured
        """
        if not self.config.enabled:
            raise ValueError("Keyserver plugin disabled")

        if server_url is None:
            if not self.config.servers:
                raise ValueError("No keyservers configured")
            server_url = self.config.servers[0]

        self._validate_server_url(server_url)
        # Step 1: POST email registration request
        register_url = f"{server_url}/api/v1/keys/register/email"

        try:
            response = self.session.post(
                register_url,
                json={"email": email},
                timeout=(
                    self.config.connect_timeout_seconds,
                    self.config.read_timeout_seconds,
                ),
            )
        except requests.exceptions.Timeout:
            raise NetworkError("Request timeout")
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection failed: {e}")
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Request failed: {e}")

        if response.status_code != 202:
            raise NetworkError(
                f"Email registration failed with status {response.status_code}: {_safe_body(response)}"
            )

        data = _bounded_json(response)
        registration_id = data.get("registration_id") if isinstance(data, dict) else None
        # gitlab#354: server-supplied value interpolated into the URL path
        if not isinstance(registration_id, str) or not _REGISTRATION_ID_RE.fullmatch(
            registration_id
        ):
            raise NetworkError("Email registration response carried a malformed registration_id")
        status_url = f"{server_url}/api/v1/keys/register/status/{quote(registration_id, safe='')}"

        # Step 2: Poll until confirmed or timeout (30 minutes)
        import time

        timeout_seconds = 1800  # 30 minutes
        start = time.monotonic()

        while True:
            elapsed = time.monotonic() - start
            if elapsed >= timeout_seconds:
                raise NetworkError(
                    "Email confirmation timed out after 30 minutes. Please try again."
                )

            try:
                status_response = self.session.get(
                    status_url,
                    timeout=(self.config.connect_timeout_seconds, self.config.read_timeout_seconds),
                )
            except requests.exceptions.TooManyRedirects as e:
                # gitlab#354: the session never follows redirects
                # (max_redirects=0), so a redirecting status endpoint will
                # redirect on every poll; retrying for 30 minutes is pointless.
                raise NetworkError(f"Registration status endpoint redirected; refusing: {e}")
            except requests.exceptions.RequestException:
                # Transient network error during polling — retry
                time.sleep(poll_interval)
                continue

            if status_response.status_code == 410:
                raise NetworkError("Registration expired. Please register again.")

            if status_response.status_code == 404:
                raise NetworkError("Registration not found.")

            if 400 <= status_response.status_code < 500 and status_response.status_code not in (
                408,
                429,
            ):
                # gitlab#354: a client error other than timeout/throttling
                # will not change by polling again -- fail now, not in 30 min.
                raise NetworkError(
                    f"Registration status check failed with status "
                    f"{status_response.status_code}: {_safe_body(status_response)}"
                )

            if status_response.status_code != 200:
                time.sleep(poll_interval)
                continue

            status_data = _bounded_json(status_response)
            if not isinstance(status_data, dict):
                raise NetworkError("Registration status response is not a JSON object")

            if status_data.get("status") == "confirmed":
                # Save access token (validated BEFORE any save: gitlab#354 review)
                access_token = _server_token(status_data, "access_token")
                refresh_token = _server_token(status_data, "refresh_token")
                if not access_token:
                    raise NetworkError("Registration confirmed without an access token")
                _server_client_id(status_data, required=False)
                self.config.save_api_token(access_token)
                # Save refresh token if provided
                if refresh_token:
                    self.config.save_refresh_token(refresh_token)
                logger.info("Email registration confirmed")
                return status_data

            # Still pending — wait and poll again
            time.sleep(poll_interval)

    def _request_challenge(self, server_url: str, fingerprint_hint: Optional[str] = None) -> dict:
        """
        Request a PoP challenge nonce from the keyserver.

        Args:
            server_url: Keyserver base URL
            fingerprint_hint: Optional fingerprint for logging/hint on the server

        Returns:
            dict with challenge_id, nonce, expires_at

        Raises:
            NetworkError: If challenge request fails
        """
        challenge_url = f"{server_url}/api/v1/keys/challenge"
        body = {}
        if fingerprint_hint:
            body["fingerprint"] = fingerprint_hint
        response = self._authenticated_request("post", challenge_url, json=body)
        if response.status_code != 200:
            raise NetworkError(
                f"Challenge request failed with status {response.status_code}: {_safe_body(response)}"
            )
        challenge = _bounded_json(response)
        # gitlab#354 review: the nonce is signed with the user's key -- only a
        # well-formed 32-byte hex nonce and an opaque id are accepted
        if (
            not isinstance(challenge, dict)
            or not isinstance(challenge.get("nonce"), str)
            or not _NONCE_RE.fullmatch(challenge["nonce"])
            or not isinstance(challenge.get("challenge_id"), str)
            or not _CHALLENGE_ID_RE.fullmatch(challenge["challenge_id"])
        ):
            raise NetworkError("Keyserver returned a malformed PoP challenge")
        return challenge

    def upload_key(self, bundle: PublicKeyBundle, signing_private_key_bytes: bytes = None) -> bool:
        """
        Upload public key bundle to keyserver.

        SECURITY: Requires JWT token for authentication (Bearer token).

        Args:
            bundle: PublicKeyBundle to upload

        Returns:
            True if uploaded successfully, False otherwise

        Raises:
            AuthenticationError: If JWT token not set or invalid
            NetworkError: If network request fails
        """
        if not self.config.enabled:
            logger.error("Keyserver plugin disabled")
            return False

        if not self.config.upload_enabled:
            logger.error("Uploads disabled in configuration")
            return False

        # Verify bundle signature before uploading
        try:
            if not bundle.verify_signature():
                logger.error("Cannot upload bundle with invalid signature")
                return False
        except Exception as e:
            logger.error(f"Signature verification failed: {e}")
            return False

        # Upload to all configured servers with per-server PoP challenge
        success = False
        for server in self.config.servers:
            try:
                # Request a fresh challenge for this server
                challenge = self._request_challenge(server, bundle.fingerprint)
                nonce_hex = challenge["nonce"]
                challenge_id = challenge["challenge_id"]

                # Sign the PoP message with the private key
                pop_sig_bytes = create_pop_signature(
                    nonce_hex=nonce_hex,
                    fingerprint=bundle.fingerprint,
                    signing_algorithm=bundle.signing_algorithm,
                    private_key_bytes=signing_private_key_bytes,
                )

                # Build upload body with PoP fields
                upload_url = f"{server}/api/v1/keys"
                data = bundle.to_dict()
                data["challenge_id"] = challenge_id
                data["pop_signature"] = base64.b64encode(pop_sig_bytes).decode("ascii")

                response = self._authenticated_request(
                    "post",
                    upload_url,
                    json=data,
                )

                if response.status_code == 200:
                    logger.info(f"Uploaded bundle to {server}")
                    success = True
                elif response.status_code == 409:
                    logger.warning("Key already exists on server")
                else:
                    logger.warning(f"Upload failed on {server} with status {response.status_code}")

            except Exception as e:
                logger.error(f"Failed to upload to {server}: {e}")

        return success

    def revoke_key(self, fingerprint: str, signature: bytes) -> bool:
        """
        Revoke key on keyserver.

        SECURITY: Requires JWT token for authentication (Bearer token).
        Also requires revocation signature to prove ownership.

        Args:
            fingerprint: Fingerprint of key to revoke
            signature: Revocation signature (signed by key being revoked)

        Returns:
            True if revoked successfully

        Raises:
            ValueError: If ``fingerprint`` is not a full hex fingerprint (gitlab#354)
            AuthenticationError: If JWT token not set or invalid
            NetworkError: If network request fails
        """
        if not self.config.enabled:
            logger.error("Keyserver plugin disabled")
            return False

        # gitlab#354: the fingerprint is interpolated into the URL path --
        # validate the format and percent-encode it before any request.
        path_fingerprint = _path_fingerprint(fingerprint)

        # Revoke on all configured servers
        success = False
        for server in self.config.servers:
            try:
                revoke_url = f"{server}/api/v1/keys/{path_fingerprint}/revoke"
                data = {"signature": signature.hex()}

                response = self._authenticated_request(
                    "post",
                    revoke_url,
                    json=data,
                )

                if response.status_code == 200:
                    logger.info(f"Revoked key {fingerprint} on {server}")
                    success = True
                elif response.status_code == 404:
                    logger.warning(f"Key {fingerprint} not found on {server}")
                else:
                    logger.warning(
                        f"Revocation failed on {server} with status {response.status_code}"
                    )

            except Exception as e:
                logger.error(f"Failed to revoke on {server}: {e}")

        return success

    def clear_cache(self) -> int:
        """
        Clear all cached entries.

        Returns:
            Number of entries cleared
        """
        return self.cache.clear_all()

    def get_cache_stats(self) -> dict:
        """
        Get cache statistics.

        Returns:
            Dictionary with cache statistics
        """
        return self.cache.get_stats()


if __name__ == "__main__":
    # Simple test
    eprint("KeyserverPlugin module loaded successfully")
