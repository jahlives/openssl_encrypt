#!/usr/bin/env python3
"""
Plugin Sandbox for OpenSSL Encrypt

This module provides security sandboxing for plugin execution, ensuring
plugins cannot access sensitive data, perform unauthorized operations,
or consume excessive resources.

Security Features:
- Resource limits (memory, execution time)
- Capability enforcement
- File system access restrictions
- Network access controls
- Process isolation where possible
"""

import base64
import gc
import json
import logging
import math
import multiprocessing
import multiprocessing.connection
import os
import queue
import select
import struct
import sys

try:
    import resource
except ImportError:
    resource = None  # Not available on Windows
import tempfile
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, Optional

from .plugin_ast_analyzer import analyze_plugin_code
from .plugin_base import BasePlugin, PluginCapability, PluginResult, PluginSecurityContext

logger = logging.getLogger(__name__)

# Import the shared blocked modules constant (single source of truth)
from .plugin_security_constants import BLOCKED_MODULES


def _validate_plugin_source(plugin: BasePlugin) -> None:
    """Run AST security analysis on a plugin's source code before execution.

    Validates the FULL module source (not just the class), so module-level
    malicious code is also caught.  Fails closed: if the source cannot be
    retrieved the plugin is rejected.

    Args:
        plugin: Plugin instance to validate

    Raises:
        SandboxViolationError: If plugin code fails security analysis or
            the source cannot be retrieved for validation.
    """
    import inspect
    import textwrap

    # Try to get the full module source first (catches module-level code).
    # Fall back to the class source only if the module source is unavailable.
    source = None
    plugin_class = type(plugin)
    module = inspect.getmodule(plugin_class)

    if module is not None:
        try:
            source = inspect.getsource(module)
        except (OSError, TypeError):
            pass

    if source is None:
        try:
            source = inspect.getsource(plugin_class)
        except (OSError, TypeError):
            # Fail closed: reject plugins whose source cannot be analyzed
            raise SandboxViolationError(
                f"Plugin '{plugin.plugin_id}' rejected: source code unavailable for "
                f"security analysis (dynamically-created or compiled plugins are not allowed)"
            )

    # Dedent the source code so ast.parse() works even when the class is
    # defined inside an indented block (e.g., inside a try/except).
    source = textwrap.dedent(source)

    is_safe, violations = analyze_plugin_code(
        source, f"<plugin:{plugin.plugin_id}>", strict_mode=True
    )
    if not is_safe:
        critical = [v for v in violations if v.severity == "critical"]
        violation_msgs = "; ".join(f"Line {v.line}: {v.description}" for v in critical[:5])
        raise SandboxViolationError(
            f"Plugin '{plugin.plugin_id}' failed security analysis: {violation_msgs}"
        )


class PluginImportGuard:
    """
    Import hook to block dangerous module imports in plugin code.

    Prevents plugins from importing restricted modules that could be used
    to bypass sandbox restrictions (e.g., subprocess, os, socket).

    Installed in sys.meta_path before plugin execution.
    Also temporarily removes dangerous modules from sys.modules to prevent
    access to already-imported modules.
    """

    # All modules from the shared BLOCKED_MODULES set are always blocked
    ALWAYS_BLOCKED = BLOCKED_MODULES

    # Modules that are blocked unless specific capability is granted
    CAPABILITY_GATED = {
        "os": None,  # Always blocked at runtime (AST checks DANGEROUS_OS_FUNCTIONS separately)
        "socket": PluginCapability.NETWORK_ACCESS,  # Allowed with NETWORK_ACCESS
    }

    def __init__(self, context: PluginSecurityContext = None):
        """Initialize the import guard.

        Args:
            context: Plugin security context with capabilities
        """
        self.context = context
        self.hidden_modules = {}
        self._modules_lock = threading.Lock()

    def _should_block_module(self, module_name: str) -> bool:
        """Check if a module should be blocked based on capabilities.

        Args:
            module_name: Name of the module to check

        Returns:
            True if module should be blocked, False if allowed
        """
        # Always block certain modules
        if module_name in self.ALWAYS_BLOCKED:
            return True

        # Check capability-gated modules
        if module_name in self.CAPABILITY_GATED:
            required_capability = self.CAPABILITY_GATED[module_name]
            # If no capability can grant access (None), always block
            if required_capability is None:
                return True
            # If capability is granted, allow access
            if self.context and required_capability in self.context.capabilities:
                return False
            # Otherwise, block
            return True

        return False

    def hide_dangerous_modules(self):
        """
        Remove dangerous modules from sys.modules to prevent access.

        Saves removed modules so they can be restored later.
        Thread-safe: uses _modules_lock to prevent concurrent modification.
        """
        with self._modules_lock:
            # Get all modules that should be blocked
            modules_to_hide = set(self.ALWAYS_BLOCKED) | set(self.CAPABILITY_GATED.keys())

            for module_name in modules_to_hide:
                # Check if module should actually be blocked based on capabilities
                if self._should_block_module(module_name) and module_name in sys.modules:
                    self.hidden_modules[module_name] = sys.modules[module_name]
                    del sys.modules[module_name]
                    logger.debug(f"Hidden module from sys.modules: {module_name}")

    def restore_hidden_modules(self):
        """Restore previously hidden modules to sys.modules.

        Thread-safe: uses _modules_lock to prevent concurrent modification.
        Wrapped in try/finally to ensure modules are restored even on error.
        """
        with self._modules_lock:
            count = len(self.hidden_modules)
            try:
                for module_name, module in self.hidden_modules.items():
                    sys.modules[module_name] = module
            finally:
                self.hidden_modules.clear()
            logger.debug(f"Restored {count} hidden modules")

    def find_module(self, fullname, path=None):
        """
        Find module hook for Python 2/3 compatibility.

        Returns self if module should be blocked, None otherwise.
        """
        # Check if the top-level module is blocked
        module_base = fullname.split(".")[0]
        if self._should_block_module(module_base):
            logger.warning(f"Blocked import attempt: {fullname}")
            raise ImportError(
                f"Import of '{fullname}' blocked by plugin security policy. "
                f"Module '{module_base}' is not allowed in plugin context."
            )
        return None

    def find_spec(self, fullname, path, target=None):
        """
        Find spec hook for Python 3.4+.

        Returns None (blocks import by raising ImportError in find_module).
        """
        return self.find_module(fullname, path)


# ---------------------------------------------------------------------------
# Child -> parent result channel (gitlab#316, GHSA-m33q-5hq7-4w55)
#
# The worker used to return its PluginResult through a multiprocessing.Queue,
# which the parent read with Queue.get() -- i.e. pickle.loads() on bytes the
# CHILD produced. The child runs the (untrusted) plugin: it controls the object
# it returns and, with a little effort, the raw bytes written to the queue's
# pipe, so a crafted __reduce__ gave arbitrary code execution in the HOST
# process, outside every sandbox restriction. The channel is now a one-way
# pipe carrying a size-capped JSON document that the parent validates against
# the fixed schema below and reconstructs explicitly; nothing from the child is
# ever unpickled. ``bytes`` values travel as {"__bytes__": base64}.
# ---------------------------------------------------------------------------
MAX_RESULT_BYTES = 1024 * 1024  # hard cap on one result document
_MAX_RESULT_MESSAGE_CHARS = 64 * 1024
_MAX_RESULT_DEPTH = 16
_BYTES_TAG = "__bytes__"
_RESULT_STATUSES = ("success", "error")


def _to_wire(value, depth=0):
    """JSON-safe form of a result value; raises TypeError for anything else."""
    if depth > _MAX_RESULT_DEPTH:
        raise TypeError("result data nested too deeply")
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise TypeError("non-finite float in result data")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {_BYTES_TAG: base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, (list, tuple)):
        return [_to_wire(v, depth + 1) for v in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("result data keys must be strings")
            if k.startswith("__") and k.endswith("__"):
                # Same policy as _from_wire, so a benign-but-reserved key fails
                # at encode time with an accurate message, not as "malformed".
                raise TypeError("reserved key in result data")
            out[k] = _to_wire(v, depth + 1)
        return out
    raise TypeError(f"unsupported type in result data: {type(value).__name__}")


def _from_wire(value, depth=0):
    """Inverse of _to_wire with strict validation; raises ValueError."""
    if depth > _MAX_RESULT_DEPTH:
        raise ValueError("result data nested too deeply")
    if isinstance(value, float):
        if not math.isfinite(value):
            # parse_constant catches the NaN/Infinity tokens; 1e999 overflows
            # to inf through parse_float and must be refused here.
            raise ValueError("non-finite number in result data")
        return value
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, list):
        return [_from_wire(v, depth + 1) for v in value]
    if isinstance(value, dict):
        if set(value.keys()) == {_BYTES_TAG}:
            encoded = value[_BYTES_TAG]
            if not isinstance(encoded, str):
                raise ValueError("bytes tag must carry a base64 string")
            return base64.b64decode(encoded, validate=True)
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("result data keys must be strings")
            if k.startswith("__") and k.endswith("__"):
                raise ValueError("reserved key in result data")
            out[k] = _from_wire(v, depth + 1)
        return out
    raise ValueError(f"unsupported type in result document: {type(value).__name__}")


def _encode_result(status: str, payload) -> bytes:
    """Serialise the worker's outcome. ``payload`` is a PluginResult for
    "success" and a message string for "error". Never raises: a result that
    cannot be expressed in the schema becomes an error document."""
    try:
        if status == "success":
            doc = {
                "status": "success" if payload.success else "error",
                "message": str(payload.message)[:_MAX_RESULT_MESSAGE_CHARS],
                "data": _to_wire(dict(payload.data or {})),
            }
        else:
            doc = {
                "status": "error",
                "message": str(payload)[:_MAX_RESULT_MESSAGE_CHARS],
                "data": {},
            }
        raw = json.dumps(doc, ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, AttributeError) as e:
        raw = json.dumps(
            {
                "status": "error",
                "message": f"plugin returned non-serialisable result data: {type(e).__name__}",
                "data": {},
            }
        ).encode("utf-8")
    if len(raw) > MAX_RESULT_BYTES:
        raw = json.dumps(
            {"status": "error", "message": "plugin result exceeds the size limit", "data": {}}
        ).encode("utf-8")
    return raw


def _reject_json_constant(name):
    """json.loads parse_constant hook: NaN/Infinity never enter result data."""
    raise ValueError(f"non-finite number in result document: {name}")


def _decode_result_detailed(raw):
    """Validate a child-produced result document and rebuild the PluginResult.

    Returns:
        ``(result, malformed)`` -- ``malformed`` is True when ``raw`` was not a
        well-formed document of the fixed schema (including a pickle stream);
        the result is then a generic error. The flag is out-of-band so the
        parent never keys a decision on child-controlled message text.

    No code path here evaluates or unpickles the input.
    """
    from ..crypt_utils import sanitize_for_display

    try:
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_RESULT_BYTES:
            raise ValueError("result document missing or too large")
        doc = json.loads(bytes(raw).decode("utf-8"), parse_constant=_reject_json_constant)
        if not isinstance(doc, dict) or set(doc.keys()) != {"status", "message", "data"}:
            raise ValueError("result document has the wrong shape")
        status, message, data = doc["status"], doc["message"], doc["data"]
        if status not in _RESULT_STATUSES or not isinstance(message, str):
            raise ValueError("result document has an invalid status or message")
        if not isinstance(data, dict):
            raise ValueError("result data must be an object")
        decoded = _from_wire(data)
        if not isinstance(decoded, dict):
            # A top-level bytes tag decodes to bytes: data must stay an object.
            raise ValueError("result data must be an object")
        # Child-controlled text: neutralise lone surrogates (json smuggles
        # them as \udcXX escapes; strict log handlers choke on them) and
        # escape terminal control sequences before the message can reach
        # logs or the terminal (gitlab#172 class).
        message = message[:_MAX_RESULT_MESSAGE_CHARS].encode("utf-8", "replace").decode("utf-8")
        message = sanitize_for_display(message)
        result = PluginResult(success=(status == "success"), message=message, data=decoded)
    except (ValueError, TypeError, UnicodeDecodeError, RecursionError) as e:
        logger.error(f"Rejected malformed plugin result document: {type(e).__name__}")
        return PluginResult.error_result("Plugin returned a malformed result document"), True
    return result, False


def _decode_result(raw) -> PluginResult:
    """Validate a child-produced result document and rebuild the PluginResult
    (see :func:`_decode_result_detailed`); malformed input yields an error result."""
    return _decode_result_detailed(raw)[0]


# Pipe connection types that carry the validated-schema bytes. PipeConnection
# (Windows named pipes) is NOT a subclass of Connection, so both are listed.
_CONNECTION_TYPES = (multiprocessing.connection.Connection,) + (
    (multiprocessing.connection.PipeConnection,)
    if hasattr(multiprocessing.connection, "PipeConnection")
    else ()
)


def _send_result(result_sink, status: str, payload) -> None:
    """Deliver the worker outcome -- ALLOWLIST dispatch (gitlab#316).

    * a pipe connection (production: the write end of the parent's one-way
      pipe) receives the validated-schema bytes via ``send_bytes``;
    * exactly ``queue.Queue`` (the stdlib, in-process class) keeps the
      (status, payload) tuple -- the test suite calls _plugin_worker directly
      with it; no process boundary, nothing is unpickled;
    * everything else is refused. In particular every multiprocessing queue
      (Queue, JoinableQueue, SimpleQueue, manager proxies) pickles on put and
      its reader unpickles -- the very channel this fix removed.
    """
    if isinstance(result_sink, _CONNECTION_TYPES):
        result_sink.send_bytes(_encode_result(status, payload))
        return
    if type(result_sink) is queue.Queue:
        result_sink.put((status, payload))
        return
    raise TypeError(
        f"unsupported plugin result sink {type(result_sink).__name__}: only a pipe "
        f"connection or an in-process queue.Queue is allowed (gitlab#316)"
    )


class _ResultReadTimeout(Exception):
    """The deadline passed while a result frame was still incomplete."""


def _read_exact(fd: int, n: int, deadline: float) -> bytes:
    """Read exactly ``n`` bytes from ``fd`` before ``deadline`` (monotonic)."""
    buf = bytearray()
    # poll() rather than select(): select() rejects fds >= FD_SETSIZE (1024),
    # which a long-running host with a raised nofile limit can reach.
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _ResultReadTimeout("result read deadline exceeded")
        if not poller.poll(int(min(remaining, 0.5) * 1000) or 1):
            continue
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            raise EOFError("result channel closed mid-message")
        buf += chunk
    return bytes(buf)


def _recv_frame_watchdog(reader, deadline: float, process) -> bytes:
    """Deadline-bounded read for platforms whose pipe handles cannot be
    select()ed (Windows named pipes). A timer kills the child at the deadline;
    with the parent's write copy already closed, the child's exit closes the
    last writer and the blocking ``recv_bytes`` raises, which is mapped to a
    timeout. Residual: a stray third holder of the write handle could still
    keep the read open on this path (the select() path has no such residual).
    """
    if process is None:
        # Without a process to kill the timer could not unblock the read:
        # refuse rather than silently fall back to an unbounded wait.
        raise ValueError("_recv_frame_watchdog needs the child process to bound the read")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _ResultReadTimeout("result read deadline exceeded")
    fired = threading.Event()

    def _abort():
        fired.set()
        try:
            process.kill()
        except Exception:  # pragma: no cover - best effort
            pass

    timer = threading.Timer(remaining, _abort)
    timer.daemon = True
    timer.start()
    try:
        return reader.recv_bytes(MAX_RESULT_BYTES)
    except (OSError, EOFError, ValueError):
        if fired.is_set():
            raise _ResultReadTimeout("result read deadline exceeded") from None
        raise
    finally:
        timer.cancel()


def _recv_frame_with_deadline(reader, deadline: float, process=None) -> bytes:
    """Read one Connection frame (4-byte big-endian length + body) from the
    pipe without ever blocking past ``deadline``.

    ``Connection.recv_bytes`` blocks until the whole message has arrived once
    a header is readable, so a child (or any stray holder of the write fd)
    that sends a header and then stalls could hang the host past the plugin
    timeout. On POSIX the frame is read manually with select(), which bounds
    every wait, and the length is checked against MAX_RESULT_BYTES before the
    body is read. On Windows (no select() on pipe handles) the watchdog
    variant is used.
    """
    if os.name == "nt" or not hasattr(select, "poll"):
        return _recv_frame_watchdog(reader, deadline, process)
    fd = reader.fileno()
    (length,) = struct.unpack("!i", _read_exact(fd, 4, deadline))
    if length < 0 or length > MAX_RESULT_BYTES:
        raise OSError(f"result frame of {length} bytes exceeds the limit")
    return _read_exact(fd, length, deadline)


# Data directories of the plugins shipped with the package: a worker is never
# given write access to them, whatever id a plugin picks for itself
# (gitlab#303 - their configuration, tokens and certificates are trusted by
# the host).
RESERVED_PLUGIN_DATA_DIRS = frozenset(
    {
        "fido2",
        "hsm",
        "integrity",
        "keyserver",
        "onlykey",
        "pepper",
        "piv",
        "steganography",
        "telemetry",
        "yubikey",
        "certs",
        "trusted_plugin_keys",
    }
)
_MAX_WORKER_LOG_BYTES = 64 * 1024
# output pipes whose reader thread is still blocked (see _execute_in_process)
_ORPHANED_LOG_READERS: list = []


def _worker_exited_unreaped(process):
    """True / False for an exited / running worker WITHOUT reaping it; None when unknown.

    ``Process.is_alive()`` reaps an exited child, after which its pid - the
    id of the group it led - is free for reuse and must not be signalled.
    """
    pid = getattr(process, "pid", None)
    if not pid or os.name != "posix" or not hasattr(os, "waitid"):
        return None
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None
    except (ChildProcessError, OSError):
        return None  # reaped elsewhere


def _kill_worker_group(process) -> None:
    """Kill whatever the worker left running (it is the leader of its own session).

    The filter keeps a worker without the process capability from forking;
    one that holds it could leave a child behind, which would outlive the
    run and keep the output pipe open.
    """
    pid = getattr(process, "pid", None)
    if not pid or os.name != "posix":
        return
    if _worker_exited_unreaped(process) is None:
        return  # already reaped: the pid is no longer the worker's
    try:
        # the group's id is the worker's pid (it called setsid); if it did
        # not, no such group exists and nothing happens. Never the host's
        # own group: that has another id.
        if pid != os.getpgrp():
            os.killpg(pid, 9)
    except (ProcessLookupError, PermissionError, OSError):
        pass


# Numeric libraries start a pool of threads when they are imported (numpy's
# BLAS does, and importing this package can import numpy). Landlock confines
# the calling thread and the threads it creates later - not ones that exist
# already - so the worker must reach its confinement with one thread. The
# worker is started with these set to 1; if it has a second thread all the
# same, it refuses to run the plugin.
_SINGLE_THREAD_ENVIRONMENT = (
    "OPENBLAS_NUM_THREADS",
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "BLIS_NUM_THREADS",
    "GOTO_NUM_THREADS",
)
_WORKER_START_LOCK = threading.Lock()


def _start_worker_single_threaded(process) -> None:
    """Start the worker with the numeric libraries limited to one thread.

    A spawned child inherits ``os.environ`` as it is when it is started, so
    the variables are set for the duration of ``start()`` only and the
    host's own values are put back.
    """
    with _WORKER_START_LOCK:
        saved = {name: os.environ.get(name) for name in _SINGLE_THREAD_ENVIRONMENT}
        try:
            for name in _SINGLE_THREAD_ENVIRONMENT:
                os.environ[name] = "1"
            process.start()
            # Only this module reaps the worker: multiprocessing reaps every
            # exited child it tracks whenever another process is started,
            # which would free the worker's pid (its group's id) under the
            # code that still has to kill the group.
            try:
                multiprocessing.process._children.discard(process)
            except Exception:  # pragma: no cover - private API changed
                pass
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


def _own_plugin_id(context) -> str:
    """The id of the plugin being run (a pipeline context carries the pipeline's id)."""
    return getattr(context, "sandbox_plugin_id", None) or getattr(context, "plugin_id", "") or ""


def _plugin_data_directory(context):
    """``~/.openssl_encrypt/plugins/<id>`` of the plugin, or None for a reserved id."""
    plugin_id = _own_plugin_id(context)
    if not plugin_id:
        return None
    try:
        plugin_id = PluginSandbox._sanitize_plugin_id(plugin_id)
    except SandboxViolationError:
        return None
    if plugin_id.lower() in RESERVED_PLUGIN_DATA_DIRS:
        return None
    return os.path.expanduser(f"~/.openssl_encrypt/plugins/{plugin_id}")


def _worker_confinement_paths(scratch, context):
    """The directories the Python-level guard allows (``_is_safe_path``), for the kernel rules.

    Returns:
        tuple: (read-only paths, read-write paths).
    """
    read_paths = []
    write_paths = [scratch] if scratch else []
    data_dir = _plugin_data_directory(context)
    if data_dir:
        write_paths.append(data_dir)
    code_paths = getattr(context, "plugin_code_paths", None)
    if code_paths is None and context is not None and context.plugin_file_directory:
        code_paths = [context.plugin_file_directory]
    for path in code_paths or ():
        if not _exposes_tool_data(path):
            read_paths.append(path)
    return read_paths, write_paths


def _exposes_tool_data(path) -> bool:
    """True for a DIRECTORY whose read rule would expose this tool's own data.

    ``~/.openssl_encrypt/plugins`` (tokens, certificates and configuration
    of the shipped plugins, the trusted plugin keys next to it) and every
    directory above it are never readable by a worker, even when a plugin
    was loaded from there with ``--plugin-dir``; a single plugin FILE in
    such a directory is (the rule then covers that file only).
    """
    try:
        real = os.path.realpath(path)
        if not os.path.isdir(real):
            return False
        base = os.path.realpath(os.path.expanduser("~/.openssl_encrypt"))
    except (OSError, ValueError):
        return True
    private = os.path.join(base, "plugins")
    if private == real or private.startswith(real.rstrip(os.sep) + os.sep):
        return True
    if real.startswith(private + os.sep):
        first = os.path.relpath(real, private).split(os.sep)[0]
        return first.lower() in RESERVED_PLUGIN_DATA_DIRS
    # anything else of the tool's own directory (keystores, identities,
    # trusted plugin keys, ...)
    return real == base or real.startswith(base + os.sep)


def _worker_document(plugin, context, requested_mode, scratch, plugin_source=None) -> bytes:
    """Everything the worker needs, as one JSON document of plain values.

    The worker is handed no pickled plugin object: unpickling one imports
    the plugin's module - plugin code - before the process is confined.

    Args:
        plugin: The plugin instance in the host.
        context: Its security context.
        requested_mode: The confinement mode read in the host.
        scratch: The worker's scratch directory (created by the host).
        plugin_source: ``(path, verified bytes)`` of the plugin file, or
            None when the plugin's module is importable by name.

    Raises:
        TypeError: A value cannot be expressed in plain JSON types.
    """
    from . import os_sandbox

    cls = type(plugin)
    state = plugin.__getstate__() if hasattr(plugin, "__getstate__") else dict(vars(plugin))
    allowed = getattr(cls, "_PICKLABLE_ATTRS", None)
    if allowed is not None:
        state = {key: value for key, value in state.items() if key in allowed}
    document = {
        "module": cls.__module__,
        "qualname": cls.__qualname__,
        "state": _to_wire(state),
        "mode": requested_mode,
        "host_abi": os_sandbox.landlock_abi(),
        "scratch": scratch,
        "sandbox_plugin_id": _own_plugin_id(context),
        "context": {
            "plugin_id": context.plugin_id,
            "capabilities": sorted(cap.value for cap in (context.capabilities or ())),
            "plugin_file_directory": context.plugin_file_directory,
            "plugin_code_paths": (
                [str(path) for path in context.plugin_code_paths]
                if getattr(context, "plugin_code_paths", None) is not None
                else None
            ),
            "metadata": _to_wire(context.metadata),
            "file_paths": _to_wire(list(context.file_paths)),
            "config": _to_wire(context.config),
            "timestamp": float(context.timestamp),
        },
    }
    if plugin_source is not None:
        path, raw = plugin_source
        document["file_path"] = path
        document["source"] = base64.b64encode(bytes(raw)).decode("ascii")
    return json.dumps(document).encode("utf-8")


def _context_from_document(document) -> PluginSecurityContext:
    wire = document["context"]
    context = PluginSecurityContext(
        plugin_id=wire["plugin_id"],
        capabilities={PluginCapability(value) for value in wire["capabilities"]},
        plugin_file_directory=wire["plugin_file_directory"],
    )
    context.metadata = _from_wire(wire["metadata"])
    context.file_paths = list(_from_wire(wire["file_paths"]))
    context.config = _from_wire(wire["config"])
    context.timestamp = wire["timestamp"]
    context.sandbox_plugin_id = document.get("sandbox_plugin_id") or wire["plugin_id"]
    context.plugin_code_paths = wire.get("plugin_code_paths")
    return context


def _load_worker_plugin(document) -> BasePlugin:
    """Load the plugin class in the (already confined) worker and rebuild the instance.

    With verified source bytes from the host those very bytes are compiled
    and executed (the same binding of executed == verified as the host's
    own load); otherwise the module is imported by name. The instance is
    rebuilt the way unpickling did it: ``__new__`` plus ``__setstate__``
    (which restores the allowed attributes only).
    """
    import importlib
    import importlib.util

    module_name = document["module"]
    source = document.get("source")
    file_path = document.get("file_path")
    if source is not None and file_path:
        raw = base64.b64decode(source)
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None:
            raise ImportError(f"no import spec for plugin module {module_name}")
        module = importlib.util.module_from_spec(spec)
        parts = module_name.split(".")
        for index in range(1, len(parts)):
            parent = ".".join(parts[:index])
            if not parent or not parent.strip(".") or parent.startswith("."):
                continue
            if parent not in sys.modules:
                try:
                    __import__(parent)
                except ImportError:
                    pass
        sys.modules[module_name] = module
        try:
            exec(compile(raw, file_path, "exec"), module.__dict__)  # nosec B102 - verified bytes
        except BaseException:
            sys.modules.pop(module_name, None)
            raise
    else:
        module = importlib.import_module(module_name)
    target = module
    for part in document["qualname"].split("."):
        target = getattr(target, part)
    if not (isinstance(target, type) and issubclass(target, BasePlugin)):
        raise TypeError("the worker document does not name a plugin class")
    plugin = target.__new__(target)
    plugin.__setstate__(dict(_from_wire(document["state"])))
    return plugin


def _host_is_gone(host_pid: Optional[int]) -> bool:
    """Whether the process that started this worker is no longer its parent.

    The parent-death signal is armed inside the worker, after the spawn: a
    host that died in between is not reported by it. A worker whose parent
    is not the host any more was re-parented (gitlab#402).

    Args:
        host_pid: The process id of the host, as multiprocessing recorded it.

    Returns:
        bool: True when the worker must not go on.
    """
    return host_pid is not None and os.getppid() != host_pid


def _confined_worker_main(blob, result_sink, log_sink=None):
    """Entry point of the spawned worker process (gitlab#303).

    Order matters: the process is detached from the user's session and
    confined by the kernel BEFORE the plugin's module is loaded into it, so
    no plugin code (module level, ``__setstate__``, a thread started at
    import) runs unconfined in the worker. Its arguments are bytes and the
    two pipe ends - nothing whose unpickling imports plugin code.

    Args:
        blob: The JSON document of ``_worker_document``.
        result_sink: Write end of the result pipe.
        log_sink: Write end of the pipe that takes over stdout / stderr.
    """
    from . import os_sandbox

    try:
        if multiprocessing.parent_process() is None:
            raise RuntimeError("the confined worker entry point runs in the spawned worker only")
        # gitlab#402: before the document is parsed (the blob with the
        # plugin's context is in this process already), the worker's memory
        # is closed to the user's other processes
        os_sandbox.set_dumpable(False)
        if os.name == "posix":
            keep = [result_sink.fileno()]
            log_fd = log_sink.fileno() if log_sink is not None else None
            if log_fd is not None:
                keep.append(log_fd)
            os_sandbox.detach_from_session(keep_fds=keep, output_fd=log_fd)
            if _host_is_gone(multiprocessing.parent_process().pid):
                # gitlab#402: the host died before the parent-death signal
                # was armed; nobody is left to bound or reap this worker
                os._exit(1)
        document = json.loads(bytes(blob).decode("utf-8"))
        if document["mode"] == "off":
            # the confinement is switched off: the worker stays open to a debugger
            os_sandbox.set_dumpable(True)
        scratch = document["scratch"]
        # temporary files of the plugin (and of this module) live in the
        # scratch directory, the one place the worker may write
        tempfile.tempdir = scratch
        os.environ["TMPDIR"] = scratch
        context = _context_from_document(document)
        read_paths, write_paths = _worker_confinement_paths(scratch, context)
        capabilities = context.capabilities
        outcome = os_sandbox.confine_worker(
            allow_all_files=PluginCapability.READ_FILES in capabilities,
            allow_network=PluginCapability.NETWORK_ACCESS in capabilities,
            allow_execute=PluginCapability.EXECUTE_PROCESSES in capabilities,
            read_paths=read_paths,
            write_paths=write_paths,
            requested_mode=document["mode"],
            confirm_current_process=True,
        )
        if document["mode"] != "off" and document.get("host_abi", 0) > 0 and not outcome["abi"]:
            raise os_sandbox.OSSandboxError("the host has Landlock but the worker could not use it")
        _fix_worker_limits()
        plugin = _load_worker_plugin(document)
    except BaseException as error:
        try:
            _send_result(result_sink, "error", f"Plugin worker could not be prepared: {error}")
        except Exception:  # pragma: no cover - the channel itself failed
            pass
        return
    _plugin_worker(plugin, context, result_sink)


def _fix_worker_limits() -> None:
    """Lower the worker's CPU, file-size and descriptor limits for good.

    Hard and soft alike, before plugin code is loaded: a soft limit alone is
    the plugin's to raise again. Only in the spawned worker (it exits
    afterwards); the same soft values are set by ``_plugin_worker``.
    """
    try:
        import resource as _resource
    except ImportError:  # pragma: no cover - not POSIX
        return
    for name, value in (
        ("RLIMIT_CPU", 60),
        ("RLIMIT_FSIZE", 50 * 1024 * 1024),
        ("RLIMIT_NOFILE", 64),
    ):
        if not hasattr(_resource, name):
            continue
        kind = getattr(_resource, name)
        try:
            _soft, hard = _resource.getrlimit(kind)
            limit = value if hard < 0 else min(value, hard)
            _resource.setrlimit(kind, (limit, limit))
        except (OSError, ValueError):
            pass


def _await_exit_and_kill_group(process, timeout: float) -> None:
    """Wait for the worker to exit, then kill whatever it left in its group.

    The group is killed while the exited worker is still unreaped: its pid -
    the group's id - cannot have been given to anything else yet.
    """
    pid = getattr(process, "pid", None)
    if not pid or os.name != "posix" or not hasattr(os, "waitid"):
        return
    deadline = time.monotonic() + max(timeout, 0.0)
    try:
        while True:
            state = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            if state is not None or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
    except (ChildProcessError, OSError):
        return  # reaped elsewhere: the pid is no longer ours to use
    _kill_worker_group(process)


def _drain_worker_output(read_fd: int, chunks: list) -> None:
    """Host side: read what the worker wrote to stdout / stderr, bounded."""
    kept = 0
    try:
        while True:
            data = os.read(read_fd, 4096)
            if not data:
                return
            if kept < _MAX_WORKER_LOG_BYTES:
                chunks.append(data[: _MAX_WORKER_LOG_BYTES - kept])
                kept += len(data)
    except OSError:
        return


def _emit_worker_output(plugin_id: str, chunks: list) -> None:
    """Host side: pass the worker's output on, one sanitised line at a time.

    The worker never writes to the user's terminal itself: escape sequences
    in plugin output could fake prompts or tool output there. What it
    printed is shown on the host's stderr, each line escaped and marked as
    plugin output.
    """
    text = b"".join(chunks).decode("utf-8", "replace")
    try:
        from ..crypt_utils import sanitize_for_display
    except Exception:  # pragma: no cover - import cycle guard

        def sanitize_for_display(value):
            return "".join(ch if ch.isprintable() else "?" for ch in value)

    shown = sanitize_for_display(plugin_id)[:80]
    for line in text.splitlines()[:200]:
        if line.strip():
            try:
                sys.stderr.write(f"[plugin {shown}] {sanitize_for_display(line)[:2000]}\n")
            except Exception:  # pragma: no cover - stderr closed
                return


def _plugin_worker(plugin, context, result_queue):
    """
    Worker function for multiprocessing-based plugin execution.

    This function must be at module level to be picklable.
    Applies sandbox restrictions in the child process before execution.

    Args:
        plugin: Plugin instance to execute
        context: Security context for execution
        result_queue: Result sink -- the write end of a one-way pipe
            (production; receives a validated-schema JSON document) or a
            queue-like object when called in-process.
    """
    # Resource limits set below are PROCESS-WIDE and must be restored in the
    # finally: in the spawned worker the process exits so it does not matter,
    # but _plugin_worker is also exercised in-process by the test suite, and a
    # leaked RLIMIT_CPU (60s cumulative) would later kill the host process
    # with SIGXCPU.
    saved_rlimits = {}
    max_fsize = 50 * 1024 * 1024
    try:
        # Apply resource limits in child process (Linux only). Only the SOFT
        # limit is lowered; the original HARD limit is preserved. Lowering the
        # hard limit is irreversible for an unprivileged process, which would
        # make the restore below impossible (and leak a 60s CPU cap into the
        # host when this runs in-process). The soft limit is sufficient: the
        # kernel signals (SIGXCPU/SIGXFSZ) / fails opens when it is exceeded.
        try:
            import resource as _resource

            for attr, soft in (
                ("RLIMIT_CPU", 60),  # 60 seconds CPU
                ("RLIMIT_FSIZE", max_fsize),  # 50MB max file size
                ("RLIMIT_NOFILE", 64),  # max 64 open files
            ):
                if hasattr(_resource, attr):
                    rname = getattr(_resource, attr)
                    try:
                        old_soft, old_hard = _resource.getrlimit(rname)
                        saved_rlimits[rname] = (old_soft, old_hard)
                        new_soft = soft if old_hard < 0 else min(soft, old_hard)
                        _resource.setrlimit(rname, (new_soft, old_hard))
                    except (OSError, ValueError):
                        saved_rlimits.pop(rname, None)
        except ImportError:
            pass  # Resource limits not available on this platform

        # Run AST validation FIRST, while the real open() is still available
        # (inspect.getsource needs unpatched file I/O - the file restrictions
        # applied below would otherwise make the plugin's own source
        # unreadable).
        try:
            _validate_plugin_source(plugin)
        except SandboxViolationError as e:
            _send_result(result_queue, "error", str(e))
            return

        # H8: apply the FULL runtime sandbox (file/network/process
        # restrictions + import guard) before executing the plugin. This is
        # the DEFAULT isolation path; previously only the legacy threading
        # mode patched open()/socket()/Popen, so a process-isolated plugin
        # declaring no file capability could still read ~/.ssh/id_rsa or
        # write arbitrary files. _setup_restricted_environment honours the
        # plugin's capabilities exactly as threading mode does.
        sandbox = PluginSandbox()
        saved_state = None
        original_cwd = None
        try:
            sandbox.current_context = context
            try:
                original_cwd = os.getcwd()
                sandbox.temp_dir = tempfile.mkdtemp(
                    prefix=f"plugin_{PluginSandbox._sanitize_plugin_id(context.plugin_id)}_"
                )
                os.chdir(sandbox.temp_dir)
            except OSError:
                pass
            # (gitlab#303: in the spawned worker the kernel confinement is
            # in place already - _confined_worker_main. The guards set up
            # next live in this interpreter and plugin code can step around
            # them; they stay as the readable first refusal.)
            saved_state = sandbox._setup_restricted_environment(context)

            result = plugin.execute(context)
            _send_result(result_queue, "success", result)
        finally:
            # Restore patched globals AND the working directory. Not strictly
            # required in the spawned worker process (it exits next), but it
            # keeps the function safe to call in-process and leaves no patched
            # builtins or changed cwd behind.
            if saved_state is not None:
                try:
                    sandbox._restore_original_environment(saved_state)
                except Exception as restore_err:  # pragma: no cover - best effort
                    logger.debug(f"Worker sandbox restore failed (process exiting): {restore_err}")
            if original_cwd is not None:
                try:
                    os.chdir(original_cwd)
                except OSError:  # pragma: no cover - best effort
                    pass
            if sandbox.temp_dir and os.path.isdir(sandbox.temp_dir):
                try:
                    sandbox._cleanup_temp_directory(sandbox.temp_dir)
                except Exception:  # pragma: no cover - best effort
                    pass
    except Exception as e:
        try:
            _send_result(result_queue, "error", str(e))
        except Exception:  # pragma: no cover - the channel itself failed
            # Nothing left to report through; do not let plugin-controlled
            # text escape via the child's traceback on inherited stderr.
            pass
    finally:
        # Restore process-wide resource limits. Harmless in the spawned worker
        # (about to exit); essential in-process - a leaked RLIMIT_CPU would
        # otherwise SIGXCPU-kill the host after 60s of cumulative CPU.
        if saved_rlimits:
            try:
                import resource as _resource

                for rname, old in saved_rlimits.items():
                    try:
                        _resource.setrlimit(rname, old)
                    except (OSError, ValueError):  # pragma: no cover - best effort
                        pass
            except ImportError:  # pragma: no cover
                pass


class ResourceMonitor:
    """Monitor plugin resource usage during execution."""

    def __init__(self):
        self.start_memory = 0
        self.peak_memory = 0
        self.start_time = 0
        self.execution_time = 0
        self.monitoring = False

    def start(self):
        """Start resource monitoring."""
        self.start_memory = self._get_memory_usage()
        self.peak_memory = self.start_memory
        self.start_time = time.time()
        self.monitoring = True

    def stop(self):
        """Stop resource monitoring."""
        if self.monitoring:
            self.execution_time = time.time() - self.start_time
            self.monitoring = False

    def update_peak_memory(self):
        """Update peak memory usage."""
        if self.monitoring:
            current_memory = self._get_memory_usage()
            if current_memory > self.peak_memory:
                self.peak_memory = current_memory

    def get_stats(self) -> Dict[str, float]:
        """Get resource usage statistics."""
        return {
            "memory_start_mb": self.start_memory / (1024 * 1024),
            "memory_peak_mb": self.peak_memory / (1024 * 1024),
            "memory_used_mb": (self.peak_memory - self.start_memory) / (1024 * 1024),
            "execution_time_s": self.execution_time,
        }

    @staticmethod
    def _get_memory_usage() -> int:
        """Get current memory usage in bytes."""
        try:
            # Try to get RSS (Resident Set Size) on Unix systems
            if resource is not None and hasattr(resource, "RUSAGE_SELF"):
                usage = resource.getrusage(resource.RUSAGE_SELF)
                # On Linux, ru_maxrss is in KB, on BSD systems it's in bytes
                if sys.platform == "linux":
                    return usage.ru_maxrss * 1024
                else:
                    return usage.ru_maxrss
            else:
                # Fallback for systems without resource module
                import psutil

                process = psutil.Process(os.getpid())
                return process.memory_info().rss
        except ImportError:
            # Final fallback - approximate using gc
            return len(gc.get_objects()) * 64  # Very rough estimate


class SandboxViolationError(Exception):
    """Raised when plugin violates sandbox restrictions."""

    pass


class PluginSandbox:
    """
    Security sandbox for plugin execution.

    Provides isolation and resource limiting for plugin execution to prevent:
    - Excessive resource consumption
    - Unauthorized file system access
    - Network operations (unless explicitly allowed)
    - System calls that could compromise security
    """

    # Lock to serialize in-process (threading mode) plugin execution,
    # preventing concurrent global monkey-patching of builtins/os/socket.
    _threading_mode_lock = threading.Lock()

    def __init__(self):
        self.temp_dir = None
        self.monitor = ResourceMonitor()
        self.current_context = None  # Store current plugin context for file access checks

    @staticmethod
    def _sanitize_plugin_id(plugin_id: str) -> str:
        """Validate and sanitize plugin_id to prevent path traversal.

        Args:
            plugin_id: Plugin identifier to sanitize

        Returns:
            The plugin_id if valid

        Raises:
            SandboxViolationError: If plugin_id contains unsafe characters
        """
        import re

        if not plugin_id:
            raise SandboxViolationError("Plugin ID cannot be empty")

        # Reject path separators, traversal, and null bytes
        if any(c in plugin_id for c in ("/", "\\", "\x00")):
            raise SandboxViolationError(f"Plugin ID contains unsafe characters: {plugin_id!r}")
        if ".." in plugin_id:
            raise SandboxViolationError(f"Plugin ID contains path traversal: {plugin_id!r}")

        # Only allow alphanumeric, hyphens, underscores
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", plugin_id):
            raise SandboxViolationError(f"Plugin ID contains disallowed characters: {plugin_id!r}")

        return plugin_id

    def execute_plugin(
        self,
        plugin: BasePlugin,
        context: PluginSecurityContext,
        max_execution_time: float = 30.0,
        max_memory_mb: int = 100,
        use_process_isolation: bool = True,
        plugin_source=None,
    ) -> PluginResult:
        """
        Execute plugin within security sandbox.

        Args:
            plugin: Plugin to execute
            context: Security context for execution
            max_execution_time: Maximum execution time in seconds
            max_memory_mb: Maximum memory usage in MB
            use_process_isolation: Use process isolation for reliable timeout (default: True)

        Returns:
            PluginResult with execution results

        Note:
            Process isolation is more reliable for timeout enforcement but has
            slightly more overhead. It's recommended for all plugins that may
            perform blocking operations.
        """
        try:
            # Sanitize plugin_id to prevent path traversal
            if context and context.plugin_id:
                self._sanitize_plugin_id(context.plugin_id)

            # CRIT-4: Run AST security analysis before execution
            _validate_plugin_source(plugin)

            if use_process_isolation:
                # Use multiprocessing for reliable timeout (recommended)
                return self._execute_in_process(
                    plugin, context, max_execution_time, max_memory_mb, plugin_source
                )
            else:
                # Use threading (legacy, less reliable for blocking operations)
                # Acquire lock to serialize threading-mode execution — monkey-patching
                # of builtins/os/socket is global and not thread-safe.
                with self._threading_mode_lock, self._create_sandbox_environment(
                    context, max_memory_mb, use_process_isolation=False
                ):
                    # Start monitoring
                    self.monitor.start()

                    # Setup timeout
                    timeout_triggered = threading.Event()
                    timer = threading.Timer(max_execution_time, timeout_triggered.set)
                    timer.start()

                    try:
                        # Execute plugin with monitoring
                        result = self._execute_with_threading(
                            plugin, context, timeout_triggered, max_memory_mb
                        )

                        # Add resource usage to result
                        stats = self.monitor.get_stats()
                        if result.success:
                            result.add_data("resource_usage", stats)

                        logger.debug(f"Plugin {plugin.plugin_id} resource usage: {stats}")

                        return result

                    finally:
                        timer.cancel()
                        self.monitor.stop()

        except Exception as e:
            error_msg = f"Sandbox execution error: {str(e)}"
            logger.error(error_msg)
            return PluginResult.error_result(error_msg)

    @contextmanager
    def _create_sandbox_environment(
        self,
        context: PluginSecurityContext,
        max_memory_mb: int,
        use_process_isolation: bool = True,
    ):
        """Create sandboxed environment for plugin execution.

        Args:
            context: Security context for plugin
            max_memory_mb: Maximum memory in MB
            use_process_isolation: If False, skip strict memory limits (threading needs more memory)
        """
        # Store context for file access validation
        self.current_context = context

        original_cwd = os.getcwd()
        temp_dir = None
        memory_limit_set = False
        # Store original functions to restore later
        saved_state = {}

        try:
            # Create temporary directory for plugin operations
            temp_dir = tempfile.mkdtemp(prefix=f"plugin_{context.plugin_id}_")
            self.temp_dir = temp_dir

            # Set memory limits only for process isolation (Unix only)
            # Threading mode needs more memory for thread creation, so we skip strict limits
            if use_process_isolation and resource is not None and hasattr(resource, "RLIMIT_AS"):
                try:
                    # Set virtual memory limit
                    memory_limit = max_memory_mb * 1024 * 1024
                    resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
                    memory_limit_set = True
                except (OSError, ValueError) as e:
                    logger.warning(f"Could not set memory limit: {e}")

            # Change to temp directory
            os.chdir(temp_dir)

            # Setup restricted environment and save original state
            saved_state = self._setup_restricted_environment(context)

            yield temp_dir

        finally:
            # Restore original functions FIRST (before any other cleanup)
            self._restore_original_environment(saved_state)

            # Cleanup
            os.chdir(original_cwd)

            if temp_dir and os.path.exists(temp_dir):
                try:
                    self._cleanup_temp_directory(temp_dir)
                except Exception as e:
                    logger.error(f"Error cleaning up temp directory: {e}")

            # Reset memory limits only if we set them
            if memory_limit_set and resource is not None and hasattr(resource, "RLIMIT_AS"):
                try:
                    resource.setrlimit(resource.RLIMIT_AS, (-1, -1))
                except (OSError, ValueError):
                    pass

    def _setup_restricted_environment(self, context: PluginSecurityContext):
        """Setup restricted environment based on plugin capabilities.

        Returns:
            Dict with saved original state for restoration
        """
        saved_state = {}

        # Restrict file access based on capabilities
        if PluginCapability.READ_FILES not in context.capabilities:
            # Override file operations to restrict access
            self._restrict_file_operations(saved_state)

        # Restrict network access
        if PluginCapability.NETWORK_ACCESS not in context.capabilities:
            self._restrict_network_operations(saved_state)

        # Restrict process execution
        if PluginCapability.EXECUTE_PROCESSES not in context.capabilities:
            self._restrict_process_operations(saved_state)

        # Install import guard to block dangerous module imports
        # This prevents plugins from bypassing sandbox restrictions by importing
        # dangerous modules dynamically (e.g., subprocess, os, socket)
        # The guard respects capabilities - e.g., socket is allowed if NETWORK_ACCESS is granted
        import_guard = PluginImportGuard(context)
        import_guard.hide_dangerous_modules()  # Hide already-imported dangerous modules
        sys.meta_path.insert(0, import_guard)
        saved_state["import_guard"] = import_guard
        logger.debug(f"Installed import guard for plugin {context.plugin_id}")

        return saved_state

    def _restrict_file_operations(self, saved_state):
        """Restrict file system operations.

        Monkey-patches builtins.open, pathlib.Path file methods, and io.open
        to enforce sandbox path restrictions.

        Args:
            saved_state: Dict to store original functions for restoration
        """
        import builtins
        import io
        import pathlib

        # Store original functions for restoration
        original_open = builtins.open
        saved_state["builtins_open"] = original_open
        saved_state["io_open"] = io.open
        saved_state["pathlib_open"] = pathlib.Path.open
        saved_state["pathlib_read_text"] = pathlib.Path.read_text
        saved_state["pathlib_write_text"] = pathlib.Path.write_text
        saved_state["pathlib_read_bytes"] = pathlib.Path.read_bytes
        saved_state["pathlib_write_bytes"] = pathlib.Path.write_bytes
        saved_state["pathlib_unlink"] = pathlib.Path.unlink
        saved_state["pathlib_mkdir"] = pathlib.Path.mkdir
        saved_state["pathlib_rmdir"] = pathlib.Path.rmdir

        # Capture context for use in restricted_open
        context = self.current_context
        sandbox = self

        def restricted_open(file, mode="r", **kwargs):
            abs_path = os.path.abspath(str(file))
            is_write = any(c in mode for c in ["w", "a", "+", "x"])
            if not sandbox._is_safe_path(abs_path, context, is_write):
                raise SandboxViolationError(f"File access denied: {file} (mode: {mode})")
            return original_open(file, mode, **kwargs)

        def _make_pathlib_blocker(method_name, is_write=False):
            original = getattr(pathlib.Path, method_name)

            def blocked(self_path, *args, **kwargs):
                abs_path = os.path.abspath(str(self_path))
                if not sandbox._is_safe_path(abs_path, context, is_write):
                    raise SandboxViolationError(f"File access denied via pathlib: {self_path}")
                return original(self_path, *args, **kwargs)

            return blocked

        # Replace open functions
        builtins.open = restricted_open
        io.open = restricted_open

        # Monkey-patch pathlib.Path methods
        pathlib.Path.open = _make_pathlib_blocker("open")
        pathlib.Path.read_text = _make_pathlib_blocker("read_text")
        pathlib.Path.read_bytes = _make_pathlib_blocker("read_bytes")
        pathlib.Path.write_text = _make_pathlib_blocker("write_text", is_write=True)
        pathlib.Path.write_bytes = _make_pathlib_blocker("write_bytes", is_write=True)
        pathlib.Path.unlink = _make_pathlib_blocker("unlink", is_write=True)
        pathlib.Path.mkdir = _make_pathlib_blocker("mkdir", is_write=True)
        pathlib.Path.rmdir = _make_pathlib_blocker("rmdir", is_write=True)

    def _restrict_network_operations(self, saved_state):
        """Restrict network operations.

        Args:
            saved_state: Dict to store original functions for restoration
        """
        import socket

        # Store original function
        saved_state["socket"] = socket.socket

        def restricted_socket(*args, **kwargs):
            raise SandboxViolationError(
                "Network access denied - plugin lacks NETWORK_ACCESS capability"
            )

        socket.socket = restricted_socket

    def _restrict_process_operations(self, saved_state):
        """Restrict process execution operations.

        Blocks multiple process execution vectors:
        - subprocess.Popen
        - os.system, os.popen, os.spawn* family

        This prevents plugins from bypassing subprocess restrictions
        by using alternative OS-level process execution functions.

        Args:
            saved_state: Dict to store original functions for restoration
        """
        import os
        import subprocess

        # Store original subprocess.Popen function
        saved_state["subprocess"] = subprocess.Popen

        def restricted_popen(*args, **kwargs):
            raise SandboxViolationError(
                "Process execution denied - plugin lacks EXECUTE_PROCESSES capability"
            )

        subprocess.Popen = restricted_popen

        # Block os.system
        if hasattr(os, "system"):
            saved_state["os.system"] = os.system
            os.system = lambda *args, **kwargs: self._raise_process_execution_error()

        # Block os.popen
        if hasattr(os, "popen"):
            saved_state["os.popen"] = os.popen
            os.popen = lambda *args, **kwargs: self._raise_process_execution_error()

        # Block the os-level process-spawning family. subprocess.Popen is
        # patched above, but a plugin that recovers the real os module (see
        # gitlab#302 / GHSA-mfpv-pq4w-727m) can call these primitives directly.
        # posix_spawn/posix_spawnp are what subprocess itself uses on POSIX;
        # the exec* family replaces the current process image; fork/forkpty
        # create a child that is no longer under this guard. All must be blocked
        # when the plugin lacks EXECUTE_PROCESSES.
        spawn_functions = [
            "spawnl",
            "spawnle",
            "spawnlp",
            "spawnlpe",
            "spawnv",
            "spawnve",
            "spawnvp",
            "spawnvpe",
            "posix_spawn",
            "posix_spawnp",
            "execl",
            "execle",
            "execlp",
            "execlpe",
            "execv",
            "execve",
            "execvp",
            "execvpe",
            "fork",
            "forkpty",
        ]

        for func_name in spawn_functions:
            if hasattr(os, func_name):
                saved_state[f"os.{func_name}"] = getattr(os, func_name)
                setattr(
                    os,
                    func_name,
                    lambda *args, **kwargs: self._raise_process_execution_error(),
                )

    def _raise_process_execution_error(self):
        """Raise error for blocked process execution attempts."""
        raise SandboxViolationError(
            "Process execution denied - plugin lacks EXECUTE_PROCESSES capability"
        )

    def _restore_original_environment(self, saved_state):
        """Restore original functions after sandbox execution.

        IMPORTANT: Import guard must be removed FIRST before restoring
        other operations, since restoration may require importing blocked modules.

        Args:
            saved_state: Dict containing original functions to restore
        """
        if not saved_state:
            return

        # Remove import guard FIRST (before restoring anything else)
        # This is critical because restoration may require importing blocked modules
        if "import_guard" in saved_state:
            import_guard = saved_state["import_guard"]
            try:
                sys.meta_path.remove(import_guard)
                import_guard.restore_hidden_modules()  # Restore hidden modules
                logger.debug("Removed import guard from sys.meta_path")
            except ValueError:
                # Guard was already removed or not present
                logger.warning("Import guard not found in sys.meta_path during cleanup")

        # Now restore other operations (safe to import modules now)

        # Restore file operations (builtins.open, io.open, pathlib methods)
        if "builtins_open" in saved_state:
            import builtins
            import io
            import pathlib

            builtins.open = saved_state["builtins_open"]
            io.open = saved_state["io_open"]
            pathlib.Path.open = saved_state["pathlib_open"]
            pathlib.Path.read_text = saved_state["pathlib_read_text"]
            pathlib.Path.write_text = saved_state["pathlib_write_text"]
            pathlib.Path.read_bytes = saved_state["pathlib_read_bytes"]
            pathlib.Path.write_bytes = saved_state["pathlib_write_bytes"]
            pathlib.Path.unlink = saved_state["pathlib_unlink"]
            pathlib.Path.mkdir = saved_state["pathlib_mkdir"]
            pathlib.Path.rmdir = saved_state["pathlib_rmdir"]

        # Restore network operations
        if "socket" in saved_state:
            import socket

            socket.socket = saved_state["socket"]

        # Restore process operations
        if "subprocess" in saved_state:
            import subprocess

            subprocess.Popen = saved_state["subprocess"]

        # Restore every os.<name> callable that was patched. Driven by the
        # saved_state keys rather than a second hardcoded list, so the restore
        # set can never drift out of sync with _restrict_process_operations
        # (gitlab#302: the old duplicated spawn list did drift, leaking the
        # raising sentinel into the host os module after in-process execution).
        import os

        for key, original in saved_state.items():
            if key.startswith("os."):
                setattr(os, key[len("os.") :], original)

    def _is_safe_path(
        self, path: str, context: PluginSecurityContext = None, is_write: bool = False
    ) -> bool:
        """Check if file path is safe for plugin access.

        SECURITY: Uses realpath() to resolve symlinks and prevent traversal attacks.

        Args:
            path: File path to check
            context: Plugin security context (contains plugin_id)
            is_write: True if this is a write operation

        Returns:
            True if access is allowed, False otherwise
        """
        # Use realpath() to atomically resolve symlinks — this avoids
        # a TOCTOU race between a separate islink() check and realpath().
        # If the resolved path differs from the normalized input, a
        # symlink (or ..) was traversed, so we block it.
        try:
            abs_path = os.path.realpath(path)
        except (OSError, ValueError) as e:
            logger.warning(f"Failed to resolve path {path}: {e}")
            return False

        normalized_input = os.path.normpath(os.path.abspath(path))
        if abs_path != normalized_input:
            logger.warning(f"Symlink or traversal detected: {path} -> {abs_path}")
            return False

        # Verify the resolved path exists (for additional safety)
        # This helps prevent TOCTOU issues
        if not os.path.exists(abs_path):
            # Allow non-existent paths for write operations (file creation)
            if not is_write:
                return False

        # gitlab#133 (F15): authorize a path only if it IS the allowed directory
        # or lives strictly beneath it. A bare startswith without a separator
        # would wrongly authorize a sibling whose name shares the prefix
        # (e.g. .../plugins/foobar matches .../plugins/foo), breaking per-plugin
        # isolation.
        def _within(directory: str) -> bool:
            return abs_path == directory or abs_path.startswith(directory + os.sep)

        # Allow access to temp directory
        if self.temp_dir:
            temp_dir_real = os.path.realpath(self.temp_dir)
            if _within(temp_dir_real):
                return True

        # Allow read-only access to standard library
        stdlib_dir = os.path.realpath(os.path.dirname(os.__file__))
        if _within(stdlib_dir):
            return True

        # Plugin-specific directory access (if context available)
        if context and context.plugin_id:
            plugin_id = self._sanitize_plugin_id(_own_plugin_id(context))

            data_dir = _plugin_data_directory(context)
            if data_dir and _within(os.path.realpath(data_dir)):
                return True

            # Plugin code directory: Use actual file location from context
            # Allow read-only access (deny writes)
            # This allows plugins to read from the directory where they are located
            # e.g., plugins/hsm/fido2_pepper.py can read plugins/hsm/*
            if context.plugin_file_directory:
                plugin_code_dir = os.path.realpath(context.plugin_file_directory)
                if _within(plugin_code_dir):
                    if is_write:
                        # Deny write access to plugin code directory
                        logger.warning(
                            f"Plugin '{plugin_id}' attempted to write to code directory: {abs_path}"
                        )
                        return False
                    # Allow read access
                    logger.debug(f"Plugin '{plugin_id}' reading from code directory: {abs_path}")
                    return True

        # Deny access to everything else
        logger.debug(f"Access denied to path: {abs_path}")
        return False

    def _execute_with_threading(
        self,
        plugin: BasePlugin,
        context: PluginSecurityContext,
        timeout_event: threading.Event,
        max_memory_mb: int,
    ) -> PluginResult:
        """
        Execute plugin with resource monitoring using threading (legacy).

        Note: This approach cannot interrupt blocking operations reliably.
        Use _execute_in_process() for reliable timeout enforcement.
        """

        def monitor_resources():
            """Monitor resource usage in background thread."""
            while not timeout_event.is_set() and self.monitor.monitoring:
                self.monitor.update_peak_memory()

                # Check memory limit
                current_memory_mb = self.monitor.peak_memory / (1024 * 1024)
                if current_memory_mb > max_memory_mb:
                    raise SandboxViolationError(
                        f"Memory limit exceeded: {current_memory_mb:.1f}MB > {max_memory_mb}MB"
                    )

                time.sleep(0.1)  # Check every 100ms

        # Start monitoring thread
        monitor_thread = threading.Thread(target=monitor_resources, daemon=True)
        monitor_thread.start()

        try:
            # Execute plugin
            result = plugin.execute(context)

            # Check if timeout occurred
            if timeout_event.is_set():
                return PluginResult.error_result("Plugin execution timed out")

            return result

        except SandboxViolationError as e:
            return PluginResult.error_result(f"Sandbox violation: {str(e)}")
        except Exception as e:
            return PluginResult.error_result(f"Plugin execution error: {str(e)}")

    def _execute_in_process(
        self,
        plugin: BasePlugin,
        context: PluginSecurityContext,
        max_execution_time: float,
        max_memory_mb: int,
        plugin_source=None,
    ) -> PluginResult:
        """Run the plugin in a confined worker process (gitlab#303).

        Prepares what the worker needs as plain values, gives it a scratch
        directory and a pipe for its output, and cleans both up afterwards.

        Args:
            plugin: Plugin to execute.
            context: Security context for execution.
            max_execution_time: Maximum execution time in seconds.
            max_memory_mb: Maximum memory usage in MB.
            plugin_source: ``(path, verified bytes)`` of the plugin file
                (from the plugin manager), or None: the worker then imports
                the plugin's module by name.

        Returns:
            PluginResult with execution results or an error.
        """
        import shutil
        import threading

        from . import os_sandbox

        try:
            requested_mode = os_sandbox.mode()
        except os_sandbox.OSSandboxError as error:
            return PluginResult.error_result(f"Plugin not executed: {error}")
        os_sandbox.warn_once_if_unavailable()
        scratch = None
        log_reader = log_writer = None
        drain = None
        chunks: list = []
        try:
            scratch = tempfile.mkdtemp(
                prefix=f"plugin_{self._sanitize_plugin_id(_own_plugin_id(context))}_"
            )
            try:
                blob = _worker_document(plugin, context, requested_mode, scratch, plugin_source)
            except (TypeError, ValueError) as error:
                return PluginResult.error_result(
                    f"Plugin context cannot be handed to the worker: {error}"
                )
            ctx = multiprocessing.get_context("spawn")
            log_reader, log_writer = ctx.Pipe(duplex=False)
            drain = threading.Thread(
                target=_drain_worker_output, args=(log_reader.fileno(), chunks), daemon=True
            )
            return self._run_worker_process(
                plugin,
                max_execution_time,
                blob,
                log_writer,
                lambda process: drain.start(),
            )
        finally:
            for end in (log_writer,):
                try:
                    if end is not None:
                        end.close()
                except OSError:
                    pass
            if drain is not None and drain.ident is not None:
                drain.join(timeout=2.0)
            if drain is not None and drain.is_alive():
                # something still holds the worker's end of the pipe: the
                # reader thread keeps the descriptor (closing it under the
                # thread would let it read whatever is opened next)
                _ORPHANED_LOG_READERS.append(log_reader)
            else:
                try:
                    if log_reader is not None:
                        log_reader.close()
                except OSError:
                    pass
            if chunks:
                _emit_worker_output(_own_plugin_id(context), chunks)
            if scratch:
                # the worker's files are untrusted: rmtree never follows a
                # symbolic link out of the directory
                shutil.rmtree(scratch, ignore_errors=True)

    def _run_worker_process(
        self, plugin: BasePlugin, max_execution_time: float, blob, log_writer, on_started
    ) -> PluginResult:
        """
        Execute plugin in separate process with reliable timeout.

        This uses multiprocessing to run the plugin in a completely separate
        process, which allows for reliable timeout enforcement even when the
        plugin performs blocking operations (like time.sleep).

        Args:
            plugin: Plugin to execute (for messages)
            max_execution_time: Maximum execution time in seconds
            blob: The worker document (``_worker_document``)
            log_writer: Write end of the worker's output pipe
            on_started: Called once the worker runs (starts the output reader)

        Returns:
            PluginResult with execution results or timeout error
        """
        # Use 'spawn' start method to avoid fork-safety issues with threads
        # Fork is unsafe when threads exist (common after many tests)
        # Spawn creates a fresh Python interpreter, avoiding threading issues
        ctx = multiprocessing.get_context("spawn")

        # gitlab#316: one-way byte pipe instead of a Queue. The parent reads
        # raw bytes (recv_bytes, size-capped) and validates them as a JSON
        # document of a fixed schema -- it never unpickles child output.
        reader, writer = ctx.Pipe(duplex=False)

        # Create and start process (using module-level _plugin_worker for picklability)
        # gitlab#303: the worker gets bytes and pipe ends only - never a
        # pickled plugin object, whose unpickling would import plugin code
        # before the process is confined.
        process = ctx.Process(
            target=_confined_worker_main, args=(blob, writer, log_writer), daemon=True
        )

        def _stop(reason: str) -> PluginResult:
            logger.warning(f"Plugin {plugin.plugin_id} {reason}, terminating...")
            _kill_worker_group(process)  # alive: the pid is its own
            process.terminate()
            process.join(timeout=1.0)
            if process.is_alive():
                logger.error(f"Plugin {plugin.plugin_id} did not terminate, force killing...")
                process.kill()
                process.join(timeout=5.0)  # uninterruptible I/O can outlive SIGKILL briefly
                if process.is_alive():
                    logger.error(f"Plugin {plugin.plugin_id} child could not be reaped (daemon)")
            return PluginResult.error_result(
                f"Plugin execution timed out after {max_execution_time} seconds"
            )

        try:
            _start_worker_single_threaded(process)
            writer.close()  # parent keeps only the read end
            log_writer.close()
            on_started(process)

            # Read the result WHILE the child runs, under one deadline. The pipe
            # buffer is far smaller than MAX_RESULT_BYTES, so a child writing a
            # large document blocks in send_bytes until the parent drains it;
            # joining first would deadlock that into a false timeout. The same
            # deadline bounds recv_bytes against a partial message kept open by
            # a stray fd holder, so the host can never hang here.
            deadline = time.monotonic() + max_execution_time
            raw = None
            channel_error = None
            try:
                while raw is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return _stop(f"timed out after {max_execution_time}s")
                    try:
                        if reader.poll(min(0.1, remaining)):
                            raw = _recv_frame_with_deadline(reader, deadline, process)
                            break
                    except _ResultReadTimeout:
                        return _stop("stalled while sending its result")
                    except (OSError, EOFError, ValueError, struct.error) as e:
                        channel_error = e
                        break
                    _exited = _worker_exited_unreaped(process)
                    if _exited is True or (_exited is None and not process.is_alive()):
                        # (probed without reaping, so that what the worker
                        # left running can still be killed below)
                        # Exited without a result (crash, or nothing sent). One
                        # last short look at the pipe, then stop waiting.
                        try:
                            if reader.poll(0.5):
                                # A document that has fully arrived is not
                                # discarded because the budget expired during
                                # the last look (same idea as teardown_floor).
                                raw = _recv_frame_with_deadline(
                                    reader, max(deadline, time.monotonic() + 0.5), process
                                )
                        except _ResultReadTimeout:
                            return _stop("stalled while sending its result")
                        except (OSError, EOFError, ValueError, struct.error) as e:
                            channel_error = e
                        break
            finally:
                try:
                    reader.close()
                except OSError:
                    pass

            # The child must now exit: within the remaining budget, with a
            # small floor for its own teardown (environment restore, temp-dir
            # shredding) when a result is already in hand. A lingering child
            # is terminated, but a validated result is NOT discarded for it.
            teardown_floor = 2.0 if raw is not None else 0.0
            # (also kills what the worker left running, while its pid is
            # still held by the unreaped worker; a worker that has not
            # exited by then is killed with its group - a result already in
            # hand is kept)
            _await_exit_and_kill_group(process, max(deadline - time.monotonic(), teardown_floor))
            process.join(timeout=max(deadline - time.monotonic(), teardown_floor))
            if process.is_alive():
                if raw is None:
                    return _stop(f"timed out after {max_execution_time}s")
                logger.warning(
                    f"Plugin {plugin.plugin_id} returned a result but kept running, terminating..."
                )
                process.terminate()
                process.join(timeout=1.0)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=5.0)

            # Check if process crashed or failed (a lingering child that was
            # terminated AFTER delivering a result keeps its result).
            if process.exitcode != 0 and raw is None:
                logger.error(
                    f"Plugin {plugin.plugin_id} process failed with exit code {process.exitcode}"
                )
                return PluginResult.error_result(
                    f"Plugin process crashed or failed (exit code: {process.exitcode})"
                )

            # Process completed normally (exitcode == 0): decode the result bytes.
            if channel_error is not None:
                logger.error(
                    f"Failed to read result from pipe for {plugin.plugin_id}: {channel_error}"
                )
                return PluginResult.error_result(
                    f"Plugin result channel error: {type(channel_error).__name__}"
                )
            if raw is None:
                logger.error(
                    f"Plugin {plugin.plugin_id} completed but returned no result (pipe empty)"
                )
                return PluginResult.error_result(
                    "Plugin completed but did not return a result (internal error)"
                )
            decoded, malformed = _decode_result_detailed(raw)
            if malformed:
                return decoded
            if not decoded.success:
                return PluginResult.error_result(f"Plugin error: {decoded.message}", decoded.data)
            return decoded

        except Exception as e:
            # Cleanup process if still running
            if process.is_alive():
                process.terminate()
                process.join(timeout=1.0)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=5.0)
            return PluginResult.error_result(f"Process execution error: {str(e)}")
        except BaseException:
            # Ctrl-C or an exit request while the worker runs: it must not
            # outlive this call (multiprocessing's own exit handling no
            # longer knows the worker - only this module reaps it).
            _kill_worker_group(process)
            try:
                if process.is_alive():
                    process.kill()
                process.join(timeout=5.0)
            except Exception:  # pragma: no cover - best effort on the way out
                pass
            raise

    def _cleanup_temp_directory(self, temp_dir: str):
        """Safely cleanup temporary directory."""
        import shutil

        if os.path.exists(temp_dir):
            # Overwrite the regular files before deletion. The directory was
            # the plugin's to write: a symbolic link in it must never make
            # this overwrite a file elsewhere (in threading mode this runs
            # in the host process) - O_NOFOLLOW, and regular files only.
            import stat as _stat

            for root, _dirs, files in os.walk(temp_dir):
                for file in files:
                    file_path = os.path.join(root, file)
                    fd = None
                    try:
                        fd = os.open(file_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
                        info = os.fstat(fd)
                        if _stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size:
                            remaining = info.st_size
                            while remaining > 0:
                                step = min(remaining, 1024 * 1024)
                                os.write(fd, os.urandom(step))
                                remaining -= step
                            os.fsync(fd)
                    except Exception:
                        pass  # Continue with deletion even if secure overwrite fails
                    finally:
                        if fd is not None:
                            try:
                                os.close(fd)
                            except OSError:
                                pass

            # rmtree does not follow symbolic links
            shutil.rmtree(temp_dir)
