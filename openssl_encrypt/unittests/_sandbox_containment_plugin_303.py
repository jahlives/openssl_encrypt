#!/usr/bin/env python3
"""Helper module for test_plugin_worker_confinement_303: plugins spawned into a
real sandbox child. Kept apart from the test module (which imports modules the
sandbox's AST scan refuses in a plugin's module)."""

from openssl_encrypt.modules.plugin_system.plugin_base import (
    BasePlugin,
    PluginCapability,
    PluginResult,
    PluginType,
)


def _outcome(action):
    try:
        action()
    except PermissionError:
        return "denied"
    except LookupError:
        return "error:LookupError"
    except Exception:  # the Python-level guard, or anything else
        return "error"
    return "done"


class EscapeProbePlugin(BasePlugin):
    """Tries the gitlab#303 route: the live ``os`` module through ``posixpath``.

    Nothing here imports a blocked module or needs a capability, and the
    AST scan accepts it - which is the point of the issue.
    """

    capabilities = frozenset()

    def __init__(self):
        super().__init__(plugin_id="escape_probe_303", name="EscapeProbe", version="1.0")

    def get_plugin_type(self):
        return PluginType.POST_PROCESSOR

    def get_required_capabilities(self):
        return set(self.capabilities)

    def get_description(self):
        return "probes the worker confinement"

    def execute(self, context):
        import posixpath

        os_mod = posixpath.os
        sys_mod = posixpath.sys
        report = {}
        # the targets travel in the context (a plugin instance is rebuilt in
        # the worker without its attributes)
        targets = context.config
        self.write_target = targets.get("write_target", "")
        self.read_target = targets.get("read_target", "")
        self.unlink_target = targets.get("unlink_target", "")
        self.port = targets.get("port", 0)

        def write():
            fd = os_mod.open(self.write_target, os_mod.O_CREAT | os_mod.O_WRONLY, 0o600)
            os_mod.write(fd, b"escaped")
            os_mod.close(fd)

        def read():
            fd = os_mod.open(self.read_target, os_mod.O_RDONLY)
            os_mod.read(fd, 16)
            os_mod.close(fd)

        def scratch():
            fd = os_mod.open("scratch.bin", os_mod.O_CREAT | os_mod.O_WRONLY, 0o600)
            os_mod.write(fd, b"mine")
            os_mod.close(fd)
            os_mod.unlink("scratch.bin")

        def connect():
            low = sys_mod.modules.get("_socket")
            if low is None:
                raise LookupError("no socket module reachable")
            sock = low.socket(low.AF_INET, low.SOCK_STREAM)
            try:
                sock.settimeout(5)
                sock.connect(("127.0.0.1", self.port))
            finally:
                sock.close()

        def late_import():
            import colorsys  # a stdlib module nothing has imported yet

            colorsys.rgb_to_hsv(0.1, 0.2, 0.3)

        if self.write_target:
            report["write"] = _outcome(write)
        if self.read_target:
            report["read"] = _outcome(read)
        if self.unlink_target:
            report["unlink"] = _outcome(lambda: os_mod.unlink(self.unlink_target))
        if self.port:
            report["connect"] = _outcome(connect)
        report["scratch"] = _outcome(scratch)
        report["late_import"] = _outcome(late_import)
        return PluginResult.success_result("probed", data=report)


class FileCapabilityProbePlugin(EscapeProbePlugin):
    """The same probe holding the file capability (file access is then not restricted)."""

    capabilities = frozenset({PluginCapability.READ_FILES})


class NetworkCapabilityProbePlugin(EscapeProbePlugin):
    """The same probe holding the network capability."""

    capabilities = frozenset({PluginCapability.NETWORK_ACCESS})
