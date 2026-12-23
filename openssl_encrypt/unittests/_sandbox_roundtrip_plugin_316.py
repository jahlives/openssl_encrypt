#!/usr/bin/env python3
"""Clean helper module for test_sandbox_result_channel_316: the plugin that is
spawned into a real sandbox child. It lives apart from the test module because
the sandbox's AST scan (correctly) refuses a plugin whose module imports pickle
or multiprocessing -- which the test module does for its own assertions."""

import os as _os
import threading as _threading

from openssl_encrypt.modules.plugin_system.plugin_base import (
    BasePlugin,
    PluginResult,
    PluginType,
)


class RoundTripPlugin(BasePlugin):
    """Returns a mixed-type payload so every wire type is exercised."""

    def __init__(self):
        super().__init__(plugin_id="roundtrip_316", name="RoundTrip", version="1.0")

    def get_plugin_type(self):
        return PluginType.POST_PROCESSOR

    def get_required_capabilities(self):
        return set()

    def get_description(self):
        return "returns a mixed-type payload"

    def execute(self, context):
        return PluginResult.success_result(
            "done",
            data={
                "count": 3,
                "ratio": 0.5,
                "ok": True,
                "none": None,
                "name": "xé",
                "items": [1, "two", [3.0]],
                "nested": {"blob": b"\x00\x01\xff", "deep": {"k": "v"}},
            },
        )


class RaisingPlugin(BasePlugin):
    """Raises from execute(): the worker's outer error path must deliver a
    proper error result through the pipe (not crash the child)."""

    def __init__(self):
        super().__init__(plugin_id="raising_316", name="Raising", version="1.0")

    def get_plugin_type(self):
        return PluginType.POST_PROCESSOR

    def get_required_capabilities(self):
        return set()

    def get_description(self):
        return "raises"

    def execute(self, context):
        raise RuntimeError("deliberate failure \x1b[31mred\x1b[0m")


class LargeResultPlugin(BasePlugin):
    """Returns a result far above the pipe buffer: the parent must drain the
    pipe while the child runs instead of joining first."""

    def __init__(self):
        super().__init__(plugin_id="large_316", name="Large", version="1.0")

    def get_plugin_type(self):
        return PluginType.POST_PROCESSOR

    def get_required_capabilities(self):
        return set()

    def get_description(self):
        return "large payload"

    def execute(self, context):
        return PluginResult.success_result("big", data={"blob": bytes(range(256)) * 1200})


class ExitsAfterResultPlugin(BasePlugin):
    """Returns a result and then makes the child exit non-zero shortly after:
    the parent must keep the validated result (exit code carries no trust)."""

    def __init__(self):
        super().__init__(plugin_id="exits_after_316", name="ExitsAfter", version="1.0")

    def get_plugin_type(self):
        return PluginType.POST_PROCESSOR

    def get_required_capabilities(self):
        return set()

    def get_description(self):
        return "exits non-zero after returning"

    def execute(self, context):
        # Imports live at module level: the child's runtime import guard
        # refuses new imports once the restricted environment is active.
        _threading.Timer(0.3, lambda: _os._exit(3)).start()
        return PluginResult.success_result("sent", data={"n": 7})
