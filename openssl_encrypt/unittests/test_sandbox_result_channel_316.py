#!/usr/bin/env python3
"""
gitlab#316 (GHSA-m33q-5hq7-4w55): the sandbox's child->parent result channel
must never unpickle anything the child produced.

``PluginSandbox._execute_in_process`` read the worker's result with
``multiprocessing.Queue.get()``, which unpickles whatever bytes the child
put on the pipe. A plugin whose source passes the AST scan runs inside that
child, controls the object it returns (or the raw bytes it writes to the
queue's pipe) and therefore gets arbitrary code execution in the HOST process
via ``__reduce__`` -- defeating the whole point of process isolation.

The channel is now a one-way pipe carrying a size-capped JSON document that
the parent validates against a fixed schema; ``bytes`` travel base64-tagged.
"""

import json
import multiprocessing
import os
import pickle
import unittest

from openssl_encrypt.modules.plugin_system import plugin_sandbox
from openssl_encrypt.modules.plugin_system.plugin_base import (
    PluginResult,
    PluginSecurityContext,
)
from openssl_encrypt.modules.plugin_system.plugin_sandbox import (
    MAX_RESULT_BYTES,
    PluginSandbox,
    _decode_result,
    _encode_result,
)
from openssl_encrypt.unittests._sandbox_roundtrip_plugin_316 import (
    ExitsAfterResultPlugin,
    LargeResultPlugin,
    RaisingPlugin,
    RoundTripPlugin,
)

CALLED = []


def _marker():  # a side effect that an unpickled __reduce__ payload would trigger
    CALLED.append("unpickled")
    return "boom"


class _Evil:
    def __reduce__(self):
        return (_marker, ())


_RoundTripPlugin = RoundTripPlugin  # defined in a clean module the sandbox AST scan accepts


def _ctx():
    return PluginSecurityContext(plugin_id="roundtrip_316", capabilities=set())


class TestEncodeDecode(unittest.TestCase):
    def test_round_trip_preserves_json_types_and_bytes(self):
        res = _RoundTripPlugin().execute(None)
        raw = _encode_result("success", res)
        self.assertIsInstance(raw, bytes)
        back = _decode_result(raw)
        self.assertIsInstance(back, PluginResult)
        self.assertTrue(back.success)
        self.assertEqual(back.message, "done")
        self.assertEqual(back.data["count"], 3)
        self.assertEqual(back.data["ratio"], 0.5)
        self.assertIs(back.data["ok"], True)
        self.assertIsNone(back.data["none"])
        self.assertEqual(back.data["items"], [1, "two", [3.0]])
        self.assertEqual(back.data["nested"]["blob"], b"\x00\x01\xff")
        self.assertEqual(back.data["nested"]["deep"], {"k": "v"})

    def test_error_status_round_trip(self):
        back = _decode_result(_encode_result("error", "plugin exploded"))
        self.assertFalse(back.success)
        self.assertIn("plugin exploded", back.message)

    def test_pickle_payload_is_never_unpickled(self):
        CALLED.clear()
        back = _decode_result(pickle.dumps(_Evil()))
        self.assertEqual(CALLED, [], "parent unpickled a child-controlled payload")
        self.assertIsInstance(back, PluginResult)
        self.assertFalse(back.success)

    def test_garbage_and_schema_violations_fail_closed(self):
        bad_payloads = [
            b"",
            b"\x80\x04\x95",
            b"not json",
            json.dumps([1, 2, 3]).encode(),
            json.dumps({"status": "success"}).encode(),  # missing fields
            json.dumps({"status": "root", "message": "x", "data": {}}).encode(),
            json.dumps({"status": "success", "message": 5, "data": {}}).encode(),
            json.dumps({"status": "success", "message": "m", "data": []}).encode(),
            json.dumps(
                {"status": "success", "message": "m", "data": {"k": {"__bytes__": 1}}}
            ).encode(),
            json.dumps(
                {"status": "success", "message": "m", "data": {"k": {"__bytes__": "!!notb64!!"}}}
            ).encode(),
            json.dumps(
                {"status": "success", "message": "m", "data": {"k": {"__evil__": "x"}}}
            ).encode(),
            # top-level bytes tag: data would decode to bytes, not an object
            json.dumps(
                {"status": "success", "message": "m", "data": {"__bytes__": "AAAA"}}
            ).encode(),
            # NaN / Infinity are not JSON and never enter result data
            b'{"status": "success", "message": "m", "data": {"x": NaN}}',
            b'{"status": "success", "message": "m", "data": {"x": Infinity}}',
            # 1e999 overflows to inf through parse_float, not parse_constant
            b'{"status": "success", "message": "m", "data": {"x": 1e999}}',
        ]
        for raw in bad_payloads:
            with self.subTest(raw=raw[:40]):
                back = _decode_result(raw)
                self.assertIsInstance(back, PluginResult)
                self.assertFalse(back.success)

    def test_depth_and_size_limits(self):
        deep = {"status": "success", "message": "m", "data": {}}
        cur = deep["data"]
        for i in range(64):
            cur["n"] = {}
            cur = cur["n"]
        self.assertFalse(_decode_result(json.dumps(deep).encode()).success)
        huge = json.dumps(
            {"status": "success", "message": "m", "data": {"x": "A" * (MAX_RESULT_BYTES + 10)}}
        ).encode()
        self.assertFalse(_decode_result(huge).success)

    def test_encoder_refuses_unserialisable_data(self):
        res = PluginResult.success_result("m", data={"obj": object()})
        raw = _encode_result("success", res)
        back = _decode_result(raw)
        self.assertFalse(back.success, "non-JSON data must become an error, not a pickle")

    def test_message_is_sanitised_for_the_terminal(self):
        raw = json.dumps(
            {"status": "error", "message": "bad \u001b[2J\u001b[31mred\r\n\udcff end", "data": {}}
        ).encode()
        back = _decode_result(raw)
        self.assertNotIn("\x1b", back.message)
        self.assertNotIn("\r", back.message)
        self.assertNotIn("\udcff", back.message)
        self.assertIn("bad", back.message)
        self.assertIn("end", back.message)

    def test_malformed_flag_is_out_of_band(self):
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _decode_result_detailed

        _, malformed = _decode_result_detailed(b"not json")
        self.assertTrue(malformed)
        spoof = json.dumps(
            {
                "status": "error",
                "message": "Plugin returned a malformed result document",
                "data": {},
            }
        ).encode()
        res, malformed = _decode_result_detailed(spoof)
        self.assertFalse(malformed, "a child cannot claim the malformed branch by message text")
        self.assertFalse(res.success)

    def test_sensitive_keys_are_still_filtered(self):
        raw = json.dumps(
            {"status": "success", "message": "m", "data": {"password": "p", "count": 1}}
        ).encode()
        back = _decode_result(raw)
        self.assertNotIn("password", back.data)
        self.assertEqual(back.data["count"], 1)


class TestResultSinkAndFraming(unittest.TestCase):
    def test_multiprocessing_queue_is_refused_as_sink(self):
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _send_result

        q = multiprocessing.get_context("spawn").Queue()
        try:
            with self.assertRaises(TypeError):
                _send_result(q, "error", "x")
        finally:
            q.close()

    def test_every_pickling_sink_is_refused_and_only_the_allowlist_passes(self):
        import queue

        from openssl_encrypt.modules.plugin_system.plugin_sandbox import (
            _CONNECTION_TYPES,
            _send_result,
        )

        ctx = multiprocessing.get_context("spawn")
        sinks = [ctx.Queue(), ctx.JoinableQueue(), ctx.SimpleQueue()]
        try:
            for sink in sinks:
                with self.subTest(sink=type(sink).__name__):
                    with self.assertRaises(TypeError):
                        _send_result(sink, "error", "x")

            class _Duck:
                def send_bytes(self, b):
                    raise AssertionError("duck-typed sink must not be used")

                def put(self, item):
                    raise AssertionError("duck-typed sink must not be used")

            with self.assertRaises(TypeError):
                _send_result(_Duck(), "error", "x")
            q = queue.Queue()
            _send_result(q, "error", "x")
            self.assertEqual(q.get_nowait(), ("error", "x"))

            class _SubQueue(queue.Queue):
                pass

            with self.assertRaises(TypeError):
                _send_result(_SubQueue(), "error", "x")  # type identity, not isinstance
            with self.assertRaises(TypeError):
                _send_result(queue.SimpleQueue(), "error", "x")
            self.assertIn(multiprocessing.connection.Connection, _CONNECTION_TYPES)
            if hasattr(multiprocessing.connection, "PipeConnection"):
                self.assertIn(multiprocessing.connection.PipeConnection, _CONNECTION_TYPES)
        finally:
            for sink in sinks:
                try:
                    sink.close()
                except Exception:
                    pass

    def test_watchdog_requires_a_process(self):
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _recv_frame_watchdog

        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        try:
            with self.assertRaises(ValueError):
                _recv_frame_watchdog(reader, 1e12, None)
        finally:
            writer.close()
            reader.close()

    def test_reserved_key_fails_at_encode_time_not_as_malformed(self):
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _decode_result_detailed

        res = PluginResult.success_result("m", data={"__version__": 1})
        back, malformed = _decode_result_detailed(_encode_result("success", res))
        self.assertFalse(malformed)
        self.assertFalse(back.success)
        self.assertIn("non-serialisable", back.message)

    @unittest.skipIf(os.name == "nt", "raw os.write on a Windows pipe handle is invalid")
    def test_partial_frame_cannot_hang_the_reader(self):
        """A header claiming a large message followed by silence (writer kept
        open) must raise at the deadline instead of blocking (reviewer N1)."""
        import time

        from openssl_encrypt.modules.plugin_system.plugin_sandbox import (
            _recv_frame_with_deadline,
            _ResultReadTimeout,
        )

        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        try:
            import os as _os
            import struct as _struct

            _os.write(writer.fileno(), _struct.pack("!i", 1 << 20) + b"abc")
            start = time.monotonic()
            with self.assertRaises(_ResultReadTimeout):
                _recv_frame_with_deadline(reader, time.monotonic() + 0.6)
            self.assertLess(time.monotonic() - start, 5.0)
        finally:
            writer.close()
            reader.close()

    @unittest.skipIf(os.name == "nt", "raw os.write on a Windows pipe handle is invalid")
    def test_oversized_frame_header_is_rejected_before_reading_the_body(self):
        import time

        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _recv_frame_with_deadline

        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        try:
            import os as _os
            import struct as _struct

            _os.write(writer.fileno(), _struct.pack("!i", MAX_RESULT_BYTES + 1))
            with self.assertRaises(OSError):
                _recv_frame_with_deadline(reader, time.monotonic() + 2.0)
        finally:
            writer.close()
            reader.close()

    @unittest.skipIf(os.name == "nt", "raw os.write on a Windows pipe handle is invalid")
    def test_watchdog_fallback_times_out_a_stalled_frame(self):
        """The Windows path (no select on pipe handles): the deadline timer
        kills the child; the write end closing makes the read raise, which is
        reported as a timeout. Simulated here with a fake process whose kill()
        closes the writer."""
        import time

        from openssl_encrypt.modules.plugin_system.plugin_sandbox import (
            _recv_frame_watchdog,
            _ResultReadTimeout,
        )

        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)

        class _FakeProcess:
            def kill(self):
                writer.close()

        try:
            import os as _os
            import struct as _struct

            _os.write(writer.fileno(), _struct.pack("!i", 1 << 20) + b"abc")
            start = time.monotonic()
            with self.assertRaises(_ResultReadTimeout):
                _recv_frame_watchdog(reader, time.monotonic() + 0.6, _FakeProcess())
            self.assertLess(time.monotonic() - start, 5.0)
        finally:
            try:
                writer.close()
            except OSError:
                pass
            reader.close()

    def test_frame_round_trip_through_connection(self):
        import time

        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _recv_frame_with_deadline

        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        try:
            payload = _encode_result("success", PluginResult.success_result("ok", {"a": 1}))
            writer.send_bytes(payload)
            self.assertEqual(_recv_frame_with_deadline(reader, time.monotonic() + 2.0), payload)
        finally:
            writer.close()
            reader.close()


class TestParentNeverUnpickles(unittest.TestCase):
    def test_source_uses_byte_pipe_not_queue(self):
        src = open(plugin_sandbox.__file__, encoding="utf-8").read()
        body = src[src.index("def _execute_in_process") :]
        body = body[: body.index("def _cleanup_temp_directory")]
        self.assertNotIn("ctx.Queue()", body)
        self.assertNotIn("result_queue.get(", body)
        self.assertNotIn(".recv()", body)
        self.assertNotIn("recv_bytes(", body, "reads go through the deadline-bounded frame reader")
        self.assertIn("_recv_frame_with_deadline(", body)

    def test_no_queue_result_path_anywhere_in_module(self):
        """gitlab#317: the exported IsolatedPluginExecutor (restricted-builtins
        exec plus its own Queue.get()) is gone, so no second unpickling channel
        survives in the module."""
        src = open(plugin_sandbox.__file__, encoding="utf-8").read()
        self.assertNotIn("IsolatedPluginExecutor", src)
        self.assertNotIn("ctx.Queue()", src, "no multiprocessing Queue is created any more")
        self.assertNotIn("result_queue.get(", src)
        self.assertNotIn(".recv()", src)
        from openssl_encrypt.modules import plugin_system

        self.assertFalse(hasattr(plugin_system, "IsolatedPluginExecutor"))


class TestEndToEndSpawn(unittest.TestCase):
    def setUp(self):
        try:
            multiprocessing.get_context("spawn")
        except ValueError:
            self.skipTest("spawn start method unavailable")
        self.sandbox = PluginSandbox()

    def test_result_round_trips_through_a_real_child_process(self):
        result = self.sandbox._execute_in_process(_RoundTripPlugin(), _ctx(), 60, 256)
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["count"], 3)
        self.assertEqual(result.data["nested"]["blob"], b"\x00\x01\xff")
        self.assertEqual(result.data["items"], [1, "two", [3.0]])

    def test_raising_plugin_yields_an_error_result_not_a_crash(self):
        """The worker's outer handler must send through the pipe (reviewer F1):
        a `.put` on a Connection raised AttributeError in the child, which the
        parent then reported as an opaque exit-code-1 crash."""
        ctx = PluginSecurityContext(plugin_id="raising_316", capabilities=set())
        result = self.sandbox._execute_in_process(RaisingPlugin(), ctx, 60, 256)
        self.assertFalse(result.success)
        self.assertIn("deliberate failure", result.message)
        self.assertNotIn("exit code", result.message)
        self.assertNotIn("\x1b", result.message, "child text reaches the host sanitised")

    def test_result_is_kept_when_the_child_exits_non_zero_afterwards(self):
        """Reviewer N2: the exit code carries no trust the schema validation
        does not already provide; a child reaped after sending keeps its result."""
        ctx = PluginSecurityContext(plugin_id="exits_after_316", capabilities=set())
        result = self.sandbox._execute_in_process(ExitsAfterResultPlugin(), ctx, 60, 256)
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["n"], 7)

    def test_large_result_is_drained_not_misreported_as_timeout(self):
        """~400 KB of base64 is far above the 64 KiB pipe buffer (reviewer F2)."""
        ctx = PluginSecurityContext(plugin_id="large_316", capabilities=set())
        result = self.sandbox._execute_in_process(LargeResultPlugin(), ctx, 60, 256)
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["blob"], bytes(range(256)) * 1200)


if __name__ == "__main__":
    unittest.main()
