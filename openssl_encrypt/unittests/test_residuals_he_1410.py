#!/usr/bin/env python3
"""gitlab#402 / gitlab#405: leftovers of the plugin worker confinement.

- The worker is not dumpable: no core file, and no other process of the user
  reads its memory or attaches to it. The filter keeps the plugin from
  switching that back.
- A worker without the file and the execute capability gets a list of the
  device-control requests the runtime itself needs instead of a list of
  refused ones.
"""

import errno
import itertools
import multiprocessing
import os
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules.plugin_system import os_sandbox
from openssl_encrypt.modules.plugin_system.plugin_base import (
    PluginCapability,
    PluginSecurityContext,
)
from openssl_encrypt.modules.plugin_system.plugin_sandbox import PluginSandbox
from openssl_encrypt.unittests import test_plugin_worker_confinement_303 as confinement_303
from openssl_encrypt.unittests._sandbox_containment_plugin_303 import FileCapabilityProbePlugin
from openssl_encrypt.unittests.test_plugin_worker_confinement_303 import _PRELUDE, ABI, _probe

needs_linux_filter = unittest.skipUnless(
    os_sandbox.seccomp_supported(), "no syscall filter on this system"
)
needs_landlock = unittest.skipUnless(ABI >= 1, "Landlock is not available on this system")

TCGETS = 0x5401
TIOCSTI = 0x5412
TIOCGWINSZ = 0x5413
FIONREAD = 0x541B
FIONBIO = 0x5421
FIONCLEX = 0x5450
FIOCLEX = 0x5451
TCGETS2 = 0x802C542A
FS_IOC_GETFLAGS = 0x80086601
SIOCGIFNAME = 0x8910
SIOCGIFINDEX = 0x8933
SIOCSIFFLAGS = 0x8914
PR_SET_DUMPABLE = 4


# /proc/self/environ of a process that is not dumpable belongs to root: an
# unprivileged process is refused, root (CI containers) reads it all the same.
# The flag itself is asserted through prctl(PR_GET_DUMPABLE) in both cases.
_NOT_DUMPABLE_READ = (
    ("denied", "done") if hasattr(os, "geteuid") and os.geteuid() == 0 else ("denied",)
)


class TestFilterProgram(unittest.TestCase):
    """Pure Python: the program is run in the interpreter of the 303 tests."""

    def _variants(self):
        allow = os_sandbox._SECCOMP_RET_ALLOW
        deny = os_sandbox._SECCOMP_RET_ERRNO | errno.EPERM
        for name, arch in os_sandbox._SECCOMP_ARCH.items():
            for network, files, execute, truncate in itertools.product((False, True), repeat=4):
                program = os_sandbox._syscall_filter(arch, network, 4242, files, execute, truncate)
                self.assertLess(len(program), 4096)
                for _code, jump_true, jump_false, _k in program:
                    self.assertTrue(0 <= jump_true < 256 and 0 <= jump_false < 256)

                def got(number, *args, _program=program, _audit=arch["audit"]):
                    return confinement_303.TestSyscallFilterProgram._run(
                        _program, _audit, number, args
                    )

                yield (name, network, files, execute, truncate), arch, got, allow, deny

    def test_setting_the_dumpable_flag_is_refused_for_every_plugin(self):
        for label, arch, got, allow, deny in self._variants():
            self.assertEqual(got(arch["prctl"], PR_SET_DUMPABLE, 1), deny, label)
            self.assertEqual(got(arch["prctl"], PR_SET_DUMPABLE, 0), deny, label)
            self.assertEqual(got(arch["prctl"], 3), allow, label)  # PR_GET_DUMPABLE
            self.assertEqual(got(arch["prctl"], 15), allow, label)  # PR_SET_NAME
            self.assertEqual(got(arch["prctl"], 38, 1), allow, label)  # PR_SET_NO_NEW_PRIVS

    def test_parent_death_signal_and_subreaper_are_the_hosts_to_set(self):
        """The worker dies with the host (SIGKILL, armed before the filter):
        a plugin can neither disarm nor weaken that, nor collect orphans."""
        for label, arch, got, allow, deny in self._variants():
            self.assertEqual(got(arch["prctl"], 1, 0), deny, label)  # disarm
            self.assertEqual(got(arch["prctl"], 1, 15), deny, label)  # SIGTERM instead
            self.assertEqual(got(arch["prctl"], 1, 9), allow, label)  # what it is already
            self.assertEqual(got(arch["prctl"], 2), allow, label)  # PR_GET_PDEATHSIG
            self.assertEqual(got(arch["prctl"], 36, 1), deny, label)  # PR_SET_CHILD_SUBREAPER
            self.assertEqual(got(arch["prctl"], 36, 0), deny, label)
            self.assertEqual(got(arch["prctl"], 37), allow, label)  # PR_GET_CHILD_SUBREAPER

    def test_prctl_numbers(self):
        self.assertEqual(os_sandbox._SECCOMP_ARCH["x86_64"]["prctl"], 157)
        self.assertEqual(os_sandbox._SECCOMP_ARCH["aarch64"]["prctl"], 167)

    def test_plain_worker_gets_the_runtime_requests_only(self):
        for label, arch, got, allow, deny in self._variants():
            _name, network, files, execute, _truncate = label
            listed = not files and not execute
            for request in (TCGETS, TCGETS2, TIOCGWINSZ, FIONREAD, FIONBIO, FIONCLEX, FIOCLEX):
                self.assertEqual(got(arch["ioctl"], 3, request), allow, (label, hex(request)))
            for request in (TIOCSTI, FS_IOC_GETFLAGS, 0x1234, 0, SIOCSIFFLAGS):
                self.assertEqual(
                    got(arch["ioctl"], 3, request), deny if listed else allow, (label, hex(request))
                )
            for request in (SIOCGIFNAME, SIOCGIFINDEX):
                self.assertEqual(
                    got(arch["ioctl"], 3, request),
                    deny if (listed and not network) else allow,
                    (label, hex(request)),
                )
            # what was refused before stays refused, whatever the variant
            for request in (0x8901, 0x8902, 0x40806685, 0x40087602, 0x40086604):
                self.assertEqual(got(arch["ioctl"], 3, request), deny, (label, hex(request)))
            for request in (0x40086602, 0x401C5820):
                self.assertEqual(
                    got(arch["ioctl"], 3, request), allow if files else deny, (label, hex(request))
                )

    def test_the_list_holds_no_request_that_is_refused_for_every_plugin(self):
        refused = set(os_sandbox._IOCTLS_REFUSED_FOR_EVERY_PLUGIN) | {0x8901, 0x8902}
        listed = set(os_sandbox._IOCTLS_OF_THE_RUNTIME) | set(os_sandbox._IOCTLS_OF_THE_RESOLVER)
        self.assertFalse(refused & listed)
        self.assertNotIn(TIOCSTI, listed)


@needs_linux_filter
class TestInAConfinedInterpreter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scratch = os.path.join(self.tmp.name, "scratch")
        os.mkdir(self.scratch)

    @needs_landlock
    def test_confined_process_is_not_dumpable_and_cannot_switch_back(self):
        report = _probe(_PRELUDE + """
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
def dumpable():
    return libc.prctl(3, 0, 0, 0, 0)
before = dumpable()
outcome = os_sandbox.confine_worker(
    allow_all_files=True, allow_network=True, allow_execute=True, confirm_current_process=True
)
again = libc.prctl(4, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0))
print(json.dumps({
    "before": before,
    "after": dumpable(),
    "switch_back": [again, ctypes.get_errno()],
    "threads": os_sandbox.thread_count(),
    "own_descriptors": attempt(lambda: os.listdir("/proc/self/fd")),
    "own_environment": attempt(lambda: open("/proc/self/environ", "rb").close()),
    "late_import": attempt(lambda: __import__("colorsys")),
    "disarm": [libc.prctl(1, ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)), ctypes.get_errno()],
    "subreaper": [libc.prctl(36, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)), ctypes.get_errno()],
    "rearm": libc.prctl(1, ctypes.c_ulong(9), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)),
}))
""")
        self.assertEqual(report["disarm"], [-1, errno.EPERM])
        self.assertEqual(report["subreaper"], [-1, errno.EPERM])
        self.assertEqual(report["rearm"], 0)
        self.assertEqual(report["before"], 1)
        self.assertEqual(report["after"], 0)
        self.assertEqual(report["switch_back"], [-1, errno.EPERM])
        self.assertEqual(report["threads"], 1)
        self.assertEqual(report["own_descriptors"], "done")
        self.assertIn(report["own_environment"], _NOT_DUMPABLE_READ)
        self.assertEqual(report["late_import"], "done")

    def test_set_dumpable_switches_the_flag_of_this_process(self):
        report = _probe(_PRELUDE + """
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
states = [libc.prctl(3, 0, 0, 0, 0)]
os_sandbox.set_dumpable(False)
states.append(libc.prctl(3, 0, 0, 0, 0))
os_sandbox.set_dumpable(True)
states.append(libc.prctl(3, 0, 0, 0, 0))
print(json.dumps(states))
""")
        self.assertEqual(report, [1, 0, 1])

    def test_worker_entry_point_clears_the_flag_before_it_reads_the_document(self):
        """Order in the worker: not dumpable first, then detach, then the
        document (which holds the plugin's context) is parsed."""
        import inspect

        from openssl_encrypt.modules.plugin_system import plugin_sandbox

        source = inspect.getsource(plugin_sandbox._confined_worker_main)
        first = source.index("os_sandbox.set_dumpable(False)")
        self.assertLess(source.index("parent_process() is None"), first)
        self.assertLess(first, source.index("detach_from_session("))
        self.assertLess(first, source.index("json.loads("))
        # with the confinement switched off the worker can be inspected again
        self.assertLess(source.index("json.loads("), source.index("os_sandbox.set_dumpable(True)"))

    def test_mode_off_leaves_the_process_dumpable(self):
        report = _probe(
            _PRELUDE + """
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
os_sandbox.confine_worker(
    allow_all_files=False, allow_network=False, allow_execute=False, confirm_current_process=True
)
print(json.dumps({"after": libc.prctl(3, 0, 0, 0, 0)}))
""",
            env={os_sandbox.ENV_MODE: "off"},
        )
        self.assertEqual(report, {"after": 1})

    def test_without_landlock_the_process_is_not_dumpable_either(self):
        report = _probe(_PRELUDE + """
import ctypes
from unittest import mock
libc = ctypes.CDLL(None, use_errno=True)
with mock.patch.object(os_sandbox, "landlock_abi", return_value=0):
    outcome = os_sandbox.confine_worker(
        allow_all_files=False, allow_network=False, allow_execute=False,
        confirm_current_process=True,
    )
print(json.dumps({"applied": outcome["applied"], "after": libc.prctl(3, 0, 0, 0, 0)}))
""")
        self.assertEqual(report, {"applied": False, "after": 0})

    @needs_landlock
    def test_plain_worker_keeps_what_the_runtime_needs(self):
        report = _probe(_PRELUDE + f"""
import fcntl, struct
os_sandbox.confine_worker(
    allow_all_files=False, allow_network=False, allow_execute=False,
    write_paths=[{self.scratch!r}], confirm_current_process=True,
)
path = {self.scratch!r} + "/data.bin"
def text_file():
    with open(path, "w") as handle:
        handle.write("x")
    with open(path) as handle:
        return handle.read()
fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
read_end, write_end = os.pipe()
os.write(write_end, b"abc")
def waiting():
    assert struct.unpack("i", fcntl.ioctl(read_end, 0x541B, b"\\0" * 4))[0] == 3
def inheritable():
    os.set_inheritable(fd, True)
    assert os.get_inheritable(fd)
    os.set_inheritable(fd, False)
def blocking():
    os.set_blocking(read_end, False)
    assert not os.get_blocking(read_end)
buffer = bytearray(64)
print(json.dumps({{
    "text_file": attempt(text_file),
    "isatty": os.isatty(fd),
    "inheritable": attempt(inheritable),
    "blocking": attempt(blocking),
    "waiting": attempt(waiting),
    "window": attempt(lambda: os.get_terminal_size(fd)),
    "flags": attempt(lambda: fcntl.ioctl(fd, 0x80086601, buffer)),
    "inject": attempt(lambda: fcntl.ioctl(fd, 0x5412, b"x")),
    "unknown": attempt(lambda: fcntl.ioctl(fd, 0x1234, buffer)),
}}))
""")
        self.assertEqual(report["text_file"], "done")
        self.assertIs(report["isatty"], False)
        self.assertEqual(report["inheritable"], "done")
        self.assertEqual(report["blocking"], "done")
        self.assertEqual(report["waiting"], "done")
        # a listed request reaches the kernel: "not a terminal", not "refused"
        self.assertEqual(report["window"], "error:OSError")
        for name in ("flags", "inject", "unknown"):
            self.assertEqual(report[name], "denied", name)

    @needs_landlock
    def test_file_capability_keeps_the_list_of_refused_requests(self):
        report = _probe(_PRELUDE + f"""
import fcntl
os_sandbox.confine_worker(
    allow_all_files=True, allow_network=False, allow_execute=False, confirm_current_process=True
)
fd = os.open({self.scratch!r} + "/data.bin", os.O_CREAT | os.O_RDWR, 0o600)
buffer = bytearray(64)
print(json.dumps({{"unknown": attempt(lambda: fcntl.ioctl(fd, 0x1234, buffer))}}))
""")
        # the kernel answers (ENOTTY), the filter does not
        self.assertEqual(report, {"unknown": "error:OSError"})


@needs_landlock
@needs_linux_filter
class TestInARealWorker(unittest.TestCase):
    """Through PluginSandbox and a spawned child, as the 303 tests do."""

    def setUp(self):
        try:
            multiprocessing.get_context("spawn")
        except ValueError:
            self.skipTest("spawn start method unavailable")
        self.sandbox = PluginSandbox()

    def _run(self, **targets):
        plugin = FileCapabilityProbePlugin()
        context = PluginSecurityContext(
            plugin_id=plugin.plugin_id, capabilities={PluginCapability.READ_FILES}
        )
        context.config = dict(targets)
        result = self.sandbox._execute_in_process(plugin, context, 120, 256)
        self.assertTrue(result.success, result.message)
        return result.data

    def test_worker_is_not_dumpable(self):
        """A file owned by the process that only a dumpable one may open:
        the plugin holds the file capability, so only the flag refuses it."""
        report = self._run(read_target="/proc/self/environ")
        self.assertIn(report["read"], _NOT_DUMPABLE_READ)
        self.assertEqual(report["scratch"], "done")
        self.assertEqual(report["late_import"], "done")

    def test_with_the_confinement_off_the_worker_stays_dumpable(self):
        with mock.patch.dict(os.environ, {os_sandbox.ENV_MODE: "off"}):
            report = self._run(read_target="/proc/self/environ")
        self.assertEqual(report["read"], "done")


if __name__ == "__main__":
    unittest.main()
