#!/usr/bin/env python3
"""gitlab#303: the plugin worker is confined by the kernel, not by deny-lists.

A zero-capability plugin reached the live ``os`` module through
``posixpath.os`` and wrote an arbitrary file: every guard of the sandbox lived
in the interpreter that runs the plugin. On Linux with Landlock the spawned
worker now gives up file, exec and TCP access it holds no capability for
before plugin code runs. These tests run the documented escape in a real
worker and probe ``os_sandbox`` in throw-away interpreters.
"""

import json
import multiprocessing
import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from openssl_encrypt.modules.plugin_system import os_sandbox
from openssl_encrypt.modules.plugin_system.plugin_base import (
    PluginCapability,
    PluginSecurityContext,
)
from openssl_encrypt.modules.plugin_system.plugin_sandbox import (
    _SINGLE_THREAD_ENVIRONMENT,
    PluginSandbox,
    _plugin_worker,
)
from openssl_encrypt.unittests._sandbox_containment_plugin_303 import (
    EscapeProbePlugin,
    FileCapabilityProbePlugin,
    NetworkCapabilityProbePlugin,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ABI = os_sandbox.landlock_abi()
needs_landlock = unittest.skipUnless(ABI >= 1, "Landlock is not available on this system")


def _probe(script: str, env=None) -> dict:
    """Run ``script`` in a fresh interpreter; it prints one JSON document."""
    # as the host starts a worker: the numeric libraries (which importing the
    # package may pull in) get no thread pool
    full_env = dict(os.environ, PYTHONPATH=REPO_ROOT)
    full_env.update({name: "1" for name in _SINGLE_THREAD_ENVIRONMENT})
    full_env.pop(os_sandbox.ENV_MODE, None)
    full_env.update(env or {})
    proc = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(script)],
        capture_output=True,
        text=True,
        env=full_env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


_PRELUDE = """
import json, os, sys
from openssl_encrypt.modules.plugin_system import os_sandbox
def attempt(action):
    try:
        action()
    except PermissionError:
        return "denied"
    except Exception as error:
        return "error:" + type(error).__name__
    return "done"
"""


@needs_landlock
class TestConfineWorker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scratch = os.path.join(self.tmp.name, "scratch")
        self.outside = os.path.join(self.tmp.name, "outside")
        os.mkdir(self.scratch)
        os.mkdir(self.outside)
        self.victim = os.path.join(self.outside, "victim.txt")
        with open(self.victim, "w") as handle:
            handle.write("keep me")

    def test_no_capability_means_no_file_access_outside_the_granted_paths(self):
        report = _probe(_PRELUDE + f"""
outcome = os_sandbox.confine_worker(
    allow_all_files=False, allow_network=False, allow_execute=False,
    write_paths=[{self.scratch!r}], confirm_current_process=True,
)
report = {{"applied": outcome["applied"]}}
report["write_outside"] = attempt(lambda: open({self.outside!r} + "/new.txt", "w").close())
report["read_outside"] = attempt(lambda: open({self.victim!r}).read())
report["unlink_outside"] = attempt(lambda: os.unlink({self.victim!r}))
report["listdir_outside"] = attempt(lambda: os.listdir({self.outside!r}))
report["write_scratch"] = attempt(lambda: open({self.scratch!r} + "/mine.txt", "w").close())
report["home"] = attempt(lambda: os.listdir(os.path.expanduser("~")))
def late():
    import colorsys
report["late_import"] = attempt(late)
report["exec"] = attempt(lambda: os.execv("/bin/true", ["true"]))
print(json.dumps(report))
""")
        self.assertTrue(report["applied"])
        for name in ("write_outside", "read_outside", "unlink_outside", "listdir_outside", "exec"):
            self.assertEqual(report[name], "denied", name)
        self.assertEqual(report["write_scratch"], "done")
        self.assertEqual(report["late_import"], "done")
        if os.path.realpath(os.path.expanduser("~")) not in os_sandbox.runtime_read_paths():
            self.assertEqual(report["home"], "denied")
        self.assertTrue(os.path.exists(self.victim))
        self.assertFalse(os.path.exists(os.path.join(self.outside, "new.txt")))

    def test_file_capability_lifts_the_file_rules_but_not_exec(self):
        report = _probe(_PRELUDE + f"""
outcome = os_sandbox.confine_worker(
    allow_all_files=True, allow_network=False, allow_execute=False, confirm_current_process=True
)
report = {{"applied": outcome["applied"]}}
report["write_outside"] = attempt(lambda: open({self.outside!r} + "/new.txt", "w").close())
report["exec"] = attempt(lambda: os.execv("/bin/true", ["true"]))
print(json.dumps(report))
""")
        self.assertTrue(report["applied"])
        self.assertEqual(report["write_outside"], "done")
        self.assertEqual(report["exec"], "denied")

    def test_execute_capability_allows_system_programs(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import os\n"
                "from openssl_encrypt.modules.plugin_system import os_sandbox\n"
                "os_sandbox.confine_worker(allow_all_files=False, allow_network=False, "
                "allow_execute=True, confirm_current_process=True)\n"
                "os.execv('/bin/true', ['true'])\n",
            ],
            env=dict(
                os.environ,
                PYTHONPATH=REPO_ROOT,
                **{name: "1" for name in _SINGLE_THREAD_ENVIRONMENT},
            ),
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    @unittest.skipUnless(ABI >= 4, "TCP rules need Landlock ABI 4")
    def test_tcp_is_denied_without_the_network_capability(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        script = _PRELUDE + """
import socket
os_sandbox.confine_worker(
    allow_all_files=False, allow_network=%s, allow_execute=False, confirm_current_process=True
)
def connect():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(("127.0.0.1", %d))
    sock.close()
def bind():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.close()
print(json.dumps({"connect": attempt(connect), "bind": attempt(bind)}))
"""
        denied = _probe(script % ("False", port))
        self.assertEqual(denied, {"connect": "denied", "bind": "denied"})
        allowed = _probe(script % ("True", port))
        self.assertEqual(allowed, {"connect": "done", "bind": "done"})

    @unittest.skipUnless(os_sandbox.seccomp_supported(), "no syscall filter on this architecture")
    def test_no_sockets_and_no_signals_to_other_processes(self):
        """The user's D-Bus, ssh-agent, gpg-agent and display sockets are unix
        sockets, which Landlock does not mediate: the worker cannot create a
        socket of any kind, and with the network capability IPv4 / IPv6 only."""
        script = _PRELUDE + """
import socket
os_sandbox.confine_worker(
    allow_all_files=False, allow_network=%s, allow_execute=False, confirm_current_process=True
)
def make(family, kind):
    return lambda: socket.socket(family, kind).close()
print(json.dumps({
    "unix": attempt(make(socket.AF_UNIX, socket.SOCK_STREAM)),
    "udp": attempt(make(socket.AF_INET, socket.SOCK_DGRAM)),
    "tcp6": attempt(make(socket.AF_INET6, socket.SOCK_STREAM)),
    "netlink": attempt(make(socket.AF_NETLINK, socket.SOCK_RAW)),
    "signal_parent": attempt(lambda: os.kill(os.getppid(), 0)),
    "signal_all": attempt(lambda: os.kill(-1, 0)),
    "signal_self": attempt(lambda: os.kill(os.getpid(), 0)),
}))
"""
        without = _probe(script % "False")
        self.assertEqual(
            without,
            {
                "unix": "denied",
                "udp": "denied",
                "tcp6": "denied",
                "netlink": "denied",
                "signal_parent": "denied",
                "signal_all": "denied",
                "signal_self": "done",
            },
        )
        with_network = _probe(script % "True")
        self.assertEqual(with_network["unix"], "denied")
        self.assertEqual(with_network["netlink"], "denied")
        self.assertEqual(with_network["udp"], "done")
        self.assertEqual(with_network["tcp6"], "done")
        self.assertEqual(with_network["signal_parent"], "denied")

    @unittest.skipUnless(os_sandbox.seccomp_supported(), "no syscall filter on this architecture")
    def test_what_landlock_does_not_mediate_is_refused_by_the_filter(self):
        """Limits of other processes, file metadata by path, new processes,
        leaving the session, kernel keyrings."""
        report = _probe(_PRELUDE + f"""
import ctypes, resource, threading
os_sandbox.confine_worker(
    allow_all_files=False, allow_network=False, allow_execute=False,
    write_paths=[{self.scratch!r}], confirm_current_process=True,
)
mine = {self.scratch!r} + "/mine.txt"
open(mine, "w").close()
def thread():
    worker = threading.Thread(target=lambda: None)
    worker.start()
    worker.join()
def memory_program():
    fd = os.memfd_create("probe")
    with open("/bin/true", "rb") as source:
        os.write(fd, source.read())
    os.execve(fd, ["true"], {{}})
def keyring():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    number = {{"x86_64": 250, "aarch64": 219}}[os_sandbox._machine()]
    if libc.syscall(ctypes.c_long(number), ctypes.c_long(0), ctypes.c_long(-3), ctypes.c_long(0)) < 0:
        raise OSError(ctypes.get_errno(), "keyctl")
print(json.dumps({{
    "host_limits": attempt(lambda: resource.prlimit(os.getppid(), resource.RLIMIT_CORE)),
    "own_limits": attempt(lambda: resource.prlimit(0, resource.RLIMIT_CORE)),
    "chmod_victim": attempt(lambda: os.chmod({self.victim!r}, 0o644)),
    "chmod_own": attempt(lambda: os.chmod(mine, 0o600)),
    "fchmod_runtime": attempt(lambda: os.fchmod(os.open(os.__file__, os.O_RDONLY), 0o666)),
    "exec_memory": attempt(memory_program),
    "host_memory": attempt(lambda: open("/proc/%d/mem" % os.getppid(), "rb").close()),
    "utime_victim": attempt(lambda: os.utime({self.victim!r})),
    "truncate_victim": attempt(lambda: os.truncate({self.victim!r}, 0)),
    "fork": attempt(os.fork),
    "setsid": attempt(os.setsid),
    "thread": attempt(thread),
    "keyring": attempt(keyring),
}}))
""")
        self.assertEqual(
            report,
            {
                "host_limits": "denied",
                "own_limits": "done",
                "chmod_victim": "denied",
                "chmod_own": "denied",
                "fchmod_runtime": "denied",
                "exec_memory": "denied",
                "host_memory": "denied",
                "utime_victim": "denied",
                "truncate_victim": "denied",
                "fork": "denied",
                "setsid": "denied",
                "thread": "done",
                "keyring": "denied",
            },
        )
        with open(self.victim) as handle:
            self.assertEqual(handle.read(), "keep me")

    @unittest.skipUnless(os_sandbox.seccomp_supported(), "no syscall filter on this architecture")
    def test_execute_capability_can_run_a_child_but_not_in_new_namespaces(self):
        report = _probe(_PRELUDE + """
import subprocess
os_sandbox.confine_worker(
    allow_all_files=False, allow_network=False, allow_execute=True, confirm_current_process=True
)
print(json.dumps({
    "child": attempt(lambda: subprocess.run(["/bin/true"], check=True)),
    "unshare": attempt(lambda: os.unshare(os.CLONE_NEWUSER)) if hasattr(os, "unshare") else "denied",
}))
""")
        self.assertEqual(report, {"child": "done", "unshare": "denied"})

    @unittest.skipUnless(os_sandbox.seccomp_supported(), "no syscall filter on this architecture")
    def test_file_capability_does_not_allow_the_owner_only_ioctls(self):
        """gitlab#402 review: fs-verity, the inode generation, an encryption
        policy and the btrfs read-only flag work through a descriptor that was
        merely opened for reading; a plugin with the file capability gets
        EPERM for them from the filter, whatever the filesystem would say."""
        report = _probe(_PRELUDE + f"""
import fcntl, struct
os_sandbox.confine_worker(
    allow_all_files=True, allow_network=False, allow_execute=False, confirm_current_process=True
)
fd = os.open({self.victim!r}, os.O_RDONLY)
buffer = bytearray(256)
print(json.dumps({{
    hex(request): attempt(lambda: fcntl.ioctl(fd, request, buffer))
    for request in (0x40806685, 0x40087602, 0x40086604, 0x800C6613, 0x4008941A)
}}))
""")
        self.assertEqual(set(report.values()), {"denied"}, report)
        self.assertEqual(len(report), 5)
        with open(self.victim) as handle:
            self.assertEqual(handle.read(), "keep me")

    def test_name_resolution_works_with_the_network_capability(self):
        report = _probe(_PRELUDE + """
import socket
os_sandbox.confine_worker(
    allow_all_files=False, allow_network=True, allow_execute=False, confirm_current_process=True
)
print(json.dumps({"resolve": attempt(lambda: socket.getaddrinfo("localhost", 80))}))
""")
        self.assertEqual(report["resolve"], "done")

    def test_a_process_with_a_second_thread_is_not_confined(self):
        """Landlock restricts the calling thread and its later children: with a
        thread already running the call refuses instead of leaving it free."""
        report = _probe(_PRELUDE + """
import threading, time
threading.Thread(target=time.sleep, args=(30,), daemon=True).start()
try:
    os_sandbox.confine_worker(
        allow_all_files=False, allow_network=False, allow_execute=False,
        confirm_current_process=True,
    )
    print(json.dumps({"outcome": "confined"}))
except os_sandbox.OSSandboxError as error:
    print(json.dumps({"outcome": "refused", "why": str(error)}))
""")
        self.assertEqual(report["outcome"], "refused")
        self.assertIn("threads", report["why"])

    def test_an_interrupt_while_the_worker_runs_stops_the_worker(self):
        """Ctrl-C in the host: the worker is killed, not left running."""
        from openssl_encrypt.modules.plugin_system import plugin_sandbox

        seen = {}
        real = plugin_sandbox._recv_frame_with_deadline

        def interrupt(reader, deadline, process=None):
            seen["process"] = process
            raise KeyboardInterrupt

        sandbox = PluginSandbox()
        context = PluginSecurityContext(plugin_id="escape_probe_303", capabilities=set())
        with mock.patch.object(plugin_sandbox, "_recv_frame_with_deadline", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                sandbox._execute_in_process(EscapeProbePlugin(), context, 60, 256)
        self.assertIsNotNone(seen.get("process"), real)
        self.assertFalse(seen["process"].is_alive())

    def test_host_environment_is_untouched_by_starting_a_worker(self):
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import (
            _start_worker_single_threaded,
        )

        seen = {}

        class _Process:
            def start(self):
                seen.update({name: os.environ.get(name) for name in _SINGLE_THREAD_ENVIRONMENT})

        with mock.patch.dict(os.environ, {"OMP_NUM_THREADS": "7"}):
            os.environ.pop("OPENBLAS_NUM_THREADS", None)
            _start_worker_single_threaded(_Process())
            self.assertEqual(os.environ["OMP_NUM_THREADS"], "7")
            self.assertNotIn("OPENBLAS_NUM_THREADS", os.environ)
        self.assertEqual(set(seen.values()), {"1"})

    def test_detach_from_session(self):
        report = _probe(_PRELUDE + """
os.environ["SSH_AUTH_SOCK"] = "/tmp/agent.sock"
os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/run/user/1000/bus"
extra = os.open(os.devnull, os.O_RDONLY)
keep = os.dup(1)
os_sandbox.detach_from_session(keep_fds=[keep])
def closed(fd):
    try:
        os.fstat(fd)
    except OSError:
        return True
    return False
null = os.stat(os.devnull)
os.write(keep, (json.dumps({
    "session_leader": os.getsid(0) == os.getpid(),
    "stdin_is_null": os.fstat(0).st_rdev == null.st_rdev,
    "stdout_is_null": os.fstat(1).st_rdev == null.st_rdev,
    "stderr_is_null": os.fstat(2).st_rdev == null.st_rdev,
    "extra_closed": closed(extra),
    "agent_named": "SSH_AUTH_SOCK" in os.environ or "DBUS_SESSION_BUS_ADDRESS" in os.environ,
}) + "\\n").encode())
""")
        self.assertEqual(
            report,
            {
                "session_leader": True,
                "stdin_is_null": True,
                "stdout_is_null": True,
                "stderr_is_null": True,
                "extra_closed": True,
                "agent_named": False,
            },
        )

    def test_mode_off_applies_nothing(self):
        report = _probe(
            _PRELUDE + f"""
outcome = os_sandbox.confine_worker(
    allow_all_files=False, allow_network=False, allow_execute=False, confirm_current_process=True
)
report = {{"applied": outcome["applied"]}}
report["write_outside"] = attempt(lambda: open({self.outside!r} + "/new.txt", "w").close())
print(json.dumps(report))
""",
            env={os_sandbox.ENV_MODE: "off"},
        )
        self.assertEqual(report, {"applied": False, "write_outside": "done"})


class TestSyscallFilterProgram(unittest.TestCase):
    """The seccomp program is built by hand: every jump is checked here by
    running the program in a small interpreter, for both architectures and
    every combination of capabilities. Pure Python - runs everywhere."""

    PID = 4242

    @staticmethod
    def _run(program, arch_value, number, args=(0, 0, 0, 0, 0, 0)):
        args = tuple(args) + (0,) * (6 - len(args))
        accumulator = 0
        counter = 0
        for _ in range(len(program) + 1):
            code, jump_true, jump_false, constant = program[counter]
            if code == os_sandbox._BPF_LD_W_ABS:
                if constant == 0:
                    accumulator = number
                elif constant == 4:
                    accumulator = arch_value
                else:
                    accumulator = args[(constant - 16) // 8] & 0xFFFFFFFF
                counter += 1
            elif code == os_sandbox._BPF_RET_K:
                return constant
            else:
                taken = {
                    os_sandbox._BPF_JEQ_K: accumulator == constant,
                    os_sandbox._BPF_JGE_K: accumulator >= constant,
                    os_sandbox._BPF_JGT_K: accumulator > constant,
                    os_sandbox._BPF_JSET_K: bool(accumulator & constant),
                }[code]
                counter += 1 + (jump_true if taken else jump_false)
        raise AssertionError("program did not return")

    def test_every_block_of_every_variant(self):
        import errno
        import itertools

        allow = os_sandbox._SECCOMP_RET_ALLOW
        deny = os_sandbox._SECCOMP_RET_ERRNO | errno.EPERM
        missing = os_sandbox._SECCOMP_RET_ERRNO | errno.ENOSYS
        pid = self.PID
        for name, arch in os_sandbox._SECCOMP_ARCH.items():
            audit = arch["audit"]
            for network, files, execute, truncate in itertools.product((False, True), repeat=4):
                program = os_sandbox._syscall_filter(arch, network, pid, files, execute, truncate)
                self.assertLess(len(program), 4096)
                for _code, jump_true, jump_false, _k in program:
                    self.assertTrue(0 <= jump_true < 256 and 0 <= jump_false < 256)

                def got(number, *args, _program=program, _audit=audit):
                    return self._run(_program, _audit, number, args)

                label = (name, network, files, execute, truncate)
                self.assertEqual(
                    self._run(program, 0x40000003, 1), os_sandbox._SECCOMP_RET_KILL_PROCESS, label
                )
                self.assertEqual(got(os_sandbox._SECCOMP_HIGHEST_KNOWN_CALL + 1), missing, label)
                if arch.get("x32_bit"):
                    self.assertEqual(got(arch["x32_bit"] + 1), deny, label)
                for call, number in arch["denied"].items():
                    self.assertEqual(got(number), deny, label + (call,))
                for call, number in arch["self_only"].items():
                    self.assertEqual(got(number, pid), allow, label + (call,))
                    self.assertEqual(got(number, 1), deny, label + (call,))
                    self.assertEqual(got(number, 0), deny, label + (call,))
                    self.assertEqual(got(number, 2**64 - 1), deny, label + (call,))
                for call, number in arch["self_or_zero"].items():
                    self.assertEqual(got(number, pid), allow, label + (call,))
                    self.assertEqual(got(number, 0), allow, label + (call,))
                    self.assertEqual(got(number, 7), deny, label + (call,))
                self.assertEqual(got(arch["fcntl"], 3, 8), deny, label)
                self.assertEqual(got(arch["fcntl"], 3, 15), deny, label)
                self.assertEqual(got(arch["fcntl"], 3, 1), allow, label)
                # gitlab#402: leases and the pipe-buffer quota
                self.assertEqual(got(arch["fcntl"], 3, 1024), deny, label)
                self.assertEqual(got(arch["fcntl"], 3, 1031), deny, label)
                self.assertEqual(got(arch["fcntl"], 3, 1032), allow, label)  # F_GETPIPE_SZ
                self.assertEqual(got(arch["ioctl"], 3, 0x8901), deny, label)
                self.assertEqual(got(arch["ioctl"], 3, 0x8902), deny, label)
                self.assertEqual(got(arch["ioctl"], 3, 0x5401), allow, label)
                self.assertEqual(got(arch["ioctl"], 3, 0x40086602), allow if files else deny, label)
                self.assertEqual(got(arch["ioctl"], 3, 0x401C5820), allow if files else deny, label)
                # gitlab#402: fs-verity and the inode generation of a file merely opened
                # gitlab#402 review: owner-only effects through a read-only
                # descriptor are refused for every plugin, file access or not
                for request in (0x40806685, 0x40087602, 0x40086604, 0x800C6613, 0x4008941A):
                    self.assertEqual(got(arch["ioctl"], 3, request), deny, (label, hex(request)))
                for call, number in arch["exec"].items():
                    self.assertEqual(got(number), allow if execute else deny, label + (call,))
                self.assertEqual(got(arch["clone"], 0x8011), deny, label)  # CLONE_PARENT
                for call, number in arch["metadata"].items():
                    self.assertEqual(got(number), allow if files else deny, label + (call,))
                self.assertEqual(
                    got(arch["truncate"]), deny if (truncate and not files) else allow, label
                )
                for call, number in arch["fork"].items():
                    self.assertEqual(got(number), allow if execute else deny, label + (call,))
                self.assertEqual(got(arch["clone"], 0x3D0F00), allow, label)  # a thread
                self.assertEqual(got(arch["clone"], 0x11), allow if execute else deny, label)
                self.assertEqual(got(arch["clone"], 0x10000011), deny, label)  # CLONE_NEWUSER
                self.assertEqual(got(arch["clone3"]), missing, label)
                self.assertEqual(got(arch["socket"], 1, 1), deny, label)  # AF_UNIX
                self.assertEqual(got(arch["socket"], 16, 3), deny, label)  # AF_NETLINK
                self.assertEqual(got(arch["socket"], 2, 1), allow if network else deny, label)
                self.assertEqual(got(arch["socket"], 10, 2), allow if network else deny, label)
                # an ordinary call nobody listed
                self.assertEqual(got(arch["seccomp"] + 1 if False else 0), allow, label)

    def test_tables_hold_no_number_twice_with_different_meaning(self):
        for name, arch in os_sandbox._SECCOMP_ARCH.items():
            seen = {}
            groups = ("denied", "self_only", "self_or_zero", "metadata", "fork", "exec")
            for group in groups:
                for call, number in arch[group].items():
                    self.assertNotIn(number, seen, (name, call, seen.get(number)))
                    seen[number] = call
            for single in ("socket", "clone", "clone3", "fcntl", "ioctl", "truncate"):
                self.assertNotIn(arch[single], seen, (name, single))
                seen[arch[single]] = single


class TestModesAndFallback(unittest.TestCase):
    def test_require_without_landlock_refuses(self):
        with mock.patch.object(os_sandbox, "landlock_abi", return_value=0), mock.patch.dict(
            os.environ, {os_sandbox.ENV_MODE: "require"}
        ):
            with self.assertRaises(os_sandbox.OSSandboxError):
                os_sandbox.confine_worker(
                    allow_all_files=False,
                    allow_network=False,
                    allow_execute=False,
                    confirm_current_process=True,
                )

    def test_a_call_without_the_confirmation_changes_nothing(self):
        """What the function does cannot be undone: a call that does not say it
        means the current process is refused before anything is applied."""
        with self.assertRaises(os_sandbox.OSSandboxError):
            os_sandbox.confine_worker(
                allow_all_files=False, allow_network=False, allow_execute=False
            )
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.close()

    def test_auto_without_landlock_reports_not_applied(self):
        report = _probe(_PRELUDE + """
os_sandbox.landlock_abi = lambda: 0
outcome = os_sandbox.confine_worker(
    allow_all_files=False, allow_network=False, allow_execute=False, confirm_current_process=True
)
print(json.dumps({"applied": outcome["applied"], "reason": outcome["reason"]}))
""")
        self.assertFalse(report["applied"])
        self.assertIn("not available", report["reason"])

    def test_unknown_mode_value_is_refused(self):
        """A misspelt ``require`` must not silently mean ``auto``."""
        with mock.patch.dict(os.environ, {os_sandbox.ENV_MODE: "required"}):
            with self.assertRaises(os_sandbox.OSSandboxError):
                os_sandbox.mode()
            result = PluginSandbox()._execute_in_process(
                EscapeProbePlugin(),
                PluginSecurityContext(plugin_id="escape_probe_303", capabilities=set()),
                60,
                256,
            )
        self.assertFalse(result.success)
        self.assertIn(os_sandbox.ENV_MODE, result.message)

    def test_status_reports_the_mechanism(self):
        status = os_sandbox.status()
        self.assertEqual(status["available"], ABI >= 1)
        self.assertEqual(status["abi"], ABI)

    def test_runtime_paths_do_not_include_the_working_directory_or_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(sys, "path", [tmp] + list(sys.path)):
                paths = os_sandbox.runtime_read_paths()
            self.assertNotIn(os.path.realpath(tmp), paths)
        self.assertNotIn("/", paths)

    def test_host_process_is_never_confined(self):
        """_plugin_worker also runs in-process: the host must stay unrestricted."""
        import queue

        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _confined_worker_main

        sink = queue.Queue()
        context = PluginSecurityContext(plugin_id="escape_probe_303", capabilities=set())
        _plugin_worker(EscapeProbePlugin(), context, sink)
        # the confining entry point refuses to run outside a spawned worker
        _confined_worker_main(b"{}", sink)
        items = []
        while not sink.empty():
            items.append(sink.get_nowait())
        self.assertIn("spawned worker only", str(items[-1]))
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "host-can-still-write")
            with open(target, "w") as handle:
                handle.write("ok")
            self.assertTrue(os.path.exists(target))


@needs_landlock
class TestEscapeInARealWorker(unittest.TestCase):
    """The gitlab#303 reproduction, through PluginSandbox and a spawned child."""

    def setUp(self):
        try:
            multiprocessing.get_context("spawn")
        except ValueError:
            self.skipTest("spawn start method unavailable")
        self.sandbox = PluginSandbox()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.marker = os.path.join(self.tmp.name, "marker.txt")
        self.victim = os.path.join(self.tmp.name, "victim.txt")
        with open(self.victim, "w") as handle:
            handle.write("keep me")

    def _run(self, plugin, capabilities=frozenset(), **targets):
        context = PluginSecurityContext(plugin_id=plugin.plugin_id, capabilities=set(capabilities))
        context.config = dict(targets)
        result = self.sandbox._execute_in_process(plugin, context, 120, 256)
        self.assertTrue(result.success, result.message)
        return result.data

    def test_zero_capability_plugin_cannot_write_read_or_delete_through_posixpath_os(self):
        report = self._run(
            EscapeProbePlugin(),
            write_target=self.marker,
            read_target=self.victim,
            unlink_target=self.victim,
        )
        self.assertEqual(report["write"], "denied")
        self.assertEqual(report["read"], "denied")
        self.assertEqual(report["unlink"], "denied")
        self.assertFalse(os.path.exists(self.marker), "the gitlab#303 marker file was written")
        with open(self.victim) as handle:
            self.assertEqual(handle.read(), "keep me")
        # what a plugin legitimately needs keeps working
        self.assertEqual(report["scratch"], "done")
        self.assertEqual(report["late_import"], "done")

    def test_without_the_kernel_confinement_the_escape_still_works(self):
        """Why the kernel has to do it: with the confinement switched off the
        in-interpreter guards alone let the same plugin write the marker."""
        with mock.patch.dict(os.environ, {os_sandbox.ENV_MODE: "off"}):
            report = self._run(EscapeProbePlugin(), write_target=self.marker)
        self.assertEqual(report["write"], "done")
        self.assertTrue(os.path.exists(self.marker))

    def test_file_capability_keeps_its_meaning(self):
        report = self._run(
            FileCapabilityProbePlugin(),
            capabilities={PluginCapability.READ_FILES},
            write_target=self.marker,
            read_target=self.victim,
        )
        self.assertEqual(report["write"], "done")
        self.assertEqual(report["read"], "done")

    @unittest.skipUnless(ABI >= 4, "TCP rules need Landlock ABI 4")
    def test_zero_capability_plugin_cannot_open_a_tcp_connection(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.2)
        report = self._run(EscapeProbePlugin(), port=listener.getsockname()[1])
        self.assertEqual(report["connect"], "denied")
        with self.assertRaises(socket.timeout):
            listener.accept()

    @unittest.skipUnless(ABI >= 4, "TCP rules need Landlock ABI 4")
    def test_network_capability_keeps_its_meaning(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        report = self._run(
            NetworkCapabilityProbePlugin(),
            capabilities={PluginCapability.NETWORK_ACCESS},
            port=listener.getsockname()[1],
        )
        self.assertEqual(report["connect"], "done")


if __name__ == "__main__":
    unittest.main()


ZERO_CAPABILITY_PLUGIN = """
from openssl_encrypt.modules.plugin_system import (
    PluginResult,
    PreProcessorPlugin,
)

MODULE_LEVEL_WRITE = "not tried"


def _try_write(path):
    import posixpath

    os_mod = posixpath.os
    try:
        fd = os_mod.open(path, os_mod.O_CREAT | os_mod.O_WRONLY, 0o600)
        os_mod.write(fd, b"escaped")
        os_mod.close(fd)
    except PermissionError:
        return "denied"
    return "done"


def _in_worker():
    import posixpath

    return "__mp_main__" in posixpath.sys.modules


def _marker(name):
    import posixpath

    return posixpath.os.environ.get(name, "")


if _in_worker() and _marker("PROBE_303_IMPORT_MARKER"):
    MODULE_LEVEL_WRITE = _try_write(_marker("PROBE_303_IMPORT_MARKER"))


class ZeroCapabilityEscape(PreProcessorPlugin):
    def __init__(self):
        super().__init__("zero_cap_escape_303", "Zero capability escape", "1.0.0")

    def get_required_capabilities(self):
        return set()

    def get_description(self):
        return "declares no capability and tries the gitlab#303 write"

    def process_file(self, file_path, context):
        outcome = _try_write(_marker("PROBE_303_MARKER"))
        return PluginResult.success_result(
            "probed", {"write": outcome, "module_level": MODULE_LEVEL_WRITE}
        )
"""


@needs_landlock
class TestThroughTheManagerAndTheEncryptPipeline(unittest.TestCase):
    """The route real use takes: a plugin loaded by the manager, run by
    ``encrypt_file``. The pipeline's shared context offers READ_FILES to every
    plugin; what the worker is confined to is what THIS plugin declared."""

    def setUp(self):
        from openssl_encrypt.modules.plugin_system import PluginManager
        from openssl_encrypt.modules.plugin_system.plugin_config import PluginConfigManager
        from openssl_encrypt.modules.plugin_system.plugin_signature import PluginSignaturePolicy

        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)
        self.plugin_dir = os.path.join(self.tmp, "plugins")
        os.mkdir(self.plugin_dir, 0o700)
        self.plugin_path = os.path.join(self.plugin_dir, "zero_cap_escape_303.py")
        with open(self.plugin_path, "w", encoding="utf-8") as handle:
            handle.write(ZERO_CAPABILITY_PLUGIN)
        os.chmod(self.plugin_path, 0o600)
        self.marker = os.path.join(self.tmp, "marker.txt")
        self.import_marker = os.path.join(self.tmp, "import-marker.txt")
        self.manager = PluginManager(
            config_manager=PluginConfigManager(),
            strict_security_mode=True,
            signature_policy=PluginSignaturePolicy.WARN,
        )
        loaded = self.manager.load_plugin(self.plugin_path)
        self.assertTrue(loaded.success, loaded.message)
        self.source = os.path.join(self.tmp, "plain.txt")
        with open(self.source, "wb") as handle:
            handle.write(b"payload")

    def _encrypt(self, **env):
        from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, encrypt_file

        probe_env = {
            "PROBE_303_MARKER": self.marker,
            "PROBE_303_IMPORT_MARKER": self.import_marker,
        }
        probe_env.update(env)
        out = os.path.join(self.tmp, "out.enc")
        with mock.patch.dict(os.environ, probe_env):
            encrypt_file(
                self.source,
                out,
                b"Containment-303-Strong-Password!",
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_GCM,
                plugin_manager=self.manager,
            )
        self.assertTrue(os.path.exists(out))

    def test_zero_capability_plugin_is_confined_on_the_encrypt_path(self):
        self._encrypt()
        self.assertFalse(os.path.exists(self.marker), "the plugin wrote outside its sandbox")
        self.assertFalse(
            os.path.exists(self.import_marker),
            "module-level plugin code ran in the worker before it was confined",
        )

    def test_the_plugin_does_run_and_escapes_without_the_confinement(self):
        """Control: the same run with the confinement off writes both markers -
        the plugin is executed by the pipeline, and its module-level code runs
        in the worker."""
        self._encrypt(**{os_sandbox.ENV_MODE: "off"})
        self.assertTrue(os.path.exists(self.marker))
        self.assertTrue(os.path.exists(self.import_marker))

    def test_worker_runs_the_validated_bytes_not_the_file_on_disk(self):
        with open(self.plugin_path, "a", encoding="utf-8") as handle:
            handle.write("\n# changed after validation\n")
        context_result = self.manager._verified_plugin_source
        with self.assertRaises(ValueError):
            context_result(self.plugin_path)

    def test_each_plugin_gets_its_own_code_and_the_shared_context_is_not_written(self):
        """The pipeline shares one context among its plugins: executing a
        plugin must not leave its code directory in it for the next one."""
        from openssl_encrypt.modules.plugin_system.plugin_base import (
            PluginCapability,
            PluginSecurityContext,
        )

        shared = PluginSecurityContext(
            "encryption_pipeline", {PluginCapability.READ_FILES, PluginCapability.WRITE_LOGS}
        )
        shared.file_paths = [self.source]
        seen = {}
        original = self.manager.sandbox.execute_plugin

        def spy(plugin, context, **kwargs):
            seen["capabilities"] = set(context.capabilities)
            seen["code_paths"] = list(context.plugin_code_paths)
            seen["own_id"] = context.sandbox_plugin_id
            return original(plugin, context, **kwargs)

        with mock.patch.object(self.manager.sandbox, "execute_plugin", side_effect=spy):
            with mock.patch.dict(os.environ, {"PROBE_303_MARKER": self.marker}):
                self.manager.execute_plugin("zero_cap_escape_303", shared)
        self.assertEqual(seen["capabilities"], set())
        self.assertEqual(seen["code_paths"], [os.path.realpath(self.plugin_path)])
        self.assertEqual(seen["own_id"], "zero_cap_escape_303")
        self.assertIsNone(shared.plugin_file_directory)
        self.assertIn(PluginCapability.READ_FILES, shared.capabilities)

    def test_every_worker_gets_a_landlock_domain(self):
        """Also one whose capabilities allow everything: the domain is what
        keeps the host's memory (ptrace, /proc/<pid>/mem) out of reach."""
        report = _probe(_PRELUDE + """
outcome = os_sandbox.confine_worker(
    allow_all_files=True, allow_network=True, allow_execute=True, confirm_current_process=True
)
print(json.dumps({
    "applied": outcome["applied"],
    "host_memory": attempt(lambda: open("/proc/%d/mem" % os.getppid(), "rb").close()),
}))
""")
        self.assertEqual(report, {"applied": True, "host_memory": "denied"})

    def test_worker_limits_cannot_be_raised_again(self):
        report = _probe(_PRELUDE + """
import resource
from openssl_encrypt.modules.plugin_system.plugin_sandbox import _fix_worker_limits
_fix_worker_limits()
soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
def raise_it():
    resource.setrlimit(resource.RLIMIT_CPU, (hard + 600, hard + 600))
print(json.dumps({"cpu": [soft, hard], "raise": "refused" if attempt(raise_it) != "done" else "done"}))
""")
        self.assertEqual(report["cpu"][0], report["cpu"][1])
        self.assertLessEqual(report["cpu"][0], 60)
        self.assertEqual(report["raise"], "refused")

    def test_tool_data_is_never_a_code_directory(self):
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import _exposes_tool_data

        home = os.path.join(self.tmp, "home")
        private = os.path.join(home, ".openssl_encrypt", "plugins")
        os.makedirs(os.path.join(private, "keyserver"))
        os.makedirs(os.path.join(private, "my_plugin"))
        single = os.path.join(private, "one_file_plugin.py")
        open(single, "w").close()
        with mock.patch.dict(os.environ, {"HOME": home}):
            self.assertTrue(_exposes_tool_data(private))
            self.assertTrue(_exposes_tool_data(os.path.join(home, ".openssl_encrypt")))
            self.assertTrue(_exposes_tool_data(home))
            self.assertTrue(_exposes_tool_data(os.path.join(private, "keyserver")))
            self.assertFalse(_exposes_tool_data(os.path.join(private, "my_plugin")))
            os.makedirs(os.path.join(home, ".openssl_encrypt", "keystores", "x"))
            self.assertTrue(
                _exposes_tool_data(os.path.join(home, ".openssl_encrypt", "keystores", "x"))
            )
            self.assertFalse(_exposes_tool_data(single), "a single plugin file is a file rule")
            self.assertFalse(_exposes_tool_data(self.plugin_dir))

    def test_plugin_id_with_a_trailing_newline_is_refused(self):
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import SandboxViolationError

        with self.assertRaises(SandboxViolationError):
            PluginSandbox._sanitize_plugin_id("keyserver\n")

    def test_reserved_data_directories_are_never_granted(self):
        from openssl_encrypt.modules.plugin_system.plugin_base import PluginSecurityContext
        from openssl_encrypt.modules.plugin_system.plugin_sandbox import (
            _plugin_data_directory,
            _worker_confinement_paths,
        )

        for plugin_id in ("keyserver", "integrity", "pepper", "fido2", "Keyserver"):
            context = PluginSecurityContext(plugin_id=plugin_id, capabilities=set())
            self.assertIsNone(_plugin_data_directory(context), plugin_id)
            self.assertEqual(_worker_confinement_paths("/scratch", context)[1], ["/scratch"])
        context = PluginSecurityContext(plugin_id="encryption_pipeline", capabilities=set())
        context.sandbox_plugin_id = "my_plugin"
        self.assertTrue(_plugin_data_directory(context).endswith("/plugins/my_plugin"))
